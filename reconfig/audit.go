package reconfig

import (
	"context"
	"crypto/sha3"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/log"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/reconfig/hotstuff"
	"github.com/cypherium/cypher/rnet/network"
)

// Committee proofs use QUIC. All identifiers must match
// the receiver's confirmed history before the verifier can be invoked.
type qcAuditFrame struct {
	Height    uint64
	KeyHash   common.Hash
	BlockHash common.Hash
	Statement common.Hash
	Proof     []byte
}

type auditJob struct {
	frame qcAuditFrame
	audit *pq.Audit
}

func (n *netService) auditAt(height uint64) (*auditJob, error) {
	if height == 0 || !n.kbc.Config().PQConsensusActive(height, false) || height > n.kbc.CurrentBlockN() {
		return nil, types.ErrUnknownAncestor
	}
	key := n.kbc.GetBlockByNumber(height)
	if key == nil || key.NumberU64() != height || key.T_Number() >= n.bc.CurrentBlockN() {
		return nil, types.ErrUnknownAncestor
	}
	// T_Number identifies the parent of the transaction envelope. Its
	// successor, not the current transaction head, contains the decisive QC.
	block := n.bc.GetBlockByNumber(key.T_Number() + 1)
	if block == nil || block.BlockType() != types.Key_Block || block.NumberU64() != key.T_Number()+1 {
		return nil, types.ErrUnknownAncestor
	}
	embedded := types.DecodeToKeyBlock(block.KeyInfo())
	if embedded == nil || embedded.Hash() != key.Hash() {
		return nil, types.ErrUnknownAncestor
	}
	group, err := n.bc.PQBlockVoters(block)
	if err != nil {
		return nil, err
	}
	if group == nil {
		return nil, types.ErrInvalidCommittee
	}
	info := block.SignInfo()
	audit, err := group.PrepareAudit(block.CopyOrg().EncodeToBytes(), info.Signature, info.Exceptions, hotstuff.CalcThreshold(group.Size()))
	if err != nil {
		return nil, err
	}
	frame := qcAuditFrame{Height: height, KeyHash: key.Hash(), BlockHash: block.Hash(), Statement: audit.ID()}
	return &auditJob{frame: frame, audit: audit}, nil
}

func (n *netService) canonicalAudit(j *auditJob) bool {
	// The transaction block hash omits SignInfo. Recheck the exact QC and
	// bitmap after the potentially long proof operation as well.
	current, err := n.auditAt(j.frame.Height)
	return err == nil && current.frame.KeyHash == j.frame.KeyHash &&
		current.frame.BlockHash == j.frame.BlockHash && current.frame.Statement == j.frame.Statement
}

// QCAuditStatus is local progress. It is never consumed by the pacemaker,
// the voter, the importer or the committee selection code.
type QCAuditStatus struct {
	Audited   *int        `json:"audited,omitempty"`
	Height    uint64      `json:"keyHeight"`
	KeyHash   common.Hash `json:"keyHash"`
	BlockHash common.Hash `json:"blockHash"`
	Statement common.Hash `json:"statement"`
	State     string      `json:"state"`
	Source    string      `json:"source,omitempty"`
	Bytes     int         `json:"proofBytes,omitempty"`
	Rejected  int         `json:"rejected"`
	Sent      int         `json:"sent"`
	Failed    int         `json:"failedSends"`
}

// One worker per mining run. The wake-up carries no block or proof and
// cannot stall the canonical insert callback. The cursor is rebuilt from
// committed blocks, so a restart never needs a saved witness or private key.
type qcAuditor struct {
	wake    chan struct{}
	reports *auditReports
	proofs  *proofExchange

	mu     sync.Mutex
	status QCAuditStatus
	inbox  chan []byte
	seen   map[string]bool
}

func newQCAuditor() *qcAuditor {
	return &qcAuditor{wake: make(chan struct{}, 1)}
}

func (a *qcAuditor) notify() {
	if a.proofs != nil {
		a.proofs.notify()
	}
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

func (a *qcAuditor) snapshot() *QCAuditStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.status
	if s.Height == 0 {
		return nil
	}
	return &s
}

// Frame admission already checked mutual authentication, the current
// roster and canonical key hash. Limit each peer to one attempt per job
// and never make an RNet reader wait for a verifier or a full queue.
func (a *qcAuditor) offer(sender string, f *qcAuditFrame) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := &a.status
	if a.inbox == nil || sender == "" || a.seen[sender] || f.Height != s.Height ||
		f.KeyHash != s.KeyHash || f.BlockHash != s.BlockHash || f.Statement != s.Statement ||
		len(f.Proof) == 0 || len(f.Proof) > pq.MaxAuditProof {
		return false
	}
	select {
	case a.inbox <- f.Proof:
		a.seen[sender] = true
		return true
	default:
		return false
	}
}

func (a *qcAuditor) begin(f qcAuditFrame) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.status = QCAuditStatus{Height: f.Height, KeyHash: f.KeyHash, BlockHash: f.BlockHash, Statement: f.Statement, State: "waiting"}
	a.inbox = make(chan []byte, 2)
	a.seen = make(map[string]bool)
}

func (a *qcAuditor) fail(height uint64, key *types.KeyBlock, stopped bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if key == nil || height != a.status.Height || key.Hash() != a.status.KeyHash {
		a.status = QCAuditStatus{Height: height}
		if key != nil {
			a.status.KeyHash = key.Hash()
		}
	}
	a.status.State = "failed"
	if stopped {
		a.status.State = "stopped"
	}
	a.inbox, a.seen = nil, nil
}

func (a *qcAuditor) finish(state, source string, size, sent, failed int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.status.State, a.status.Source = state, source
	a.status.Bytes, a.status.Sent, a.status.Failed = size, sent, failed
	a.inbox, a.seen = nil, nil
}

// A late proof may arrive while the next backup is already proving. Keep
// the same bounded inbox and per-sender limit. Stop redundant work only
// after local verification succeeds, and always join the child process.
func (a *qcAuditor) proveBackup(ctx context.Context, audit *pq.Audit) ([]byte, string, error) {
	a.mu.Lock()
	a.status.State, a.status.Source = "proving", "backup"
	inbox := a.inbox
	a.mu.Unlock()

	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	var local []byte
	var err error
	wg.Go(func() {
		local, err = audit.Prove(ctx)
		cancel() // Interrupt any slower peer verification.
	})
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case proof := <-inbox:
			if a.verifyPeer(ctx, audit, proof) {
				cancel()
				wg.Wait()
				return proof, "peer", nil
			}
		}
	}
	wg.Wait()
	return local, "backup", err
}

func (a *qcAuditor) verifyPeer(ctx context.Context, audit *pq.Audit, proof []byte) bool {
	if audit.Verify(ctx, proof) == nil {
		return true
	}
	if ctx.Err() == nil {
		a.mu.Lock()
		a.status.Rejected++
		a.mu.Unlock()
	}
	return false
}

// Start with the leader of the confirmed rotation. If no valid proof
// arrives, give the next two members separate opportunities before
// staggering the rest. No unavailable member can block a later one.
func auditDelay(seat, size int) time.Duration {
	switch seat {
	case 0:
		return 0
	case 1:
		return 45 * time.Second
	case 2:
		return 75 * time.Second
	default:
		return 105*time.Second + 30*time.Second*time.Duration(seat-3)/time.Duration(size-3)
	}
}

// Proof delivery and its timeout are independent of every consensus timer.
func (n *netService) auditProof(ctx context.Context, job *auditJob, seat int, delay time.Duration) ([]byte, string, error) {
	a := n.audit
	if delay > 0 {
		wait, cancel := context.WithTimeout(ctx, delay)
		defer cancel()
		for wait.Err() == nil {
			select {
			case <-wait.Done():
			case <-a.wake:
				// A burst of key blocks can overtake a missing proof.
				// Reconstruct it locally and continue from the cursor.
				if n.kbc.CurrentBlock().Hash() != job.frame.KeyHash {
					cancel()
				}
			case proof := <-a.inbox:
				if a.verifyPeer(ctx, job.audit, proof) {
					return proof, "peer", nil
				}
			}
		}
	}
	source := "leader"
	if seat != 0 {
		source = "backup"
	}
	if ctx.Err() != nil {
		return nil, source, ctx.Err()
	}
	if delay > 0 && n.kbc.CurrentBlock().Hash() == job.frame.KeyHash {
		return a.proveBackup(ctx, job.audit)
	}
	a.finish("proving", source, 0, 0, 0)
	proof, err := job.audit.Prove(ctx)
	return proof, source, err
}

// A new member's signed route can arrive while the proof is being generated.
// Resolve by the confirmed public key at send time. An unresolved seat must
// not delay any of the other sends or fall out of the result counters.
func (n *netService) auditAddress(ctx context.Context, member *common.Cnode) string {
	if n.routes == nil {
		return member.Address
	}
	ctx, cancel := context.WithTimeout(ctx, network.DefaultSendTimeout)
	defer cancel()
	for {
		if e := n.routes.lookup(member.Public); e != nil && n.routes.validAddress(e.Address) {
			return e.Address
		}
		select {
		case <-ctx.Done():
			return ""
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// Use one bulk stream per destination. QUIC applies one aggregate bandwidth
// limiter across the streams. Never enqueue proofs with votes or on KCP.
func (n *netService) distributeAudit(ctx context.Context, cm *bftview.Committee, seat int, f *qcAuditFrame) (int, int) {
	if n.quic == nil || !n.quicActive() || n.kbc.CurrentBlock().Hash() != f.KeyHash {
		return 0, 0
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	var wg sync.WaitGroup
	var sent, failed atomic.Int32
	for i, m := range cm.List {
		if i == seat || pq.Inactive(m.Public) {
			continue
		}
		wg.Go(func() {
			addr := n.auditAddress(ctx, m)
			if addr == "" || n.kbc.CurrentBlock().Hash() != f.KeyHash {
				failed.Add(1)
				log.Debug("QC audit destination unavailable", "height", f.Height, "seat", i)
				return
			}
			if err := n.sendQUIC(ctx, addr, f); err != nil {
				failed.Add(1)
				log.Debug("QC audit distribution failed", "height", f.Height, "seat", i, "err", err)
				return
			}
			sent.Add(1)
		})
	}
	wg.Wait()
	return int(sent.Load()), int(failed.Load())
}

func (n *netService) auditKey(ctx context.Context, key *types.KeyBlock, local network.QUICIdentity) error {
	h, hash := key.NumberU64(), key.Hash()
	cm := bftview.LoadMember(h, hash, false)
	if cm == nil || len(cm.List) < 2 {
		return types.ErrInvalidCommittee
	}
	for _, m := range cm.List {
		if m == nil {
			return types.ErrInvalidCommittee
		}
	}
	if cm.RlpHash() != key.CommitteeHash() {
		return types.ErrInvalidCommittee
	}
	member, seat := cm.Get(local.Public, bftview.PublicKey)
	if member == nil || local.Public == "" || pq.Inactive(local.Public) {
		return nil // candidates and former members are not auditors
	}
	if member.Address == "" || member.Address != local.Address {
		// During synchronization the authenticated keys can arrive before
		// routing details. Retry the current job when those become available.
		return types.ErrInvalidCommittee
	}
	job, err := n.auditAt(h)
	if err != nil {
		return err
	}
	if job.frame.KeyHash != hash {
		return types.ErrUnknownAncestor
	}
	n.audit.begin(job.frame)
	delay := auditDelay(seat, len(cm.List))
	if n.quic == nil || n.kbc.CurrentBlock().Hash() != hash {
		// No QUIC distribution for a historical key or KCP-only deployment.
		delay = 0
	}
	started := time.Now()
	proof, source, err := n.auditProof(ctx, job, seat, delay)
	if err != nil {
		return err
	}
	if !n.canonicalAudit(job) {
		return types.ErrUnknownAncestor
	}
	n.audit.finish("verified", source, len(proof), 0, 0)
	log.Info("Verified zkSTARK QC", "height", h, "source", source, "bytes", len(proof), "elapsed", time.Since(started))
	if source != "peer" {
		frame := job.frame
		frame.Proof = proof
		sent, failed := n.distributeAudit(ctx, cm, seat, &frame)
		n.audit.finish("verified", source, len(proof), sent, failed)
		if sent > 0 {
			log.Info("zk-STARK proof distributed", "peers", sent, "height", h, "source", source, "failed", failed)
		}
	}
	// Keep the verified bytes private until the same proof has a quorum.
	if x := n.audit.proofs; x != nil && ctx.Err() == nil && n.kbc.CurrentBlock().Hash() == hash {
		x.checked(&proofBody{ref: proofReference(job.frame, proof), data: proof})
	}
	// Report persistence and relaying must not delay the committee's proof.
	if reports := n.audit.reports; reports != nil && ctx.Err() == nil {
		reports.publish(job.frame, seat, proof)
	}
	return nil
}

func (n *netService) auditLoop(ctx context.Context) {
	a := n.audit
	first := n.kbc.Config().FirstPQKeyBlock()
	// On startup audit the current key. During a run walk every new
	// canonical key even when several insert notifications coalesce.
	next := max(first, n.kbc.CurrentBlockN())
	var previous *types.KeyBlock
	for ctx.Err() == nil {
		head := n.kbc.CurrentBlock()
		if previous != nil && (head.NumberU64() < previous.NumberU64() ||
			(head.NumberU64() == previous.NumberU64() && head.Hash() != previous.Hash())) {
			next, previous = max(first, head.NumberU64()), nil
		}
		if next > head.NumberU64() || (previous != nil && previous.Hash() == head.Hash()) {
			select {
			case <-ctx.Done():
				return
			case <-a.wake:
				continue
			}
		}
		key := n.kbc.GetBlockByNumber(next)
		var err error
		if key == nil {
			err = types.ErrUnknownAncestor
		} else {
			err = n.auditKey(ctx, key, n.quicIdentity())
		}
		if err != nil {
			a.fail(next, key, ctx.Err() != nil)
			if ctx.Err() != nil {
				return
			}
			log.Warn("Could not audit key QC", "height", next, "err", err)
			// A missing worker or unavailable body never blocks consensus.
			if next >= n.kbc.CurrentBlockN() {
				select {
				case <-ctx.Done():
					return
				case <-a.wake:
				case <-time.After(30 * time.Second):
				}
				continue
			}
		}
		previous = key
		if next < ^uint64(0) {
			next++
		}
	}
}

// Every entry in reportSet has already passed the signature, canonical QC
// and historical seat checks in valid. Distinct proofs for the same statement
// are independent candidates. A seat contributes to at most one candidate.
func (s *reportSet) acceptedProof() proofRef {
	threshold := hotstuff.CalcThreshold(len(s.keys))
	if len(s.reports) < threshold {
		return proofRef{}
	}
	votes := make(map[proofRef]int)
	for _, m := range s.reports {
		v := m.Result
		r := proofRef{v.Height, v.KeyHash, v.BlockHash, v.Statement, v.ProofHash, v.ProofBytes}
		votes[r]++
		if votes[r] >= threshold {
			return r
		}
	}
	return proofRef{}
}

func (a *auditReports) approved(key *types.KeyBlock) proofRef {
	a.mu.Lock()
	defer a.mu.Unlock()
	set := a.load(key.NumberU64(), key.Hash(), false)
	if set == nil {
		return proofRef{}
	}
	return set.acceptedProof()
}

func (x *proofExchange) snapshot(hash common.Hash) *QCAuditStatus {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.status.Height == 0 || x.status.KeyHash != hash || x.status.Statement != x.want.Statement {
		return nil
	}
	local := x.status
	return &local
}

// Active validators keep the committee-only QUIC path and its original
// recovery schedule. Neither mining nor a private key is needed to verify.
func (n *netService) commonObserver(key *types.KeyBlock) bool {
	public := n.quicIdentity().Public
	if public == "" {
		return true
	}
	cm := bftview.LoadMember(key.NumberU64(), key.Hash(), false)
	if cm == nil {
		return false
	}
	member, _ := cm.Get(public, bftview.PublicKey)
	return member == nil
}

// Only the current confirmed key has a live proof transfer. Signed historical
// reports continue to use cyaudit. A periodic refresh also handles late sync,
// reconnects and changes of local role without blocking the insertion callback.
func (x *proofExchange) run(n *netService) {
	ticker := time.NewTicker(proofInterval)
	defer ticker.Stop()
	for x.ctx.Err() == nil {
		head := n.kbc.CurrentBlock()
		r := n.audit.reports.approved(head)
		x.update(r, r.Height != 0 && n.commonObserver(head))
		select {
		case <-x.ctx.Done():
			return
		case <-ticker.C:
		case <-x.changed:
		case b := <-x.ready:
			x.verify(n, b)
		}
	}
}

// A quorum authorizes downloading an artifact, never skipping verification.
// Verify the actual local transaction envelope, signer mask and signatures
// before running qc. A Common node never signs a report or generates a proof.
func (x *proofExchange) verify(n *netService, b *proofBody) {
	r := b.ref
	head := n.kbc.CurrentBlock()
	if head.Hash() != r.KeyHash || !n.commonObserver(head) || n.audit.reports.approved(head) != r ||
		len(b.data) != int(r.Size) || sha3.Sum256(b.data) != r.Digest {
		x.reject(b, time.Now().Add(proofInterval))
		return
	}
	job, err := n.auditAt(r.Height)
	if err != nil || !r.matches(job.frame) {
		x.reject(b, time.Now().Add(proofInterval))
		return
	}
	if err = job.audit.Verify(x.ctx, b.data); err != nil {
		if x.ctx.Err() == nil {
			log.Warn("Could not verify public QC proof", "height", r.Height, "err", err)
		}
		x.reject(b, time.Now().Add(time.Minute))
		return
	}
	if n.kbc.CurrentBlock().Hash() != r.KeyHash || !n.commonObserver(head) || !n.canonicalAudit(job) || n.audit.reports.approved(head) != r {
		x.reject(b, time.Now().Add(proofInterval))
		return
	}
	x.checked(b)
	log.Info("Verified zkSTARK QC", "height", r.Height, "source", "p2p", "bytes", len(b.data))
}
