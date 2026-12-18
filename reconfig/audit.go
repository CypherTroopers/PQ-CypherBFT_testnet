package reconfig

import (
	"context"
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

// Only an active member may send a proof over QUIC. Both active and standby
// recipients must match every identifier against their own confirmed history.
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

// Routing is live, but eligibility is fixed by the confirmed key. A missing
// route must never turn a candidate or a previous committee into a recipient.
func (n *netService) auditStandby(key *types.KeyBlock) *bftview.Committee {
	if n.ex == nil || !n.kbc.Config().ExActive(key.NumberU64()) {
		return nil
	}
	x, err := n.ex.group(key)
	if err != nil || x == nil {
		return nil
	}
	return x.Standby
}

func (n *netService) allowAudit(key *types.KeyBlock, cm *bftview.Committee, local, peer network.QUICIdentity, f *qcAuditFrame, outbound bool) bool {
	if n.audit == nil || local.Public == peer.Public || f == nil || f.Height != key.NumberU64() ||
		f.KeyHash != key.Hash() || len(f.Proof) == 0 || len(f.Proof) > pq.MaxAuditProof ||
		!n.kbc.Config().RNetQUICActive(f.Height) || !n.kbc.Config().PQConsensusActive(f.Height, false) {
		return false
	}
	from, to := peer, local
	if outbound {
		from, to = local, peer
	}
	return from.Address != "" && to.Address != "" && inRoster(cm, from, false) &&
		(inRoster(cm, to, false) || inRoster(n.auditStandby(key), to, false))
}

func (n *netService) auditAt(height uint64) (*auditJob, error) {
	if !n.kbc.Config().PQConsensusActive(height, false) || height > n.kbc.CurrentBlockN() {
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
	cert, threshold := info.Signature, hotstuff.CalcThreshold(group.Size())
	if n.kbc.Config().ExActive(group.View().KeyNumber) {
		cert, threshold, err = n.bc.VerifyPQCertificate(block, group)
		if err != nil {
			return nil, err
		}
	}
	audit, err := group.PrepareAudit(block.CopyOrg().EncodeToBytes(), cert, info.Exceptions, threshold)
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

	mu     sync.Mutex
	status QCAuditStatus
	inbox  chan []byte
	seen   map[string]bool

	// Only the audit loop schedules standby sends. Cancel the previous
	// fan-out before beginning a new job, even if an endpoint is offline.
	stopStandby context.CancelFunc
}

func newQCAuditor() *qcAuditor {
	return &qcAuditor{wake: make(chan struct{}, 1)}
}

func (a *qcAuditor) notify() {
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
	if a.stopStandby != nil {
		a.stopStandby()
		a.stopStandby = nil
	}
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

// A standby waits only for a peer proof of the current key. Only an active
// member has a deadline for taking over proof generation.
func (n *netService) auditProof(ctx context.Context, job *auditJob, seat int, delay time.Duration, standby bool) ([]byte, string, error) {
	a := n.audit
	if standby || delay > 0 {
		wait := ctx
		if !standby {
			var cancel context.CancelFunc
			wait, cancel = context.WithTimeout(ctx, delay)
			defer cancel()
		}
		for wait.Err() == nil && n.kbc.CurrentBlock().Hash() == job.frame.KeyHash {
			select {
			case <-wait.Done():
			case <-a.wake:
				// Recheck the head. Route refreshes can wake the same job.
			case proof := <-a.inbox:
				if err := job.audit.Verify(ctx, proof); err == nil {
					return proof, "peer", nil
				}
				a.mu.Lock()
				a.status.Rejected++
				a.mu.Unlock()
			}
		}
		if standby {
			return nil, "peer", ctx.Err()
		}
	}
	source := "leader"
	if seat != 0 {
		source = "backup"
	}
	if ctx.Err() != nil {
		return nil, source, ctx.Err()
	}
	a.finish("proving", source, 0, 0, 0)
	proof, err := job.audit.Prove(ctx)
	return proof, source, err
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
		if m.Address == "" {
			failed.Add(1)
			continue
		}
		addr := m.Address
		wg.Go(func() {
			if err := n.sendQUIC(ctx, addr, f); err != nil {
				failed.Add(1)
				log.Debug("QC audit distribution failed", "height", f.Height, "peer", addr, "err", err)
				return
			}
			sent.Add(1)
		})
	}
	wg.Wait()
	return int(sent.Load()), int(failed.Load())
}

// Give the active roster priority on the shared bulk limiter. A slow
// standby must never hold up publication or the next audit. StartStop
// cancels and joins these sends along with the other mining workers.
func (n *netService) distributeStandby(ctx context.Context, key *types.KeyBlock, frame qcAuditFrame) {
	if n.quic == nil || n.kbc.CurrentBlock().Hash() != frame.KeyHash {
		return
	}
	cm := n.auditStandby(key)
	if cm == nil || len(cm.List) == 0 {
		return
	}
	send, cancel := context.WithCancel(ctx)
	n.audit.stopStandby = cancel
	n.workers.Go(func() {
		defer cancel()
		sent, failed := n.distributeAudit(send, cm, -1, &frame)
		log.Debug("Ex-Committee audit distribution", "height", frame.Height, "sent", sent, "failed", failed)
	})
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
	if local.Public == "" || pq.Inactive(local.Public) {
		return nil
	}
	member, seat := cm.Get(local.Public, bftview.PublicKey)
	standby := member == nil
	if standby {
		if n.quic == nil || n.kbc.CurrentBlock().Hash() != hash {
			return nil
		}
		ex := n.auditStandby(key)
		if ex == nil {
			return nil
		}
		member, seat = ex.Get(local.Public, bftview.PublicKey)
		if member == nil {
			return nil
		}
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
	var delay time.Duration
	if !standby && n.quic != nil && n.kbc.CurrentBlock().Hash() == hash {
		delay = auditDelay(seat, len(cm.List))
	}
	started := time.Now()
	proof, source, err := n.auditProof(ctx, job, seat, delay, standby)
	if err != nil {
		return err
	}
	if standby && proof == nil {
		n.audit.finish("missed", source, 0, 0, 0)
		return nil
	}
	if !n.canonicalAudit(job) {
		return types.ErrUnknownAncestor
	}
	n.audit.finish("verified", source, len(proof), 0, 0)
	log.Info("Verified zkSTARK QC", "height", h, "source", source, "standby", standby, "bytes", len(proof), "elapsed", time.Since(started))
	frame := job.frame
	frame.Proof = proof
	if source != "peer" {
		sent, failed := n.distributeAudit(ctx, cm, seat, &frame)
		n.audit.finish("verified", source, len(proof), sent, failed)
		if sent > 0 {
			log.Info("zk-STARK proof distributed", "peers", sent, "height", h, "source", source, "failed", failed)
		}
	}
	// Report persistence and relaying must not delay the committee's proof.
	if reports := n.audit.reports; reports != nil && ctx.Err() == nil {
		if standby {
			reports.publish(job.frame, len(cm.List)+seat, proof, standbyReportDomain)
		} else {
			reports.publish(job.frame, seat, proof, reportDomain)
		}
	}
	if source != "peer" && ctx.Err() == nil {
		n.distributeStandby(ctx, key, frame)
	}
	return nil
}

func (n *netService) auditLoop(ctx context.Context) {
	a := n.audit
	first := n.kbc.Config().PQRegistrationEndKeyHeight.Uint64() + 1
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
