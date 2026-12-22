package reconfig

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha3"
	"encoding/hex"
	"errors"
	"io"
	"sort"
	"sync"
	"time"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/ethdb"
	"github.com/cypherium/cypher/log"
	"github.com/cypherium/cypher/p2p"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/reconfig/hotstuff"
	"github.com/cypherium/cypher/rlp"
	lru "github.com/hashicorp/golang-lru"
	"golang.org/x/time/rate"
)

// A report is an attestation of successful verification, never a vote or a
// substitute for a proof. The reporter belongs to the confirmed new committee.
// The QC it audited was signed by the voters of the preceding view.
const reportDomain = "Cypherium/key-QC-audit/verified/ML-DSA-44/v3"

type auditResult struct {
	Height     uint64
	KeyHash    common.Hash
	BlockHash  common.Hash
	Statement  common.Hash
	ProofHash  common.Hash
	ProofBytes uint32
	Seat       uint32
}

type signedAudit struct {
	Result    auditResult
	Signature [mldsa.MLDSA44SignatureSize]byte
}

type reportSet struct {
	frame   qcAuditFrame
	qc      common.Hash
	keys    []*mldsa.PublicKey
	reports map[uint32]*signedAudit
}

// The lock protects only the observation cache, persistence and peer queues.
// There are no network writes, proof jobs or voting callbacks under it.
type auditReports struct {
	net       *netService
	db        ethdb.KeyValueStore
	signer    *Service
	mu        sync.Mutex
	closed    bool
	cache     *lru.Cache
	peers     map[*auditPeer]struct{}
	coldReads *rate.Limiter
}

func newAuditReports(n *netService, db ethdb.KeyValueStore, signer *Service) *auditReports {
	cache, _ := lru.New(16)
	return &auditReports{
		net: n, db: db, signer: signer, cache: cache, peers: make(map[*auditPeer]struct{}),
		coldReads: rate.NewLimiter(8, 16),
	}
}

func (a *auditReports) close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.closed = true
}

func reportKey(hash common.Hash) []byte {
	return append([]byte("cypher-audit-v3/"), hash[:]...)
}

func (a *auditReports) digest(r auditResult) ([]byte, error) {
	chain := a.net.kbc
	data, err := rlp.EncodeToBytes([]any{reportDomain, chain.Config().ChainID, chain.Genesis().Hash(), r})
	if err != nil {
		return nil, err
	}
	digest := sha3.Sum256(data)
	return digest[:], nil
}

func (a *auditReports) valid(set *reportSet, report *signedAudit) bool {
	r := report.Result
	f := set.frame
	if r.Height != f.Height || r.KeyHash != f.KeyHash || r.BlockHash != f.BlockHash || r.Statement != f.Statement ||
		r.ProofHash == (common.Hash{}) || r.ProofBytes == 0 || r.ProofBytes > pq.MaxAuditProof ||
		uint64(r.Seat) >= uint64(len(set.keys)) || set.keys[r.Seat] == nil {
		return false
	}
	digest, err := a.digest(r)
	return err == nil && mldsa.Verify(set.keys[r.Seat], digest, report.Signature[:], &mldsa.Options{Context: reportDomain}) == nil
}

// Reconstruct the public inputs independently, also when reloading from disk.
// Block.Hash omits SignInfo, so a cache hit must still match the exact QC.
func (a *auditReports) load(height uint64, hash common.Hash, create bool) *reportSet {
	if a.closed || height == 0 || !a.net.kbc.Config().PQConsensusActive(height, false) || height > a.net.kbc.CurrentBlockN() {
		return nil
	}
	key := a.net.kbc.GetBlockByNumber(height)
	if key == nil || key.Hash() != hash {
		return nil
	}
	cached, ok := a.cache.Get(hash)
	var stored []byte
	if !ok {
		exists, err := a.db.Has(reportKey(hash))
		if err != nil || (!create && !exists) {
			return nil
		}
		if exists {
			stored, err = a.db.Get(reportKey(hash))
			if err != nil {
				return nil
			}
		}
	}
	heightTx := key.T_Number() + 1
	block := a.net.bc.GetBlock(a.net.bc.GetCanonicalHash(heightTx), heightTx)
	if block == nil {
		return nil
	}
	raw, err := rlp.EncodeToBytes(block.SignInfo())
	if err != nil {
		return nil
	}
	qc := common.Hash(sha3.Sum256(raw))
	if ok {
		set := cached.(*reportSet)
		if set.qc == qc && set.frame.BlockHash == block.Hash() {
			return set
		}
		a.cache.Remove(hash)
		return nil
	}
	job, err := a.net.auditAt(height)
	if err != nil || job.frame.KeyHash != hash || job.frame.BlockHash != block.Hash() {
		return nil
	}
	cm := bftview.LoadMember(height, hash, false)
	if cm == nil || len(cm.List) < 2 {
		return nil
	}
	var enrollment *pq.Enrollment
	if !a.net.kbc.Config().PQMiningActive(height) {
		enrollment, err = a.net.kbc.EnrollmentAt(key.Header())
		if err != nil {
			return nil
		}
	}
	set := &reportSet{frame: job.frame, qc: qc, keys: make([]*mldsa.PublicKey, len(cm.List)), reports: make(map[uint32]*signedAudit)}
	seen := make(map[string]bool)
	for i, m := range cm.List {
		if m == nil {
			return nil
		}
		raw := enrollment.Public(m.Public)
		if enrollment == nil {
			if pq.Inactive(m.Public) {
				continue
			}
			raw, err = hex.DecodeString(m.Public)
			if err != nil {
				return nil
			}
		}
		if len(raw) == 0 {
			continue
		}
		if seen[string(raw)] {
			return nil
		}
		seen[string(raw)] = true
		set.keys[i], err = mldsa.NewPublicKey(mldsa.MLDSA44(), raw)
		if err != nil {
			return nil
		}
	}
	if cm.RlpHash() != key.CommitteeHash() {
		return nil
	}
	if len(stored) > 0 {
		var reports []*signedAudit
		if err := rlp.DecodeBytes(stored, &reports); err == nil && len(reports) <= len(set.keys) {
			for _, r := range reports {
				if r != nil && a.valid(set, r) {
					set.reports[r.Result.Seat] = r
				}
			}
		}
	}
	a.cache.Add(hash, set)
	return set
}

func (a *auditReports) publish(frame qcAuditFrame, seat int, proof []byte) {
	if a.signer == nil || seat < 0 || len(proof) == 0 || len(proof) > pq.MaxAuditProof {
		return
	}
	r := &signedAudit{Result: auditResult{Height: frame.Height, KeyHash: frame.KeyHash, BlockHash: frame.BlockHash,
		Statement: frame.Statement, ProofHash: sha3.Sum256(proof), ProofBytes: uint32(len(proof)), Seat: uint32(seat)}}
	digest, err := a.digest(r.Result)
	if err != nil {
		return
	}
	a.signer.muSigner.Lock()
	key := a.signer.pqKey
	a.signer.muSigner.Unlock()
	if key == nil {
		return
	}
	sig, err := key.Sign(nil, digest, &mldsa.Options{Context: reportDomain})
	if err != nil {
		return
	}
	copy(r.Signature[:], sig)
	a.accept(r, nil)
}

func (a *auditReports) accept(report *signedAudit, from *auditPeer) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := report.Result
	// A relay cannot trigger unlimited historical QC reconstruction. Reserve
	// local access and the current key even when backfill exhausts its budget.
	if from != nil && !a.closed && r.Height != a.net.kbc.CurrentBlockN() && !a.cache.Contains(r.KeyHash) && !a.coldReads.Allow() {
		return false
	}
	set := a.load(r.Height, r.KeyHash, true)
	if set == nil || set.reports[r.Seat] != nil || !a.valid(set, report) {
		return false
	}
	reports := make([]*signedAudit, 0, len(set.reports)+1)
	for _, v := range set.reports {
		reports = append(reports, v)
	}
	data, err := rlp.EncodeToBytes(append(reports, report))
	if err != nil {
		return false
	}
	if err = a.db.Put(reportKey(r.KeyHash), data); err != nil {
		log.Warn("Could not save signed audit report", "height", r.Height, "err", err)
		return false
	}
	set.reports[r.Seat] = report
	if a.net.audit != nil && a.net.audit.proofs != nil && r.Height == a.net.kbc.CurrentBlockN() &&
		len(set.reports) >= hotstuff.CalcThreshold(len(set.keys)) {
		a.net.audit.proofs.notify()
	}
	for p := range a.peers {
		if p != from {
			p.enqueue(report)
		}
	}
	return true
}

// KeyAuditReports is called by the key-block RPC only. A statement quorum
// does not imply a quorum for any particular proof of that statement.
func (b *ReconfigBackend) KeyAuditReports(key *types.KeyBlock) map[string]any {
	if b.service == nil || b.service.netService == nil {
		return nil
	}
	audit := b.service.netService.audit
	if audit == nil || audit.reports == nil || key == nil {
		return nil
	}
	return audit.reports.summary(key)
}

type auditProofSummary struct {
	ProofHash  common.Hash `json:"proofHash"`
	ProofBytes uint32      `json:"proofBytes"`
	State      string      `json:"state"`
	Reports    int         `json:"reports"`
	Seats      []int       `json:"seats"`
}

// statusAt keeps local prover progress separate from the signed audit count.
// A Common node can receive reports without ever running a local prover.
// Missing observations do not imply that nobody checked the statement.
func (a *qcAuditor) statusAt(key *types.KeyBlock) (*QCAuditStatus, *int) {
	local := a.snapshot()
	if a.proofs != nil && key != nil && (local == nil || local.KeyHash != key.Hash() || local.State == "stopped") {
		local = a.proofs.snapshot(key.Hash())
	}
	reports := a.reports
	if reports == nil || key == nil {
		return local, nil
	}
	reports.mu.Lock()
	defer reports.mu.Unlock()
	set := reports.load(key.NumberU64(), key.Hash(), false)
	if set == nil || len(set.reports) == 0 {
		return local, nil
	}
	count := len(set.reports)
	if local != nil && local.Height == set.frame.Height && local.KeyHash == set.frame.KeyHash &&
		local.BlockHash == set.frame.BlockHash && local.Statement == set.frame.Statement {
		local.Audited = &count
	}
	return local, &count
}

func (a *auditReports) summary(key *types.KeyBlock) map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	set := a.load(key.NumberU64(), key.Hash(), false)
	if set == nil || len(set.reports) == 0 {
		return nil
	}
	type proofID struct {
		hash common.Hash
		size uint32
	}
	// load and accept authenticate the exact canonical frame and its historical
	// roster. Traverse it once in seat order, including after a cold reload.
	seats := make([]int, 0, len(set.reports))
	groups := make(map[proofID][]int)
	for seat := range set.keys {
		msg := set.reports[uint32(seat)]
		if msg == nil {
			continue
		}
		seats = append(seats, seat)
		id := proofID{msg.Result.ProofHash, msg.Result.ProofBytes}
		groups[id] = append(groups[id], seat)
	}
	threshold := hotstuff.CalcThreshold(len(set.keys))
	state := func(n int) string {
		if n >= threshold {
			return "verified"
		}
		return "reported"
	}
	proofs := make([]auditProofSummary, 0, len(groups))
	for id, members := range groups {
		proofs = append(proofs, auditProofSummary{
			ProofHash: id.hash, ProofBytes: id.size, State: state(len(members)), Reports: len(members), Seats: members,
		})
	}
	// Retain the previous deterministic choice of representative hash and size.
	sort.Slice(proofs, func(i, j int) bool {
		x, y := proofs[i], proofs[j]
		if x.Reports != y.Reports {
			return x.Reports > y.Reports
		}
		if x.ProofHash != y.ProofHash {
			return bytes.Compare(x.ProofHash[:], y.ProofHash[:]) < 0
		}
		return x.ProofBytes < y.ProofBytes
	})
	return map[string]any{
		// One authenticated seat per statement, even across different proofs.
		// State and threshold remain available to older RPC consumers.
		"audited":   len(set.reports),
		"keyHeight": set.frame.Height, "keyHash": set.frame.KeyHash, "blockHash": set.frame.BlockHash,
		"statement": set.frame.Statement, "state": state(len(seats)), "source": "committee",
		"reports": len(seats), "seats": seats, "committeeSize": len(set.keys), "threshold": threshold,
		"proofHash": proofs[0].ProofHash, "proofBytes": proofs[0].ProofBytes, "distinctProofs": len(proofs), "proofs": proofs,
	}
}

// A separate devp2p capability leaves ETH/69 and the committee's QUIC
// allow-list unchanged. A relay needs neither a miner key nor the QC worker.
const (
	getReports = iota
	sendReport
	reportMessageLimit = 4096
	reportQueueSize    = 128
)

type reportRequest struct {
	Height  uint64
	KeyHash common.Hash
	Known   []byte
}

type auditPeer struct {
	out chan *signedAudit
}

func (p *auditPeer) enqueue(r *signedAudit) {
	select {
	case p.out <- r:
	default: // A slow peer can recover missed reports on the next request.
	}
}

func (a *auditReports) protocol(existing []p2p.Protocol) p2p.Protocol {
	return p2p.Protocol{Name: "cyaudit", Version: 3, Length: 2, Run: func(peer *p2p.Peer, rw p2p.MsgReadWriter) error {
		// Negotiating the auxiliary capability must not admit a peer that
		// cannot also perform the regular chain handshake.
		for _, cap := range peer.Caps() {
			for _, p := range existing {
				if p.Name == "eth" && cap.Name == p.Name && cap.Version == p.Version {
					return a.runPeer(rw)
				}
			}
		}
		return p2p.DiscUselessPeer
	}}
}

// Pull missing seats after a reconnect, a dropped announcement, or when
// the block arrived later than a peer's report. Also walk older key blocks
// incrementally so nodes which started late can serve historical results.
func (a *auditReports) requests(cursor *uint64) []reportRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil
	}
	head := a.net.kbc.CurrentBlockN()
	cfg := a.net.kbc.Config()
	first := cfg.FirstPQKeyBlock()
	if first == 0 || head < first {
		return nil
	}
	if *cursor < first || *cursor >= head {
		*cursor = head - 1
	}
	var queries []reportRequest
	for _, h := range []uint64{head, *cursor} {
		if h < first {
			continue
		}
		key := a.net.kbc.GetBlockByNumber(h)
		if key == nil {
			continue
		}
		q := reportRequest{Height: h, KeyHash: key.Hash()}
		if set := a.load(h, q.KeyHash, false); set != nil {
			if len(set.reports) == len(set.keys) {
				continue
			}
			q.Known = make([]byte, (len(set.keys)+7)/8)
			for seat := range set.reports {
				q.Known[seat/8] |= 1 << (seat % 8)
			}
		}
		if len(q.Known) < reportMessageLimit-64 {
			queries = append(queries, q)
		}
	}
	if *cursor > 0 {
		*cursor--
	}
	return queries
}

func (a *auditReports) reply(p *auditPeer, q reportRequest) {
	a.mu.Lock()
	defer a.mu.Unlock()
	set := a.load(q.Height, q.KeyHash, false)
	if set == nil {
		return
	}
	for seat, r := range set.reports {
		if int(seat/8) >= len(q.Known) || q.Known[seat/8]&(1<<(seat%8)) == 0 {
			p.enqueue(r)
		}
	}
}

func (a *auditReports) runPeer(rw p2p.MsgReadWriter) error {
	p := &auditPeer{out: make(chan *signedAudit, reportQueueSize)}
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return io.EOF
	}
	a.peers[p] = struct{}{}
	a.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		a.mu.Lock()
		delete(a.peers, p)
		a.mu.Unlock()
	}()
	// The devp2p transport interrupts ReadMsg on a write failure or close.
	go func() {
		ticker := time.NewTicker(12 * time.Second)
		defer ticker.Stop()
		pace := rate.NewLimiter(32, 32)
		var cursor uint64
		refresh := true
		for {
			if refresh {
				for _, q := range a.requests(&cursor) {
					if p2p.Send(rw, getReports, q) != nil {
						return
					}
				}
				refresh = false
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				refresh = true
			case report := <-p.out:
				if pace.Wait(ctx) != nil {
					return
				}
				if p2p.Send(rw, sendReport, report) != nil {
					return
				}
			}
		}
	}()
	requests := rate.NewLimiter(1, 4)
	results := rate.NewLimiter(48, reportQueueSize)
	for {
		msg, err := rw.ReadMsg()
		if err != nil {
			return err
		}
		if msg.Size > reportMessageLimit || msg.Code > sendReport {
			return errors.New("invalid audit message")
		}
		payload, err := io.ReadAll(io.LimitReader(msg.Payload, int64(msg.Size)))
		if err != nil {
			return err
		}
		if len(payload) != int(msg.Size) {
			return io.ErrUnexpectedEOF
		}
		switch msg.Code {
		case getReports:
			if !requests.Allow() {
				continue
			}
			var req reportRequest
			if err := rlp.DecodeBytes(payload, &req); err != nil {
				return err
			}
			a.reply(p, req)
		case sendReport:
			if !results.Allow() {
				continue
			}
			var report signedAudit
			if err := rlp.DecodeBytes(payload, &report); err != nil {
				return err
			}
			a.accept(&report, p)
		}
	}
}

// cyproof/1 exchanges public proofs separately from ETH, signed cyaudit
// reports and committee RNet. Peers never need a validator's endpoint.
const (
	proofAnnounce = iota
	proofRequest
	proofChunk
	proofChunkSize   = 128 << 10
	proofHeaderLimit = 256
	proofInterval    = 5 * time.Second
	proofTimeout     = time.Minute
)

type proofRef struct {
	Height                                uint64
	KeyHash, BlockHash, Statement, Digest common.Hash
	Size                                  uint32
}

func proofReference(f qcAuditFrame, proof []byte) proofRef {
	return proofRef{f.Height, f.KeyHash, f.BlockHash, f.Statement, sha3.Sum256(proof), uint32(len(proof))}
}

func (r proofRef) matches(f qcAuditFrame) bool {
	return r.Height != 0 && r.Height == f.Height && r.KeyHash == f.KeyHash &&
		r.BlockHash == f.BlockHash && r.Statement == f.Statement &&
		r.Size > 0 && r.Size <= pq.MaxAuditProof && r.Digest != (common.Hash{})
}

type proofPart struct {
	Digest common.Hash
	Offset uint32
	Data   []byte
}

type proofBody struct {
	ref  proofRef
	data []byte
}

type proofPeer struct {
	announce    chan struct{}
	pull, serve chan proofRef
	retry       time.Time // protected by proofExchange.mu
}

func (p *proofPeer) notify() {
	select {
	case p.announce <- struct{}{}:
	default:
	}
}

// Only one requested proof may be assembled or awaiting verification,
// irrespective of the number of connected peers. Only verified bytes are
// served. All other peers see a short announcement until they request them.
type proofExchange struct {
	head     func() common.Hash
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	changed  chan struct{}
	waitBulk func(context.Context, int) error
	ready    chan *proofBody

	mu       sync.Mutex
	peers    map[*proofPeer]struct{}
	want     proofRef
	canPull  bool
	status   QCAuditStatus
	verified *proofBody
	from     *proofPeer
	pending  *proofBody
	expires  time.Time
	retry    time.Time
}

func newProofExchange(head func() common.Hash, waitBulk func(context.Context, int) error) *proofExchange {
	ctx, cancel := context.WithCancel(context.Background())
	return &proofExchange{
		head: head, ctx: ctx, cancel: cancel,
		changed: make(chan struct{}, 1), peers: make(map[*proofPeer]struct{}),
		ready: make(chan *proofBody, 1), waitBulk: waitBulk,
	}
}

func (x *proofExchange) notify() {
	select {
	case x.changed <- struct{}{}:
	default:
	}
}

// Caller holds mu. There is only one pending body, including a queued one.
func (x *proofExchange) resetPending() {
	x.pending, x.from = nil, nil
	select {
	case <-x.ready:
	default:
	}
}

// Only the local chain and authenticated reports can set this target.
// Quorum can arrive either before or after the committee's QUIC proof.
func (x *proofExchange) update(want proofRef, canPull bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	head := x.head()
	if want.KeyHash != head {
		want, canPull = proofRef{}, false
	}
	if now := time.Now(); x.from != nil && !now.Before(x.expires) {
		x.drop(now)
	}
	if x.verified != nil && (x.verified.ref.KeyHash != head || (want.Height != 0 && x.verified.ref != want)) {
		x.verified = nil
	}
	if x.want == want && x.canPull == canPull {
		return
	}
	if x.want != want || x.status.State == "receiving" {
		x.status = QCAuditStatus{}
	}
	x.want, x.canPull = want, canPull
	x.resetPending()
	x.retry = time.Time{}
	if x.verified != nil && x.verified.ref == want {
		for peer := range x.peers {
			peer.notify()
		}
	}
}

// Called only after local verification and a canonical QC recheck. Committee
// members may finish before a decision. A Common node must still be waiting
// for the exact body it requested when the verifier returns.
func (x *proofExchange) checked(b *proofBody) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.ctx.Err() != nil || x.head() != b.ref.KeyHash {
		return
	}
	if b == x.pending {
		x.status.State = "verified"
		x.status.Bytes = len(b.data)
	} else if x.want.KeyHash == b.ref.KeyHash && x.want != b.ref {
		return
	}
	x.verified = b
	if x.want == b.ref {
		x.resetPending()
		for peer := range x.peers {
			peer.notify()
		}
	}
}

func (x *proofExchange) current() *proofBody {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.ctx.Err() != nil || x.verified == nil || x.want.Height == 0 || x.verified.ref != x.want || x.head() != x.want.KeyHash {
		return nil
	}
	return x.verified
}

// Release a partial transfer without punishing other suppliers. Caller holds mu.
func (x *proofExchange) drop(now time.Time) {
	x.from.retry = now.Add(2 * proofInterval)
	x.pending, x.from = nil, nil
	x.status.State = "failed"
	x.status.Rejected++
}

// A dropped request, slow peer or corrupt response cannot reserve the
// download indefinitely. An announcement alone never starts a verifier.
func (x *proofExchange) request(p *proofPeer, r proofRef, now time.Time) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.ctx.Err() != nil || !x.canPull || x.verified != nil || r != x.want || r.Height == 0 ||
		r.Size == 0 || r.Size > pq.MaxAuditProof || x.head() != r.KeyHash || now.Before(x.retry) {
		return
	}
	if x.pending != nil {
		if x.from == nil || now.Before(x.expires) {
			return
		}
		x.drop(now)
	}
	if now.Before(p.retry) {
		return
	}
	select {
	case p.pull <- r:
		x.pending = &proofBody{ref: r}
		x.status = QCAuditStatus{
			Height: r.Height, KeyHash: r.KeyHash, BlockHash: r.BlockHash, Statement: r.Statement,
			State: "receiving", Source: "p2p", Rejected: x.status.Rejected,
		}
		x.from, x.expires = p, now.Add(proofTimeout)
	default:
	}
}

func (x *proofExchange) receive(p *proofPeer, part *proofPart, now time.Time) {
	x.mu.Lock()
	defer x.mu.Unlock()
	b := x.pending
	if x.ctx.Err() != nil || b == nil || x.from != p || b.ref.Digest != part.Digest {
		return
	}
	remaining := int(b.ref.Size) - len(b.data)
	if !now.Before(x.expires) || int(part.Offset) != len(b.data) || len(part.Data) != min(remaining, proofChunkSize) {
		x.drop(now)
		return
	}
	if b.data == nil {
		b.data = make([]byte, 0, b.ref.Size)
	}
	b.data = append(b.data, part.Data...)
	if len(b.data) == int(b.ref.Size) {
		p.retry = now.Add(2 * proofInterval)
		x.from = nil
		x.ready <- b // One slot, reserved until reject, checked or resetPending.
	}
}

func (x *proofExchange) reject(b *proofBody, retry time.Time) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.pending == b {
		x.pending = nil
		x.retry = retry
		x.status.State = "failed"
		x.status.Rejected++
	}
}

func (x *proofExchange) protocol(existing []p2p.Protocol) p2p.Protocol {
	return p2p.Protocol{Name: "cyproof", Version: 1, Length: 3, Run: func(peer *p2p.Peer, rw p2p.MsgReadWriter) error {
		for _, cap := range peer.Caps() {
			for _, p := range existing {
				if p.Name == "eth" && cap.Name == p.Name && cap.Version == p.Version {
					return x.runPeer(rw)
				}
			}
		}
		return p2p.DiscUselessPeer
	}}
}

func (x *proofExchange) writePeer(ctx context.Context, p *proofPeer, rw p2p.MsgWriter) {
	ticker := time.NewTicker(proofInterval)
	defer ticker.Stop()
	p.notify()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.notify() // Missed announcement or a peer that synced late.
		case <-p.announce:
			if b := x.current(); b != nil && p2p.Send(rw, proofAnnounce, b.ref) != nil {
				return
			}
		case r := <-p.pull:
			if p2p.Send(rw, proofRequest, r) != nil {
				return
			}
		case r := <-p.serve:
			b := x.current()
			if b == nil || b.ref != r {
				continue
			}
			// Release the RLPx writer between chunks so that ETH and small
			// verification reports are not queued behind an entire proof.
			for i := 0; i < len(b.data); i += proofChunkSize {
				data := b.data[i:min(i+proofChunkSize, len(b.data))]
				if x.waitBulk(ctx, len(data)) != nil {
					return
				}
				if x.current() != b {
					break
				}
				if p2p.Send(rw, proofChunk, proofPart{r.Digest, uint32(i), data}) != nil {
					return
				}
			}
		}
	}
}

func (x *proofExchange) runPeer(rw p2p.MsgReadWriter) error {
	p := &proofPeer{announce: make(chan struct{}, 1), pull: make(chan proofRef, 1), serve: make(chan proofRef, 1)}
	x.mu.Lock()
	if x.ctx.Err() != nil {
		x.mu.Unlock()
		return io.EOF
	}
	x.peers[p] = struct{}{}
	x.mu.Unlock()
	ctx, cancel := context.WithCancel(x.ctx)
	defer func() {
		cancel()
		x.mu.Lock()
		delete(x.peers, p)
		if x.from == p {
			x.drop(time.Now())
		}
		x.mu.Unlock()
	}()
	go x.writePeer(ctx, p, rw)
	offers := rate.NewLimiter(1, 4)
	requests := rate.NewLimiter(rate.Every(2*proofInterval), 1)
	for ctx.Err() == nil {
		msg, err := rw.ReadMsg()
		if err != nil {
			return err
		}
		if msg.Code > proofChunk || msg.Size == 0 || msg.Size > proofChunkSize+proofHeaderLimit ||
			(msg.Code != proofChunk && msg.Size > proofHeaderLimit) {
			return errors.New("invalid proof message")
		}
		// Drop unsolicited chunks before allocating a second copy for decoding.
		if msg.Code == proofChunk {
			x.mu.Lock()
			expected := x.from == p
			x.mu.Unlock()
			if !expected {
				if err := msg.Discard(); err != nil {
					return err
				}
				continue
			}
		}
		if (msg.Code == proofAnnounce && !offers.Allow()) || (msg.Code == proofRequest && !requests.Allow()) {
			if err := msg.Discard(); err != nil {
				return err
			}
			continue
		}
		raw := make([]byte, msg.Size)
		if _, err := io.ReadFull(msg.Payload, raw); err != nil {
			return err
		}
		if msg.Code == proofChunk {
			var part proofPart
			if err := rlp.DecodeBytes(raw, &part); err != nil {
				return err
			}
			x.receive(p, &part, time.Now())
			continue
		}
		var r proofRef
		if err := rlp.DecodeBytes(raw, &r); err != nil {
			return err
		}
		if msg.Code == proofAnnounce {
			x.request(p, r, time.Now())
			continue
		}
		if b := x.current(); b != nil && r == b.ref {
			select {
			case p.serve <- r:
			default:
			}
		}
	}
	return ctx.Err()
}
