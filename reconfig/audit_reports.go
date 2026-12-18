package reconfig

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha3"
	"encoding/hex"
	"errors"
	"io"
	"slices"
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
// substitute for a proof. The QC was signed by the preceding view. Check
// reporters against the two disjoint rosters of the confirmed new key.
const (
	reportDomain        = "Cypherium/key-QC-audit/verified/ML-DSA-44/v1"
	standbyReportDomain = "Cypherium/key-QC-audit/ex-committee/verified/ML-DSA-44/v1"
)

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
	frame qcAuditFrame
	qc    common.Hash
	// The first active seats retain their v1 indices. Appended standby
	// indices are out of range for older relays and never affect a quorum.
	active  int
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
	return append([]byte("cypher-audit-v1/"), hash[:]...)
}

func standbyReportKey(hash common.Hash) []byte {
	return append([]byte("cypher-audit-ex-v1/"), hash[:]...)
}

func (a *auditReports) digest(r auditResult, domain string) ([]byte, error) {
	chain := a.net.kbc
	data, err := rlp.EncodeToBytes([]any{domain, chain.Config().ChainID, chain.Genesis().Hash(), r})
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
	domain := reportDomain
	if int(r.Seat) >= set.active {
		domain = standbyReportDomain
	}
	digest, err := a.digest(r, domain)
	return err == nil && mldsa.Verify(set.keys[r.Seat], digest, report.Signature[:], &mldsa.Options{Context: domain}) == nil
}

// Reconstruct the public inputs independently, also when reloading from disk.
// Block.Hash omits SignInfo, so a cache hit must still match the exact QC.
func (a *auditReports) load(height uint64, hash common.Hash, create bool) *reportSet {
	if a.closed || !a.net.kbc.Config().PQConsensusActive(height, false) || height > a.net.kbc.CurrentBlockN() {
		return nil
	}
	key := a.net.kbc.GetBlockByNumber(height)
	if key == nil || key.Hash() != hash {
		return nil
	}
	cached, ok := a.cache.Get(hash)
	var stored, standby []byte
	if !ok {
		// Keep the v1 records readable by an older binary and isolate damage
		// to one set of reports from the other.
		read := func(key []byte) ([]byte, error) {
			if exists, err := a.db.Has(key); err != nil || !exists {
				return nil, err
			}
			return a.db.Get(key)
		}
		var err error
		if stored, err = read(reportKey(hash)); err != nil {
			return nil
		}
		if a.net.kbc.Config().ExActive(height) {
			if standby, err = read(standbyReportKey(hash)); err != nil {
				return nil
			}
		}
		if !create && len(stored) == 0 && len(standby) == 0 {
			return nil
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
	// RPC-only nodes have no live Ex-Committee session. Resolve the roster
	// from this exact branch and height even after the reporter has rotated.
	members := cm.List
	if a.net.kbc.Config().ExActive(height) {
		x, err := a.net.kbc.ExCommitteeAt(key)
		if err != nil || x == nil {
			return nil
		}
		members = slices.Concat(cm.List, x.Standby.List)
	}
	set := &reportSet{frame: job.frame, qc: qc, active: len(cm.List), keys: make([]*mldsa.PublicKey, len(members)), reports: make(map[uint32]*signedAudit)}
	seen := make(map[string]bool)
	for i, m := range members {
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
	restore := func(data []byte, start, end int) {
		var reports []*signedAudit
		if len(data) > 0 && rlp.DecodeBytes(data, &reports) == nil && len(reports) <= end-start {
			for _, r := range reports {
				if r != nil && int(r.Result.Seat) >= start && int(r.Result.Seat) < end && a.valid(set, r) {
					set.reports[r.Result.Seat] = r
				}
			}
		}
	}
	restore(stored, 0, set.active)
	restore(standby, set.active, len(set.keys))
	a.cache.Add(hash, set)
	return set
}

func (a *auditReports) publish(frame qcAuditFrame, seat int, proof []byte, domain string) {
	if a.signer == nil || seat < 0 || len(proof) == 0 || len(proof) > pq.MaxAuditProof {
		return
	}
	r := &signedAudit{Result: auditResult{Height: frame.Height, KeyHash: frame.KeyHash, BlockHash: frame.BlockHash,
		Statement: frame.Statement, ProofHash: sha3.Sum256(proof), ProofBytes: uint32(len(proof)), Seat: uint32(seat)}}
	digest, err := a.digest(r.Result, domain)
	if err != nil {
		return
	}
	a.signer.muSigner.Lock()
	key := a.signer.pqKey
	a.signer.muSigner.Unlock()
	if key == nil {
		return
	}
	sig, err := key.Sign(nil, digest, &mldsa.Options{Context: domain})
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
	key := reportKey(r.KeyHash)
	standby := int(r.Seat) >= set.active
	if standby {
		key = standbyReportKey(r.KeyHash)
	}
	reports := make([]*signedAudit, 0, len(set.reports)+1)
	for seat, v := range set.reports {
		if (int(seat) >= set.active) == standby {
			reports = append(reports, v)
		}
	}
	data, err := rlp.EncodeToBytes(append(reports, report))
	if err != nil {
		return false
	}
	if err = a.db.Put(key, data); err != nil {
		log.Warn("Could not save signed audit report", "height", r.Height, "err", err)
		return false
	}
	set.reports[r.Seat] = report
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

func (a *auditReports) summary(key *types.KeyBlock) map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	set := a.load(key.NumberU64(), key.Hash(), false)
	if set == nil || len(set.reports) == 0 {
		return nil
	}
	threshold := hotstuff.CalcThreshold(set.active)
	seats, proofs := set.breakdown(0, set.active, threshold)
	summary := map[string]any{
		"keyHeight": set.frame.Height, "keyHash": set.frame.KeyHash, "blockHash": set.frame.BlockHash,
		"statement": set.frame.Statement, "state": auditState(len(seats), threshold), "source": "committee",
		"reports": len(seats), "seats": seats, "committeeSize": set.active, "threshold": threshold,
		"distinctProofs": len(proofs), "proofs": proofs,
	}
	// A standby report may arrive first. Never present its proof as the
	// representative proof of the active committee.
	if len(proofs) != 0 {
		summary["proofHash"], summary["proofBytes"] = proofs[0].ProofHash, proofs[0].ProofBytes
	}
	if size := len(set.keys) - set.active; size > 0 {
		seats, proofs := set.breakdown(set.active, size, 0)
		summary["exCommittee"] = map[string]any{
			"size": size, "reports": len(seats), "seats": seats, "proofs": proofs,
		}
	}
	return summary
}

func auditState(count, threshold int) string {
	if threshold > 0 && count >= threshold {
		return "verified"
	}
	return "reported"
}

// RPC seats are zero based within their own roster. A threshold of zero
// denotes observations only, with no power to verify a quorum.
func (set *reportSet) breakdown(offset, size, threshold int) ([]int, []auditProofSummary) {
	type proofID struct {
		hash common.Hash
		size uint32
	}
	// load and accept authenticate the exact canonical frame and its historical
	// roster. Traverse it once in seat order, including after a cold reload.
	seats := make([]int, 0, len(set.reports))
	groups := make(map[proofID][]int)
	for seat := range size {
		msg := set.reports[uint32(offset+seat)]
		if msg == nil {
			continue
		}
		seats = append(seats, seat)
		id := proofID{msg.Result.ProofHash, msg.Result.ProofBytes}
		groups[id] = append(groups[id], seat)
	}
	proofs := make([]auditProofSummary, 0, len(groups))
	for id, members := range groups {
		proofs = append(proofs, auditProofSummary{
			ProofHash: id.hash, ProofBytes: id.size, State: auditState(len(members), threshold), Reports: len(members), Seats: members,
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
	return seats, proofs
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
	return p2p.Protocol{Name: "cyaudit", Version: 1, Length: 2, Run: func(peer *p2p.Peer, rw p2p.MsgReadWriter) error {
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
	if !cfg.PQConsensusActive(head, false) {
		return nil
	}
	first := cfg.PQRegistrationEndKeyHeight.Uint64() + 1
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
	*cursor--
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
