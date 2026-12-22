package reconfig

import (
	"bytes"
	"context"
	"crypto/sha3"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/p2p"
	"github.com/cypherium/cypher/p2p/enode"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/rnet/network"
)

func proofFixture(t *testing.T) (*proofExchange, qcAuditFrame) {
	t.Helper()
	f := qcAuditFrame{Height: 1, KeyHash: common.Hash{1}, BlockHash: common.Hash{2}, Statement: common.Hash{3}}
	x := newProofExchange(func() common.Hash { return f.KeyHash }, network.NewBulkLimiter().WaitN)
	t.Cleanup(x.cancel)
	return x, f
}

// The head can change between two chunks, before a queued notification
// wakes the background worker.
func TestProofExchangeHeadChange(t *testing.T) {
	f := qcAuditFrame{Height: 1, KeyHash: common.Hash{1}, BlockHash: common.Hash{2}, Statement: common.Hash{3}}
	head := f.KeyHash
	x := newProofExchange(func() common.Hash { return head }, network.NewBulkLimiter().WaitN)
	defer x.cancel()
	data := []byte("proof")
	r := proofReference(f, data)
	x.update(r, false)
	x.checked(&proofBody{r, data})
	if x.current() == nil {
		t.Fatal("missing approved proof")
	}
	head[0]++
	if x.current() != nil {
		t.Fatal("continued serving after a head change")
	}
	x.update(r, true)
	x.checked(&proofBody{r, data})
	if x.current() != nil || x.verified != nil || x.canPull {
		t.Fatal("stale worker result survived head change")
	}
}

func TestProofExchangeBounds(t *testing.T) {
	x, f := proofFixture(t)
	p := &proofPeer{pull: make(chan proofRef, 2)}
	other := &proofPeer{pull: make(chan proofRef, 2)}
	now := time.Now()
	id := proofRef{f.Height, f.KeyHash, f.BlockHash, f.Statement, sha3.Sum256([]byte("test")), 4}
	x.request(p, id, now)
	if len(p.pull) != 0 || x.pending != nil {
		t.Fatal("unapproved request")
	}
	x.update(id, false)
	x.request(p, id, now)
	if len(p.pull) != 0 || x.pending != nil {
		t.Fatal("active committee member requested public proof")
	}
	x.update(id, true)
	for _, change := range []func(*proofRef){
		func(r *proofRef) { r.Height++ }, func(r *proofRef) { r.KeyHash[0]++ },
		func(r *proofRef) { r.BlockHash[0]++ }, func(r *proofRef) { r.Statement[0]++ },
		func(r *proofRef) { r.Size++ }, func(r *proofRef) { r.Digest[1]++ },
		func(r *proofRef) { r.Size = 0 }, func(r *proofRef) { r.Size = pq.MaxAuditProof + 1 },
		func(r *proofRef) { r.Digest = common.Hash{} },
	} {
		r := id
		change(&r)
		x.request(p, r, now)
		if len(p.pull) != 0 || x.pending != nil {
			t.Fatal("requested a different or oversized proof")
		}
	}
	part := proofPart{Digest: id.Digest, Data: []byte("test")}
	x.receive(p, &part, now)
	if len(x.ready) != 0 {
		t.Fatal("accepted unsolicited bytes")
	}
	x.request(p, id, now)
	x.request(other, id, now)
	x.receive(other, &part, now)
	if len(p.pull) != 1 || len(other.pull) != 0 || len(x.ready) != 0 {
		t.Fatal("more than one supplier for the same proof")
	}
	now = now.Add(proofTimeout)
	x.request(other, id, now)
	if len(other.pull) != 1 {
		t.Fatal("no recovery from a stalled peer")
	}
	wrong := part
	wrong.Offset = 1
	x.receive(other, &wrong, now)
	if x.pending != nil || len(x.ready) != 0 {
		t.Fatal("accepted out-of-order bytes")
	}
	now = now.Add(3 * proofInterval)
	x.request(p, id, now)
	x.receive(p, &part, now)
	if len(x.ready) != 1 {
		t.Fatal("expected a complete proof")
	}
	b := <-x.ready
	if b.ref != id || !bytes.Equal(b.data, part.Data) || x.current() != nil {
		t.Fatal("unverified proof was published or corrupted")
	}
	x.reject(b, now.Add(proofInterval))
	x.request(other, id, now)
	if x.pending != nil {
		t.Fatal("missing verification backoff")
	}
	x.request(other, id, now.Add(proofInterval))
	if x.pending == nil {
		t.Fatal("rejected proof prevented recovery")
	}
	f.KeyHash[0]++
	x.update(proofRef{}, false)
	x.receive(other, &part, now)
	if x.pending != nil || len(x.ready) != 0 || x.current() != nil {
		t.Fatal("stale transfer survived key change")
	}
}

// Synthetic payloads test transport only. A relay must verify before
// publishing, and must not expose stale bytes after moving to the next key.
func TestProofExchangeRelay(t *testing.T) {
	origin, f := proofFixture(t)
	var charged atomic.Int64
	wait := origin.waitBulk
	origin.waitBulk = func(ctx context.Context, size int) error {
		if err := wait(ctx, size); err != nil {
			return err
		}
		charged.Add(int64(size))
		return nil
	}
	relay, _ := proofFixture(t)
	observer, _ := proofFixture(t)
	cfg := []p2p.Protocol{{Name: "eth", Version: 69}}
	noETH := p2p.NewPeer(enode.ID{1}, "no-eth", []p2p.Cap{{Name: "cyproof", Version: 1}})
	if err := origin.protocol(cfg).Run(noETH, nil); err != p2p.DiscUselessPeer {
		t.Fatal("accepted peer without ETH")
	}
	connect := func(a, b *proofExchange) {
		l, r := p2p.MsgPipe()
		var wg sync.WaitGroup
		for i, node := range []*proofExchange{a, b} {
			rw := []*p2p.MsgPipeRW{l, r}[i]
			p := p2p.NewPeer(enode.ID{byte(i + 1)}, "proof", []p2p.Cap{{Name: "eth", Version: 69}})
			wg.Go(func() { _ = node.protocol(cfg).Run(p, rw) })
		}
		t.Cleanup(func() { l.Close(); r.Close(); wg.Wait() })
	}
	payload := bytes.Repeat([]byte{0x5a}, 2*proofChunkSize+15)
	id := proofReference(f, payload)
	relay.update(id, true)
	observer.update(id, true)
	check := func(x *proofExchange) *proofBody {
		t.Helper()
		select {
		case b := <-x.ready:
			if !b.ref.matches(f) || b.ref.Digest != sha3.Sum256(payload) || !bytes.Equal(b.data, payload) || x.current() != nil {
				t.Fatal("incorrect pending proof")
			}
			return b
		case <-time.After(4 * time.Second):
			t.Fatal("transfer timed out")
		}
		return nil
	}
	origin.checked(&proofBody{id, payload})
	if origin.current() != nil {
		t.Fatal("served a local proof before a quorum")
	}
	origin.update(id, false)
	if origin.current() == nil {
		t.Fatal("quorum did not release a verified proof")
	}
	connect(origin, relay)
	connect(relay, observer)
	b := check(relay)
	if got := charged.Load(); got != int64(len(payload)) {
		t.Fatalf("charged %d bytes for %d bytes relayed", got, len(payload))
	}
	if len(observer.ready) != 0 {
		t.Fatal("proof forwarded before verification")
	}
	relay.checked(b)
	observer.checked(check(observer))
	if st := observer.snapshot(f.KeyHash); st == nil || st.Source != "p2p" || st.State != "verified" || st.Bytes != len(payload) {
		t.Fatal("missing local verification result")
	}
	f.KeyHash[0]++
	observer.update(proofRef{}, false)
	if observer.current() != nil {
		t.Fatal("old proof still served")
	}
}

func proofCommittee(t *testing.T) (*netService, *auditJob, func(int, []byte)) {
	t.Helper()
	r := newPQRotationTest(t)
	key, _, _, err := r.service.keyService.tryProposalChangeCommittee(1, true)
	if err != nil {
		t.Fatal(err)
	}
	r.commit(key)
	cm := bftview.GetCurrentMember()
	n := r.service.netService
	n.kbc, n.bc = r.keyBlockchain, r.blockchain
	n.audit = newQCAuditor()
	x := newProofExchange(func() common.Hash { return n.kbc.CurrentBlock().Hash() }, network.NewBulkLimiter().WaitN)
	t.Cleanup(x.cancel)
	n.isStoping = 1
	n.audit.proofs = x
	reports := newAuditReports(n, r.chainDb, r.service)
	n.audit.reports = reports
	t.Cleanup(reports.close)
	job, err := n.auditAt(1)
	if err != nil {
		t.Fatal(err)
	}
	f := job.frame
	vote := func(i int, data []byte) {
		t.Helper()
		r.service.pqKey = r.keys[cm.List[i].Public]
		reports.publish(f, i, data)
	}
	return n, job, vote
}

// Publish authentic seat reports for two different proof bodies. Summing
// across both would incorrectly accept at 13+1. Also cover late DB reload.
func TestCommonProofAdoption(t *testing.T) {
	n, job, vote := proofCommittee(t)
	x, reports, key, f := n.audit.proofs, n.audit.reports, n.kbc.CurrentBlock(), job.frame
	first, second := []byte("test report group 1"), []byte("test report group 2")
	for i := 0; i < 13; i++ {
		vote(i, first)
	}
	vote(13, second)
	vote(13, first)
	if got := reports.summary(key); got["state"] != "verified" || got["audited"] != 14 || got["distinctProofs"] != 2 || reports.approved(key).Height != 0 {
		t.Fatal("mixed or repeated vote triggered acceptance")
	}
	vote(14, first)
	id := reports.approved(key)
	if got := reports.summary(key); got["audited"] != 15 || id != proofReference(f, first) {
		t.Fatal("missing same-proof quorum")
	}
	x.update(id, false)
	x.checked(&proofBody{proofReference(f, second), second})
	if x.current() != nil {
		t.Fatal("published losing proof")
	}
	x.checked(&proofBody{id, first})
	if x.current() == nil {
		t.Fatal("approved proof unavailable")
	}
	reports.close()
	reports = newAuditReports(n, reports.db, nil)
	n.audit.reports = reports
	defer reports.close()
	if reports.approved(key) != id {
		t.Fatal("lost signed decision after restart")
	}
	f.Statement[0] ^= 1
	if id.matches(f) {
		t.Fatal("reused decision for a new QC")
	}
}

// A signed quorum must never be treated as local verification. If qc is
// installed next to this test binary, also exercise a real native proof.
func TestCommonProofVerification(t *testing.T) {
	n, job, vote := proofCommittee(t)
	proof := []byte("synthetic negative fixture")
	withWorker := hasQCWorker(t)
	if withWorker {
		var err error
		proof, err = job.audit.Prove(t.Context())
		if err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 14; i++ {
		vote(i, proof)
	}
	x, key := n.audit.proofs, n.kbc.CurrentBlock()
	r := n.audit.reports.approved(key)
	if !r.matches(job.frame) || !n.commonObserver(key) {
		t.Fatal("missing approved proof or wrong role")
	}
	x.update(r, true)
	send := func(data []byte, now time.Time) {
		t.Helper()
		p := &proofPeer{pull: make(chan proofRef, 1)}
		x.request(p, r, now)
		if len(p.pull) != 1 {
			t.Fatal("proof was not requested")
		}
		for off := 0; off < len(data); off += proofChunkSize {
			x.receive(p, &proofPart{r.Digest, uint32(off), data[off:min(off+proofChunkSize, len(data))]}, now)
		}
		select {
		case b := <-x.ready:
			x.verify(n, b)
		default:
			t.Fatal("incomplete test transfer")
		}
	}
	wrong := bytes.Clone(proof)
	wrong[0] ^= 1
	send(wrong, time.Now())
	if got, _ := n.audit.statusAt(key); x.current() != nil || got == nil || got.State != "failed" || got.Rejected != 1 {
		t.Fatal("corrupt bytes accepted")
	}
	send(proof, time.Now().Add(2*proofInterval))
	got, count := n.audit.statusAt(key)
	if got == nil || got.Source != "p2p" || count == nil || *count != 14 || got.Audited == nil || *got.Audited != 14 {
		t.Fatal("observer signed or lost committee reports")
	}
	if withWorker {
		if got.State != "verified" || x.current() == nil || !bytes.Equal(x.current().data, proof) {
			t.Fatal("valid proof was not verified and relayed")
		}
	} else if got.State != "failed" || x.current() != nil {
		t.Fatal("relayed without a verifier")
	}
	x.cancel()
	if x.current() != nil {
		t.Fatal("stopped node still offers proofs")
	}
}
