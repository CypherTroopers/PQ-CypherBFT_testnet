package reconfig

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha3"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/internal/ethapi"
	"github.com/cypherium/cypher/p2p"
	"github.com/cypherium/cypher/p2p/enode"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/reconfig/hotstuff"
	"github.com/cypherium/cypher/rlp"
	"github.com/cypherium/cypher/rnet/network"
	"github.com/cypherium/cypher/rpc"
)

func exerciseQCAudit(t *testing.T, b *ReconfigBackend, keys map[string]*mldsa.PrivateKey) []qcAuditFrame {
	var frames []qcAuditFrame
	n := &netService{bc: b.blockchain, kbc: b.keyBlockchain}
	cfg := n.kbc.Config()
	if _, err := n.auditAt(cfg.PQRegistrationEndKeyHeight.Uint64()); err == nil {
		t.Fatal("BLS-only key block selected for PQ audit")
	}
	cutover := cfg.PQActivationKeyHeight.Uint64()
	for _, height := range []uint64{cutover - 1, cutover} {
		job, err := n.auditAt(height)
		if err != nil || !n.canonicalAudit(job) {
			t.Fatal("could not reconstruct canonical key-block QC", height, err)
		}
		frames = append(frames, job.frame)
		if err := job.audit.Verify(t.Context(), nil); err == nil {
			t.Fatal("empty proof accepted")
		}
		stop, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := job.audit.Prove(stop); !errors.Is(err, context.Canceled) {
			t.Fatal("prover did not observe cancellation", err)
		}
	}
	t.Run("reports", func(t *testing.T) { exerciseReports(t, n, frames, keys) })
	t.Run("Plonky3", func(t *testing.T) {
		if !hasQCWorker(t) {
			t.Skip("build the test executable beside qc for the Go/Plonky3 interoperability test")
		}
		for i, frame := range frames {
			height := frame.Height
			job, err := n.auditAt(height)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			proof, err := job.audit.Prove(t.Context())
			if err != nil || len(proof) > pq.MaxAuditProof {
				t.Fatal("prover or self-verification", err)
			}
			proving := time.Since(start)
			frames[i].Proof = proof
			peer, err := n.auditAt(height)
			if err != nil {
				t.Fatal(err)
			}
			// Reconstruct from the unsigned proposal and trusted public
			// metadata only. In dual mode the BLS checks remain mandatory.
			key := n.kbc.GetBlockByNumber(height)
			block := n.bc.GetBlockByNumber(key.T_Number() + 1)
			proposal := block.CopyOrg()
			if len(proposal.SignInfo().Signature) != 0 || len(proposal.SignInfo().Exceptions) != 0 {
				t.Fatal("unsigned proposal includes QC data")
			}
			group, err := n.bc.PQBlockVoters(proposal)
			if err != nil {
				t.Fatal(err)
			}
			q := hotstuff.CalcThreshold(group.Size())
			hash := sha3.Sum256(block.SignInfo().Signature)
			mask := bytes.Clone(block.SignInfo().Exceptions)
			data := proposal.EncodeToBytes()
			public, err := group.PreparePublicAudit(data, hash, mask, q)
			if height == cutover {
				if err != nil || public.ID() != job.audit.ID() {
					t.Fatal("public statement mismatch", err)
				}
				if _, err := public.Prove(t.Context()); err == nil {
					t.Fatal("verifier produced a proof without a witness")
				}
				if err := public.Verify(t.Context(), proof); err != nil {
					t.Fatal("detached verification", err)
				}
				hash[0] ^= 1
				wrong, err := group.PreparePublicAudit(data, hash, mask, q)
				if err != nil || wrong.Verify(t.Context(), proof) == nil {
					t.Fatal("wrong Prepare commitment", err)
				}
				t.Logf("detached verification without QC bytes passed for %d seats", group.Size())
				if group.Size() == 4 {
					t.Run("lateProof", func(t *testing.T) { exerciseLateAudit(t, n, job, proof) })
				}
			} else if err == nil {
				t.Fatal("public ML-DSA-only input accepted for dual signing")
			}
			start = time.Now()
			if err := peer.audit.Verify(t.Context(), proof); err != nil {
				t.Fatal("independent verification", err)
			}
			t.Logf("%d members, dual=%t, proof=%d bytes, prove+self-check=%v, verify=%v", len(cfg.GenCommittee), height < cutover, len(proof), proving, time.Since(start))
			wrong, err := n.auditAt(cutover - 1 + (cutover - height))
			if err != nil || wrong.audit.Verify(t.Context(), proof) == nil {
				t.Fatal("replayed proof accepted", err)
			}
			altered := bytes.Clone(proof)
			altered[len(altered)/2] ^= 1
			if peer.audit.Verify(t.Context(), altered) == nil || peer.audit.Verify(t.Context(), append(proof, 1)) == nil {
				t.Fatal("corrupt or noncanonical proof accepted")
			}
		}
		if cfg.PQRegistrationEndKeyHeight.Uint64() > 1 {
			t.Run("QUIC", func(t *testing.T) { exerciseAuditQUIC(t, b, keys) })
		}
	})
	return frames
}

// Deliver both frames after the backup starts. An invalid frame must not
// cancel local proving. A later independently verified proof can end it.
func exerciseLateAudit(t *testing.T, n *netService, job *auditJob, proof []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	backup := &netService{kbc: n.kbc, audit: newQCAuditor()}
	backup.audit.begin(job.frame)
	var got []byte
	var source string
	var err error
	done := make(chan struct{})
	go func() {
		defer close(done)
		got, source, err = backup.auditProof(ctx, job, 2, time.Nanosecond)
	}()
	defer func() { cancel(); <-done }()
	for backup.audit.snapshot().State != "proving" {
		select {
		case <-done:
			t.Fatal("backup stopped before delivery", err)
		case <-time.After(time.Millisecond):
		}
	}
	f := job.frame
	f.Proof = []byte("invalid")
	if !backup.audit.offer("bad", &f) {
		t.Fatal("backup closed its verification queue during generation")
	}
	f.Proof = proof
	if !backup.audit.offer("good", &f) {
		t.Fatal("backup refused a late proof")
	}
	<-done
	if err != nil || source != "peer" || !bytes.Equal(got, proof) || backup.audit.snapshot().Rejected != 1 {
		t.Fatal("backup did not use the verified late proof", source, err)
	}
}

// Use the confirmed activation QC, distinct loopback sockets and independent
// verifiers. The in-memory canonical database is shared, no nodes are started.
func exerciseAuditQUIC(t *testing.T, b *ReconfigBackend, keys map[string]*mldsa.PrivateKey) {
	cfg := *b.keyBlockchain.Config()
	cfg.RNetQUICKeyHeight = big.NewInt(2)
	if err := cfg.CheckPQWindow(); err != nil {
		t.Fatal(err)
	}
	chain, err := core.NewKeyBlockChain(b, b.chainDb, nil, &cfg, b.engine, b.eventMux)
	if err != nil {
		t.Fatal(err)
	}
	defer chain.Stop()
	key := chain.CurrentBlock()
	original := bftview.GetCurrentMember()
	cm := original.Copy()
	sockets := make([]*net.UDPConn, len(cm.List))
	for i, member := range cm.List {
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close()
		sockets[i] = socket
		node := *member
		node.Address = fmt.Sprintf("127.0.0.1:%d", socket.LocalAddr().(*net.UDPAddr).Port-params.RNetQUICPortOffset)
		cm.List[i] = &node
	}
	if !cm.StoreWithoutCallback(key) || cm.Leader().Public != bftview.GetServerInfo(bftview.PublicKey) {
		t.Fatal("invalid audit committee")
	}
	bftview.SetCommitteeConfig(b.chainDb, chain, nil)
	defer func() {
		original.StoreWithoutCallback(key)
		bftview.SetCommitteeConfig(b.chainDb, b.keyBlockchain, nil)
	}()
	backend := &ReconfigBackend{keyBlockchain: chain, blockchain: b.blockchain, chainDb: b.chainDb}
	leader, err := newNetService("audit", cm.Leader().Address, &cfg, backend, make(quicReceiver, 1))
	if err != nil || leader.server != nil {
		t.Fatal("expected QUIC only", err)
	}
	sockets[0].Close()
	service := &Service{kbc: chain, bc: b.blockchain, netService: leader, pqKey: keys[cm.Leader().Public]}
	backend.service = service
	leader.audit.reports = newAuditReports(leader, rawdb.NewMemoryDatabase(), service)
	if err := service.startQUIC(); err != nil {
		t.Fatal(err)
	}
	defer leader.closeTransport()
	domain, err := rlp.EncodeToBytes([]any{cfg.ChainID, chain.Genesis().Hash(), cfg.RNetQUICKeyHeight})
	if err != nil {
		t.Fatal(err)
	}
	peers := make([]*netService, len(cm.List))
	peers[0] = leader
	id := func(i int) network.QUICIdentity {
		m := cm.List[i]
		return network.QUICIdentity{Address: m.Address, Public: m.Public}
	}
	control := make(chan struct{}, len(cm.List))
	for i := 1; i < len(cm.List); i++ {
		local := id(i)
		peer := &netService{bc: b.blockchain, kbc: chain, serverAddress: local.Address, audit: newQCAuditor()}
		peers[i] = peer
		peer.audit.reports = newAuditReports(peer, rawdb.NewMemoryDatabase(), &Service{pqKey: keys[local.Public]})
		peer.quic, err = network.NewQUIC(sockets[i], network.QUICPolicy{
			Network: domain, CommitteeSize: len(cm.List), Local: func() network.QUICIdentity { return local },
			Sign: func(_ network.QUICIdentity, digest []byte) ([]byte, error) {
				return keys[local.Public].Sign(nil, digest, &mldsa.Options{Context: quicPQDomain})
			},
			Verify: peer.verifyQUIC, Member: peer.quicMember, Lane: quicLane,
			Allow: func(remote network.QUICIdentity, msg network.Message, out bool) bool {
				return inRoster(cm, remote, false) && remote.Public != local.Public
			},
			Deliver: func(remote network.QUICIdentity, msg network.Message) {
				switch msg.(type) {
				case *qcAuditFrame:
					peer.deliverQUIC(remote, msg)
				case *networkMsg:
					control <- struct{}{}
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer peer.quic.Close()
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	results := make(chan error, len(peers))
	var wg sync.WaitGroup
	run := func(i int) {
		wg.Go(func() { results <- peers[i].auditKey(ctx, key, id(i)) })
	}
	join := func(count int) {
		t.Helper()
		for range count {
			select {
			case err := <-results:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}
	}
	defer func() { cancel(); wg.Wait() }()
	for i := 1; i < len(peers); i++ {
		run(i)
	}
	start := time.Now()
	leader.StartStop(true)
	defer leader.StartStop(false)
	for {
		status := leader.audit.snapshot()
		if status != nil && status.State == "verified" {
			break
		}
		if ctx.Err() != nil || time.Since(start) > 45*time.Second {
			t.Fatal("leader proof not produced", status)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// The leader has verified the proof and is writing the bulk streams.
	sent := time.Now()
	vote := &networkMsg{Hmsg: &hotstuff.HotstuffMessage{Code: hotstuff.MsgVotePrepare, Number: 1, DataC: make([]byte, mldsa.MLDSA44SignatureSize)}}
	if err := leader.sendQUIC(ctx, id(1).Address, vote); err != nil {
		t.Fatal(err)
	}
	select {
	case <-control:
		t.Logf("control message during proof distribution: %s", time.Since(sent))
	case <-time.After(5 * time.Second):
		t.Fatal("control stream blocked by proof")
	}
	join(len(peers) - 1)
	observer := newAuditReports(leader, rawdb.NewMemoryDatabase(), nil)
	for _, peer := range peers {
		connectReportPeers(t, peer.audit.reports, observer)
	}
	awaitReports(t, observer, key.NumberU64(), len(peers))
	if reports := observer.summary(key); reports["proofBytes"] != uint32(leader.audit.snapshot().Bytes) || reports["distinctProofs"] != 1 {
		t.Fatal("committee verification reports disagree with actual proof", reports)
	}
	api := &pqEnrollmentAPI{backend}
	status, err := api.PqCommitteeStatus()
	if err != nil || status.Audit == nil || status.Audit.Source != "leader" || status.Audit.Sent != len(peers)-1 || status.Audit.Failed != 0 {
		t.Fatal("distribution status", leader.audit.snapshot(), err)
	}
	for i, peer := range peers[1:] {
		r := peer.audit.snapshot()
		if r == nil || r.State != "verified" || r.Source != "peer" || r.Statement != status.Audit.Statement || r.Bytes != status.Audit.Bytes {
			t.Fatal("independent peer verification", i+1, r)
		}
	}
	t.Logf("leader and %d independent QUIC verifiers finished in %v", len(peers)-1, time.Since(start))
	// The issuer disappears. Two members miss the proof. Only the first
	// should need to regenerate it, using the original timeout schedule.
	leader.StartStop(false)
	// Simulate two peers that missed the first proof. Their fresh report
	// stores must contain only the result of verifying the backup proof.
	for _, peer := range peers[1:3] {
		peer.audit.reports = newAuditReports(peer, rawdb.NewMemoryDatabase(), peer.audit.reports.signer)
	}
	start = time.Now()
	run(1)
	run(2)
	// Even a correctly authenticated member cannot select the statement
	// or prevent recovery by sending a bogus proof for the correct one.
	for {
		r := peers[1].audit.snapshot()
		if r != nil && r.State == "waiting" {
			break
		}
		if ctx.Err() != nil || time.Since(start) > 5*time.Second {
			t.Fatal("backup did not start waiting", r)
		}
		time.Sleep(time.Millisecond)
	}
	bad := &qcAuditFrame{
		Height: status.Audit.Height, KeyHash: status.Audit.KeyHash, BlockHash: status.Audit.BlockHash,
		Statement: status.Audit.Statement, Proof: []byte("invalid proof"),
	}
	if err := peers[3].sendQUIC(ctx, id(1).Address, bad); err != nil {
		t.Fatal("sending invalid authenticated proof", err)
	}
	join(2)
	backup, other := peers[1].audit.snapshot(), peers[2].audit.snapshot()
	if backup.Rejected != 1 || backup.Source != "backup" || other.Source != "peer" || backup.Statement != status.Audit.Statement ||
		other.Statement != backup.Statement || backup.State != "verified" || other.State != "verified" {
		t.Fatal("missing proof not recovered", backup, other)
	}
	t.Logf("invalid proof rejected, backup generation and verification by a second peer took %v including the delay", time.Since(start))
	// A late observer learns the regenerating seats first. Duplicate reports
	// from the original distribution must not count those seats twice.
	mixed := newAuditReports(leader, rawdb.NewMemoryDatabase(), nil)
	for _, peer := range peers[1:3] {
		connectReportPeers(t, peer.audit.reports, mixed)
	}
	awaitReports(t, mixed, key.NumberU64(), 2)
	connectReportPeers(t, observer, mixed)
	awaitReports(t, mixed, key.NumberU64(), len(peers))
	if got := mixed.summary(key); got["state"] != "verified" || got["distinctProofs"] != 2 || got["statement"] != backup.Statement {
		t.Fatal("regenerated and original proof reports did not agree on the statement", got)
	}
	t.Logf("%d unique seats verified the same statement with two independent Plonky3 proofs", len(peers))
}

func hasQCWorker(t *testing.T) bool {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	_, err = os.Stat(filepath.Join(filepath.Dir(exe), "qc"))
	return !errors.Is(err, os.ErrNotExist)
}

// Check the same path with a real, slow prover and with a missing executable.
// Neither outcome can be a condition for finalizing the next transaction.
func auditDuringTransfer(t *testing.T, s *Service) (func(), func()) {
	t.Helper()
	n := s.netService
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() { n.auditLoop(ctx) })
	stop := func() { cancel(); wg.Wait() }
	want := "failed"
	if hasQCWorker(t) {
		want = "proving"
	}
	start := time.Now()
	for {
		status := n.audit.snapshot()
		if status != nil && status.State == want {
			break
		}
		if time.Since(start) > 5*time.Second {
			stop()
			t.Fatal("asynchronous prover did not reach expected state", want, status)
		}
		time.Sleep(time.Millisecond)
	}
	return func() {
		status := n.audit.snapshot()
		if status == nil || status.State != want || status.Source != "leader" {
			t.Fatal("ordinary transfer did not complete during the requested audit state", want, status)
		}
		t.Logf("first native transaction finalized with QC audit state=%s", want)
		stop()
	}, stop
}

func TestQCAuditQueue(t *testing.T) {
	a := newQCAuditor()
	f := qcAuditFrame{Height: 5, Proof: []byte{1}}
	f.KeyHash[0], f.BlockHash[0], f.Statement[0] = 1, 2, 3
	a.begin(f)
	if quicLane(&f) != network.QUICBulk {
		t.Fatal("audit on consensus lane")
	}
	for _, mutate := range []func(*qcAuditFrame){
		func(x *qcAuditFrame) { x.Height-- },
		func(x *qcAuditFrame) { x.KeyHash[1]++ },
		func(x *qcAuditFrame) { x.BlockHash[1]++ },
		func(x *qcAuditFrame) { x.Statement[1]++ },
		func(x *qcAuditFrame) { x.Proof = nil },
		func(x *qcAuditFrame) { x.Proof = make([]byte, pq.MaxAuditProof+1) },
	} {
		bad := f
		mutate(&bad)
		if a.offer("peer", &bad) {
			t.Fatal("wrong audit frame entered the verifier queue")
		}
	}
	if a.offer("", &f) || !a.offer("first", &f) || a.offer("first", &f) ||
		!a.offer("second", &f) || a.offer("third", &f) {
		t.Fatal("unbounded, duplicate or unauthenticated proof")
	}
	a.finish("verified", "peer", 1, 0, 0)
	if a.offer("next", &f) {
		t.Fatal("completed audit retained a reader")
	}
	for _, size := range []int{2, 3, 7, 10, 21, 33, 40} {
		for i := 1; i < size; i++ {
			if auditDelay(i, size) <= auditDelay(i-1, size) {
				t.Fatal("non-staggered recovery")
			}
		}
	}
}

func connectReportPeers(t *testing.T, a, b *auditReports) func() {
	t.Helper()
	left, right := p2p.MsgPipe()
	var group sync.WaitGroup
	for i, store := range []*auditReports{a, b} {
		proto := store.protocol([]p2p.Protocol{{Name: "eth", Version: 69}})
		peer := p2p.NewPeer(enode.ID{byte(i + 1)}, "report-test", []p2p.Cap{{Name: "eth", Version: 69}, {Name: proto.Name, Version: proto.Version}})
		rw := []*p2p.MsgPipeRW{left, right}[i]
		group.Go(func() { _ = proto.Run(peer, rw) })
	}
	closePeers := sync.OnceFunc(func() { left.Close(); right.Close(); group.Wait() })
	t.Cleanup(closePeers)
	return closePeers
}

func awaitReports(t *testing.T, a *auditReports, height uint64, count int) {
	t.Helper()
	key := a.net.kbc.GetBlockByNumber(height)
	deadline := time.Now().Add(5 * time.Second)
	for {
		data := a.summary(key)
		if data["reports"] == count {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected %d reports at %d, got %v", count, height, data)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Synthetic proof bytes test only report authentication and routing.
// exerciseAuditQUIC above exercises the same path with an actual proof.
func exerciseReports(t *testing.T, n *netService, frames []qcAuditFrame, keys map[string]*mldsa.PrivateKey) {
	origin := newAuditReports(n, rawdb.NewMemoryDatabase(), nil)
	relay := newAuditReports(n, rawdb.NewMemoryDatabase(), nil)
	receiverDB := rawdb.NewMemoryDatabase()
	receiver := newAuditReports(n, receiverDB, nil)
	stop1 := connectReportPeers(t, origin, relay)
	stop2 := connectReportPeers(t, relay, receiver)
	for _, f := range frames {
		key := n.kbc.GetBlockByNumber(f.Height)
		origin.mu.Lock()
		set := origin.load(f.Height, f.KeyHash, true)
		origin.mu.Unlock()
		if set == nil {
			t.Fatalf("missing audit roster at %d", f.Height)
		}
		if receiver.summary(key) != nil {
			t.Fatal("empty observer claimed verification")
		}
		proof := []byte("report transport fixture")
		splitDB := rawdb.NewMemoryDatabase()
		split := newAuditReports(n, splitDB, nil)
		quorum := hotstuff.CalcThreshold(len(set.keys))
		outsider, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		split.signer = &Service{pqKey: outsider}
		split.publish(f, 0, proof)
		if split.summary(key) != nil {
			t.Fatal("a replacement key reported on behalf of a historical seat")
		}
		for i, pk := range set.keys {
			if pk == nil {
				t.Fatalf("no registered key for seat %d", i)
			}
			sender := newAuditReports(n, rawdb.NewMemoryDatabase(), &Service{pqKey: keys[common.HexString(pk.Bytes())]})
			// Reproduce a 2+1+1 split for four seats. Larger committees
			// also exercise ties between independently regenerated proofs.
			split.signer = sender.signer
			wrong := f
			wrong.Statement[0] ^= 1
			split.publish(wrong, i, proof)
			split.publish(f, i, []byte{byte(max(1, i))})
			sender.publish(f, i, proof)
			r := sender.load(f.Height, f.KeyHash, false).reports[uint32(i)]
			if r == nil {
				t.Fatal("local report not produced", i)
			}
			if split.accept(r, nil) {
				t.Fatal("one seat counted twice across different proofs")
			}
			got := split.summary(key)
			expected := "reported"
			if i+1 >= quorum {
				expected = "verified"
			}
			if got["audited"] != i+1 || got["state"] != expected || got["reports"] != i+1 || got["statement"] != f.Statement || got["threshold"] != quorum {
				t.Fatalf("statement quorum at seat %d: %v", i, got)
			}
			if i == 0 {
				digest, err := sender.digest(r.Result)
				if err != nil {
					t.Fatal(err)
				}
				sig, err := sender.signer.pqKey.Sign(nil, digest, &mldsa.Options{Context: quicPQDomain})
				if err != nil {
					t.Fatal(err)
				}
				wrongContext := *r
				copy(wrongContext.Signature[:], sig)
				if origin.accept(&wrongContext, nil) {
					t.Fatal("transport signature accepted as an audit report")
				}
				for _, mutate := range []func(*signedAudit){
					func(r *signedAudit) { r.Result.Height++ },
					func(r *signedAudit) { r.Result.KeyHash[0] ^= 1 },
					func(r *signedAudit) { r.Result.BlockHash[0] ^= 1 },
					func(r *signedAudit) { r.Result.Statement[0] ^= 1 },
					func(r *signedAudit) { r.Result.Seat++ },
					func(r *signedAudit) { r.Result.ProofHash[0] ^= 1 },
					func(r *signedAudit) { r.Result.ProofBytes++ },
					func(r *signedAudit) { r.Signature[0] ^= 1 },
				} {
					tampered := *r
					mutate(&tampered)
					if origin.accept(&tampered, nil) {
						t.Fatal("tampered audit result accepted")
					}
				}
			}
			if !origin.accept(r, nil) || origin.accept(r, nil) {
				t.Fatal("report missing or accepted twice")
			}
			if i == 0 && origin.summary(key)["state"] != "reported" {
				t.Fatal("one report is not a quorum")
			}
		}
		reopened := newAuditReports(n, splitDB, nil)
		if !reflect.DeepEqual(reopened.summary(key), split.summary(key)) {
			t.Fatal("report grouping changed on reload")
		}
		checkReportRPC(t, reopened, f, len(set.keys), true)
		// A restarted observer must authenticate even well-formed local data.
		invalid := *split.load(f.Height, f.KeyHash, false).reports[0]
		invalid.Signature[0] ^= 1
		bad, err := rlp.EncodeToBytes([]signedAudit{invalid})
		if err != nil || splitDB.Put(reportKey(f.KeyHash), bad) != nil {
			t.Fatal("could not write corrupted report fixture", err)
		}
		if newAuditReports(n, splitDB, nil).summary(key) != nil {
			t.Fatal("stored report accepted without rechecking the signature")
		}
		awaitReports(t, receiver, f.Height, len(set.keys))
		summary := receiver.summary(key)
		if summary["state"] != "verified" || summary["statement"] != f.Statement || summary["proofBytes"] != uint32(len(proof)) {
			t.Fatal("wrong audit summary", summary)
		}
		t.Logf("%d signed results reached a non-mining observer via a non-mining relay for key %d", len(set.keys), f.Height)
	}
	stop1()
	stop2()
	restarted := newAuditReports(n, receiverDB, nil)
	late := newAuditReports(n, rawdb.NewMemoryDatabase(), nil)
	connectReportServers(t, restarted, late)
	for _, f := range frames {
		awaitReports(t, late, f.Height, len(keys))
		checkReportRPC(t, late, f, len(keys), false)
	}
}

// Use real loopback RLPx peers for late join. Only the unrelated ETH
// capability is a stub. A second peer doesn't support reports at all.
func connectReportServers(t *testing.T, source, late *auditReports) {
	t.Helper()
	start := func(a *auditReports) *p2p.Server {
		key, err := crypto.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		protos := []p2p.Protocol{{Name: "eth", Version: 69, Length: 1, Run: func(_ *p2p.Peer, rw p2p.MsgReadWriter) error {
			_, err := rw.ReadMsg()
			return err
		}}}
		if a != nil {
			protos = append(protos, a.protocol(protos))
		}
		srv := &p2p.Server{Config: p2p.Config{PrivateKey: key, MaxPeers: 8, NoDiscovery: true, ListenAddr: "127.0.0.1:0", Protocols: protos}}
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(srv.Stop)
		if !srv.Self().IP().IsLoopback() {
			t.Fatal("non-loopback report test")
		}
		return srv
	}
	a, b, old := start(source), start(late), start(nil)
	b.AddPeer(a.Self())
	b.AddPeer(old.Self())
	end := time.Now().Add(5 * time.Second)
	for b.PeerCount() != 2 {
		if time.Now().After(end) {
			t.Fatal("report or legacy capability did not connect", b.PeerCount())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type auditRPCBackend struct {
	ethapi.Backend
	backend *ReconfigBackend
}

func (b auditRPCBackend) GetKeyBlockChain() *core.KeyBlockChain { return b.backend.keyBlockchain }
func (b auditRPCBackend) KeyAuditReports(key *types.KeyBlock) map[string]any {
	return b.backend.KeyAuditReports(key)
}
func (b auditRPCBackend) KeyBlockByNumber(_ context.Context, height rpc.BlockNumber) (*types.KeyBlock, error) {
	return b.backend.keyBlockchain.GetBlockByNumber(uint64(height)), nil
}

func checkReportRPC(t *testing.T, a *auditReports, f qcAuditFrame, count int, split bool) {
	t.Helper()
	net := &netService{audit: newQCAuditor()}
	net.audit.reports = a
	b := &ReconfigBackend{service: &Service{netService: net}, keyBlockchain: a.net.kbc}
	server := rpc.NewServer()
	defer server.Stop()
	if err := server.RegisterName("eth", ethapi.NewPublicBlockChainAPI(auditRPCBackend{backend: b})); err != nil {
		t.Fatal(err)
	}
	c := rpc.DialInProc(server)
	defer c.Close()
	type result struct {
		Hash  common.Hash
		Audit *struct {
			Audited, Reports                         int
			Seats                                    []int
			KeyHash, BlockHash, Statement, ProofHash common.Hash
			State                                    string
			DistinctProofs                           int
			ProofBytes                               uint32
			Proofs                                   []struct {
				ProofHash  common.Hash
				ProofBytes uint32
				State      string
				Reports    int
				Seats      []int
			}
		}
	}
	var number, hash, early result
	var list []result
	for _, query := range []struct {
		method      string
		arg, output any
	}{
		{"eth_getKeyBlockByNumber", fmt.Sprintf("0x%x", f.Height), &number},
		{"eth_getKeyBlockByHash", f.KeyHash, &hash},
		{"eth_getKeyBlocksByNumbers", []int64{int64(f.Height)}, &list},
		{"eth_getKeyBlockByNumber", "0x0", &early},
	} {
		if err := c.Call(query.output, query.method, query.arg); err != nil {
			t.Fatal(query.method, err)
		}
	}
	if len(list) != 1 || early.Audit != nil {
		t.Fatal("unexpected key history or synthetic audit")
	}
	want := count
	key := a.net.kbc.GetBlockByNumber(f.Height)
	local, observed := net.audit.statusAt(key)
	if local != nil || observed == nil || *observed != want {
		t.Fatal("missing reports on a non-mining observer", local, observed)
	}
	net.audit.status = QCAuditStatus{Height: f.Height, KeyHash: f.KeyHash, BlockHash: f.BlockHash, Statement: f.Statement, State: "proving"}
	local, _ = net.audit.statusAt(key)
	if local.Audited == nil || *local.Audited != want || local.State != "proving" || net.audit.status.Audited != nil {
		t.Fatal("local progress and network count were mixed")
	}
	net.audit.status.Statement[0] ^= 1
	if other, _ := net.audit.statusAt(key); other.Audited != nil {
		t.Fatal("attached count to a different statement")
	}
	for _, v := range []result{number, hash, list[0]} {
		r := v.Audit
		if v.Hash != f.KeyHash || r == nil || r.KeyHash != f.KeyHash || r.BlockHash != f.BlockHash || r.Statement != f.Statement || r.ProofHash == (common.Hash{}) ||
			r.Audited != want || r.State != "verified" || r.Reports != count || len(r.Seats) != count {
			t.Fatal("inconsistent key-block report", r)
		}
		if len(r.Proofs) == 0 || r.DistinctProofs != len(r.Proofs) || r.Proofs[0].ProofHash != r.ProofHash || r.Proofs[0].ProofBytes != r.ProofBytes {
			t.Fatal("inconsistent proof selection", r)
		}
		if !split {
			if len(r.Proofs) != 1 || r.Proofs[0].State != "verified" || !slices.Equal(r.Proofs[0].Seats, r.Seats) {
				t.Fatal("single proof quorum lost", r)
			}
			continue
		}
		if len(r.Proofs) != count-1 || !slices.Equal(r.Proofs[0].Seats, []int{0, 1}) || r.ProofHash != sha3.Sum256([]byte{1}) {
			t.Fatal("wrong proof breakdown", r)
		}
		var seats []int
		for i, p := range r.Proofs {
			if p.State != "reported" || p.Reports != len(p.Seats) || p.ProofBytes != 1 || len(p.Seats) == 0 ||
				p.ProofHash != sha3.Sum256([]byte{byte(max(1, p.Seats[0]))}) ||
				(i > 1 && bytes.Compare(r.Proofs[i-1].ProofHash[:], p.ProofHash[:]) >= 0) {
				t.Fatal("invalid per-proof status or order", p)
			}
			seats = append(seats, p.Seats...)
		}
		slices.Sort(seats)
		if !slices.Equal(seats, r.Seats) {
			t.Fatal("statement and proof signers disagree", r)
		}
		for i, seat := range seats {
			if i != seat {
				t.Fatal("missing or repeated reporting seat", seats)
			}
		}
	}
}
