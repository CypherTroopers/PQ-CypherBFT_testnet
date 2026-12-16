package reconfig

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/reconfig/hotstuff"
	"github.com/cypherium/cypher/rlp"
	"github.com/cypherium/cypher/rnet/network"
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
