package reconfig

import (
	"bytes"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/miner"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/reconfig/hotstuff"
)

// Run the production insert callback and CPU worker. Drive the other seats
// with test keys so that no wall-clock pacemaker or external peer is needed.
func TestPQTrustedMinerReturn(t *testing.T) {
	r := newPQRotationWithMiners(t, 7, 2)
	b, s := r.ReconfigBackend, r.service
	bc, kbc := b.blockchain, b.keyBlockchain
	cfg := bc.Config()
	ip := net.IPv4(127, 0, 0, 1)
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip})
	if err != nil {
		t.Fatal(err)
	}
	address := testRNetAddress(socket)
	socket.Close()
	_, cfg.RnetPort, err = net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	txConfig := core.DefaultTxPoolConfig
	txConfig.Journal = ""
	b.txPool = core.NewTxPool(txConfig, cfg, bc)
	defer b.txPool.Stop()
	b.candidatePool = core.NewCandidatePool(b, b.eventMux, b.chainDb)
	b.candidatePool.CheckMinerPort = b.CheckMinerPort
	s.netService, err = newNetService("pq-return", address, cfg, b, s)
	if err != nil {
		t.Fatal(err)
	}
	defer s.netService.closeTransport()
	s.hotstuffMsgQ, s.hotstuffWake = common.QueueNew(), make(chan struct{}, 1)
	s.protocolMng = hotstuff.NewHotstuffProtocolManager(s, nil, nil)
	s.pacetMakerTimer = &paceMakerTimer{config: cfg, service: s, beStop: true}
	s.keyService = newKeyService(s, b, cfg)
	s.txService = newTxService(s, b, cfg)
	if err := s.startQUIC(); err != nil {
		t.Fatal(err)
	}

	self := cfg.GenCommittee[0].Public
	key := r.keys[self]
	payout := common.Address{2}
	if err := s.startPQCandidate(payout, key); err != nil {
		t.Fatal(err)
	}
	defer s.stop()
	submissions := make(chan *types.Candidate, 4)
	sub := b.candidatePool.SubscribeNewCandidatePoolEvent(submissions)
	defer sub.Unsubscribe()
	m := miner.New(b, cfg, b.eventMux, b.engine, ip)
	m.Start(key.PublicKey().Bytes(), payout)
	defer m.Stop()

	checkRole := func(member bool) {
		t.Helper()
		status, err := (&pqEnrollmentAPI{b}).PqCommitteeStatus()
		if err != nil || status.LocalSignerReady != member || s.consensusReady() != member ||
			s.isPQCandidate() == member || (bftview.IamMember() >= 0) != member || !m.Mining() {
			t.Fatalf("key %d, expected committee membership %t, err %v", kbc.CurrentBlockN(), member, err)
		}
		state, _, _ := s.CurrentState()
		voters, err := s.PQVoters(state)
		if !member {
			if err != types.ErrNotRunning || voters != nil {
				t.Fatal("removed signer could still participate in the view", err)
			}
			return
		}
		if err != nil || voters == nil {
			t.Fatal("current view", err)
		}
		_, sig, err := s.SignPQ(voters, pq.NewView, state, nil)
		if err != nil || !voters.Verify(bftview.IamMember(), pq.NewView, state, nil, sig) {
			t.Fatal("committee vote failed", err)
		}
	}
	checkRole(true)
	challenger := func(pub string) *types.Candidate {
		t.Helper()
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { socket.Close() })
		peer := newPQTestPeer(t, s.netService, socket, r.keys[pub])
		t.Cleanup(func() { peer.Close() })
		parent := kbc.CurrentBlock()
		port := socket.LocalAddr().(*net.UDPAddr).Port - params.RNetQUICPortOffset
		c := types.NewCandidate(parent.Hash(), common.Big1, parent.NumberU64()+1, bc.CurrentBlockN(), nil, ip, pub, payout.Hex(), port)
		sealed, err := b.engine.SealCandidate(c, t.Context().Done())
		if err != nil || sealed == nil {
			t.Fatal("trusted miner", err)
		}
		return sealed
	}
	rotate := func(leader uint, winner *types.Candidate, expectedOut string) {
		t.Helper()
		parent := kbc.CurrentBlock()
		view := bftview.View{KeyNumber: parent.NumberU64(), KeyHash: parent.Hash(), CommitteeHash: parent.CommitteeHash(),
			TxNumber: bc.CurrentBlockN(), TxHash: bc.CurrentBlock().Hash(), LeaderIndex: leader}
		if err := s.OnNewView(view.EncodeToBytes(), [][]byte{winner.EncodeToBytes()}); err != nil {
			t.Fatal(err)
		}
		next, _, best, err := s.keyService.tryProposalChangeCommittee(leader, true)
		if err != nil || best == nil || best.Hash() != winner.Hash() || next.InPubKey() != winner.PubKey || next.OutPubKey() != expectedOut {
			t.Fatalf("wrong exchange at key %d, err %v", parent.NumberU64()+1, err)
		}
		if err := s.keyService.verifyKeyBlock(next, best, &view); err != nil {
			t.Fatal("replica rejected rotation", err)
		}
		r.commit(next)
		if kbc.CurrentBlock().Hash() != next.Hash() {
			t.Fatal("key did not become canonical")
		}
	}

	// The first rotation moves our key from seat zero to seat one. The
	// second trusted winner displaces our signer.
	first := challenger(r.miners[0])
	rotate(2, first, cfg.GenCommittee[1].Public)
	checkRole(true)
	second := challenger(r.miners[1])
	rotate(2, second, self)
	checkRole(false)
	t.Log("key 2: displaced by a trusted miner, voting disabled")

	// Allow one pacemaker interval for the CPU search, including under -race.
	var back *types.Candidate
	select {
	case back = <-submissions:
	case <-time.After(params.PaceMakerTimeout):
		t.Fatal("no automatic PoW submission after removal")
	}
	if back.PubKey != self || back.Coinbase != payout.Hex() || back.KeyCandidate.ParentHash != kbc.CurrentBlock().Hash() ||
		back.KeyCandidate.NumberU64() != 3 || b.engine.VerifyCandidate(kbc, back) != nil {
		t.Fatal("worker submitted the wrong key, payout, parent or PoW")
	}
	if best := types.DecodeToCandidate(s.GetExtra()); best == nil || best.Hash() != back.Hash() {
		t.Fatal("returning candidate missing from NewView")
	}
	t.Log("key 3: automatic CPU PoW verified and admitted to the candidate pool")
	// With no missed votes, use the normal outgoing seat.
	displaced := bftview.GetCurrentMember().Leader().Public
	rotate(1, back, displaced)
	checkRole(true)
	cm := bftview.GetCurrentMember()
	if cm.In().Public != self || cm.In().Address != address || !kbc.IsTrustedMember(cm.In()) ||
		bftview.GetMemberIndex(displaced) >= 0 {
		t.Fatal("wrong member or route after return")
	}
	t.Log("key 3: original PQ wallet re-elected, NewView signature verified")
}

// Keep two signers offline while an unlisted miner wins both kinds of
// PoW rotation. A trusted winner can still replace a missed signer.
func TestPQTrustedOnlyRotation(t *testing.T) {
	r := newPQRotationWithMiners(t, 7, 1)
	bc, kbc, ks := r.blockchain, r.keyBlockchain, r.service.keyService
	pool := core.NewCandidatePool(r.ReconfigBackend, r.eventMux, r.chainDb)
	ks.candidatepool = pool
	var probe string
	pool.CheckMinerPort = func(addr string, _, _ uint64) { probe = addr }
	outside, trusted := r.newKey(), r.miners[0]
	pay, other := common.Address{22}, common.Address{33}
	commit := func(key *types.KeyBlock) {
		t.Helper()
		var missing []int
		for _, seat := range []int{5, 6} {
			if i := bftview.GetMemberIndex(bc.Config().GenCommittee[seat].Public); i >= 0 {
				missing = append(missing, i)
			}
		}
		r.commit(key, missing...)
	}
	checkBalance := func(addr common.Address, want int64) {
		t.Helper()
		db, err := bc.StateAt(bc.CurrentBlock().Root())
		if err != nil || db.GetBalance(addr).Cmp(new(big.Int).Mul(big.NewInt(want), big.NewInt(params.Ether))) != 0 {
			t.Fatalf("unexpected balance at key %d, want %d BFT, err %v", kbc.CurrentBlockN(), want, err)
		}
	}
	seal := func(public string, addr common.Address) *types.Candidate {
		t.Helper()
		parent := kbc.CurrentBlock()
		c := types.NewCandidate(parent.Hash(), common.Big1, parent.NumberU64()+1, bc.CurrentBlockN(), nil,
			net.IPv4(127, 0, 0, 1), public, addr.Hex(), 9500)
		sealed, err := r.engine.SealCandidate(c, t.Context().Done())
		if err != nil || sealed == nil || r.engine.VerifyCandidate(kbc, sealed) != nil {
			t.Fatal("test PoW", err)
		}
		return sealed
	}
	// The first five BFT carry over to the next winner.
	empty, _, best, err := ks.tryProposalChangeCommittee(1, true)
	if err != nil || best != nil || empty.HasNewNode() || empty.OutPubKey() != "" {
		t.Fatal("rotation without a winner", err)
	}
	commit(empty)
	checkBalance(pay, 0)
	for i, done := range []bool{false, true, true} {
		parent, cm := kbc.CurrentBlock(), bftview.GetCurrentMember()
		view := &bftview.View{KeyNumber: parent.NumberU64(), KeyHash: parent.Hash(), CommitteeHash: parent.CommitteeHash(),
			TxNumber: bc.CurrentBlockN(), TxHash: bc.CurrentBlock().Hash(), LeaderIndex: 1, NoDone: !done}
		admit := i == 2
		win, lose := seal(outside, pay), seal(trusted, other)
		if admit {
			win, lose = lose, win
		}
		// Choose two genuine seals in the desired order. Both compete by nonce.
		for tries := 0; win.KeyCandidate.Nonce.Uint64() >= lose.KeyCandidate.Nonce.Uint64(); tries++ {
			if tries == 64 {
				t.Fatal("could not order the two test seals")
			}
			win, lose = seal(win.PubKey, common.HexToAddress(win.Coinbase)), seal(lose.PubKey, common.HexToAddress(lose.Coinbase))
		}
		if i == 0 {
			if err := pool.AddRemote(win, false); err != nil || probe == "" || len(pool.Content()) != 0 {
				t.Fatal("outside miner did not reach the endpoint check", err)
			}
			pool.CheckQUICMinerAck(probe, trusted, parent.NumberU64())
			if len(pool.Content()) != 0 {
				t.Fatal("wrong QUIC identity admitted")
			}
			pool.CheckQUICMinerAck(probe, outside, parent.NumberU64())
			if got := pool.Content(); len(got) != 1 || got[0].Hash() != win.Hash() {
				t.Fatal("verified outside PoW missing from pool")
			}
		}
		ks.setBestCandidate([]*types.Candidate{lose, win})
		key, roster, selected, err := ks.tryProposalChangeCommittee(1, done)
		if err != nil || selected == nil || selected.PubKey != win.PubKey || key.HasNewNode() != admit ||
			key.InPubKey() != win.PubKey || key.InAddress() != win.Coinbase || key.LeaderPubKey() != cm.List[1].Public {
			t.Fatal("winner, payout, admission or leader", i, err)
		}
		if err := ks.verifyKeyBlock(key, win, view); err != nil {
			t.Fatal("Prepare rejected winner", err)
		}
		if ks.verifyKeyBlock(key, nil, view) == nil || ks.verifyKeyBlock(key, lose, view) == nil {
			t.Fatal("missing or different PoW accepted")
		}
		derived, err := kbc.DerivePQCommittee(key, "")
		if err != nil || derived.RlpHash() != roster.RlpHash() {
			t.Fatal("sync disagrees with Prepare", err)
		}
		// Test the opposite decision with a matching committee hash.
		wrong := cm.Copy()
		var outKey, outPay string
		if admit {
			if key.OutPubKey() != ks.getBadAddress() || key.OutAddress(0) != "*"+key.OutAddress(1) {
				t.Fatal("trusted winner missed the reserved seat")
			}
			wrong.Add(nil, 1, "")
		} else {
			want := cm.Copy()
			want.Add(nil, 1, "")
			if roster.RlpHash() != want.RlpHash() || key.OutAddress(0) != "" || key.OutPubKey() != "" {
				t.Fatal("outside winner displaced a validator")
			}
			out := wrong.AddByPublicKey(&common.Cnode{Public: outside, CoinBase: pay.Hex()}, 1, "")
			outKey, outPay = out.Public, out.CoinBase
		}
		h := key.Header()
		h.CommitteeHash = wrong.RlpHash()
		invalid := types.NewKeyBlock(h).WithBody(win.PubKey, win.Coinbase, outKey, outPay, key.LeaderPubKey(), key.LeaderAddress())
		if ks.verifyKeyBlock(invalid, win, view) == nil {
			t.Fatal("Prepare accepted incorrect seat change")
		}
		if _, err := kbc.DerivePQCommittee(invalid, ""); err == nil {
			t.Fatal("sync accepted incorrect seat change")
		}
		commit(key)
		stored := rawdb.ReadKeyBlock(r.chainDb, key.Hash(), key.NumberU64())
		if stored == nil || !bytes.Equal(stored.EncodeToBytes(), key.EncodeToBytes()) {
			t.Fatal("stored winner changed")
		}
		if !admit {
			tx := types.NewBlockWithHeader(bc.CurrentBlock().Header())
			tx.SetKeyblock(key.WithBody(outside, other.Hex(), "", "", key.LeaderPubKey(), key.LeaderAddress()))
			if err := bc.Validator().VerifySignature(tx); err != types.ErrInvalidSignature {
				t.Fatal("expected invalid signature after substituting the outside payout", err)
			}
		}
		if bftview.GetMemberIndex(outside) >= 0 || (bftview.GetMemberIndex(trusted) >= 0) != admit {
			t.Fatal("incorrect voting membership")
		}
		checkBalance(pay, []int64{10, 15, 15}[i])
		checkBalance(other, []int64{0, 0, 5}[i])
		if i == 1 {
			// Give the offline founding keys more misses than the genesis discount.
			commit(nil)
			commit(nil)
		}
	}
	commit(nil)
	checkBalance(pay, 15)
	checkBalance(other, 5)
}
