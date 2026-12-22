package reconfig

import (
	"net"
	"testing"
	"time"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/miner"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/reconfig/hotstuff"
)

// Run the production insert callback and CPU worker. Drive the other seats
// with test keys so that no wall-clock pacemaker or external peer is needed.
func TestPQTrustedMinerReturn(t *testing.T) {
	r := newPQRotationTest(t)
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
	outside := func() *types.Candidate {
		t.Helper()
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { socket.Close() })
		pub := r.newKey()
		peer := newPQTestPeer(t, s.netService, socket, r.keys[pub])
		t.Cleanup(func() { peer.Close() })
		parent := kbc.CurrentBlock()
		port := socket.LocalAddr().(*net.UDPAddr).Port - params.RNetQUICPortOffset
		c := types.NewCandidate(parent.Hash(), common.Big1, parent.NumberU64()+1, bc.CurrentBlockN(), nil, ip, pub, payout.Hex(), port)
		sealed, err := b.engine.SealCandidate(c, t.Context().Done())
		if err != nil || sealed == nil {
			t.Fatal("outside miner", err)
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
	// next winner takes the second outside seat and displaces our signer.
	first := outside()
	rotate(2, first, cfg.GenCommittee[1].Public)
	checkRole(true)
	second := outside()
	rotate(2, second, self)
	checkRole(false)
	t.Log("key 2: removed from the committee with two outside seats, voting disabled")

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
	// With no misses, the first outside seat is reserved. The normal
	// outgoing seat for leader one would be a trusted wallet.
	rotate(1, back, first.PubKey)
	checkRole(true)
	cm := bftview.GetCurrentMember()
	if cm.In().Public != self || cm.In().Address != address || !kbc.IsTrustedMember(cm.In()) ||
		bftview.GetMemberIndex(second.PubKey) < 0 || bftview.GetMemberIndex(first.PubKey) >= 0 {
		t.Fatal("wrong member or route after return")
	}
	// The displaced outsider can compete for the newly available slot.
	retry := types.NewCandidate(kbc.CurrentBlock().Hash(), common.Big1, 4, bc.CurrentBlockN(), nil,
		first.IP, first.PubKey, first.Coinbase, first.Port)
	if err := kbc.ValidateMiningCandidate(kbc.CurrentBlock(), retry); err != nil {
		t.Fatal("outside admission did not reopen", err)
	}
	t.Log("key 3: original PQ wallet re-elected, NewView signature verified, outside admission reopened")
}

func TestPQTrustedRotationAtLimit(t *testing.T) {
	r := newPQRotationTest(t)
	bc, kbc, ks := r.blockchain, r.keyBlockchain, r.service.keyService
	pool := core.NewCandidatePool(r.ReconfigBackend, r.eventMux, r.chainDb)
	ks.candidatepool = pool
	pool.CheckMinerPort = func(string, uint64, uint64) { t.Error("probed a rejected candidate") }
	payout := bftview.GetServerCoinBase().Hex()
	seal := func(public string) *types.Candidate {
		t.Helper()
		parent := kbc.CurrentBlock()
		c := types.NewCandidate(parent.Hash(), common.Big1, parent.NumberU64()+1, bc.CurrentBlockN(), nil,
			net.IPv4(127, 0, 0, 1), public, payout, 9500)
		sealed, err := r.engine.SealCandidate(c, t.Context().Done())
		if err != nil || sealed == nil || r.engine.VerifyCandidate(kbc, sealed) != nil {
			t.Fatal("test PoW", err)
		}
		return sealed
	}
	for range 2 {
		winner := seal(r.newKey())
		ks.setBestCandidate([]*types.Candidate{winner})
		next, _, _, err := ks.tryProposalChangeCommittee(2, true)
		if err != nil || next.InPubKey() != winner.PubKey {
			t.Fatal("outside miner below the limit", err)
		}
		r.commit(next)
	}
	parent, cm := kbc.CurrentBlock(), bftview.GetCurrentMember()
	last := len(cm.List) - 1
	if ks.getBadAddress() != cm.List[last-1].Public || ks.getNextLeaderIndex(uint(last-2)) != uint(last) {
		t.Fatal("first outside seat must be reserved before a winner is known")
	}
	other := seal(r.newKey())
	if err := pool.AddRemote(other, false); err != core.ErrCandidateTrustLimit {
		t.Fatal("outside candidate at the limit", err)
	}
	ks.setBestCandidate([]*types.Candidate{other})
	empty, unchanged, best, err := ks.tryProposalChangeCommittee(1, true)
	if err != nil || best != nil || empty.HasNewNode() || empty.OutPubKey() != "" {
		t.Fatal("NewView admitted an outside miner at the limit", err)
	}
	for _, m := range cm.List {
		if member, _ := unchanged.Get(m.Public, bftview.PublicKey); member == nil {
			t.Fatal("rotation without a winner removed a member")
		}
	}

	// A trusted seat has a higher adjusted miss count than either
	// outsider. The second outsider is the only one with a missed vote.
	r.commit(nil, 3, last)
	r.commit(nil, 3)
	r.commit(nil, 3)
	if ks.getBadAddress() != cm.List[last].Public {
		t.Fatal("did not rank missed votes within the outside seats")
	}
	if _, _, _, err := ks.tryProposalChangeCommittee(uint(last), true); err == nil {
		t.Fatal("reserved seat became key leader")
	}
	view := &bftview.View{KeyNumber: parent.NumberU64(), KeyHash: parent.Hash(), CommitteeHash: parent.CommitteeHash(),
		TxNumber: bc.CurrentBlockN(), TxHash: bc.CurrentBlock().Hash(), LeaderIndex: 1}
	back := seal(bc.Config().GenCommittee[0].Public)
	ks.setBestCandidate([]*types.Candidate{back})
	next, _, _, err := ks.tryProposalChangeCommittee(1, true)
	if err != nil || next.OutPubKey() != cm.List[last].Public || next.OutAddress(0) != "*"+payout {
		t.Fatal("wrong outside seat selected", err)
	}
	if err := ks.verifyKeyBlock(next, back, view); err != nil {
		t.Fatal("valid replacement", err)
	}

	// Recompute the roster hash for each alternative. Sync must enforce
	// the exchange even without a live PoW candidate or transaction view.
	for _, test := range []struct {
		winner *types.Candidate
		target string
	}{
		{other, cm.List[last].Public},
		{back, cm.List[0].Public},
		{back, ""},
	} {
		in := &common.Cnode{Public: test.winner.PubKey, CoinBase: payout}
		roster := cm.Copy()
		out := roster.AddByPublicKey(in, 1, test.target)
		outAddress := out.CoinBase
		if test.target != "" {
			outAddress = "*" + outAddress
		}
		h := types.CopyKeyBlockHeader(test.winner.KeyCandidate)
		h.T_Number, h.CommitteeHash = bc.CurrentBlockN(), roster.RlpHash()
		wrong := types.NewKeyBlock(h).WithBody(in.Public, payout, out.Public, outAddress, roster.Leader().Public, payout)
		if ks.verifyKeyBlock(wrong, test.winner, view) == nil {
			t.Fatal("Prepare accepted an invalid exchange")
		}
		if _, err := kbc.DerivePQCommittee(wrong, ""); err == nil {
			t.Fatal("sync accepted an invalid exchange")
		}
	}
}
