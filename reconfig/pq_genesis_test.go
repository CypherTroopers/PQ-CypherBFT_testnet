package reconfig

import (
	"context"
	"crypto/mldsa"
	"fmt"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/consensus/ethash"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/core/vm"
	"github.com/cypherium/cypher/event"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/reconfig/hotstuff"
	"github.com/cypherium/cypher/rlp"
	"github.com/cypherium/cypher/rnet/network"
	"github.com/cypherium/cypher/trie"
)

// Exercise the first view and first two certificates without any enrollment
// history, BLS key pair, production wallet or external peer.
func TestPQFromGenesis(t *testing.T) {
	cfg := *params.MainnetChainConfig
	cfg.GenCommittee = make(params.GenesisCommittee)
	keys := make(map[string]*mldsa.PrivateKey)
	var peers [4]*net.UDPConn
	for i := range peers {
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close()
		peers[i] = socket
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		pub := common.HexString(key.PublicKey().Bytes())
		keys[pub] = key
		cfg.GenCommittee[i] = common.Cnode{Public: pub, CoinBase: params.TrustedAddressList[i].Hex()}
	}
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	defer bftview.SetCommitteeConfig(nil, nil, nil)
	defer bftview.SetServerInfo("", "")
	defer bftview.SetServerCoinBase(common.Address{})
	_, _, err := core.SetupGenesisBlocks(db, &core.GenesisKey{Config: &cfg, Difficulty: big.NewInt(131072)},
		&core.Genesis{Config: &cfg, Difficulty: big.NewInt(131072), GasLimit: params.GenesisGasLimit})
	if err != nil {
		t.Fatal(err)
	}
	b := &ReconfigBackend{chainDb: db, eventMux: new(event.TypeMux), engine: ethash.NewFaker(),
		calcGasLimitFunc: func(block *types.Block) uint64 { return block.GasLimit() }}
	defer b.eventMux.Stop()
	chain, err := core.NewKeyBlockChain(b, db, nil, &cfg, b.engine, b.eventMux)
	if err != nil {
		t.Fatal(err)
	}
	defer chain.Stop()
	b.keyBlockchain = chain
	bftview.SetCommitteeConfig(db, chain, nil)
	for _, m := range chain.CurrentCommittee() {
		if !chain.IsTrustedMember(m) {
			t.Fatal("genesis wallet missing from trusted set")
		}
	}
	bc, err := core.NewBlockChain(db, &core.CacheConfig{TrieDirtyDisabled: true}, &cfg, b.engine, vm.Config{}, nil, nil, chain)
	if err != nil {
		t.Fatal(err)
	}
	defer bc.Stop()
	b.blockchain = bc
	b.candidatePool = core.NewCandidatePool(b, b.eventMux, db)
	self := cfg.GenCommittee[0]
	self.Address = testRNetAddress(peers[0])
	inbox := make(quicReceiver, 8)
	n, err := newNetService("pq-genesis", self.Address, &cfg, b, inbox)
	if err != nil {
		t.Fatal(err)
	}
	if n.server != nil || !n.quicActive() || n.audit == nil {
		t.Fatal("unexpected genesis transport or missing auditor")
	}
	s := &Service{netService: n, kbc: chain, bc: bc, hotstuffMsgQ: common.QueueNew(), hotstuffWake: make(chan struct{}, 1), pacetMakerTimer: &paceMakerTimer{beStop: true}}
	s.keyService = newKeyService(s, b, &cfg)
	s.protocolMng = hotstuff.NewHotstuffProtocolManager(s, nil, nil)
	b.service = s
	peers[0].Close()
	if err := s.startQUIC(); err != nil {
		t.Fatal(err)
	}
	defer n.closeTransport()
	genesis := chain.CurrentBlock()
	reports := newAuditReports(n, db, s)
	defer reports.close()
	var cursor uint64
	if _, err := n.auditAt(0); err == nil || len(reports.requests(&cursor)) != 0 {
		t.Fatal("genesis has no voting certificate")
	}
	if err := s.start(&common.NodeConfig{}); err == nil {
		t.Fatal("started Ed25519 mining at genesis")
	}
	fresh, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	candidate := types.NewCandidate(genesis.Hash(), big.NewInt(1), 1, 0, nil, []byte{127, 0, 0, 1}, common.HexString(fresh.PublicKey().Bytes()), self.CoinBase, 9400)
	if err := chain.ValidateMiningCandidate(genesis, candidate); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{self.Public, "legacy"} {
		candidate.PubKey = invalid
		if chain.ValidateMiningCandidate(genesis, candidate) == nil {
			t.Fatal("accepted incumbent or non-PQ miner")
		}
	}
	payout := common.HexToAddress(self.CoinBase)
	if err := s.startPQCandidate(pq.Address(fresh.PublicKey().Bytes()), fresh); err == nil {
		t.Fatal("accepted a PQ identifier as the EVM recipient")
	}
	if err := s.startPQCandidate(payout, fresh); err != nil || !s.isPQCandidate() || s.consensusReady() {
		t.Fatal("new miner was not restricted to candidacy", err)
	}
	if n.routes.lookup(common.HexString(fresh.PublicKey().Bytes())) != nil {
		t.Fatal("candidate endpoint was bound before election")
	}
	s.stop()
	key := keys[self.Public]
	if err := s.startPQCandidate(payout, key); err != nil {
		t.Fatal(err)
	}
	defer s.stop()
	if s.miningAddr != pq.Address(key.PublicKey().Bytes()) || bftview.GetServerCoinBase() != payout {
		t.Fatal("PQ signer and EVM payout were not separated")
	}
	state, leader, number := s.CurrentState()
	voters, err := s.PQVoters(state)
	if err != nil || voters == nil || voters.Dual() || leader != pq.Address(key.PublicKey().Bytes()).Hex() || number != 1 {
		t.Fatal("no native first view", err)
	}
	_, sig, err := s.SignPQ(voters, pq.NewView, state, nil)
	if err != nil || !voters.Verify(0, pq.NewView, state, nil, sig) {
		t.Fatal("invalid first PQ vote", err)
	}
	status, err := (&pqEnrollmentAPI{b}).PqCommitteeStatus()
	if err != nil || !status.FromGenesis || !status.Active || status.Open || status.DualSigning || status.NextKeyDualSigning || !status.LocalSignerReady || status.Registered != len(peers) || status.Transport == nil || status.Transport.Active != "QUIC" {
		t.Fatal("incorrect genesis PQ status", err)
	}
	checkQUICSigner(t, s, true)
	t.Run("EncryptedDiscovery", func(t *testing.T) {
		checkRouteDiscovery(t, s, keys[cfg.GenCommittee[1].Public])
	})
	checkGenesisQUIC(t, s, peers[1], inbox, keys[cfg.GenCommittee[1].Public])

	cm := bftview.GetCurrentMember()
	txs := &txService{bc: bc, kbc: chain, config: &cfg, cph: b}
	insert := func(block *types.Block) {
		t.Helper()
		if bc.Validator().VerifySignature(block) == nil {
			t.Fatal("accepted unsigned block")
		}
		signPQBlock(t, bc, block, cm, keys)
		if _, err := bc.InsertChain(types.Blocks{block}); err != nil {
			t.Fatal(err)
		}
	}
	w := txs.createWork()
	if w.header.Coinbase != payout {
		t.Fatal("first proposal did not use configured EVM recipient")
	}
	s.stop()
	w.header.BlockType = types.Normal_Block
	w.header.KeyHash = genesis.Hash()
	ethash.AccumulateRewards(&cfg, w.publicState, w.header, nil)
	w.header.Root = w.publicState.IntermediateRoot(false)
	insert(types.NewBlock(w.header, nil, nil, nil, new(trie.Trie)))
	checkBalance := func(addr common.Address, want int64) {
		t.Helper()
		ledger, err := bc.StateAt(bc.CurrentBlock().Root())
		if err != nil {
			t.Fatal(err)
		}
		if got := ledger.GetBalance(addr); got.Cmp(big.NewInt(want)) != 0 {
			t.Fatalf("balance of %s is %s wei, want %d", addr.Hex(), got, want)
		}
	}
	checkBalance(payout, 0)
	// The incoming miner uses the outgoing member's EVM recipient. It
	// must be admitted by its own key and must not inherit wallet trust.
	candidate.PubKey = common.HexString(fresh.PublicKey().Bytes())
	candidate.KeyCandidate.T_Number = bc.CurrentBlockN()
	candidate.Port = peers[0].LocalAddr().(*net.UDPAddr).Port - params.RNetQUICPortOffset
	s.keyService.setBestCandidate([]*types.Candidate{candidate})
	rotation, _, _, err := s.keyService.tryProposalChangeCommittee(1, true)
	if err != nil || !rotation.HasNewNode() || rotation.OutPubKey() != self.Public ||
		rotation.InPubKey() != candidate.PubKey || len(rotation.Header().PQRegistrations) != 0 {
		t.Fatal("first rotation", err)
	}
	if err = s.startPQCandidate(payout, fresh); err != nil || !s.isPQCandidate() {
		t.Fatal("candidate before rotation", err)
	}
	// Propose from a different wallet so that paying the proposer cannot pass.
	author := common.HexToAddress(rotation.LeaderAddress())
	if author == payout {
		t.Fatal("leader and PoW winner need distinct recipients")
	}
	bftview.SetServerCoinBase(author)
	raw, err := txs.tryProposalNewKeyBlock(rotation)
	bftview.SetServerCoinBase(payout)
	if err != nil {
		t.Fatal(err)
	}
	insert(types.DecodeToBlock(raw))
	if chain.CurrentBlockN() != 1 || bc.CurrentBlockN() != 2 {
		t.Fatal("missing first canonical rotation")
	}
	checkBalance(author, 0)
	checkBalance(payout, 5*params.Ether)
	s.applyPQHead(chain.CurrentBlock())
	current := bftview.GetCurrentMember()
	if !s.consensusReady() || current.In().Address != self.Address || chain.IsTrustedMember(current.In()) ||
		current.In().CoinBase != self.CoinBase || bftview.IamMember() != len(peers)-1 {
		t.Fatal("unexpected binding or inherited wallet trust after PoW admission")
	}
	t.Run("DiscoveryAfterRotation", func(t *testing.T) {
		checkDiscoveryRotation(t, s, genesis.Hash(), key, keys[current.List[0].Public])
	})
	for _, m := range bftview.ReadCommittee(1, rotation.Hash()).List {
		if m.Address != "" {
			t.Fatal("persisted an endpoint in the elected roster")
		}
	}
	s.stop()
	job, err := n.auditAt(1)
	if err != nil || job.frame.KeyHash != rotation.Hash() {
		t.Fatal("missing first auditable certificate", err)
	}
	t.Run("Plonky3", func(t *testing.T) {
		if !hasQCWorker(t) {
			t.Skip("build the test executable beside qc for the Go/Plonky3 interoperability test")
		}
		proof, err := job.audit.Prove(t.Context())
		if err != nil {
			t.Fatal("proof for the first key certificate", err)
		}
		peer, err := n.auditAt(1)
		if err != nil || peer.audit.Verify(t.Context(), proof) != nil {
			t.Fatal("could not verify first key certificate proof", err)
		}
	})
	if requests := reports.requests(&cursor); len(requests) != 1 || requests[0].Height != 1 || cursor != 0 {
		t.Fatal("invalid genesis audit requests")
	}
}

func testRNetAddress(conn *net.UDPConn) string {
	a := conn.LocalAddr().(*net.UDPAddr)
	return fmt.Sprintf("%s:%d", a.IP, a.Port-params.RNetQUICPortOffset)
}

func newPQTestPeer(t *testing.T, n *netService, conn *net.UDPConn, key *mldsa.PrivateKey) *network.QUIC {
	t.Helper()
	cfg, genesis := n.kbc.Config(), n.kbc.Genesis()
	address := testRNetAddress(conn)
	domain, err := rlp.EncodeToBytes([]any{cfg.ChainID, genesis.Hash(), cfg.RNetQUICKeyHeight})
	if err != nil {
		t.Fatal(err)
	}
	public := common.HexString(key.PublicKey().Bytes())
	peer, err := network.NewQUIC(conn, network.QUICPolicy{
		Network: domain, Local: func() network.QUICIdentity { return network.QUICIdentity{Address: address, Public: public} },
		Sign: func(_ network.QUICIdentity, digest []byte) ([]byte, error) {
			return key.Sign(nil, digest, &mldsa.Options{Context: quicPQDomain})
		},
		Verify: n.verifyQUIC, Member: n.quicMember,
		Allow: func(id network.QUICIdentity, _ network.Message, _ bool) bool { return id == n.quicIdentity() },
		Lane:  quicLane, Deliver: func(network.QUICIdentity, network.Message) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	return peer
}

func checkGenesisQUIC(t *testing.T, s *Service, socket *net.UDPConn, inbox quicReceiver, key *mldsa.PrivateKey) {
	t.Helper()
	n, cfg, genesis := s.netService, s.kbc.Config(), s.kbc.Genesis()
	public := common.HexString(key.PublicKey().Bytes())
	cm := bftview.GetCurrentMember()
	if cm == nil || cm.List[1].Address != "" || cm.RlpHash() != genesis.CommitteeHash() {
		t.Fatal("unexpected initial route")
	}
	remoteDB := rawdb.NewMemoryDatabase()
	defer remoteDB.Close()
	startPeer := func(conn *net.UDPConn, move bool) (*network.QUIC, *signedEndpoint) {
		t.Helper()
		address := testRNetAddress(conn)
		routes, err := newValidatorRoutes(remoteDB, cfg, genesis.Hash(), address, nil)
		if err != nil {
			t.Fatal(err)
		}
		if move && routes.bind(cm, key, false) == nil {
			t.Fatal("ordinary start moved a validator")
		}
		if err := routes.bind(cm, key, move); err != nil {
			t.Fatal(err)
		}
		peer := newPQTestPeer(t, n, conn, key)
		return peer, routes.lookup(public)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	msg := &networkMsg{Hmsg: &hotstuff.HotstuffMessage{Code: hotstuff.MsgVotePrepare, Number: 1}}
	exchange := func(peer *network.QUIC, e *signedEndpoint) {
		t.Helper()
		id := network.QUICIdentity{Public: public, Address: e.Address}
		if n.allowQUIC(id, msg, false) {
			t.Fatal("vote before route confirmation")
		}
		records, err := rlp.EncodeToBytes([]*signedEndpoint{e})
		if err != nil {
			t.Fatal(err)
		}
		frame := &routeFrame{Head: genesis.Hash(), Request: true, Records: records}
		if err := peer.Send(ctx, n.serverAddress, frame); err != nil {
			t.Fatal(err)
		}
		for !n.allowQUIC(id, msg, false) {
			select {
			case <-ctx.Done():
				t.Fatal("authenticated route not learned")
			case <-time.After(5 * time.Millisecond):
			}
		}
		if got, ok := n.quic.Peer(e.Address); !ok || got != id {
			t.Fatal("no authenticated reverse connection")
		}
		if err := peer.Send(ctx, n.serverAddress, msg); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-inbox:
			if got.Hmsg == nil || got.Hmsg.Code != msg.Hmsg.Code || got.Hmsg.Number != 1 {
				t.Fatal("wrong QUIC message")
			}
		case <-ctx.Done():
			t.Fatal("missing QUIC vote at genesis")
		}
	}
	peer, first := startPeer(socket, false)
	defer peer.Close()
	// No configured seeds. A peer can already be connected (for example
	// from a candidate probe). That is enough to solicit its signed route,
	// but neither the hello nor the return handshake authorizes a vote.
	if err := peer.Send(ctx, n.serverAddress, &quicHello{}); err != nil {
		t.Fatal(err)
	}
	n.discoverRoutes(ctx, genesis)
	if got, ok := n.quic.Peer(first.Address); !ok || got.Public != public || n.routes.lookup(public) != nil {
		t.Fatal("expected an authenticated discovery attempt without a stored route")
	}
	exchange(peer, first)
	moved, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)})
	if err != nil {
		t.Fatal(err)
	}
	next, current := startPeer(moved, true)
	defer next.Close()
	exchange(next, current)
	if n.allowQUIC(network.QUICIdentity{Public: public, Address: first.Address}, msg, false) || n.routes.store(cm, first) == nil {
		t.Fatal("previous route still authorized")
	}
	if got := bftview.GetCurrentMember(); got.List[1].Address != current.Address || got.RlpHash() != genesis.CommitteeHash() || cm.List[1].Address != "" {
		t.Fatal("moved route changed the source roster or genesis")
	}
	// A synchronized roster can carry uncommitted IP hints. Even a
	// correctly hashed snapshot must not overwrite the IP-free genesis.
	snapshot := bftview.GetCurrentMember()
	if !snapshot.StoreWithoutCallback(genesis) || snapshot.List[1].Address == "" {
		t.Fatal("could not save public roster independently of routes")
	}
	for _, m := range bftview.ReadCommittee(0, genesis.Hash()).List {
		if m.Address != "" {
			t.Fatal("persisted an IP in genesis")
		}
	}
}
