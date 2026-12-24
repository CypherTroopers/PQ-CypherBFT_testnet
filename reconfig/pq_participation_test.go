package reconfig

import (
	"crypto/mldsa"
	"math/big"
	"slices"
	"testing"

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
	"github.com/cypherium/cypher/trie"
)

type pqRotationTest struct {
	*ReconfigBackend
	keys   map[string]*mldsa.PrivateKey
	newKey func() string
	miners []string
	commit func(*types.KeyBlock, ...int)
}

func newPQRotationTest(t *testing.T) *pqRotationTest {
	t.Helper()
	return newPQRotationWithMiners(t, 21, 0)
}

func newPQRotationWithMiners(t *testing.T, seats, count int) *pqRotationTest {
	t.Helper()
	cfg := *params.MainnetChainConfig
	cfg.GenCommittee = make(params.GenesisCommittee)
	keys := map[string]*mldsa.PrivateKey{}
	newKey := func() string {
		sk, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		pub := common.HexString(sk.PublicKey().Bytes())
		keys[pub] = sk
		return pub
	}
	// No endpoint or reward address can disambiguate these signers.
	payout := common.Address{1}.Hex()
	for i := range seats {
		cfg.GenCommittee[i] = common.Cnode{Public: newKey(), CoinBase: payout}
	}
	db := rawdb.NewMemoryDatabase()
	t.Cleanup(func() { db.Close() })
	t.Cleanup(func() {
		bftview.SetCommitteeConfig(nil, nil, nil)
		bftview.SetServerInfo("", "")
		bftview.SetServerCoinBase(common.Address{})
	})
	bftview.SetServerCoinBase(common.HexToAddress(payout))
	if _, _, err := core.SetupGenesisBlocks(db, &core.GenesisKey{Config: &cfg, Difficulty: big.NewInt(131072)},
		&core.Genesis{Config: &cfg, Difficulty: big.NewInt(131072), GasLimit: params.GenesisGasLimit}); err != nil {
		t.Fatal(err)
	}
	engine := ethash.NewTester()
	engine.SetThreads(1)
	t.Cleanup(func() { engine.Close() })
	be := &ReconfigBackend{chainDb: db, eventMux: new(event.TypeMux), engine: engine, calcGasLimitFunc: func(b *types.Block) uint64 { return b.GasLimit() }}
	t.Cleanup(be.eventMux.Stop)
	miners := make([]string, count)
	for i := range miners {
		miners[i] = newKey()
	}
	kbc, err := newTestPQKeyChain(be, &cfg, miners...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(kbc.Stop)
	be.keyBlockchain = kbc
	bftview.SetCommitteeConfig(db, kbc, nil)
	bc, err := core.NewBlockChain(db, &core.CacheConfig{TrieDirtyDisabled: true}, &cfg, engine, vm.Config{}, nil, nil, kbc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(bc.Stop)
	be.blockchain = bc
	bftview.SetRouteResolver(func(c *bftview.Committee) *bftview.Committee { return c.WithoutAddresses() })
	s := &Service{bc: bc, kbc: kbc, netService: &netService{}}
	be.service = s
	s.keyService = newKeyService(s, be, &cfg)
	s.txService = &txService{bc: bc, kbc: kbc, config: &cfg, cph: be}
	commit := func(key *types.KeyBlock, missing ...int) {
		t.Helper()
		ts := s.txService
		var block *types.Block
		if key != nil {
			raw, err := ts.tryProposalNewKeyBlock(key)
			if err != nil {
				t.Fatal(err)
			}
			block = types.DecodeToBlock(raw)
		} else {
			w := ts.createWork()
			h := w.header
			h.BlockType = types.Normal_Block
			h.KeyHash = kbc.CurrentBlock().Hash()
			ethash.AccumulateRewards(&cfg, w.publicState, h, nil)
			h.Root = w.publicState.IntermediateRoot(false)
			block = types.NewBlock(h, nil, nil, nil, new(trie.Trie))
		}
		voters, err := bc.PQBlockVoters(block)
		if err != nil || voters == nil {
			t.Fatal("voters", err)
		}
		raw := block.EncodeToBytes()
		sigs := make([][]byte, voters.Size())
		for i, member := range bftview.GetCurrentMember().List {
			if slices.Contains(missing, i) {
				continue
			}
			_, sigs[i], err = voters.Sign(keys[member.Public], pq.NodeID(&cfg, "", member.Public), pq.Prepare, raw, nil)
			if err != nil {
				t.Fatal(err)
			}
		}
		cert, mask, err := voters.Pack(sigs)
		if err != nil {
			t.Fatal(err)
		}
		block.SetSignature(cert, mask)
		if err := bc.Validator().VerifySignature(block); err != nil {
			t.Fatal(err)
		}
		if _, err := bc.InsertChain(types.Blocks{block}); err != nil || bc.CurrentBlock().Hash() != block.Hash() {
			t.Fatal("insert", err)
		}
	}
	return &pqRotationTest{be, keys, newKey, miners, commit}
}

// The key chain snapshots the trusted set at construction. Keep test keys local to it.
func newTestPQKeyChain(b *ReconfigBackend, cfg *params.ChainConfig, trusted ...string) (*core.KeyBlockChain, error) {
	before := params.TrustedPQAddressList
	defer func() { params.TrustedPQAddressList = before }()
	params.TrustedPQAddressList = slices.Clone(before)
	for _, pub := range trusted {
		params.TrustedPQAddressList = append(params.TrustedPQAddressList, pq.Address(common.Hex2Bytes(pub)))
	}
	return core.NewKeyBlockChain(b, b.chainDb, nil, cfg, b.engine, b.eventMux)
}

func TestPQParticipationAcrossRotations(t *testing.T) {
	r := newPQRotationWithMiners(t, 21, 2)
	bc, kbc, engine := r.blockchain, r.keyBlockchain, r.engine
	s, ks := r.service, r.service.keyService
	payout := bftview.GetServerCoinBase().Hex()
	commit := r.commit
	stats := func() *pqParticipation {
		t.Helper()
		p, err := ks.pqParticipation(kbc.CurrentBlock(), bc.CurrentBlock(), true)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	initial := bftview.GetCurrentMember()
	commit(nil, 1, 2, 20)
	if stats().target != "" {
		t.Fatal("first genesis miss should be discounted")
	}
	// All adjusted scores are zero. With a winner use the usual
	// outgoing seat even though an earlier voter missed a signature.
	ks.bestCandidate = types.NewCandidate(kbc.CurrentBlock().Hash(), big.NewInt(1), 1, bc.CurrentBlockN(), nil, []byte{127, 0, 0, 1}, r.miners[0], payout, 9500)
	ordinary, _, _, err := ks.tryProposalChangeCommittee(4, true)
	if err != nil || ordinary.OutPubKey() != initial.List[3].Public || ordinary.OutAddress(0) != payout {
		t.Fatal("ordinary rotation marked or replaced the wrong seat", err)
	}
	ks.bestCandidate = nil
	commit(nil, 1, 2, 20)
	if stats().target != initial.List[1].Public || ks.getNextLeaderIndex(0) != 2 {
		t.Fatal("tie or two-miss boundary")
	}
	commit(nil, 1, 2, 20)
	if ks.getNextLeaderIndex(0) != 3 || ks.getNextLeaderIndex(19) != 3 {
		t.Fatal("three consecutive misses or wraparound")
	}
	if _, _, _, err := ks.tryProposalChangeCommittee(2, false); err == nil {
		t.Fatal("absent leader proposed")
	}
	s.updateCurrentView(nil, nil, false)
	if !s.setNextLeader(false) || s.GetCurrentView().LeaderIndex != 3 || !s.GetCurrentView().NoDone {
		t.Fatal("timeout chose an absent leader")
	}
	first, _, _, err := ks.tryProposalChangeCommittee(3, true)
	if err != nil || first.HasNewNode() || first.OutPubKey() != "" {
		t.Fatal("rotation without a winner", err)
	}
	commit(first, 2, 4)
	cm := bftview.GetCurrentMember()
	if cm.List[20].Public != initial.List[2].Public || cm.List[3].Public != initial.List[4].Public || stats().canLead(20) || !stats().canLead(19) {
		t.Fatal("last three certificates lost their signing rosters")
	}
	// The carrier's missed seat 4 is now seat 3. Seat 4 misses once in
	// the new order. Neither should tie seat 5, which misses twice.
	for _, missing := range []int{4, 5, 6, 7, 8, 9, 10, 11, 12} {
		commit(nil, missing)
	}
	if stats().target != "" || !stats().canLead(20) {
		t.Fatal("ten-block discount or return to voting")
	}
	commit(nil, 5)
	if ks.getBadAddress() != cm.List[5].Public || ks.getNextLeaderIndex(4) != 6 {
		t.Fatal("did not reserve the most absent key")
	}
	candidate := types.NewCandidate(first.Hash(), big.NewInt(1), 2, bc.CurrentBlockN(), nil, []byte{127, 0, 0, 1}, r.miners[1], payout, 9500)
	sealed, err := engine.SealCandidate(candidate, t.Context().Done())
	if err != nil || sealed == nil {
		t.Fatal("test PoW", err)
	}
	ks.bestCandidate = sealed
	if _, _, _, err := ks.tryProposalChangeCommittee(5, false); err == nil {
		t.Fatal("reserved signer became leader")
	}
	second, next, _, err := ks.tryProposalChangeCommittee(2, false)
	if err != nil || second.OutPubKey() != cm.List[5].Public || second.OutAddress(0) != "*"+payout {
		t.Fatal("incorrect outgoing key", err)
	}
	view := &bftview.View{
		KeyNumber: first.NumberU64(), KeyHash: first.Hash(), CommitteeHash: first.CommitteeHash(),
		TxNumber: bc.CurrentBlockN(), TxHash: bc.CurrentBlock().Hash(), LeaderIndex: 2, NoDone: true,
	}
	if err = ks.verifyKeyBlock(second, sealed, view); err != nil {
		t.Fatal("replica", err)
	}
	// Removing the marker and proposing a structurally valid default
	// rotation must not let the leader ignore the current score.
	fallback := cm.Copy()
	out := fallback.Add(next.In(), 2, "")
	h := second.Header()
	h.CommitteeHash = fallback.RlpHash()
	wrong := types.NewKeyBlock(h).WithBody(next.In().Public, payout, out.Public, payout, next.Leader().Public, payout)
	if err = ks.verifyKeyBlock(wrong, sealed, view); err == nil {
		t.Fatal("accepted a different outgoing signer")
	}
	derived, err := kbc.DerivePQCommittee(second, "")
	if err != nil || derived.RlpHash() != next.RlpHash() {
		t.Fatal("sync disagrees with proposal", err)
	}
	commit(second, 20)
	if stats().canLead(1) { // Seat 1 now holds the previous timed-out leader.
		t.Fatal("immediately selected the timed-out leader")
	}
	if stats().target != "" || stats().recent[sealed.PubKey] != 0 {
		t.Fatal("incoming signer inherited absence")
	}
	commit(nil, 0, 20)
	if stats().target != sealed.PubKey {
		t.Fatal("discounted a non-genesis signer")
	}
	commit(nil, 0)
	commit(nil, 0)
	s.updateCurrentView(nil, nil, false)
	v := s.GetCurrentView()
	if v.LeaderIndex == 0 || !v.NoDone {
		t.Fatal("absent ordinary leader selected on restart")
	}
	s.setRunState(1)
	if err := s.CheckView(v.EncodeToBytes()); err != nil {
		t.Fatal("valid replacement view", err)
	}
	v.LeaderIndex = 0
	if s.CheckView(v.EncodeToBytes()) == nil {
		t.Fatal("accepted view for absent ordinary leader")
	}
}
