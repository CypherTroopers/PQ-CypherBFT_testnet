package core

import (
	"crypto/mldsa"
	"fmt"
	"math/big"
	"testing"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
)

func testPQSeat(t *testing.T, n int) *common.Cnode {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	return &common.Cnode{Public: common.HexString(key.PublicKey().Bytes()), CoinBase: fmt.Sprintf("%040x", n+1)}
}

func TestPQGenesisRejectsInvalidRoster(t *testing.T) {
	a, b := testPQSeat(t, 0), testPQSeat(t, 1)
	defer bftview.SetCommitteeConfig(nil, nil, nil)
	for name, change := range map[string]func(params.GenesisCommittee){
		"empty":  func(cm params.GenesisCommittee) { clear(cm) },
		"single": func(cm params.GenesisCommittee) { delete(cm, 1) },
		"sparse": func(cm params.GenesisCommittee) { cm[2] = cm[1]; delete(cm, 1) },
		"legacy": func(cm params.GenesisCommittee) {
			cm[1] = common.Cnode{Public: fmt.Sprintf("%0128x", 1), CoinBase: b.CoinBase}
		},
		"duplicate": func(cm params.GenesisCommittee) { cm[1] = cm[0] },
		"empty payout": func(cm params.GenesisCommittee) {
			cm[1] = common.Cnode{Public: b.Public, CoinBase: common.Address{}.Hex()}
		},
		"PQ payout": func(cm params.GenesisCommittee) {
			cm[1] = common.Cnode{Public: b.Public, CoinBase: pq.Address(common.Hex2Bytes(b.Public)).Hex()}
		},
		"fixed endpoint": func(cm params.GenesisCommittee) {
			cm[1] = common.Cnode{Public: b.Public, CoinBase: b.CoinBase, Address: "127.0.0.1:9001"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			db := rawdb.NewMemoryDatabase()
			defer db.Close()
			cfg := *params.MainnetChainConfig
			cfg.GenCommittee = params.GenesisCommittee{0: *a, 1: *b}
			change(cfg.GenCommittee)
			if _, _, err := SetupGenesisBlocks(db, &GenesisKey{Config: &cfg, Difficulty: common.Big1}, &Genesis{Config: &cfg, Difficulty: common.Big1}); err == nil {
				t.Fatal("invalid genesis accepted")
			}
			if rawdb.ReadKeyBlockHash(db, 0) != (common.Hash{}) || rawdb.ReadCanonicalHash(db, 0) != (common.Hash{}) {
				t.Fatal("partial genesis written")
			}
		})
	}
}

func TestPQGenesisPairedConfig(t *testing.T) {
	defer bftview.SetCommitteeConfig(nil, nil, nil)
	cfg := *params.MainnetChainConfig
	cfg.GenCommittee = params.GenesisCommittee{0: *testPQSeat(t, 0), 1: *testPQSeat(t, 1)}
	key := &GenesisKey{Config: &cfg, Difficulty: common.Big1}
	for name, modify := range map[string]func(*params.ChainConfig){
		"transaction size": func(c *params.ChainConfig) { c.TransactionSizeLimit = 1 },
		"schedule":         func(c *params.ChainConfig) { c.PQActivationKeyHeight, c.RNetQUICKeyHeight = nil, nil },
		"committee": func(c *params.ChainConfig) {
			c.GenCommittee = params.GenesisCommittee{0: cfg.GenCommittee[1], 1: cfg.GenCommittee[0]}
		},
	} {
		t.Run(name, func(t *testing.T) {
			db := rawdb.NewMemoryDatabase()
			defer db.Close()
			other := cfg
			modify(&other)
			if _, _, err := SetupGenesisBlocks(db, key, &Genesis{Config: &other, Difficulty: common.Big1}); err == nil {
				t.Fatal("invalid genesis pair accepted")
			}
			if rawdb.ReadKeyBlockHash(db, 0) != (common.Hash{}) || rawdb.ReadCanonicalHash(db, 0) != (common.Hash{}) {
				t.Fatal("invalid transaction config left partial genesis")
			}
		})
	}
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	if _, _, err := SetupGenesisKeyBlock(db, key); err != nil {
		t.Fatal(err)
	}
	if _, _, err := SetupGenesisBlocks(db, nil, nil); err == nil {
		t.Fatal("missing transaction genesis accepted")
	}
}

type pqTrustBackend struct {
	Backend
	chain *KeyBlockChain
}

func (b pqTrustBackend) KeyBlockChain() *KeyBlockChain { return b.chain }

func TestPQGenesisTrustLimit(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	bftview.SetCommitteeConfig(db, nil, nil)
	defer bftview.SetCommitteeConfig(nil, nil, nil)
	cm := &bftview.Committee{}
	for i := 0; i < 4; i++ {
		cm.List = append(cm.List, testPQSeat(t, i))
	}
	trusted := trustedPQWallets(cm, nil)
	kbc := &KeyBlockChain{chainConfig: params.MainnetChainConfig, trustedPQ: trusted}
	first := *cm.List[0]
	first.CoinBase = params.TrustedAddressList[0].Hex()
	first.Address = "127.0.0.1:9000"
	if !kbc.IsTrustedMember(&first) {
		t.Fatal("payout or endpoint changed wallet trust")
	}
	original := cm.Copy()
	cm.List[0] = &first
	outsider := testPQSeat(t, 9).Public
	var candidate *types.Candidate
	for n := 0; n <= 2; n++ {
		if n != 0 {
			incoming := testPQSeat(t, 10+n)
			incoming.CoinBase = first.CoinBase
			cm.List[n] = incoming
			if kbc.IsTrustedMember(incoming) {
				t.Fatal("reward address granted trust")
			}
		}
		h := &types.KeyBlockHeader{Number: big.NewInt(int64(n)), Difficulty: common.Big1, CommitteeHash: cm.RlpHash()}
		key := types.NewKeyBlock(h)
		kbc.CurrentBlockStore(key)
		if !cm.StoreWithoutCallback(key) {
			t.Fatal("failed to store test roster")
		}
		lookup := newCandidateLookup(pqTrustBackend{chain: kbc})
		candidate = types.NewCandidate(key.Hash(), common.Big1, uint64(n+1), 0, nil, []byte{127, 0, 0, 1}, outsider, first.CoinBase, 9010)
		if rejected := lookup.Add(candidate); rejected != (n == 2) {
			t.Fatalf("untrusted seats %d, rejected %t", n, rejected)
		}
		var want error
		if n == 2 {
			want = ErrCandidateTrustLimit
		}
		if err := kbc.ValidateMiningCandidate(key, candidate); err != want {
			t.Errorf("untrusted seats %d, candidate validation returned %v, want %v", n, err, want)
		}
		// The former member shares a payout with the outsider. Only its PQ
		// wallet qualifies for admission when both outside seats are taken.
		back := types.NewCandidate(key.Hash(), common.Big1, uint64(n+1), 0, nil, candidate.IP, original.List[1].Public, first.CoinBase, 9011)
		if n == 0 {
			if err := kbc.ValidateMiningCandidate(key, back); err != ErrCandidateIsMember {
				t.Fatal("trusted incumbent allowed to mine", err)
			}
			continue
		}
		if err := kbc.ValidateMiningCandidate(key, back); err != nil {
			t.Fatalf("untrusted seats %d, returning miner rejected: %v", n, err)
		}
		if lookup.Add(back) || !lookup.Add(back) {
			t.Errorf("untrusted seats %d, returning miner should be admitted exactly once", n)
		}
	}
	// A wallet added separately to the trust list also qualifies while
	// neither of the two sitting outsiders is on the list.
	kbc.trustedPQ = trustedPQWallets(original, []common.Address{pq.Address(common.Hex2Bytes(outsider))})
	if newCandidateLookup(pqTrustBackend{chain: kbc}).Add(candidate) {
		t.Fatal("additional trusted PQ wallet was blocked at the limit")
	}
	extra := pq.Address(common.Hex2Bytes(cm.List[1].Public))
	kbc.trustedPQ = trustedPQWallets(original, []common.Address{extra})
	if !kbc.IsTrustedMember(cm.List[1]) || kbc.IsTrustedMember(cm.List[2]) || newCandidateLookup(pqTrustBackend{chain: kbc}).Add(candidate) {
		t.Fatal("additional trusted PQ wallet did not reopen admission")
	}
	legacy := &KeyBlockChain{chainConfig: params.LegacyMainnetChainConfig}
	if !legacy.IsTrustedMember(cm.List[2]) {
		t.Fatal("legacy trust list changed")
	}
}
