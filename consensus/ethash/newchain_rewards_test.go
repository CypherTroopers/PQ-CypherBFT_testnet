package ethash

import (
	"crypto/mldsa"
	"math/big"
	"testing"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/state"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/params"
)

func TestNewchainRewards(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	public := common.HexString(key.PublicKey().Bytes())
	proposer, uncle := common.Address{1}, common.Address{2}
	first, second := common.Address{3}, common.Address{4}
	uncles := []*types.Header{{Number: big.NewInt(1), Coinbase: uncle}}
	normal := &types.Header{BlockType: types.Normal_Block, Number: big.NewInt(2), Coinbase: proposer}
	rotation := func(height uint64, kind uint8, payout common.Address) *types.Header {
		k := types.NewKeyBlock(&types.KeyBlockHeader{Number: new(big.Int).SetUint64(height), BlockType: kind})
		h := *normal
		h.BlockType = types.Key_Block
		h.KeyInfo = k.WithBody(public, payout.Hex(), "", "", "", proposer.Hex()).EncodeToBytes()
		return &h
	}
	disk := rawdb.NewMemoryDatabase()
	defer disk.Close()
	open := func(t *testing.T, root common.Hash) *state.StateDB {
		t.Helper()
		db, err := state.New(root, state.NewDatabase(disk), nil)
		if err != nil {
			t.Fatal(err)
		}
		return db
	}
	check := func(t *testing.T, db *state.StateDB, addr common.Address, cph int64) {
		t.Helper()
		want := new(big.Int).Mul(big.NewInt(cph), big.NewInt(params.Ether))
		if got := db.GetBalance(addr); got.Cmp(want) != 0 {
			t.Fatalf("balance of %s is %s wei, want %s", addr.Hex(), got, want)
		}
	}
	apply := func(db *state.StateDB, h *types.Header) {
		AccumulateRewards(params.MainnetChainConfig, db, h, uncles)
	}

	t.Run("carry and replay", func(t *testing.T) {
		db := open(t, common.Hash{})
		// An internal rotation carries an InAddress for an existing member.
		apply(db, rotation(1, types.TimeReconfig, first))
		apply(db, normal)
		apply(db, rotation(2, types.PaceReconfig, second))
		check(t, db, first, 0)
		check(t, db, second, 0)
		apply(db, rotation(3, types.PowReconfig, first))
		check(t, db, first, 15)
		check(t, db, proposer, 0)
		check(t, db, uncle, 0)

		root, err := db.Commit(true)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Database().TrieDB().Commit(root, false, nil); err != nil {
			t.Fatal(err)
		}
		db = open(t, root)
		// A repeated height must not pay again, even to another recipient.
		apply(db, rotation(3, types.PowReconfig, second))
		check(t, db, second, 0)
		apply(db, rotation(4, types.PacePowReconfig, second))
		check(t, db, second, 5)
		apply(db, rotation(5, types.TimeReconfig, second))
		apply(db, rotation(6, types.PowReconfig, first))
		check(t, db, first, 25)
		check(t, db, second, 5)

		// Replaying a different branch from the same root restores its own issued total.
		db = open(t, root)
		apply(db, rotation(4, types.PaceReconfig, first))
		apply(db, rotation(5, types.PacePowReconfig, second))
		check(t, db, first, 15)
		check(t, db, second, 10)
	})
	t.Run("cap and late collection", func(t *testing.T) {
		db := open(t, common.Hash{})
		// Simulate no winners until two installments remain.
		apply(db, rotation(639_999_998, types.PowReconfig, first))
		check(t, db, first, 3_199_999_990)
		apply(db, rotation(639_999_999, types.PaceReconfig, first))
		apply(db, rotation(640_000_000, types.TimeReconfig, second))
		check(t, db, second, 0)
		apply(db, rotation(640_000_001, types.PacePowReconfig, second))
		check(t, db, second, 10)
		apply(db, rotation(640_000_002, types.PowReconfig, first))
		check(t, db, first, 3_199_999_990)
		check(t, db, proposer, 0)
		check(t, db, uncle, 0)
	})
	t.Run("invalid or absent winner", func(t *testing.T) {
		db := open(t, common.Hash{})
		before := db.IntermediateRoot(true)
		apply(db, &types.Header{Number: big.NewInt(2), BlockType: types.Key_Block, Coinbase: proposer})
		apply(db, rotation(0, types.PowReconfig, first))
		apply(db, rotation(1, types.PowReconfig, common.Address{}))
		apply(db, rotation(1, types.PowReconfig, pq.Address(key.PublicKey().Bytes())))
		if db.IntermediateRoot(true) != before {
			t.Fatal("invalid winner changed state")
		}
	})
	t.Run("legacy and other networks", func(t *testing.T) {
		other := *params.MainnetChainConfig
		other.ChainID = big.NewInt(123)
		for _, cfg := range []*params.ChainConfig{params.LegacyMainnetChainConfig, &other} {
			db := open(t, common.Hash{})
			AccumulateRewards(cfg, db, normal, nil)
			check(t, db, proposer, 5)
		}
	})
}
