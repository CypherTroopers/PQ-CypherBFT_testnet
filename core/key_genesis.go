// Copyright 2015 The go-ethereum Authors
// Copyright 2017 The cypherBFT Authors
// This file is part of the cypherBFT library.
//
// The cypherBFT library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The cypherBFT library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the cypherBFT library. If not, see <http://www.gnu.org/licenses/>.

package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/common/hexutil"
	"github.com/cypherium/cypher/common/math"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/ethdb"
	"github.com/cypherium/cypher/log"

	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
)

//go:generate gencodec -type GenesisKey -field-override keyGenesisSpecMarshaling -out gen_key_genesis.go
//go:generate gencodec -type GenesisKeyAccount -field-override keyGenesisAccountMarshaling -out gen_key_genesis_account.go

var errKeyGenesisNoConfig = errors.New("key genesis has no key chain configuration")

// GenesisKey specifies the header fields, state of a genesis block. It also defines hard
// fork switch-over blocks through the chain configuration.
type GenesisKey struct {
	Config     *params.ChainConfig `json:"config"`
	Version    string              `json:"version"`
	ParentHash common.Hash         `json:"parentHash"`
	Nonce      uint64              `json:"nonce"`
	Time       uint64              `json:"timestamp"`
	ExtraData  string              `json:"extraData"`
	Number     uint64              `json:"number"`
	Difficulty *big.Int            `json:"difficulty" gencodec:"required"`
	MixHash    common.Hash         `json:"mixHash"`
	Alloc      KeyGenesisAlloc     `json:"alloc" gencodec:"required"`

	Signature     []byte `json:"signatrue"`
	Exceptions    []byte `json:"exceptions"`
	LeaderPubKey  string `json:"leaderPubKey"`
	LeaderAddress string
	InPubKey      string `json:"inPubKey" gencodec:"required"`
	OutPubKey     string `json:"outPubKey" gencodec:"required"`
	InAddress     string `json:"inAddress" gencodec:"required"`
	OutAddress    string `json:"outAddress" gencodec:"required"`
}

// KeyGenesisAlloc specifies the initial state that is part of the genesis block.
type KeyGenesisAlloc map[common.Address]GenesisKeyAccount

func (ga *KeyGenesisAlloc) UnmarshalJSON(data []byte) error {
	m := make(map[common.UnprefixedAddress]GenesisKeyAccount)
	if err := json.Unmarshal(data, &m); err != nil {
		return err
	}
	*ga = make(KeyGenesisAlloc)
	for addr, a := range m {
		(*ga)[common.Address(addr)] = a
	}
	return nil
}

// GenesisKeyAccount is an account in the state of the genesis block.
type GenesisKeyAccount struct {
	Code    []byte                      `json:"code,omitempty"`
	Storage map[common.Hash]common.Hash `json:"storage,omitempty"`
	Balance *big.Int                    `json:"balance" gencodec:"required"`
	Nonce   uint64                      `json:"nonce,omitempty"`
}

// field type overrides for gencodec
type keyGenesisSpecMarshaling struct {
	Version       string
	ParentHash    common.Hash
	Nonce         math.HexOrDecimal64
	Time          math.HexOrDecimal64
	ExtraData     string
	Number        math.HexOrDecimal64
	Difficulty    *math.HexOrDecimal256
	Alloc         map[common.UnprefixedAddress]GenesisKeyAccount
	Signature     hexutil.Bytes
	Exceptions    hexutil.Bytes
	LeaderPubKey  string
	LeaderAddress string
	InPubKey      string
	OutPubKey     string
	InAddress     string
	OutAddress    string
}

type keyGenesisAccountMarshaling struct {
	Code    hexutil.Bytes
	Balance *math.HexOrDecimal256
	Nonce   math.HexOrDecimal64
	Storage map[storageJSON]storageJSON
}

//type storageJSON common.Hash

// KeyGenesisMismatchError is raised when trying to overwrite an existing
// genesis block with an incompatible one.
type KeyGenesisMismatchError struct {
	Stored, New common.Hash
}

func (e *KeyGenesisMismatchError) Error() string {
	return fmt.Sprintf("database already contains an incompatible genesis block (have %x, new %x)", e.Stored[:8], e.New[:8])
}

// committee checks the seat order before ToBlock indexes the genesis roster.
func (g *GenesisKey) committee() (*bftview.Committee, error) {
	if g.Config == nil {
		return nil, errKeyGenesisNoConfig
	}
	if err := g.Config.CheckPQWindow(); err != nil {
		return nil, err
	}
	seats := g.Config.GenCommittee
	if len(seats) == 0 {
		return nil, ErrNoGenCommittee
	}
	cm := &bftview.Committee{List: make([]*common.Cnode, len(seats))}
	for i := range cm.List {
		member, ok := seats[i]
		if !ok {
			return nil, fmt.Errorf("missing genesis committee seat %d", i)
		}
		cm.List[i] = &member
	}
	if g.Config.PQFromGenesis() {
		if err := validatePQGenesisCommittee(cm); err != nil {
			return nil, err
		}
	}
	return cm, nil
}

// Newchain commits validator keys and reward recipients. QUIC endpoints are
// learned independently and never identify a seat in the genesis file.
func validatePQGenesisCommittee(cm *bftview.Committee) error {
	if cm == nil || len(cm.List) < 2 {
		return types.ErrInvalidCommittee
	}
	keys := make(map[string]bool, len(cm.List))
	for i, m := range cm.List {
		if m == nil || !pq.ValidPublicKey(m.Public) || keys[m.Public] {
			return fmt.Errorf("genesis seat %d requires a unique ML-DSA-44 public key", i)
		}
		if !pq.ValidRewardAddress(m.Public, m.CoinBase) {
			return fmt.Errorf("invalid genesis EVM reward address at seat %d", i)
		}
		if m.Address != "" {
			return fmt.Errorf("omit genesis seat %d network address and use --rnetpeers", i)
		}
		keys[m.Public] = true
	}
	return nil
}

// SetupGenesisKeyBlock installs a key genesis or reopens the existing one.
// Use SetupGenesisBlocks when the transaction genesis is also available.
func SetupGenesisKeyBlock(db ethdb.Database, genesis *GenesisKey) (*params.ChainConfig, common.Hash, error) {
	if genesis != nil && genesis.Config == nil {
		return params.AllEthashProtocolChanges, common.Hash{}, errKeyGenesisNoConfig
	}
	bftview.SetCommitteeConfig(db, nil, nil)

	// Just commit the new block if there is no stored genesis block.
	stored := rawdb.ReadKeyBlockHash(db, 0)
	if (stored == common.Hash{}) {
		if genesis == nil {
			return nil, common.Hash{}, errors.New("missing key genesis, initialize the data directory first")
		} else {
			log.Info("Writing custom genesis key block")
		}
		block, err := genesis.Commit(db)
		if err != nil {
			return genesis.Config, common.Hash{}, err
		}
		return genesis.Config, block.Hash(), nil
	}

	// Check whether the genesis block is already written.
	if genesis != nil {
		c, err := genesis.committee()
		if err != nil {
			return genesis.Config, common.Hash{}, err
		}
		keyblock := genesis.ToBlock()
		keyblock.SetCommitteeHash(c.RlpHash())
		hash := keyblock.Hash()
		if hash != stored {
			return genesis.Config, hash, &KeyGenesisMismatchError{stored, hash}
		}
		// The committee hash binds keys and payouts, not routing addresses.
		committee0 := bftview.LoadMember(0, hash, false)
		if committee0 == nil || committee0.RlpHash() != keyblock.CommitteeHash() {
			return genesis.Config, hash, errors.New("missing or mismatched genesis committee")
		}
	}

	// Get the existing chain configuration.
	newCfg := genesis.configOrDefault(stored)
	storeCfg := rawdb.ReadChainConfig(db, stored)
	if storeCfg == nil {
		log.Warn("Found genesis block without chain config")
		rawdb.WriteChainConfig(db, stored, newCfg)
		return newCfg, stored, nil
	}
	if storeCfg.PQFromGenesis() {
		cm := bftview.LoadMember(0, stored, false)
		if err := validatePQGenesisCommittee(cm); err != nil {
			return storeCfg, stored, err
		}
		header := rawdb.ReadKeyHeader(db, stored, 0)
		if header == nil || cm.RlpHash() != header.CommitteeHash {
			return storeCfg, stored, types.ErrInvalidCommittee
		}
	}
	if genesis == nil {
		return storeCfg, stored, nil
	}
	if storeCfg.PQFromGenesis() || newCfg.PQFromGenesis() {
		if err := storeCfg.CheckPQCompatibility(newCfg, 0); err != nil {
			return storeCfg, stored, err
		}
	}
	// Chain ID is not part of the key header. Refuse to overwrite another
	// network's config before the transaction genesis is checked.
	if storeCfg.ChainID != nil && (newCfg.ChainID == nil || storeCfg.ChainID.Cmp(newCfg.ChainID) != 0) {
		return storeCfg, stored, fmt.Errorf("key genesis chain ID mismatch: have %v, new %v", storeCfg.ChainID, newCfg.ChainID)
	}

	// Check config compatibility and write the config. Compatibility errors
	// are returned to the caller unless we're already at block zero.
	height := rawdb.ReadKeyHeaderNumber(db, rawdb.ReadHeadKeyHeaderHash(db))
	if height == nil {
		return newCfg, stored, fmt.Errorf("missing block number for head header hash")
	}
	rawdb.WriteChainConfig(db, stored, newCfg)
	log.Info("SetupGenesisKeyBlock", "stored hash", stored, "newCfg", newCfg)
	return newCfg, stored, nil
}

func (g *GenesisKey) configOrDefault(ghash common.Hash) *params.ChainConfig {
	switch {
	case g != nil:
		return g.Config
		/*
			case ghash == params.MainnetGenesisHash:
				return params.MainnetChainConfig
			case ghash == params.TestnetGenesisHash:
				return params.TestnetChainConfig
		*/
	default:
		return params.AllEthashProtocolChanges
	}
}

// ToBlock creates the genesis block and writes state of a genesis specification
// to the given database (or discards it if nil).
func (g *GenesisKey) ToBlock() *types.KeyBlock {

	head := &types.KeyBlockHeader{
		ParentHash: g.ParentHash,
		Number:     new(big.Int).SetUint64(g.Number),
		Nonce:      types.EncodeNonce(g.Nonce),
		Time:       g.Config.TimestampSeconds(g.Time),

		Difficulty: g.Difficulty,
		MixDigest:  g.MixHash,
		BlockType:  types.Initialization,
	}

	if g.Difficulty == nil {
		head.Difficulty = params.GenesisDifficulty
	}
	committees := g.Config.GenCommittee
	var keys []int
	for k := range committees {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	inPubs := ""
	inAdds := ""
	for _, k := range keys {
		inPubs += "," + committees[k].Public
		inAdds += "," + committees[k].CoinBase
	}
	return types.NewKeyBlock(head).WithBody(inPubs[1:], inAdds[1:], "", "", "", "")
}

// Commit writes the block and state of a genesis specification to the database.
// The block is committed as the canonical head block.
func (g *GenesisKey) Commit(db ethdb.Database) (*types.KeyBlock, error) {
	c, err := g.committee()
	if err != nil {
		return nil, err
	}
	config := g.Config
	keyblock := g.ToBlock()
	if keyblock.Number().Sign() != 0 {
		return nil, fmt.Errorf("can't commit genesis block with number > 0")
	}
	keyblock.SetCommitteeHash(c.RlpHash())
	if !c.Store(keyblock) {
		return nil, errors.New("failed to store genesis committee")
	}

	rawdb.WriteTd(db, keyblock.Hash(), keyblock.NumberU64(), g.Difficulty)
	rawdb.WriteKeyBlock(db, keyblock)
	rawdb.WriteKeyBlockHash(db, keyblock.Hash(), keyblock.NumberU64())
	rawdb.WriteHeadKeyBlockHash(db, keyblock.Hash())
	rawdb.WriteHeadKeyHeaderHash(db, keyblock.Hash())

	rawdb.WriteChainConfig(db, keyblock.Hash(), config)
	return keyblock, nil
}

// MustCommit writes the genesis block and state to db, panicking on error.
// The block is committed as the head of key block.
func (g *GenesisKey) MustCommit(db ethdb.Database) *types.KeyBlock {
	block, err := g.Commit(db)
	if err != nil {
		panic(err)
	}
	return block
}
