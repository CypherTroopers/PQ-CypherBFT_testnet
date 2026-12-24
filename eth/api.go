// Copyright 2015 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package eth

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"os"

	//	"runtime"
	"strings"
	"sync"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/common/hexutil"
	"github.com/cypherium/cypher/consensus/ethash"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/state"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/internal/ethapi"
	"github.com/cypherium/cypher/log"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/rlp"
	"github.com/cypherium/cypher/rpc"
	"github.com/cypherium/cypher/trie"
	gethtypes "github.com/ethereum/go-ethereum/core/types"
	gethparams "github.com/ethereum/go-ethereum/params"
	"golang.org/x/crypto/ed25519"
)

// PublicEthereumAPI provides an API to access Ethereum full node-related
// information.
type PublicEthereumAPI struct {
	e        *Ethereum
	accounts supplyAccountIndex
}

// NewPublicEthereumAPI creates a new Ethereum protocol API for full nodes.
func NewPublicEthereumAPI(e *Ethereum) *PublicEthereumAPI {
	return &PublicEthereumAPI{e: e}
}

// Etherbase is the address that mining rewards will be send to
func (api *PublicEthereumAPI) Etherbase() (common.Address, error) {
	return api.e.Etherbase()
}

// Coinbase is the address that mining rewards will be send to (alias for Etherbase)
func (api *PublicEthereumAPI) Coinbase() (common.Address, error) {
	return api.Etherbase()
}

// Hashrate returns the POW hashrate
func (api *PublicEthereumAPI) Hashrate() hexutil.Uint64 {
	return hexutil.Uint64(api.e.Miner().HashRate())
}

// ChainId is the EIP-155 replay-protection chain id for the current ethereum chain config.
func (api *PublicEthereumAPI) ChainId() hexutil.Uint64 {
	chainID := api.e.blockchain.Config().ChainID
	return (hexutil.Uint64)(chainID.Uint64())
}

func (api *PublicEthereumAPI) Status() string {
	var s string
	i := bftview.IamMember()

	if i >= 0 {
		if i == 0 {
			s = "I'm leader."
		} else {
			s = "I'm committee member."
		}
	} else {
		s += "I'm common node."

	}
	if api.e.IsMining() {
		s += "is Running."
	} else {
		s += "Stopped."
	}
	if api.e.ServiceIsRunning() {
		s += "&& in service."
	} else {
		s += "&& not in service."
	}
	return s
}
func (api *PublicEthereumAPI) CommitteeMembers(ctx context.Context, blockNr rpc.BlockNumber) ([]*common.Cnode, error) {

	c, err := api.e.APIBackend.CommitteeMembers(ctx, blockNr)
	return c, err
}

// BFTSupply reports cumulative issuance in whole BFT, before burns.
// The remaining PoW budget includes the unpaid carry.
type BFTSupply struct {
	Unit                 string `json:"unit"`
	TotalSupply          uint64 `json:"totalSupply"`
	MaxSupply            uint64 `json:"maxSupply"`
	Premint              uint64 `json:"premint"`
	PoWRewardPerKeyBlock uint64 `json:"powRewardPerKeyBlock"`
	PoWCap               uint64 `json:"powCap"`
	PoWPaid              uint64 `json:"powPaid"`
	PoWRemaining         uint64 `json:"powRemaining"`
	PoWCarry             uint64 `json:"powCarry"`
	AICap                uint64 `json:"aiCap"`
	AIPaid               uint64 `json:"aiPaid"`
	AIRemaining          uint64 `json:"aiRemaining"`

	ChainID        uint64            `json:"chainId"`
	GenesisHash    common.Hash       `json:"genesisHash"`
	KeyGenesisHash common.Hash       `json:"keyGenesisHash"`
	BlockNumber    uint64            `json:"blockNumber"`
	BlockHash      common.Hash       `json:"blockHash"`
	KeyBlockNumber uint64            `json:"keyBlockNumber"`
	KeyBlockHash   common.Hash       `json:"keyBlockHash"`
	CommitteeHash  common.Hash       `json:"committeeHash"`
	CommitteeSize  int               `json:"committeeSize"`
	AccountCounts  map[string]uint64 `json:"accountCounts"`

	PoWSubmissions int `json:"powSubmissions"`
	PoWSubmitters  int `json:"powSubmitters"`
	PoWCandidates  int `json:"powCandidates"`
}

// Signature labels are the wallet and Explorer names. Omit no scheme, even
// at genesis. A receiver's address or inherited nonce does not identify a key.
var supplySchemes = map[byte]string{
	0:                    "ECDSA",
	types.NativePQTxType: "ML-DSA-44", types.MLDSA65TxType: "ML-DSA-65", types.MLDSA87TxType: "ML-DSA-87",
	types.SLHDSATxType: "SLH-DSA", types.LeanSphincsTxType: "LeanSPHINCS",
	types.Falcon512TxType: "Falcon-512", types.Falcon1024TxType: "Falcon-1024", types.MAYO1TxType: "MAYO-1",
	types.SQIsignLevel1TxType: "SQIsign Level I", types.SQIsignLevel5TxType: "SQIsign Level V",
}

// This index is local to the RPC service. Only confirmed senders need an
// entry. Keys match the secure state trie, which can lack address preimages.
type supplyAccountIndex struct {
	mu      sync.Mutex
	head    *types.Header
	senders map[common.Hash]string
	counts  map[string]uint64
}

func (index *supplyAccountIndex) snapshot(ctx context.Context, bc *core.BlockChain, head *types.Block) (map[string]uint64, error) {
	index.mu.Lock()
	defer index.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if index.head != nil && index.head.Hash() == head.Hash() {
		return maps.Clone(index.counts), nil
	}

	// Start at genesis on first use or after a rewind/reorg. Stage changes
	// separately so cancellation and partial sync never publish half a count.
	base, known := index.head, index.senders
	if base != nil && (base.Number.Uint64() >= head.NumberU64() || bc.GetCanonicalHash(base.Number.Uint64()) != base.Hash()) {
		base, known = nil, nil
	}
	parent := bc.Genesis().Header()
	if base != nil {
		parent = base
	}
	updates := make(map[common.Hash]string)
	for n := parent.Number.Uint64() + 1; n <= head.NumberU64(); n++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		h := bc.GetHeaderByNumber(n)
		if h == nil || h.ParentHash != parent.Hash() {
			return nil, fmt.Errorf("incomplete account history at block %d", n)
		}
		parent = h
		if h.TxHash != types.EmptyRootHash {
			if err := collectSupplySigners(ctx, bc, h, updates); err != nil {
				return nil, err
			}
		}
	}
	if parent.Hash() != head.Hash() {
		return nil, errors.New("account history does not match the supply head")
	}

	db := bc.StateCache()
	current, err := db.OpenTrie(head.Root())
	if err != nil {
		return nil, err
	}
	var previous state.Trie
	if base != nil {
		// If pruning removed the previous root, count the current leaves
		// once, keeping the already established canonical signing history.
		if old, err := db.OpenTrie(base.Root); err == nil {
			previous = old
		}
	}
	var counts map[string]uint64
	after := current.NodeIterator(nil)
	if previous == nil {
		counts = map[string]uint64{"Unknown": 0}
		for _, label := range supplySchemes {
			counts[label] = 0
		}
	} else {
		counts = maps.Clone(index.counts)
		before, _ := trie.NewDifferenceIterator(current.NodeIterator(nil), previous.NodeIterator(nil))
		if err := countSupplyLeaves(ctx, db, before, counts, known, nil, true); err != nil {
			return nil, err
		}
		after, _ = trie.NewDifferenceIterator(previous.NodeIterator(nil), after)
	}
	if err := countSupplyLeaves(ctx, db, after, counts, known, updates, false); err != nil {
		return nil, err
	}
	if bc.GetCanonicalHash(head.NumberU64()) != head.Hash() {
		return nil, errors.New("canonical block changed during supply query")
	}
	if known == nil {
		known = updates
	} else {
		maps.Copy(known, updates)
	}
	index.head, index.senders, index.counts = head.Header(), known, counts
	return maps.Clone(counts), nil
}

// An included transaction proves the sender even if its EVM call reverted.
// Only a successful Set-key changes the signing method of that address.
func collectSupplySigners(ctx context.Context, bc *core.BlockChain, h *types.Header, updates map[common.Hash]string) error {
	block := bc.GetBlock(h.Hash(), h.Number.Uint64())
	if block == nil || len(block.Transactions()) == 0 {
		return fmt.Errorf("missing account transactions at block %d", h.Number)
	}
	signer := types.MakeSigner(bc.Config(), h.Number)
	var receipts types.Receipts
	for i, tx := range block.Transactions() {
		if err := ctx.Err(); err != nil {
			return err
		}
		from, err := types.Sender(signer, tx)
		if err != nil {
			return fmt.Errorf("cannot identify sender at block %d: %w", h.Number, err)
		}
		kind := tx.Type()
		if auth, ok := tx.FrameAuthorization(); ok {
			kind = tx.FrameScheme()
			if auth.ChangesKey() {
				if receipts == nil {
					receipts = bc.GetReceiptsByHash(block.Hash())
				}
				if len(receipts) != len(block.Transactions()) || receipts[i] == nil || receipts[i].TxHash != tx.Hash() {
					return fmt.Errorf("missing Set-key receipt at block %d", h.Number)
				}
				if receipts[i].Status != types.ReceiptStatusSuccessful {
					if !auth.Initial() {
						continue // A failed rotation retains the previous PQ key.
					}
					kind = 0
				}
			}
		} else if kind <= gethtypes.SetCodeTxType {
			kind = 0 // Legacy and typed Ethereum envelopes all use ECDSA.
		}
		label := supplySchemes[kind]
		if label == "" {
			return fmt.Errorf("unknown signature type %d at block %d", kind, h.Number)
		}
		updates[crypto.Keccak256Hash(from[:])] = label
	}
	return nil
}

// Include receivers of rewards and internal transfers even without a top-level
// transaction. Ordinary contracts, the burn address and protocol state are
// excluded. EIP-7702 and Set-key accounts have delegation code.
func countSupplyLeaves(ctx context.Context, db state.Database, nodes trie.NodeIterator, counts map[string]uint64, known, updates map[common.Hash]string, remove bool) error {
	zero := crypto.Keccak256Hash(common.Address{}.Bytes())
	system := crypto.Keccak256Hash(gethparams.SystemAddress[:])
	history := crypto.Keccak256Hash(gethparams.HistoryStorageAddress[:])
	empty := crypto.Keccak256Hash(nil)
	it := trie.NewIterator(nodes)
	for it.Next() {
		if err := ctx.Err(); err != nil {
			return err
		}
		key := common.BytesToHash(it.Key)
		if key == zero || key == system || key == history {
			continue
		}
		var account state.Account
		if err := rlp.DecodeBytes(it.Value, &account); err != nil {
			return err
		}
		label := updates[key]
		if label == "" {
			label = known[key]
		}
		if codeHash := common.BytesToHash(account.CodeHash); codeHash != empty {
			code, err := db.ContractCode(key, codeHash)
			if err != nil {
				return err
			}
			if _, delegated := gethtypes.ParseDelegation(code); !delegated {
				continue
			}
			if label == "ECDSA" && !gethtypes.IsEIP7702Delegation(code) {
				label = "" // Self-delegation may permanently retire ECDSA.
			}
		}
		if label == "" {
			label = "Unknown"
		}
		if remove {
			if counts[label] == 0 {
				return errors.New("inconsistent account counts")
			}
			counts[label]--
		} else {
			counts[label]++
		}
	}
	return it.Err
}

func supplyAt(db *state.StateDB, height uint64) (*BFTSupply, error) {
	paid, allocation := ethash.NewchainPoWAmounts(db, height)
	if err := db.Error(); err != nil {
		return nil, err
	}
	// All current installments are whole BFT. Validate the stored value in
	// wei before converting, so a bad state cannot wrap a remaining balance.
	unit := big.NewInt(params.Ether)
	if paid.Cmp(allocation) > 0 || new(big.Int).Mod(paid, unit).Sign() != 0 {
		return nil, errors.New("inconsistent Newchain PoW issuance")
	}
	report := &BFTSupply{
		Unit:                 params.NewchainCurrencySymbol,
		MaxSupply:            params.NewchainMaxSupplyBFT,
		Premint:              params.NewchainPremintBFT,
		PoWRewardPerKeyBlock: params.NewchainPoWRewardBFT,
		PoWCap:               params.NewchainPoWCapBFT,
		PoWPaid:              paid.Div(paid, unit).Uint64(),
		AICap:                params.NewchainAIReserveBFT,
		// The AI reserve has no issuance path yet.
		AIPaid:         0,
		KeyBlockNumber: height,
	}
	report.PoWCarry = allocation.Div(allocation, unit).Uint64() - report.PoWPaid
	report.PoWRemaining = report.PoWCap - report.PoWPaid
	report.AIRemaining = report.AICap - report.AIPaid
	report.TotalSupply = report.Premint + report.PoWPaid + report.AIPaid
	return report, nil
}

// BFTSupply returns a snapshot for the current full block. Candidate counts
// are node-local observations for work on top of that block's key head.
func (api *PublicEthereumAPI) BFTSupply(ctx context.Context) (*BFTSupply, error) {
	bc, keys := api.e.BlockChain(), api.e.KeyBlockChain()
	if bc == nil || keys == nil || api.e.CandidatePool() == nil || !bc.Config().PQFromGenesis() ||
		bc.Config().ChainID.Cmp(params.MainnetChainConfig.ChainID) != 0 ||
		bc.Genesis().Hash() != params.MainnetGenesisHash || keys.Genesis().Hash() != params.MainnetKeyGenesisHash {
		return nil, errors.New("BFT supply is only available on Newchain")
	}
	head, key := bc.CurrentBlock(), keys.CurrentBlock()
	// A key-carrying transaction block refers to its parent in KeyHash.
	// Its state already includes the new key and its reward.
	expected := head.KeyHash()
	switch {
	case head.NumberU64() == 0:
		expected = keys.Genesis().Hash()
	case head.BlockType() == types.Key_Block:
		next := types.DecodeToKeyBlock(head.KeyInfo())
		if next == nil {
			return nil, errors.New("missing key block in transaction head")
		}
		expected = next.Hash()
	}
	if key.Hash() != expected {
		return nil, errors.New("transaction and key heads are not aligned")
	}
	db, err := bc.StateAt(head.Root())
	if err != nil {
		return nil, err
	}
	report, err := supplyAt(db, key.NumberU64())
	if err != nil {
		return nil, err
	}
	cm, err := keys.PQMiningCommittee(key)
	if err != nil {
		return nil, err
	}
	report.ChainID = bc.Config().ChainID.Uint64()
	report.GenesisHash, report.KeyGenesisHash = bc.Genesis().Hash(), keys.Genesis().Hash()
	report.BlockNumber, report.BlockHash = head.NumberU64(), head.Hash()
	report.KeyBlockHash, report.CommitteeHash = key.Hash(), key.CommitteeHash()
	report.CommitteeSize = len(cm.List)
	report.AccountCounts, err = api.accounts.snapshot(ctx, bc, head)
	if err != nil {
		return nil, err
	}
	report.PoWSubmissions, report.PoWSubmitters, report.PoWCandidates = api.e.CandidatePool().PoWCounts(key)
	if keys.CurrentBlock().Hash() != expected || bc.GetCanonicalHash(head.NumberU64()) != head.Hash() {
		return nil, errors.New("chain head changed during supply query")
	}
	return report, nil
}

// PublicMinerAPI provides an API to control the miner.
// It offers only methods that operate on data that pose no security risk when it is publicly accessible.
type PublicMinerAPI struct {
	e *Ethereum
}

// NewPublicMinerAPI create a new PublicMinerAPI instance.
func NewPublicMinerAPI(e *Ethereum) *PublicMinerAPI {
	return &PublicMinerAPI{e}
}

// Mining returns an indication if this node is currently mining.
func (api *PublicMinerAPI) Mining() bool {
	return api.e.IsMining()
}

// PrivateMinerAPI provides private RPC methods to control the miner.
// These methods can be abused by external users and must be considered insecure for use by untrusted users.
type PrivateMinerAPI struct {
	e *Ethereum
}

// NewPrivateMinerAPI create a new RPC service which controls the miner of this node.
func NewPrivateMinerAPI(e *Ethereum) *PrivateMinerAPI {
	return &PrivateMinerAPI{e: e}
}

// Start starts the miner with the given number of threads. If threads is nil,
// the number of workers started is equal to the number of logical CPUs that are
// usable by this process. If mining is already running, this method adjust the
// number of threads allowed to use and updates the minimum price required by the
// transaction pool.
/*??
func (api *PrivateMinerAPI) Start(threads *int) error {
	if threads == nil {
		return api.e.StartMining(runtime.NumCPU())
	}
	return api.e.StartMining(*threads)
}

*/

// Start reports whether the consensus service and miner accepted the start request.
func (api *PrivateMinerAPI) Start(ctx context.Context, threads *int, addr common.Address, password string, payout *common.Address) (string, error) {
	const started = "Mining started"
	api.e.miningMu.Lock()
	defer api.e.miningMu.Unlock()
	var (
		err    error
		eb     common.Address
		prvKey ed25519.PrivateKey
		pubKey ed25519.PublicKey
	)

	if api.e.IsMining() || api.e.ServiceIsRunning() {
		return "", fmt.Errorf("Miner is running...")
	}

	kbc := api.e.KeyBlockChain()
	if kbc.Config().PQFromGenesis() {
		if payout == nil || !pq.ValidPayout(addr, *payout) {
			return "", errors.New("Newchain requires a separate nonzero EVM reward address")
		}
		eb = *payout
	} else if payout != nil {
		return "", errors.New("this chain uses miner.setEtherbase after start")
	} else {
		eb = addr
	}
	if kbc.Config().PQMiningActive(kbc.CurrentBlockN()) {
		if err := api.e.WaitForConsensusSync(consensusSyncWaitTimeout); err != nil {
			return "", err
		}
		public, err := api.e.reconfig.StartPQCandidate(ctx, addr, password, eb)
		if err != nil {
			return "", err
		}
		if err := api.e.StartMining(true, eb, public); err != nil {
			api.e.reconfig.MinerStop()
			return "", err
		}
		return started, nil
	}

	server := &common.NodeConfig{}

	for _, wallet := range api.e.AccountManager().Wallets() {
		for _, account := range wallet.Accounts() {
			if account.Address == eb {
				//wallet.GetPubKey(account, passwd)
				pubKey, prvKey, err = wallet.GetKeyPair(account, password)
				if err != nil {
					log.Error("Cannot start reconfig without public key of coinbase", "err", err)
					return "", fmt.Errorf("Coinbase missing public key: %v", err)
				}
				server.Public = common.HexString(pubKey)
				server.Private = common.HexString(prvKey)
				//log.Info("miner.start", "addr", eb, "pub", server.Public)
			}
		}
	}

	if pubKey == nil || prvKey == nil {
		log.Error("Cannot start reconfig without correct public key")
		return "", errors.New("missing public key")
	}
	log.Warn("pubKey", "pubKey", server.Public) //, "prvKey", server.Private)
	log.Warn("exip", "ip", api.e.ExtIP(), "port", api.e.config.RnetPort)
	server.Ip = api.e.ExtIP().String()
	server.Port = api.e.config.RnetPort
	server.Coinbase = eb.Hex()
	if err := api.e.WaitForConsensusSync(consensusSyncWaitTimeout); err != nil {
		return "", err
	}
	if err := api.e.reconfig.MinerStart(server); err != nil {
		return "", err
	}
	// Start the miner and return
	// Set the number of threads if the seal engine supports it
	//if threads == nil {
	//	threads = new(int)
	//} else if *threads == 0 {
	//	*threads = -1 // Disable the miner from within
	//}
	//type threaded interface {
	//	SetThreads(threads int)
	//}
	//if th, ok := api.e.engine.(threaded); ok {
	//	log.Info("Updated mining threads", "threads", *threads)
	//	th.SetThreads(*threads)
	//}
	if err := api.e.StartMining(true, eb, pubKey); err != nil {
		api.e.reconfig.MinerStop()
		return "", err
	}
	return started, nil
}

// Stop terminates the miner, both at the consensus engine level as well as at
// the block creation level.
func (api *PrivateMinerAPI) Stop() {
	api.e.miningMu.Lock()
	defer api.e.miningMu.Unlock()
	type threaded interface {
		SetThreads(threads int)
	}
	if th, ok := api.e.engine.(threaded); ok {
		th.SetThreads(-1)
	}
	api.e.StopMining()
	api.e.reconfig.MinerStop()
}

func (api *PrivateMinerAPI) Status() string {
	var s string
	i := bftview.IamMember()
	if i >= 0 {
		if i == 0 {
			s = "I'm leader."
		} else {
			s = "I'm committee member."
		}
	} else {
		s += "I'm common node."
	}
	running := api.e.IsMining() || api.e.ServiceIsRunning()
	if running {
		s += "is Running."
	} else {
		s += "Stopped."
	}
	return s
}

// SetExtra sets the extra data string that is included when this miner mines a block.
func (api *PrivateMinerAPI) SetExtra(extra string) (bool, error) {
	/*??
	if err := api.e.Miner().SetExtra([]byte(extra)); err != nil {
		return false, err
	}
	return true, nil
	*/
	return false, nil
}

// SetGasPrice sets the minimum accepted gas price for the miner.
func (api *PrivateMinerAPI) SetGasPrice(gasPrice hexutil.Big) bool {
	api.e.lock.Lock()
	api.e.gasPrice = (*big.Int)(&gasPrice)
	api.e.lock.Unlock()

	api.e.txPool.SetGasPrice((*big.Int)(&gasPrice))
	return true
}

// SetEtherbase sets the etherbase of the miner
func (api *PrivateMinerAPI) SetEtherbase(etherbase common.Address) bool {
	return api.e.SetEtherbase(etherbase)
}

// SetRecommitInterval updates the interval for miner sealing work recommitting.
func (api *PrivateMinerAPI) SetRecommitInterval(interval int) {
	//??api.e.Miner().SetRecommitInterval(time.Duration(interval) * time.Millisecond)
}

// GetHashrate returns the current hashrate of the miner.
func (api *PrivateMinerAPI) GetHashrate() uint64 {
	return api.e.miner.HashRate()
}

type RPCCandidate struct {
	ParentHash common.Hash `json:"parentHash"`
	Number     *big.Int    `json:"number"`
	Difficulty *big.Int    `json:"difficulty"`

	Time      uint64           `json:"time"`
	Nonce     types.BlockNonce `json:"nonce"`
	MixDigest common.Hash      `json:"mixDigest"`
	Ip        net.IP           `json:"ip,omitempty"`
	PubKey    string           `json:"pubKey"`
	Coinbase  string           `json:"coinbase"`
}

func (api *PrivateMinerAPI) Content() []RPCCandidate {
	candidates := api.e.CandidatePool().Content()
	result := make([]RPCCandidate, 0)

	for _, candidate := range candidates {
		rpcCandidate := RPCCandidate{
			ParentHash: candidate.KeyCandidate.ParentHash,
			Number:     candidate.KeyCandidate.Number,
			Difficulty: candidate.KeyCandidate.Difficulty,
			Time:       candidate.KeyCandidate.Time,
			Nonce:      candidate.KeyCandidate.Nonce,
			MixDigest:  candidate.KeyCandidate.MixDigest,
			PubKey:     candidate.PubKey,
			Coinbase:   candidate.Coinbase,
		}

		if !api.e.KeyBlockChain().Config().PQFromGenesis() {
			rpcCandidate.Ip = candidate.IP
		}
		result = append(result, rpcCandidate)
	}

	return result
}

// PrivateAdminAPI is the collection of Ethereum full node-related APIs
// exposed over the private admin endpoint.
type PrivateAdminAPI struct {
	eth *Ethereum
}

// NewPrivateAdminAPI creates a new API definition for the full node private
// admin methods of the Ethereum service.
func NewPrivateAdminAPI(eth *Ethereum) *PrivateAdminAPI {
	return &PrivateAdminAPI{eth: eth}
}

// ExportChain exports the current blockchain into a local file,
// or a range of blocks if first and last are non-nil
func (api *PrivateAdminAPI) ExportChain(file string, first *uint64, last *uint64) (bool, error) {
	if first == nil && last != nil {
		return false, errors.New("last cannot be specified without first")
	}
	if first != nil && last == nil {
		head := api.eth.BlockChain().CurrentHeader().Number.Uint64()
		last = &head
	}
	if _, err := os.Stat(file); err == nil {
		// File already exists. Allowing overwrite could be a DoS vecotor,
		// since the 'file' may point to arbitrary paths on the drive
		return false, errors.New("location would overwrite an existing file")
	}
	// Make sure we can create the file to export into
	out, err := os.OpenFile(file, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.ModePerm)
	if err != nil {
		return false, err
	}
	defer out.Close()

	var writer io.Writer = out
	if strings.HasSuffix(file, ".gz") {
		writer = gzip.NewWriter(writer)
		defer writer.(*gzip.Writer).Close()
	}

	// Export the blockchain
	if first != nil {
		if err := api.eth.BlockChain().ExportN(writer, *first, *last); err != nil {
			return false, err
		}
	} else if err := api.eth.BlockChain().Export(writer); err != nil {
		return false, err
	}
	return true, nil
}

func hasAllBlocks(chain *core.BlockChain, bs []*types.Block) bool {
	for _, b := range bs {
		if !chain.HasBlock(b.Hash(), b.NumberU64()) {
			return false
		}
	}

	return true
}

// ImportChain imports a blockchain from a local file.
func (api *PrivateAdminAPI) ImportChain(file string) (bool, error) {
	// Make sure the can access the file to import
	in, err := os.Open(file)
	if err != nil {
		return false, err
	}
	defer in.Close()

	var reader io.Reader = in
	if strings.HasSuffix(file, ".gz") {
		if reader, err = gzip.NewReader(reader); err != nil {
			return false, err
		}
	}

	// Run actual the import in pre-configured batches
	stream := rlp.NewStream(reader, 0)

	blocks, index := make([]*types.Block, 0, 2500), 0
	for batch := 0; ; batch++ {
		// Load a batch of blocks from the input file
		for len(blocks) < cap(blocks) {
			block := new(types.Block)
			if err := stream.Decode(block); err == io.EOF {
				break
			} else if err != nil {
				return false, fmt.Errorf("block %d: failed to parse: %v", index, err)
			}
			blocks = append(blocks, block)
			index++
		}
		if len(blocks) == 0 {
			break
		}

		if hasAllBlocks(api.eth.BlockChain(), blocks) {
			blocks = blocks[:0]
			continue
		}
		// Import the batch and reset the buffer
		if _, err := api.eth.BlockChain().InsertChain(blocks); err != nil {
			return false, fmt.Errorf("batch %d: failed to insert: %v", batch, err)
		}
		blocks = blocks[:0]
	}
	return true, nil
}

// PublicDebugAPI is the collection of Ethereum full node APIs exposed
// over the public debugging endpoint.
type PublicDebugAPI struct {
	eth *Ethereum
}

// NewPublicDebugAPI creates a new API definition for the full node-
// related public debug methods of the Ethereum service.
func NewPublicDebugAPI(eth *Ethereum) *PublicDebugAPI {
	return &PublicDebugAPI{eth: eth}
}

// DumpBlock retrieves the entire state of the database at a given block.
func (api *PublicDebugAPI) DumpBlock(blockNr rpc.BlockNumber) (state.Dump, error) {
	if blockNr == rpc.PendingBlockNumber {
		// If we're dumping the pending state, we need to request
		// both the pending block as well as the pending state from
		// the miner and operate on those
		_, stateDb := api.eth.miner.Pending()
		return stateDb.RawDump(false, false, true), nil
	}
	var block *types.Block
	if blockNr == rpc.LatestBlockNumber {
		block = api.eth.blockchain.CurrentBlock()
	} else {
		block = api.eth.blockchain.GetBlockByNumber(uint64(blockNr))
	}
	if block == nil {
		return state.Dump{}, fmt.Errorf("block #%d not found", blockNr)
	}
	stateDb, err := api.eth.BlockChain().StateAt(block.Root())
	if err != nil {
		return state.Dump{}, err
	}
	return stateDb.RawDump(false, false, true), nil
}

// PrivateDebugAPI is the collection of Ethereum full node APIs exposed over
// the private debugging endpoint.
type PrivateDebugAPI struct {
	eth *Ethereum
}

// NewPrivateDebugAPI creates a new API definition for the full node-related
// private debug methods of the Ethereum service.
func NewPrivateDebugAPI(eth *Ethereum) *PrivateDebugAPI {
	return &PrivateDebugAPI{eth: eth}
}

// Preimage is a debug API function that returns the preimage for a sha3 hash, if known.
func (api *PrivateDebugAPI) Preimage(ctx context.Context, hash common.Hash) (hexutil.Bytes, error) {
	if preimage := rawdb.ReadPreimage(api.eth.ChainDb(), hash); preimage != nil {
		return preimage, nil
	}
	return nil, errors.New("unknown preimage")
}

// BadBlockArgs represents the entries in the list returned when bad blocks are queried.
type BadBlockArgs struct {
	Hash  common.Hash            `json:"hash"`
	Block map[string]interface{} `json:"block"`
	RLP   string                 `json:"rlp"`
}

// GetBadBlocks returns a list of the last 'bad blocks' that the client has seen on the network
// and returns them as a JSON list of block-hashes
func (api *PrivateDebugAPI) GetBadBlocks(ctx context.Context) ([]*BadBlockArgs, error) {
	blocks := api.eth.BlockChain().BadBlocks()
	results := make([]*BadBlockArgs, len(blocks))

	var err error
	for i, block := range blocks {
		results[i] = &BadBlockArgs{
			Hash: block.Hash(),
		}
		if rlpBytes, err := rlp.EncodeToBytes(block); err != nil {
			results[i].RLP = err.Error() // Hacky, but hey, it works
		} else {
			results[i].RLP = fmt.Sprintf("0x%x", rlpBytes)
		}
		if results[i].Block, err = ethapi.RPCMarshalBlock(block, true, true, api.eth.BlockChain().Config()); err != nil {
			results[i].Block = map[string]interface{}{"error": err.Error()}
		}
	}
	return results, nil
}

// AccountRangeMaxResults is the maximum number of results to be returned per call
const AccountRangeMaxResults = 256

// AccountRangeAt enumerates all accounts in the given block and start point in paging request
func (api *PublicDebugAPI) AccountRange(blockNrOrHash rpc.BlockNumberOrHash, start []byte, maxResults int, nocode, nostorage, incompletes bool) (state.IteratorDump, error) {
	var stateDb *state.StateDB
	var err error

	if number, ok := blockNrOrHash.Number(); ok {
		if number == rpc.PendingBlockNumber {
			// If we're dumping the pending state, we need to request
			// both the pending block as well as the pending state from
			// the miner and operate on those
			_, stateDb = api.eth.miner.Pending()
		} else {
			var block *types.Block
			if number == rpc.LatestBlockNumber {
				block = api.eth.blockchain.CurrentBlock()
			} else {
				block = api.eth.blockchain.GetBlockByNumber(uint64(number))
			}
			if block == nil {
				return state.IteratorDump{}, fmt.Errorf("block #%d not found", number)
			}
			stateDb, err = api.eth.BlockChain().StateAt(block.Root())
			if err != nil {
				return state.IteratorDump{}, err
			}
		}
	} else if hash, ok := blockNrOrHash.Hash(); ok {
		block := api.eth.blockchain.GetBlockByHash(hash)
		if block == nil {
			return state.IteratorDump{}, fmt.Errorf("block %s not found", hash.Hex())
		}
		stateDb, err = api.eth.BlockChain().StateAt(block.Root())
		if err != nil {
			return state.IteratorDump{}, err
		}
	}

	if maxResults > AccountRangeMaxResults || maxResults <= 0 {
		maxResults = AccountRangeMaxResults
	}
	return stateDb.IteratorDump(nocode, nostorage, incompletes, start, maxResults), nil
}

// StorageRangeResult is the result of a debug_storageRangeAt API call.
type StorageRangeResult struct {
	Storage storageMap   `json:"storage"`
	NextKey *common.Hash `json:"nextKey"` // nil if Storage includes the last key in the trie.
}

type storageMap map[common.Hash]storageEntry

type storageEntry struct {
	Key   *common.Hash `json:"key"`
	Value common.Hash  `json:"value"`
}

// StorageRangeAt returns the storage at the given block height and transaction index.
func (api *PrivateDebugAPI) StorageRangeAt(blockHash common.Hash, txIndex int, contractAddress common.Address, keyStart hexutil.Bytes, maxResult int) (StorageRangeResult, error) {
	_, _, statedb, err := api.computeTxEnv(blockHash, txIndex, 0)
	if err != nil {
		return StorageRangeResult{}, err
	}
	st := statedb.StorageTrie(contractAddress)
	if st == nil {
		return StorageRangeResult{}, fmt.Errorf("account %x doesn't exist", contractAddress)
	}
	return storageRangeAt(st, keyStart, maxResult)
}

func storageRangeAt(st state.Trie, start []byte, maxResult int) (StorageRangeResult, error) {
	it := trie.NewIterator(st.NodeIterator(start))
	result := StorageRangeResult{Storage: storageMap{}}
	for i := 0; i < maxResult && it.Next(); i++ {
		_, content, _, err := rlp.Split(it.Value)
		if err != nil {
			return StorageRangeResult{}, err
		}
		e := storageEntry{Value: common.BytesToHash(content)}
		if preimage := st.GetKey(it.Key); preimage != nil {
			preimage := common.BytesToHash(preimage)
			e.Key = &preimage
		}
		result.Storage[common.BytesToHash(it.Key)] = e
	}
	// Add the 'next key' so clients can continue downloading.
	if it.Next() {
		next := common.BytesToHash(it.Key)
		result.NextKey = &next
	}
	return result, nil
}

// GetModifiedAccountsByNumber returns all accounts that have changed between the
// two blocks specified. A change is defined as a difference in nonce, balance,
// code hash, or storage hash.
//
// With one parameter, returns the list of accounts modified in the specified block.
func (api *PrivateDebugAPI) GetModifiedAccountsByNumber(startNum uint64, endNum *uint64) ([]common.Address, error) {
	var startBlock, endBlock *types.Block

	startBlock = api.eth.blockchain.GetBlockByNumber(startNum)
	if startBlock == nil {
		return nil, fmt.Errorf("start block %x not found", startNum)
	}

	if endNum == nil {
		endBlock = startBlock
		startBlock = api.eth.blockchain.GetBlockByHash(startBlock.ParentHash())
		if startBlock == nil {
			return nil, fmt.Errorf("block %x has no parent", endBlock.Number())
		}
	} else {
		endBlock = api.eth.blockchain.GetBlockByNumber(*endNum)
		if endBlock == nil {
			return nil, fmt.Errorf("end block %d not found", *endNum)
		}
	}
	return api.getModifiedAccounts(startBlock, endBlock)
}

// GetModifiedAccountsByHash returns all accounts that have changed between the
// two blocks specified. A change is defined as a difference in nonce, balance,
// code hash, or storage hash.
//
// With one parameter, returns the list of accounts modified in the specified block.
func (api *PrivateDebugAPI) GetModifiedAccountsByHash(startHash common.Hash, endHash *common.Hash) ([]common.Address, error) {
	var startBlock, endBlock *types.Block
	startBlock = api.eth.blockchain.GetBlockByHash(startHash)
	if startBlock == nil {
		return nil, fmt.Errorf("start block %x not found", startHash)
	}

	if endHash == nil {
		endBlock = startBlock
		startBlock = api.eth.blockchain.GetBlockByHash(startBlock.ParentHash())
		if startBlock == nil {
			return nil, fmt.Errorf("block %x has no parent", endBlock.Number())
		}
	} else {
		endBlock = api.eth.blockchain.GetBlockByHash(*endHash)
		if endBlock == nil {
			return nil, fmt.Errorf("end block %x not found", *endHash)
		}
	}
	return api.getModifiedAccounts(startBlock, endBlock)
}

func (api *PrivateDebugAPI) getModifiedAccounts(startBlock, endBlock *types.Block) ([]common.Address, error) {
	if startBlock.Number().Uint64() >= endBlock.Number().Uint64() {
		return nil, fmt.Errorf("start block height (%d) must be less than end block height (%d)", startBlock.Number().Uint64(), endBlock.Number().Uint64())
	}
	triedb := api.eth.BlockChain().StateCache().TrieDB()

	oldTrie, err := trie.NewSecure(startBlock.Root(), triedb)
	if err != nil {
		return nil, err
	}
	newTrie, err := trie.NewSecure(endBlock.Root(), triedb)
	if err != nil {
		return nil, err
	}
	diff, _ := trie.NewDifferenceIterator(oldTrie.NodeIterator([]byte{}), newTrie.NodeIterator([]byte{}))
	iter := trie.NewIterator(diff)

	var dirty []common.Address
	for iter.Next() {
		key := newTrie.GetKey(iter.Key)
		if key == nil {
			return nil, fmt.Errorf("no preimage found for hash %x", iter.Key)
		}
		dirty = append(dirty, common.BytesToAddress(key))
	}
	return dirty, nil
}
