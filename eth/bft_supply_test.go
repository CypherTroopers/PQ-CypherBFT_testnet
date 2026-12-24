package eth

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"maps"
	"math/big"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/consensus/ethash"
	"github.com/cypherium/cypher/console"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/state"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/core/vm"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/event"
	"github.com/cypherium/cypher/internal/ethapi"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/rpc"
	"github.com/cypherium/cypher/trie"
	gethparams "github.com/ethereum/go-ethereum/params"
)

// Query the shipped network through the public Ethereum service and JS console.
func TestBFTSupply(t *testing.T) {
	t.Chdir("..")
	data, err := os.ReadFile("genesis.json")
	if err != nil {
		t.Fatal(err)
	}
	var tx core.Genesis
	var key core.GenesisKey
	if err := json.Unmarshal(data, &tx); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &key); err != nil {
		t.Fatal(err)
	}
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	defer bftview.SetCommitteeConfig(nil, nil, nil)
	cfg, hash, err := core.SetupGenesisBlocks(db, &key, &tx)
	if err != nil || hash != params.MainnetGenesisHash || !cfg.PQFromGenesis() {
		t.Fatal("Newchain genesis mismatch", err)
	}
	engine := ethash.NewTester()
	engine.SetThreads(1)
	defer engine.Close()
	e := &Ethereum{engine: engine, chainDb: db, eventMux: new(event.TypeMux)}
	defer e.eventMux.Stop()
	e.keyBlockChain, err = core.NewKeyBlockChain(e, db, nil, cfg, engine, e.eventMux)
	if err != nil {
		t.Fatal(err)
	}
	defer e.keyBlockChain.Stop()
	bftview.SetCommitteeConfig(db, e.keyBlockChain, nil)
	e.blockchain, err = core.NewBlockChain(db, &core.CacheConfig{TrieDirtyDisabled: true}, cfg, engine, vm.Config{}, nil, nil, e.keyBlockChain)
	if err != nil {
		t.Fatal(err)
	}
	defer e.blockchain.Stop()
	e.candidatePool = core.NewCandidatePool(e, e.eventMux, db)
	server := rpc.NewServer()
	defer server.Stop()
	if err := server.RegisterName("eth", NewPublicEthereumAPI(e)); err != nil {
		t.Fatal(err)
	}
	client := rpc.DialInProc(server)
	defer client.Close()
	var report map[string]any
	if err := client.Call(&report, "eth_BFTsupply"); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]uint64{
		"chainId": 1616666, "blockNumber": 0, "keyBlockNumber": 0, "committeeSize": 7,
		"totalSupply": 1_600_000_000, "premint": 1_600_000_000, "maxSupply": 8_000_000_000,
		"powRewardPerKeyBlock": 5, "powCap": 3_200_000_000, "powPaid": 0, "powRemaining": 3_200_000_000,
		"powCarry": 0, "aiPaid": 0, "aiRemaining": 3_200_000_000, "aiCap": 3_200_000_000,
		"powSubmissions": 0, "powSubmitters": 0, "powCandidates": 0,
	} {
		if report[name] != float64(want) {
			t.Errorf("%s = %v, want %d", name, report[name], want)
		}
	}
	for _, obsolete := range []string{"nonTrustedMembers", "nonTrustedLimit"} {
		if _, ok := report[obsolete]; ok {
			t.Errorf("unexpected field %s", obsolete)
		}
	}
	// Imported nonces are not Newchain signatures. Exclude the zero
	// address and deployed contracts, including the EIP-2935 contract.
	var unknown int
	for addr, account := range tx.Alloc {
		if addr != (common.Address{}) && len(account.Code) == 0 {
			unknown++
		}
	}
	counts, ok := report["accountCounts"].(map[string]any)
	if !ok || len(counts) != 12 || counts["Unknown"] != float64(unknown) {
		t.Fatalf("genesis counts %v, want %d unknown accounts", counts, unknown)
	}
	for _, scheme := range []string{"ECDSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA",
		"LeanSPHINCS", "Falcon-512", "Falcon-1024", "MAYO-1", "SQIsign Level I", "SQIsign Level V"} {
		if counts[scheme] != float64(0) {
			t.Errorf("unexpected genesis count for %s: %v", scheme, counts[scheme])
		}
	}
	t.Logf("genesis: %d unknown accounts, no confirmed senders", unknown)
	if report["unit"] != "BFT" || report["genesisHash"] != hash.Hex() ||
		report["keyGenesisHash"] != e.keyBlockChain.Genesis().Hash().Hex() || report["committeeHash"] != tx.ExtraData {
		t.Fatal("wrong units or chain identity")
	}
	if client.Call(&report, "eth_BFTsupply", 1) == nil {
		t.Fatal("accepted extra RPC arguments")
	}
	var out bytes.Buffer
	js, err := console.New(console.Config{DataDir: t.TempDir(), Client: client, Printer: &out})
	if err != nil {
		t.Fatal(err)
	}
	defer js.Stop(false)
	out.Reset()
	js.Evaluate("eth.BFTsupply.unit")
	if !strings.Contains(out.String(), "BFT") {
		t.Fatal("wrong eth.BFTsupply unit")
	}
	out.Reset()
	js.Evaluate("eth.BFTsupply.totalSupply")
	if !strings.Contains(out.String(), "1600000000") {
		t.Fatal("missing eth.BFTsupply property")
	}

	out.Reset()
	js.Evaluate("eth.BFTsupply.accountCounts.Unknown")
	if !strings.Contains(out.String(), strconv.Itoa(unknown)) {
		t.Fatal("missing account counts in the IPC console")
	}

	// Exercise the real validation, pool and port-confirmation paths without
	// contacting a miner. Identical gossip must never count twice.
	pool := e.CandidatePool()
	pool.CheckMinerPort = func(string, uint64, uint64) {}
	genesis := e.KeyBlockChain().Genesis()
	candidate := func(port int) *types.Candidate {
		k, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		return types.NewCandidate(genesis.Hash(), big.NewInt(1), 1, 0, nil, []byte{127, 0, 0, 1},
			common.HexString(k.PublicKey().Bytes()), common.Address{1}.Hex(), port)
	}
	seal := func(c *types.Candidate) *types.Candidate {
		t.Helper()
		sealed, err := engine.SealCandidate(c, t.Context().Done())
		if err != nil || sealed == nil {
			t.Fatal("seal candidate", err)
		}
		return sealed
	}
	checkPool := func(received, miners, eligible int) {
		t.Helper()
		var s BFTSupply
		if err := client.Call(&s, "eth_BFTsupply"); err != nil {
			t.Fatal(err)
		}
		if s.PoWSubmissions != received || s.PoWSubmitters != miners || s.PoWCandidates != eligible {
			t.Fatalf("got %d submissions from %d keys, %d eligible", s.PoWSubmissions, s.PoWSubmitters, s.PoWCandidates)
		}
	}
	peer := candidate(9100)
	if pool.AddRemote(peer, false) == nil {
		t.Fatal("accepted unsealed candidate")
	}
	local := seal(candidate(9101))
	if err := pool.AddLocal(local); err != nil {
		t.Fatal(err)
	}
	checkPool(0, 0, 0)
	seal(peer)
	for range 2 {
		if err := pool.AddRemote(peer, false); err != nil {
			t.Fatal(err)
		}
	}
	checkPool(1, 1, 0)
	another := candidate(9102)
	another.PubKey = peer.PubKey
	if err := pool.AddRemote(seal(another), false); err != nil {
		t.Fatal(err)
	}
	checkPool(2, 1, 0)
	pool.CheckQUICMinerAck("127.0.0.1:9100", peer.PubKey, 0)
	pool.CheckQUICMinerAck("127.0.0.1:9101", local.PubKey, 0)
	checkPool(2, 1, 2)
	// Redact both RPC projections, not the PoW input or the stored candidate.
	before := peer.HashNoNonce()
	for _, content := range []any{NewPrivateMinerAPI(e).Content(), ethapi.NewPublicPowCandidateAPI(&EthAPIBackend{eth: e}).Content()} {
		raw, err := json.Marshal(content)
		if err != nil || bytes.Contains(raw, []byte("\"ip\"")) || !bytes.Contains(raw, []byte(peer.PubKey)) {
			t.Fatal("unexpected candidate RPC contents", err)
		}
	}
	if peer.HashNoNonce() != before || pool.QUICCandidate("127.0.0.1:9100", peer.PubKey) == nil {
		t.Fatal("candidate privacy changed PoW or QUIC checks")
	}
	other := types.NewKeyBlock(&types.KeyBlockHeader{Number: new(big.Int), Time: 1})
	if n, m, c := pool.PoWCounts(other); n != 0 || m != 0 || c != 0 {
		t.Fatal("counted work for a different parent at the same height")
	}
	pool.ClearObsolete(big.NewInt(1))
	checkPool(0, 0, 0)
	e.KeyBlockChain().CurrentBlockStore(other)
	defer e.KeyBlockChain().CurrentBlockStore(genesis)
	if client.Call(&report, "eth_BFTsupply") == nil {
		t.Fatal("mixed different key and transaction heads")
	}
}

// Verify canonical indexing independently of the optional browser vectors.
func TestBFTSupplyAccounts(t *testing.T) {
	_, e := traceCallClient(t)
	bc := e.BlockChain()
	e.candidatePool = core.NewCandidatePool(e, e.eventMux, e.chainDb)
	api := NewPublicEthereumAPI(e)
	query := func() map[string]uint64 {
		t.Helper()
		s, err := api.BFTSupply(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return s.AccountCounts
	}
	initial := query()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sender := crypto.PubkeyToAddress(key.PublicKey)
	receiver := common.Address{1, 2, 3}
	signer := types.NewEIP155Signer(bc.Config().ChainID)
	// A second branch at the same height must forget both the original
	// signature and its receiver. All writes are to the in-memory test DB.
	extend := func(parent *types.Block, send bool) *types.Block {
		t.Helper()
		st, err := bc.StateAt(parent.Root())
		if err != nil {
			t.Fatal(err)
		}
		h := parent.Header()
		h.Number, h.ParentHash, h.Time, h.GasUsed = new(big.Int).Add(parent.Number(), common.Big1), parent.Hash(), parent.Time()+1000, 0
		h.KeyHash = e.KeyBlockChain().Genesis().Hash()
		h.SetExecutionFees(bc.Config(), parent.Header())
		core.PrepareExecutionState(bc.Config(), h, st)
		var txs types.Transactions
		var receipts types.Receipts
		if send {
			if parent.NumberU64() == 0 {
				st.SetBalance(sender, big.NewInt(params.Ether))
			}
			tx, err := types.SignTx(types.NewTransaction(st.GetNonce(sender), receiver, big.NewInt(1), params.TxGas, big.NewInt(params.TransferGasPrice), nil), signer, key)
			if err != nil {
				t.Fatal(err)
			}
			st.Prepare(tx.Hash(), common.Hash{}, 0)
			r, err := core.ApplyTransaction(bc.Config(), bc, nil, new(core.GasPool).AddGas(h.GasLimit), st, h, tx, &h.GasUsed, vm.Config{})
			if err != nil || r.Status != types.ReceiptStatusSuccessful {
				t.Fatal("transfer", err)
			}
			txs, receipts = types.Transactions{tx}, types.Receipts{r}
		} else {
			st.SetBalance(common.Address{6}, big.NewInt(5))
			st.SetCode(common.Address{7}, []byte{0x60, 0x00})
			st.SetNonce(common.Address(gethparams.SystemAddress), 1)
		}
		h.Root, err = st.Commit(true)
		if err != nil {
			t.Fatal(err)
		}
		block := types.NewBlock(h, txs, nil, receipts, new(trie.Trie))
		rawdb.WriteBlock(e.chainDb, block)
		rawdb.WriteCanonicalHash(e.chainDb, block.Hash(), block.NumberU64())
		rawdb.WriteReceipts(e.chainDb, block.Hash(), block.NumberU64(), receipts)
		if err := bc.FastSyncCommitHead(block.Hash()); err != nil {
			t.Fatal(err)
		}
		return block
	}
	first := extend(bc.Genesis(), true)
	once := query()
	if once["ECDSA"] != 1 || once["Unknown"] != initial["Unknown"]+1 {
		t.Fatal("sender and first-time receiver", once)
	}
	once["ECDSA"] = 99
	if query()["ECDSA"] != 1 {
		t.Fatal("caller mutated the cached counts")
	}
	second := extend(first, true)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := api.BFTSupply(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled query", err)
	}
	twice := query()
	if twice["ECDSA"] != 1 || twice["Unknown"] != initial["Unknown"]+1 {
		t.Fatal("counted transfers instead of unique accounts", twice)
	}
	cold, err := new(supplyAccountIndex).snapshot(t.Context(), bc, second)
	if err != nil || !maps.Equal(cold, twice) {
		t.Fatal("cold and incremental counts differ", cold, err)
	}
	extend(bc.Genesis(), false)
	fork := query()
	if fork["ECDSA"] != 0 || fork["Unknown"] != initial["Unknown"]+1 {
		t.Fatal("replaced history, contract or system account counted", fork)
	}
	if err := bc.FastSyncCommitHead(bc.Genesis().Hash()); err != nil || !maps.Equal(initial, query()) {
		t.Fatal("failed to restore genesis counts", err)
	}
}

func TestBFTSupplyIssuance(t *testing.T) {
	disk := rawdb.NewMemoryDatabase()
	defer disk.Close()
	db, err := state.New(common.Hash{}, state.NewDatabase(disk), nil)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	pub := common.HexString(sk.PublicKey().Bytes())
	for _, step := range []struct {
		height      uint64
		kind        uint8
		paid, carry uint64
	}{
		{1, types.PowReconfig, 5, 0},
		{2, types.TimeReconfig, 5, 5},
		{3, types.PaceReconfig, 5, 10},
		{4, types.PacePowReconfig, 20, 0},
		{640_000_000, types.TimeReconfig, 20, 3_199_999_980},
		{640_000_001, types.PowReconfig, 3_200_000_000, 0},
		{640_000_002, types.TimeReconfig, 3_200_000_000, 0},
	} {
		key := types.NewKeyBlock(&types.KeyBlockHeader{Number: new(big.Int).SetUint64(step.height), BlockType: step.kind})
		key = key.WithBody(pub, common.Address{1}.Hex(), "", "", "", "")
		h := &types.Header{BlockType: types.Key_Block, KeyInfo: key.EncodeToBytes()}
		ethash.AccumulateRewards(params.MainnetChainConfig, db, h, nil)
		s, err := supplyAt(db, step.height)
		if err != nil {
			t.Fatal(err)
		}
		if s.PoWPaid != step.paid || s.PoWRemaining != 3_200_000_000-step.paid || s.PoWCarry != step.carry ||
			s.TotalSupply != 1_600_000_000+step.paid || s.AIPaid != 0 || s.AIRemaining != 3_200_000_000 {
			t.Fatalf("key %d: unexpected supply %+v", step.height, s)
		}
	}
	if _, err := supplyAt(db, 3); err == nil {
		t.Fatal("accepted an issued total above the allocation for this height")
	}
}
