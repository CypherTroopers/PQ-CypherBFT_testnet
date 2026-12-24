package eth

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/cypherium/cypher"
	"github.com/cypherium/cypher/accounts"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/common/hexutil"
	"github.com/cypherium/cypher/consensus/ethash"
	"github.com/cypherium/cypher/console"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/state"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/core/vm"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/ethclient"
	"github.com/cypherium/cypher/event"
	"github.com/cypherium/cypher/internal/ethapi"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/rlp"
	"github.com/cypherium/cypher/rpc"
	"github.com/cypherium/cypher/trie"

	ethcommon "github.com/ethereum/go-ethereum/common"
	ethcore "github.com/ethereum/go-ethereum/core"
	eth "github.com/ethereum/go-ethereum/core/types"
	"github.com/holiman/uint256"
)

// Exercise the real RPC decoder and both execution APIs, using only an
// in-memory genesis database and net.Pipe. No node or keystore is started.
func traceCallClient(t *testing.T) (*rpc.Client, *Ethereum) {
	t.Helper()
	return traceCallClientAt(t, nil)
}

func traceCallClientAt(t *testing.T, selfDelegation *big.Int) (*rpc.Client, *Ethereum) {
	t.Helper()
	return traceCallClientWithForks(t, selfDelegation, nil, nil)
}

func traceCallClientWithForks(t *testing.T, selfDelegation, setKey, metaMask *big.Int) (*rpc.Client, *Ethereum) {
	t.Helper()
	data, err := os.ReadFile("../genesis.json")
	if err != nil {
		t.Fatal(err)
	}
	var tx core.Genesis
	var key core.GenesisKey
	if err = json.Unmarshal(data, &tx); err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &key); err != nil {
		t.Fatal(err)
	}
	if selfDelegation != nil {
		// A delayed test fork needs a distinct genesis from the pinned network.
		tx.Nonce++
		tx.Config.SelfDelegationBlock = selfDelegation
		key.Config.SelfDelegationBlock = selfDelegation
	}
	tx.Config.SetKeyBlock, key.Config.SetKeyBlock = setKey, setKey
	tx.Config.MetaMaskSetKeyBlock, key.Config.MetaMaskSetKeyBlock = metaMask, metaMask
	db := rawdb.NewMemoryDatabase()
	t.Cleanup(func() { db.Close() })
	t.Cleanup(func() { bftview.SetCommitteeConfig(nil, nil, nil) })
	cfg, _, err := core.SetupGenesisBlocks(db, &key, &tx)
	if err != nil {
		t.Fatal(err)
	}
	if selfDelegation != nil && (cfg.SelfDelegationBlock == nil || cfg.SelfDelegationBlock.Cmp(selfDelegation) != 0) {
		t.Fatal("self-delegation fork was not configured")
	}
	engine := ethash.NewTester()
	t.Cleanup(func() { engine.Close() })
	e := &Ethereum{engine: engine, chainDb: db, eventMux: new(event.TypeMux), config: &Config{RPCGasCap: 500000}}
	t.Cleanup(e.eventMux.Stop)
	e.keyBlockChain, err = core.NewKeyBlockChain(e, db, nil, cfg, engine, e.eventMux)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.keyBlockChain.Stop)
	bftview.SetCommitteeConfig(db, e.keyBlockChain, nil)
	e.blockchain, err = core.NewBlockChain(db, &core.CacheConfig{TrieDirtyDisabled: true}, cfg, engine, vm.Config{}, nil, nil, e.keyBlockChain)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.blockchain.Stop)
	e.APIBackend = &EthAPIBackend{eth: e}
	server := rpc.NewServer()
	t.Cleanup(server.Stop)
	if err := server.RegisterName("debug", NewPrivateDebugAPI(e)); err != nil {
		t.Fatal(err)
	}
	if err := server.RegisterName("eth", ethapi.NewPublicBlockChainAPI(e.APIBackend)); err != nil {
		t.Fatal(err)
	}
	if err := server.RegisterName("eth", ethapi.NewPublicEthereumAPI(e.APIBackend)); err != nil {
		t.Fatal(err)
	}
	if err := server.RegisterName("eth", ethapi.NewPublicTransactionPoolAPI(e.APIBackend, new(ethapi.AddrLocker))); err != nil {
		t.Fatal(err)
	}
	client := rpc.DialInProc(server)
	t.Cleanup(client.Close)
	return client, e
}

// Check the public wire format and the console against a real memory database.
func TestBlockReceiptsRPC(t *testing.T) {
	client, e := traceCallClient(t)
	call := func(ref any) json.RawMessage {
		t.Helper()
		var result json.RawMessage
		if err := client.Call(&result, "eth_getBlockReceipts", ref); err != nil {
			t.Fatal("getBlockReceipts", err)
		}
		return result
	}
	parent := e.blockchain.CurrentBlock()
	for _, ref := range []any{"earliest", "0x0", "latest", parent.Hash()} {
		if string(call(ref)) != "[]" {
			t.Fatal("empty block must return an empty array")
		}
	}
	// BatchCall decodes directly into RawMessage, retaining literal JSON null.
	for _, ref := range []any{"0x99", common.Hash{}, "safe", "finalized", "pending"} {
		var raw json.RawMessage
		batch := []rpc.BatchElem{{Method: "eth_getBlockReceipts", Args: []any{ref}, Result: &raw}}
		if err := client.BatchCall(batch); err != nil || batch[0].Error != nil || string(raw) != "null" {
			t.Fatal("unavailable block must return null", ref, err, batch[0].Error)
		}
	}
	for _, ref := range []any{"0x01", "oops", nil, map[string]any{},
		map[string]any{"blockHash": parent.Hash(), "blockNumber": "0x0"},
		map[string]any{"blockNumber": "0x0", "requireCanonical": true},
		map[string]any{"blockHash": parent.Hash(), "blockNumber": nil},
		map[string]any{"blockHash": parent.Hash(), "requireCanonical": nil},
		map[string]any{"blockHash": nil}, map[string]any{"blockNumber": nil},
		map[string]any{"blockNumber": "0x8000000000000000"}, map[string]any{"BlockNumber": "0x0"},
		map[string]any{"blockHash": parent.Hash(), "extra": 1}} {
		if err := client.Call(nil, "eth_getBlockReceipts", ref); err == nil {
			t.Fatalf("accepted invalid selector %v", ref)
		}
	}
	if err := client.Call(nil, "eth_getBlockReceipts"); err == nil {
		t.Fatal("missing block argument")
	}
	sdk := ethclient.NewClient(client)
	if empty, err := sdk.BlockReceipts(t.Context(), rpc.BlockNumberOrHashWithNumber(rpc.LatestBlockNumber)); err != nil || empty == nil || len(empty) != 0 {
		t.Fatal("empty SDK block", err)
	}
	for _, ref := range []rpc.BlockNumberOrHash{rpc.BlockNumberOrHashWithNumber(99), rpc.BlockNumberOrHashWithHash(common.Hash{}, false)} {
		if _, err := sdk.BlockReceipts(t.Context(), ref); !errors.Is(err, cypher.NotFound) {
			t.Fatal("missing SDK block", err)
		}
	}
	var missing json.RawMessage
	if err := client.Call(&missing, "eth_getTransactionReceipt", common.Hash{}); err != nil || missing != nil {
		t.Fatal("unknown transaction", err)
	}

	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg := e.blockchain.Config()
	to := common.HexToAddress("0x70001")
	tx, err := types.SignTx(types.NewTransaction(0, to, common.Big1, 21000, big.NewInt(params.TransferGasPrice), nil),
		types.NewEIP155Signer(cfg.ChainID), key)
	if err != nil {
		t.Fatal(err)
	}
	header := parent.Header()
	header.Number, header.ParentHash, header.GasUsed = big.NewInt(1), parent.Hash(), 21000
	header.Time += 1000
	receipts := types.Receipts{types.NewReceipt(nil, false, 21000)}
	receipts[0].Logs = []*types.Log{{Address: to, Topics: []common.Hash{common.HexToHash("0x123")}, Data: []byte{42}}}
	receipts[0].Bloom = types.CreateBloom(receipts)
	block := types.NewBlock(header, []*types.Transaction{tx}, nil, receipts, new(trie.Trie))
	rawdb.WriteBlock(e.chainDb, block)
	rawdb.WriteCanonicalHash(e.chainDb, block.Hash(), 1)
	if err := client.Call(nil, "eth_getBlockReceipts", "0x1"); err == nil {
		t.Fatal("missing receipt data reported as a successful block")
	}
	rawdb.WriteReceipts(e.chainDb, block.Hash(), 1, receipts)
	// Block lookup must work before the individual transaction index exists.
	want := call("0x1")
	var decoded types.Receipts
	if err := json.Unmarshal(want, &decoded); err != nil || len(decoded) != 1 || decoded[0].TxHash != tx.Hash() ||
		len(decoded[0].Logs) != 1 || decoded[0].Logs[0].BlockHash != block.Hash() || decoded[0].Logs[0].TxHash != tx.Hash() {
		t.Fatal("block lookup or receipt log metadata", err)
	}
	// Never return an incomplete list or attach a mismatched receipt to a transaction.
	backend := &feeBackend{forkEstimateBackend: &forkEstimateBackend{parent: block}}
	api := ethapi.NewPublicBlockChainAPI(backend)
	ref := ethapi.ReceiptBlock{BlockNumberOrHash: rpc.BlockNumberOrHashWithNumber(1)}
	wrong := *decoded[0]
	wrong.TransactionIndex++
	for _, bad := range []types.Receipts{{nil}, {&wrong}, {decoded[0], decoded[0]}} {
		backend.receipts = bad
		if got, err := api.GetBlockReceipts(t.Context(), ref); err == nil || got != nil {
			t.Fatal("returned inconsistent receipt data")
		}
	}
	backend.receipts = decoded
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := api.GetBlockReceipts(cancelled, ref); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled block receipt request", err)
	}
	for _, ref := range []any{block.Hash(), map[string]any{"blockNumber": "0x1"},
		map[string]any{"blockHash": block.Hash(), "requireCanonical": true}} {
		if !bytes.Equal(call(ref), want) {
			t.Fatal("inconsistent results by number and hash")
		}
	}
	rawdb.WriteTxLookupEntries(e.chainDb, block)
	var single json.RawMessage
	if err := client.Call(&single, "eth_getTransactionReceipt", tx.Hash()); err != nil || !bytes.Equal(single, want[1:len(want)-1]) {
		t.Fatal("individual receipt differs from the block entry", err)
	}
	for _, ref := range []rpc.BlockNumberOrHash{rpc.BlockNumberOrHashWithNumber(1), rpc.BlockNumberOrHashWithHash(block.Hash(), true)} {
		got, err := sdk.BlockReceipts(t.Context(), ref)
		if err != nil || len(got) != 1 || got[0].TxHash != tx.Hash() || got[0].GasUsed != 21000 {
			t.Fatal("block receipts SDK", err)
		}
	}
	header.Time++
	side := types.NewBlock(header, []*types.Transaction{tx}, nil, receipts, new(trie.Trie))
	rawdb.WriteBlock(e.chainDb, side)
	rawdb.WriteReceipts(e.chainDb, side.Hash(), 1, receipts)
	if err := json.Unmarshal(call(side.Hash()), &decoded); err != nil || len(decoded) != 1 || decoded[0].BlockHash != side.Hash() {
		t.Fatal("side block borrowed a canonical receipt", err)
	}
	if err := client.Call(nil, "eth_getBlockReceipts", map[string]any{"blockHash": side.Hash(), "requireCanonical": true}); err == nil {
		t.Fatal("accepted a non-canonical hash")
	}
	// Never use a cached height across a reorg or after unindexing.
	rawdb.WriteCanonicalHash(e.chainDb, side.Hash(), 1)
	if r, err := sdk.TransactionReceipt(t.Context(), tx.Hash()); err != nil || r.BlockHash != side.Hash() {
		t.Fatal("transaction lookup did not follow canonical block", err)
	}
	rawdb.WriteCanonicalHash(e.chainDb, block.Hash(), 1)
	rawdb.DeleteTxLookupEntry(e.chainDb, tx.Hash())
	if _, err := sdk.TransactionReceipt(t.Context(), tx.Hash()); !errors.Is(err, cypher.NotFound) {
		t.Fatal("cached transaction survived index deletion", err)
	}
	rawdb.WriteTxLookupEntries(e.chainDb, block)
	t.Chdir("..") // Source maps are resolved from the repository root.
	var out bytes.Buffer
	js, err := console.New(console.Config{DataDir: t.TempDir(), Client: client, Printer: &out})
	if err != nil {
		t.Fatal(err)
	}
	defer js.Stop(false)
	for _, input := range []string{"1", "'0x1'", "'" + block.Hash().Hex() + "'", "{blockNumber:'0x1'}"} {
		out.Reset()
		js.Evaluate("eth.getBlockReceipts(" + input + ")[0].gasUsed === eth.getTransactionReceipt('" + tx.Hash().Hex() + "').gasUsed")
		if !strings.Contains(out.String(), "true") {
			t.Fatalf("console receipt lookup %s: %s", input, out.String())
		}
	}
}

func TestReceiptJSONTypes(t *testing.T) {
	for _, kind := range []uint64{0, 1, 2, 3, 4, 5, 6, 7, 0x43, 0x44, 0x46, 0x4d, 0x4e, 0x100, 0x144} {
		raw, err := json.Marshal(types.Receipt{Logs: []*types.Log{}})
		if err != nil {
			t.Fatal(err)
		}
		data := bytes.Replace(raw, []byte(`"type":"0x0"`), []byte(`"type":"`+hexutil.EncodeUint64(kind)+`"`), 1)
		var r types.Receipt
		err = json.Unmarshal(data, &r)
		valid := kind <= 4 || kind == uint64(types.FrameTxType) || (kind >= 0x44 && kind <= 0x4d)
		if (err == nil) != valid || (valid && uint64(r.Type) != kind) {
			t.Fatalf("receipt type %#x: %v", kind, err)
		}
	}
}

func TestNewchainClock(t *testing.T) {
	client, e := traceCallClient(t)
	parent := e.blockchain.CurrentBlock()
	if parent.Time() < 1_000_000_000_000 || e.keyBlockChain.Genesis().Time() != parent.Time()/1000 {
		t.Errorf("unexpected genesis times tx=%d key=%d", parent.Time(), e.keyBlockChain.Genesis().Time())
	}
	var info struct {
		Current struct{ ActivationTime uint64 }
	}
	if err := client.Call(&info, "eth_config"); err != nil || info.Current.ActivationTime != parent.Time()/1000 {
		t.Errorf("eth_config: %d, err=%v", info.Current.ActivationTime, err)
	}
	h := parent.Header()
	h.Number, h.ParentHash = big.NewInt(1), parent.Hash()
	h.Time = (parent.Time()/1000+1)*1000 + 789
	if _, ok := ethapi.RPCMarshalHeader(h, params.LegacyMainnetChainConfig)["timestampMs"]; ok {
		t.Fatal("legacy header format changed")
	}
	h.SetExecutionFees(e.blockchain.Config(), parent.Header())
	b := types.NewBlockWithHeader(h)
	rawdb.WriteBlock(e.chainDb, b)
	rawdb.WriteCanonicalHash(e.chainDb, b.Hash(), 1)
	for _, tc := range []struct {
		method string
		args   []any
	}{
		{"eth_getHeaderByNumber", []any{"0x1"}},
		{"eth_getHeaderByHash", []any{b.Hash()}},
		{"eth_getBlockByNumber", []any{"0x1", false}},
		{"eth_getBlockByHash", []any{b.Hash(), true}},
	} {
		var raw json.RawMessage
		if err := client.Call(&raw, tc.method, tc.args...); err != nil {
			t.Fatal(tc.method, err)
		}
		var stamp struct{ Timestamp, TimestampMs hexutil.Uint64 }
		if err := json.Unmarshal(raw, &stamp); err != nil || uint64(stamp.Timestamp) != h.Time/1000 || uint64(stamp.TimestampMs) != h.Time {
			t.Errorf("%s returned %+v, error %v", tc.method, stamp, err)
		}
		var hdr types.Header
		if err := json.Unmarshal(raw, &hdr); err != nil || hdr.Time != h.Time || hdr.Hash() != h.Hash() {
			t.Errorf("%s lost header or hash: %d %v", tc.method, hdr.Time, err)
		}
		bad := bytes.Replace(raw, []byte(hexutil.EncodeUint64(h.Time)), []byte(hexutil.EncodeUint64(h.Time+1000)), 1)
		if err := json.Unmarshal(bad, &hdr); err == nil {
			t.Fatal("accepted inconsistent timestampMs")
		}
	}
	to := common.HexToAddress("0x9876").Hex()
	args := map[string]string{"to": to, "gas": "0x10000"}
	overrides := map[string]any{to: map[string]string{"code": "0x425f5260205ff3"}}
	for _, tc := range []struct {
		block string
		want  uint64
	}{
		{"latest", parent.Time() / 1000}, {"pending", parent.Time() / 1000}, {b.Hash().Hex(), h.Time / 1000},
	} {
		want := common.BigToHash(new(big.Int).SetUint64(tc.want)).Hex()
		var value string
		if err := client.Call(&value, "eth_call", args, tc.block, overrides); err != nil || value != want {
			t.Errorf("eth_call at %s: %s, want %s, error %v", tc.block, value, want, err)
		}
		var trace struct{ ReturnValue string }
		if err := client.Call(&trace, "debug_traceCall", args, tc.block, map[string]any{"stateOverrides": overrides}); err != nil || trace.ReturnValue != want {
			t.Errorf("trace at %s: %s, want %s, error %v", tc.block, trace.ReturnValue, want, err)
		}
	}
	if e.blockchain.CurrentBlock().Hash() != parent.Hash() || parent.Header().Hash() != parent.Hash() {
		t.Fatal("reading timestamps modified the canonical header")
	}
}

func TestTraceCallRPC(t *testing.T) {
	client, e := traceCallClient(t)
	head := e.blockchain.CurrentBlock()
	to := common.HexToAddress("0x1234").Hex()
	args := map[string]any{"to": to, "input": "0x"}
	opts := map[string]any{"stateOverrides": map[string]any{to: map[string]any{"code": "0x602a5f555f545f5260205ff3"}}}
	var trace struct {
		Gas         uint64
		Failed      bool
		ReturnValue string
		StructLogs  []struct{ Op string }
	}
	if err := client.Call(&trace, "debug_traceCall", args, "latest", opts); err != nil {
		t.Fatal(err)
	}
	var want string
	if err := client.Call(&want, "eth_call", args, "latest", opts["stateOverrides"]); err != nil {
		t.Fatal(err)
	}
	if trace.Failed || trace.Gas <= 21000 || trace.ReturnValue != want || !strings.HasSuffix(want, "2a") ||
		len(trace.StructLogs) != 10 || trace.StructLogs[2].Op != "SSTORE" {
		t.Fatalf("trace = %+v, eth_call = %s", trace, want)
	}
	var code string
	if err := client.Call(&code, "eth_getCode", to, "latest"); err != nil || code != "0x" || head != e.blockchain.CurrentBlock() {
		t.Fatalf("trace changed canonical state: %v %s", err, code)
	}
	t.Chdir("..") // The embedded console resolves source maps from the repository root.
	var out bytes.Buffer
	js, err := console.New(console.Config{DataDir: t.TempDir(), Client: client, Printer: &out})
	if err != nil {
		t.Fatal(err)
	}
	defer js.Stop(false)
	out.Reset()
	js.Evaluate("debug.traceCall({to:'0x0000000000000000000000000000000000000004', data:'0x1234', gas:100000},'latest',{tracer:'callTracer',timeout:'5s'}).output")
	if !strings.Contains(out.String(), "0x1234") {
		t.Fatalf("debug.traceCall unavailable in console: %s", out.String())
	}
	out.Reset()
	js.Evaluate("debug.traceCall({to:'" + to + "'}, 0).gas")
	if !strings.Contains(out.String(), "21000") {
		t.Fatalf("numeric block with default tracer: %s", out.String())
	}
}

func TestTraceCallSelectionAndOverrides(t *testing.T) {
	client, e := traceCallClient(t)
	head := e.blockchain.CurrentBlock()
	addr := common.HexToAddress("0x1234").Hex()
	args := map[string]any{"to": addr}
	zero, val := common.Hash{}.Hex(), common.HexToHash("0x123").Hex()
	for _, tc := range []struct {
		name     string
		block    any
		code     string
		override map[string]any
		want     string
	}{
		{"number", "0x0", "43", nil, zero},
		{"hash", head.Hash().Hex(), "46", nil, common.BigToHash(e.blockchain.Config().ChainID).Hex()},
		{"canonical", map[string]any{"blockHash": head.Hash(), "requireCanonical": true}, "42", map[string]any{"time": "0x123"}, val},
		{"parent", "latest", "5f40", map[string]any{"number": "0x1"}, head.Hash().Hex()},
		{"pending", "pending", "43", nil, common.HexToHash("0x1").Hex()},
		{"baseFee", "latest", "48", map[string]any{"baseFeePerGas": "0x123"}, val},
		{"feeRecipient", "earliest", "41", map[string]any{"feeRecipient": common.HexToAddress("0x123")}, val},
		{"balance", "latest", "47", nil, val},
		{"stateDiff", "latest", "5f54", nil, val},
	} {
		t.Run(tc.name, func(t *testing.T) {
			account := map[string]any{"code": "0x" + tc.code + "5f5260205ff3", "balance": "0x123", "stateDiff": map[string]string{zero: val}}
			opts := map[string]any{"stateOverrides": map[string]any{addr: account}, "blockOverrides": tc.override}
			var got struct {
				Failed      bool
				ReturnValue string
			}
			if err := client.Call(&got, "debug_traceCall", args, tc.block, opts); err != nil || got.Failed || got.ReturnValue != tc.want {
				t.Fatalf("got %+v, want %s, error %v", got, tc.want, err)
			}
		})
	}
	for _, params := range [][]any{{args}, {args, "latest"}, {args, nil, nil}} {
		var got struct {
			Gas    uint64
			Failed bool
		}
		if err := client.Call(&got, "debug_traceCall", params...); err != nil || got.Gas != 21000 || got.Failed {
			t.Fatalf("default trace: %+v %v", got, err)
		}
	}
	st, err := e.blockchain.StateAt(head.Root())
	if err != nil {
		t.Fatal(err)
	}
	if st.Exist(common.HexToAddress(addr)) || head.Hash() != e.blockchain.CurrentBlock().Hash() {
		t.Fatal("account or header override leaked")
	}
}

func TestTraceCallTracers(t *testing.T) {
	client, _ := traceCallClient(t)
	to, child := common.HexToAddress("0x1234").Hex(), common.HexToAddress("0x4567").Hex()
	args := map[string]any{"to": to, "gas": "0x100000", "data": "0x12345678"}
	// Nested CALL. The callee writes a slot, emits two logs and returns 42.
	overrides := map[string]any{
		to:    map[string]any{"code": "0x60205f5f5f5f6145675af15060205ff3"},
		child: map[string]any{"code": "0x602a5f555f5fa05f5fa05f545f5260205ff3"},
	}
	var frame struct {
		Type, Gas, Output string
		Calls             []struct {
			To            string
			Logs          []struct{ Index string }
			UsedOpcodes   map[string]uint64
			AccessedSlots map[string]any
		}
	}
	for _, name := range []string{"callTracer", "erc7562Tracer"} {
		frame.Calls = nil
		cfg := map[string]any{"stateOverrides": overrides, "tracer": name, "tracerConfig": map[string]bool{"withLog": true}}
		if err := client.Call(&frame, "debug_traceCall", args, "latest", cfg); err != nil {
			t.Fatal(name, err)
		}
		if frame.Type != "CALL" || frame.Gas != "0x7a120" || !strings.HasSuffix(frame.Output, "2a") || len(frame.Calls) != 1 ||
			frame.Calls[0].To != child || len(frame.Calls[0].Logs) != 2 ||
			frame.Calls[0].Logs[0].Index != "0x0" || frame.Calls[0].Logs[1].Index != "0x1" {
			t.Fatalf("%s: %+v", name, frame)
		}
		if name == "erc7562Tracer" && (len(frame.Calls[0].UsedOpcodes) == 0 || len(frame.Calls[0].AccessedSlots) == 0) {
			t.Fatal("missing validation data")
		}
	}
	js := `{
	  setup: function(cfg) {this.tag=JSON.parse(cfg).tag;},
	  started:0, ended:0, writes:0,
	  enter:function(frame){if(frame.getType()==="CALL")this.started++;},
	  exit:function(frame){if(!frame.getError())this.ended++;},
	  step:function(log, db){if(log.op.toString()==="SSTORE" && log.getDepth()===2 && log.stack.peek(1).toString()==="42")this.writes++;},
	  fault:function(){},
	  result:function(ctx,db){return [this.tag,this.started,this.ended,this.writes,ctx.gas];}
	}`
	opts := map[string]any{"tracer": js, "stateOverrides": overrides, "tracerConfig": map[string]int{"tag": 123}}
	var counts [5]int
	if err := client.Call(&counts, "debug_traceCall", args, "latest", opts); err != nil || counts != [5]int{123, 1, 1, 1, 500000} {
		t.Fatalf("custom trace %v: %v", counts, err)
	}
	opts["tracer"] = "prestateTracer"
	opts["tracerConfig"] = map[string]bool{"diffMode": true}
	var diff struct {
		Post map[string]struct{ Storage map[string]string }
	}
	if err := client.Call(&diff, "debug_traceCall", args, "latest", opts); err != nil || diff.Post[child].Storage[common.Hash{}.Hex()] != common.HexToHash("0x2a").Hex() {
		t.Fatalf("prestate trace %+v: %v", diff, err)
	}
}

func TestTraceCallAuthorization(t *testing.T) {
	client, e := traceCallClient(t)
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	authority := crypto.PubkeyToAddress(key.PublicKey)
	impl := ethcommon.HexToAddress("0x1234")
	auth, err := eth.SignSetCode(key, eth.SetCodeAuthorization{
		ChainID: *uint256.MustFromBig(e.blockchain.Config().ChainID), Address: impl,
	})
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"to": authority, "gas": "0x50000", "authorizationList": []eth.SetCodeAuthorization{auth}}
	cfg := map[string]any{"tracer": "callTracer", "stateOverrides": map[string]any{impl.Hex(): map[string]any{"code": "0x602a5f5260205ff3"}}}
	var result struct{ Output string }
	if err := client.Call(&result, "debug_traceCall", args, "latest", cfg); err != nil || !strings.HasSuffix(result.Output, "2a") {
		t.Fatalf("delegated call output %q, err %v", result.Output, err)
	}
	st, err := e.blockchain.State()
	if err != nil {
		t.Fatal(err)
	}
	if st.GetNonce(authority) != 0 || len(st.GetCode(authority)) != 0 {
		t.Fatal("delegation persisted after tracing")
	}
}

func TestTraceCallPrecompileOverride(t *testing.T) {
	client, _ := traceCallClient(t)
	from, to := common.HexToAddress("0x4").Hex(), common.HexToAddress("0x1234").Hex()
	cfg := map[string]any{"stateOverrides": map[string]any{from: map[string]string{"movePrecompileToAddress": to}}}
	for _, tc := range []struct {
		addr   string
		config any
		want   string
	}{
		{to, cfg, "0x1234"}, {from, cfg, "0x"}, {from, nil, "0x1234"}, {to, nil, "0x"},
	} {
		var result struct{ ReturnValue string }
		args := map[string]string{"to": tc.addr, "input": "0x1234"}
		if err := client.Call(&result, "debug_traceCall", args, "latest", tc.config); err != nil || result.ReturnValue != tc.want {
			t.Fatalf("identity at %s: %v, want %s, error %v", tc.addr, result, tc.want, err)
		}
	}
}

func TestEVMDualPrecompile(t *testing.T) {
	client, _ := traceCallClient(t)
	addr := common.HexToAddress("0x0c44").Hex()
	ownerKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	public := key.PublicKey().Bytes()
	owner := crypto.PubkeyToAddress(ownerKey.PublicKey)
	digest := crypto.Keccak256Hash([]byte("disposable UserOperation"))
	sig, err := crypto.Sign(digest[:], ownerKey)
	if err != nil {
		t.Fatal(err)
	}
	pqSig, err := crypto.SignEVMDual(digest, owner, sig, key)
	if err != nil {
		t.Fatal(err)
	}
	input := bytes.Join([][]byte{digest[:], owner[:], crypto.Keccak256(public), sig, public, pqSig}, nil)
	call := func(data []byte, want byte) {
		t.Helper()
		var got hexutil.Bytes
		args := map[string]string{"to": addr, "data": hexutil.Encode(data)}
		if err := client.Call(&got, "eth_call", args, "latest"); err != nil || len(got) != 32 || !bytes.Equal(got, common.LeftPadBytes([]byte{want}, 32)) {
			t.Fatalf("dual verifier returned %s, expected %d, error %v", got, want, err)
		}
	}
	call(input, 1)
	for _, i := range []int{0, 32, 52, 84, 148, 149, 1461, len(input) - 1} {
		changed := bytes.Clone(input)
		changed[i] ^= 1
		call(changed, 0)
	}
	call(nil, 0)
	call(input[:len(input)-1], 0)
	call(append(bytes.Clone(input), 0), 0)
	var config struct {
		Current struct{ Precompiles map[string]common.Address }
	}
	if err := client.Call(&config, "eth_config"); err != nil || config.Current.Precompiles["CPH_DUAL_VERIFY"].Hex() != addr {
		t.Fatal("eth_config missing dual verifier", err)
	}
	other := common.HexToAddress("0x10001").Hex()
	cfg := map[string]any{"stateOverrides": map[string]any{addr: map[string]string{"movePrecompileToAddress": other}}}
	for _, tc := range []struct {
		to   string
		opts any
		want string
	}{
		{other, cfg, common.HexToHash("0x1").Hex()}, {addr, cfg, "0x"},
		{addr, nil, common.HexToHash("0x1").Hex()}, {other, nil, "0x"},
	} {
		var result struct{ ReturnValue string }
		args := map[string]string{"to": tc.to, "input": hexutil.Encode(input)}
		if err := client.Call(&result, "debug_traceCall", args, "latest", tc.opts); err != nil || result.ReturnValue != tc.want {
			t.Fatalf("dual trace at %s returned %s, error %v", tc.to, result.ReturnValue, err)
		}
	}
}

func TestTraceCallFailures(t *testing.T) {
	client, e := traceCallClient(t)
	addr := common.HexToAddress("0x1234").Hex()
	args := map[string]any{"to": addr}
	overrides := func(account map[string]any) map[string]any {
		return map[string]any{"stateOverrides": map[string]any{addr: account}}
	}
	for _, tc := range []struct {
		name                string
		call, block, config any
		contains            string
	}{
		{"missingHash", args, common.HexToHash("0xdead"), nil, "header"},
		{"unknownNumber", args, "0x1", nil, "header"},
		{"invalidIndex", args, "latest", map[string]string{"txIndex": "0x0"}, "out of range"},
		{"pendingIndex", args, "pending", map[string]string{"txIndex": "0x0"}, "mined block"},
		{"invalidInput", map[string]string{"to": addr, "input": "0x01", "data": "0x02"}, "latest", nil, "data and input"},
		{"mixedFees", map[string]string{"to": addr, "gasPrice": "0x0", "maxFeePerGas": "0x1"}, "latest", nil, "gasPrice"},
		{"gas", map[string]string{"to": addr, "gas": "0x1"}, "latest", nil, "intrinsic gas"},
		{"stateConflict", args, "latest", overrides(map[string]any{"state": map[string]string{}, "stateDiff": map[string]string{}}), "stateDiff"},
		{"invalidPrecompile", args, "latest", overrides(map[string]any{"movePrecompileToAddress": common.HexToAddress("0x4567")}), "not a precompile"},
		{"invalidNumber", args, "latest", map[string]any{"blockOverrides": map[string]string{"number": "0x10000000000000000"}}, "uint64"},
		{"invalidTimeout", args, "latest", map[string]string{"timeout": "bad"}, "positive duration"},
		{"negativeTimeout", args, "latest", map[string]string{"timeout": "-1s"}, "positive duration"},
		{"timeout", args, "latest", map[string]string{"timeout": "1ns"}, "deadline exceeded"},
		{"invalidTracer", args, "latest", map[string]string{"tracer": "{}"}, "function"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out json.RawMessage
			err := client.Call(&out, "debug_traceCall", tc.call, tc.block, tc.config)
			if err == nil || !strings.Contains(err.Error(), tc.contains) {
				t.Fatalf("want %q, got %v", tc.contains, err)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := NewPrivateDebugAPI(e).TraceCall(ctx, ethapi.CallArgs{}, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled trace: %v", err)
	}
	cfg := overrides(map[string]any{"code": "0x63deadbeef5f526004601cfd"})
	var reverted struct {
		Failed      bool
		ReturnValue string
	}
	if err := client.Call(&reverted, "debug_traceCall", args, "latest", cfg); err != nil || !reverted.Failed || reverted.ReturnValue != "0xdeadbeef" {
		t.Fatalf("revert: %+v %v", reverted, err)
	}
}

func TestTraceCallRevertAndFees(t *testing.T) {
	client, _ := traceCallClient(t)
	addr, child := common.HexToAddress("0x1234").Hex(), common.HexToAddress("0x4567").Hex()
	args := map[string]any{"to": addr}
	// The nested DELEGATECALL changes slot 0, then reverts. The caller must
	// still see the original slot, including with a full storage override.
	account := map[string]any{"code": "0x5f5f5f5f6145675af4505f545f5260205ff3"}
	opts := map[string]any{"stateOverrides": map[string]any{addr: account, child: map[string]string{"code": "0x602a5f555f5ffd"}}}
	for _, name := range []string{"state", "stateDiff"} {
		t.Run(name, func(t *testing.T) {
			want := common.HexToHash("0x123").Hex()
			account[name] = map[string]string{common.Hash{}.Hex(): want}
			defer delete(account, name)
			var result struct {
				Failed      bool
				ReturnValue string
			}
			if err := client.Call(&result, "debug_traceCall", args, "latest", opts); err != nil || result.Failed || result.ReturnValue != want {
				t.Fatalf("slot after revert: %+v, want %s, error %v", result, want, err)
			}
		})
	}
	t.Run("gasPrice", func(t *testing.T) {
		sender := common.HexToAddress("0x6789").Hex()
		args["from"], args["maxFeePerGas"], args["maxPriorityFeePerGas"] = sender, "0x10000", "0x3"
		opts["blockOverrides"] = map[string]string{"baseFeePerGas": "0x123"}
		opts["stateOverrides"] = map[string]any{sender: map[string]string{"balance": "0x1000000000000"}, addr: map[string]string{"code": "0x3a5f5260205ff3"}}
		var result struct {
			Failed      bool
			ReturnValue string
		}
		if err := client.Call(&result, "debug_traceCall", args, "latest", opts); err != nil || result.Failed || result.ReturnValue != common.HexToHash("0x126").Hex() {
			t.Fatalf("effective price: %+v %v", result, err)
		}
	})
}

func TestTraceCallHistoricalState(t *testing.T) {
	client, e := traceCallClient(t)
	bc := e.blockchain
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	parent := bc.CurrentBlock()
	st, err := bc.StateAt(parent.Root())
	if err != nil {
		t.Fatal(err)
	}
	st.SetBalance(crypto.PubkeyToAddress(key.PublicKey), big.NewInt(params.Ether))
	h := parent.Header()
	h.Number, h.ParentHash = big.NewInt(1), parent.Hash()
	h.Time++
	h.SetExecutionFees(bc.Config(), parent.Header())
	core.PrepareExecutionState(bc.Config(), h, st)
	h.Root, err = st.Commit(true)
	if err != nil {
		t.Fatal(err)
	}
	base := types.NewBlockWithHeader(h)
	rawdb.WriteBlock(e.chainDb, base)
	rawdb.WriteCanonicalHash(e.chainDb, base.Hash(), 1)

	recipient := common.HexToAddress("0x9876")
	txs := make(types.Transactions, 2)
	for i := range txs {
		tx := types.NewTransaction(uint64(i), recipient, big.NewInt(10), 21000, big.NewInt(params.TransferGasPrice), nil)
		txs[i], err = types.SignTx(tx, types.NewEIP155Signer(bc.Config().ChainID), key)
		if err != nil {
			t.Fatal(err)
		}
	}
	h = base.Header()
	h.Number, h.ParentHash = big.NewInt(2), base.Hash()
	h.Time++
	h.SetExecutionFees(bc.Config(), base.Header())
	st, err = bc.StateAt(base.Root())
	if err != nil {
		t.Fatal(err)
	}
	block := types.NewBlock(h, txs, nil, nil, new(trie.Trie))
	receipts, _, gas, err := bc.Processor().Process(block, st, vm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	// Keep the block but deliberately leave its state unavailable.
	h.Root, h.GasUsed = st.IntermediateRoot(true), gas
	block = types.NewBlock(h, txs, nil, receipts, new(trie.Trie))
	rawdb.WriteBlock(e.chainDb, block)
	rawdb.WriteCanonicalHash(e.chainDb, block.Hash(), 2)
	args := map[string]any{"to": recipient}
	for _, tc := range []struct {
		name  string
		ref   any
		index string
		want  int64
	}{
		{"beforeFirst", block.Hash(), "0x0", 0},
		{"beforeSecond", "0x2", "0x1", 10},
		{"emptyBlock", base.Hash(), "0x0", 0},
		{"afterBlock", block.Hash(), "", 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := map[string]any{"stateOverrides": map[string]any{recipient.Hex(): map[string]string{"code": "0x475f5260205ff3"}}}
			if tc.index != "" {
				cfg["txIndex"] = tc.index
			}
			var got struct {
				Failed      bool
				ReturnValue string
			}
			if err := client.Call(&got, "debug_traceCall", args, tc.ref, cfg); err != nil || got.Failed || got.ReturnValue != common.BigToHash(big.NewInt(tc.want)).Hex() {
				t.Fatalf("balance trace %+v, want %d, error %v", got, tc.want, err)
			}
		})
	}
	var out json.RawMessage
	if err := client.Call(&out, "debug_traceCall", args, block.Hash(), map[string]int{"reexec": 0}); err == nil {
		t.Fatal("replay committed a missing root or ignored reexec=0")
	}
	if bc.CurrentBlock() != parent {
		t.Fatal("historical replay changed head")
	}
}

func TestPendingExecutionAtEIP2565(t *testing.T) {
	cfg := params.LegacyMainnetChainConfig
	for _, height := range []int64{399998, 399999, 400000} {
		parent := types.NewBlockWithHeader(&types.Header{Number: big.NewInt(height)})
		header := pendingExecutionHeader(parent, cfg)
		if cfg.IsEIP2565(header.Number) != (height >= 399999) {
			t.Fatalf("wrong pending gas schedule for head %d", height)
		}
		if height >= 399999 && (header.Number.Int64() != height+1 || header.ParentHash != parent.Hash()) {
			t.Fatalf("incorrect pending parent at %d", height)
		}
		if parent.Number().Int64() != height || cfg.IsEIP2565(parent.Number()) != (height >= 400000) {
			t.Fatalf("changed historical context at %d", height)
		}
	}
}

// Supply fresh, isolated state to each binary-search attempt by DoEstimateGas.
type forkEstimateBackend struct {
	ethapi.Backend
	parent *types.Block
	db     state.Database
}

func (b *forkEstimateBackend) StateAndHeaderByNumberOrHash(_ context.Context, ref rpc.BlockNumberOrHash) (*state.StateDB, *types.Header, error) {
	st, err := state.New(common.Hash{}, b.db, nil)
	if err != nil {
		return nil, nil, err
	}
	st.AddBalance(common.Address{}, big.NewInt(1e18))
	if n, ok := ref.Number(); ok && n == rpc.PendingBlockNumber {
		return st, pendingExecutionHeader(b.parent, params.LegacyMainnetChainConfig), nil
	}
	return st, b.parent.Header(), nil
}

func (b *forkEstimateBackend) ChainConfig() *params.ChainConfig {
	return params.LegacyMainnetChainConfig
}
func (b *forkEstimateBackend) CurrentBlock() *types.Block { return b.parent }

func (b *forkEstimateBackend) GetEVM(_ context.Context, msg core.Message, st *state.StateDB, h *types.Header) (*vm.EVM, func() error, error) {
	ctx := core.NewEVMContext(msg, h, nil, &h.Coinbase)
	return vm.NewEVM(ctx, st, params.LegacyMainnetChainConfig, vm.Config{}), func() error { return nil }, nil
}

func TestPendingExecutionGasEstimate(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	b := &forkEstimateBackend{
		parent: types.NewBlockWithHeader(&types.Header{Number: big.NewInt(399999), GasLimit: 700000000}),
		db:     state.NewDatabase(db),
	}
	for _, tc := range []struct {
		to    string
		block rpc.BlockNumber
		want  hexutil.Uint64
	}{
		{"0xabcd", rpc.LatestBlockNumber, 21000},
		{"0xabcd", rpc.PendingBlockNumber, 21000},
		{"0x05", rpc.LatestBlockNumber, 21000},
		{"0x05", rpc.PendingBlockNumber, 21200},
	} {
		to, limit := common.HexToAddress(tc.to), hexutil.Uint64(50000)
		args := ethapi.CallArgs{To: &to, Gas: &limit, Value: (*hexutil.Big)(big.NewInt(1))}
		gas, err := ethapi.DoEstimateGas(context.Background(), b, args, rpc.BlockNumberOrHashWithNumber(tc.block), 0)
		if err != nil || gas != tc.want {
			t.Fatalf("to %s block %v: got %d, want %d, err %v", tc.to, tc.block, gas, tc.want, err)
		}
	}
}

func (b *forkEstimateBackend) HeaderByNumber(ctx context.Context, n rpc.BlockNumber) (*types.Header, error) {
	return &types.Header{Number: big.NewInt(int64(n)), Time: 1777777777000}, nil
}

func TestPendingExecutionStages(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	backend := &forkEstimateBackend{db: state.NewDatabase(db)}
	to := common.HexToAddress("0x1234")
	limit := hexutil.Uint64(50000)
	ref := rpc.BlockNumberOrHashWithNumber(rpc.PendingBlockNumber)
	for _, n := range []int64{400099, 400199, 400299, 400399, 400499, 400599, 400600} {
		parent := &types.Header{Number: big.NewInt(n), GasLimit: 700000000}
		if n >= 400200 {
			parent.BaseFee = big.NewInt(100)
		}
		backend.parent = types.NewBlockWithHeader(parent)
		args := ethapi.CallArgs{To: &to, Gas: &limit, Value: (*hexutil.Big)(big.NewInt(1))}
		if n >= 400199 {
			args.MaxFeePerGas = (*hexutil.Big)(big.NewInt(2000000000))
			args.MaxPriorityFeePerGas = (*hexutil.Big)(big.NewInt(10))
		}
		for _, expected := range []hexutil.Uint64{21000, 25300} {
			if expected != 21000 {
				args.AccessList = &eth.AccessList{{Address: ethcommon.Address(to), StorageKeys: []ethcommon.Hash{{1}}}}
			}
			got, err := ethapi.DoEstimateGas(context.Background(), backend, args, ref, 0)
			if err != nil || got != expected {
				t.Fatalf("head %d: want %d got %d err %v", n, expected, got, err)
			}
		}
		data, err := ethapi.NewPublicEthereumAPI(backend).Config(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, stage := range []string{"current", "next", "last"} {
			if config, ok := data[stage].(map[string]interface{}); ok && config["blobSchedule"] != nil {
				t.Fatalf("RPC advertised a blob schedule for %s at %d", stage, n)
			}
		}
		if data["current"].(map[string]interface{})["activationBlock"] != uint64(n/100*100) {
			t.Fatalf("wrong current fork at %d: %v", n, data)
		}
		if n >= 400600 {
			if data["next"] != nil || data["last"] != nil {
				t.Fatalf("Amsterdam advertised: %v", data)
			}
		} else if data["next"].(map[string]interface{})["activationBlock"] != uint64(n+1) ||
			data["last"].(map[string]interface{})["activationBlock"] != uint64(400600) {
			t.Fatalf("wrong upcoming forks at %d: %v", n, data)
		}
	}
}

type feeBackend struct {
	*forkEstimateBackend
	receipts types.Receipts
}

func (b *feeBackend) HeaderByNumber(context.Context, rpc.BlockNumber) (*types.Header, error) {
	return b.parent.Header(), nil
}
func (b *feeBackend) BlockByNumber(context.Context, rpc.BlockNumber) (*types.Block, error) {
	return b.parent, nil
}
func (b *feeBackend) GetReceipts(context.Context, common.Hash) (types.Receipts, error) {
	return b.receipts, nil
}

func TestExecutionFeeHistory(t *testing.T) {
	h := &types.Header{Number: big.NewInt(400600), GasLimit: 700000000, GasUsed: 42000, BaseFee: big.NewInt(100)}
	to := common.HexToAddress("0x7000")
	txs := types.Transactions{
		types.NewTransaction(0, to, big.NewInt(1), 21000, big.NewInt(120), nil),
		types.NewTypedTransaction(&eth.DynamicFeeTx{ChainID: big.NewInt(16166), GasTipCap: big.NewInt(2), GasFeeCap: big.NewInt(200), Gas: 21000, To: (*ethcommon.Address)(&to)}),
	}
	rs := types.Receipts{{GasUsed: 21000, CumulativeGasUsed: 21000}, {Type: 2, GasUsed: 21000, CumulativeGasUsed: 42000}}
	b := &feeBackend{&forkEstimateBackend{parent: types.NewBlock(h, txs, nil, rs, new(trie.Trie))}, rs}
	api := ethapi.NewPublicEthereumAPI(b)
	out, err := api.FeeHistory(context.Background(), 1, rpc.LatestBlockNumber, []float64{25, 75})
	if err != nil {
		t.Fatal(err)
	}
	if api.BlobBaseFee() != nil || out["baseFeePerBlobGas"] != nil || out["blobGasUsedRatio"] != nil {
		t.Fatal("unexpected blob fees", out)
	}
	prices := out["baseFeePerGas"].([]*hexutil.Big)
	tips := out["reward"].([][]*hexutil.Big)[0]
	if len(prices) != 2 || prices[0].ToInt().Uint64() != 100 || prices[1].ToInt().Uint64() != 88 || tips[0].ToInt().Uint64() != 2 || tips[1].ToInt().Uint64() != 20 {
		t.Fatal(out)
	}
	if _, err := api.FeeHistory(context.Background(), 1, rpc.LatestBlockNumber, []float64{75, 25}); err == nil {
		t.Fatal("unordered percentiles accepted")
	}
}

func (b *forkEstimateBackend) AccountManager() *accounts.Manager { return nil }
func (b *forkEstimateBackend) SuggestPrice(context.Context) (*big.Int, error) {
	return big.NewInt(3 * params.GWei), nil
}

func TestPendingExecutionTransferPrice(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	b := &forkEstimateBackend{db: state.NewDatabase(db)}
	api := ethapi.NewPublicTransactionPoolAPI(b, nil)
	ctx := context.Background()
	to, gas, nonce := common.HexToAddress("0x8001"), hexutil.Uint64(50000), hexutil.Uint64(0)
	for _, n := range []int64{399998, 399999, 400199, 400399, 400599, 400600} {
		h := &types.Header{Number: big.NewInt(n), GasLimit: 700000000}
		if n >= 400200 {
			h.BaseFee = big.NewInt(2 * params.GWei)
		}
		b.parent = types.NewBlockWithHeader(h)
		args := ethapi.SendTxArgs{To: &to, Gas: &gas, Nonce: &nonce}
		want := int64(params.GWei)
		if n < 399999 {
			want *= 3
		}
		price, err := ethapi.NewPublicEthereumAPI(b).GasPrice(ctx)
		if err != nil || price.ToInt().Int64() != want {
			t.Fatal(n, price, err)
		}
		fill, err := api.FillTransaction(ctx, args)
		if err != nil || fill.Tx.GasPrice().Int64() != want {
			t.Fatal(n, fill, err)
		}
		if n < 399999 {
			continue
		}
		wrong := args
		wrong.GasPrice = (*hexutil.Big)(big.NewInt(params.GWei + 1))
		if _, err := api.FillTransaction(ctx, wrong); !errors.Is(err, core.ErrTransferPrice) {
			t.Fatal("bad transfer price", n, err)
		}
		data := hexutil.Bytes{1}
		call := args
		call.Input = &data
		if result, err := api.FillTransaction(ctx, call); err != nil || result.Tx.GasPrice().Int64() != 3*params.GWei {
			t.Fatal("fee oracle", n, err)
		}
		if n >= 400199 {
			kind := hexutil.Uint64(eth.DynamicFeeTxType)
			args.Type = &kind
			result, err := api.FillTransaction(ctx, args)
			if err != nil || result.Tx.Type() != 2 || result.Tx.GasPrice().Int64() != want || result.Tx.Typed().GasTipCap().Int64() != want {
				t.Fatal("dynamic defaults", n, err)
			}
		}
		if n >= 400399 {
			ref := rpc.BlockNumberOrHashWithNumber(rpc.PendingBlockNumber)
			call := ethapi.CallArgs{To: &to, Gas: &gas, BlobVersionedHashes: []ethcommon.Hash{{1}}, MaxFeePerBlobGas: (*hexutil.Big)(big.NewInt(1))}
			if _, err := ethapi.DoEstimateGas(ctx, b, call, ref, 0); err == nil {
				t.Fatal("blob estimate available", n)
			}
			call.BlobVersionedHashes, call.MaxFeePerBlobGas = nil, nil
			call.GasPrice = price
			if got, err := ethapi.DoEstimateGas(ctx, b, call, ref, 0); err != nil || got != 21000 {
				t.Fatal("transfer estimate above 1 gwei base", n, got, err)
			}
		}
	}
}

// Apply a sponsored 7702 -> 7851 transition, a now-invalid authorization
// and a native PQ payment in one block. The independent importer starts
// from the pre-transition state and receives the RLP block only.
// The pool reads CurrentBlock concurrently. Keep its parent immutable and
// resolve the two in-memory states by root, including the reset to genesis.
type delegationTestChain struct {
	*core.BlockChain
	initial, executed *state.StateDB
}

func (c *delegationTestChain) StateAt(root common.Hash) (*state.StateDB, error) {
	if root == c.CurrentBlock().Root() {
		return c.initial.Copy(), nil
	}
	return c.executed.Copy(), nil
}

func TestEIP7851BlockAndPool(t *testing.T) {
	_, e := traceCallClient(t)
	bc := e.blockchain
	cfg, parent := bc.Config(), bc.CurrentBlock()
	st, err := bc.StateAt(parent.Root())
	if err != nil {
		t.Fatal(err)
	}
	sponsor, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pq, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	signer := types.NewEIP155Signer(cfg.ChainID)
	account := crypto.PubkeyToAddress(owner.PublicKey)
	impl, target := common.HexToAddress("0x19001"), common.HexToAddress("0x19002")
	fee := big.NewInt(params.TransferGasPrice)
	// The pool sees an ordinary account at the parent. At execution time
	// the preceding transactions have installed a payable delegation.
	payment, err := types.SignNativePQTx(types.NewTransaction(0, account, big.NewInt(42), types.TransferGas(types.NativePQTxType), fee, nil), cfg.ChainID, pq)
	if err != nil {
		t.Fatal(err)
	}
	payer, err := types.Sender(signer, payment)
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []common.Address{account, payer, crypto.PubkeyToAddress(sponsor.PublicKey)} {
		st.SetBalance(addr, big.NewInt(params.Ether))
	}
	st.SetCode(impl, common.FromHex("62019002a7fe")) // delegate to target, then halt
	st.SetCode(target, common.FromHex("345f5500"))   // record CALLVALUE in the authority's storage
	st.Finalise(false)
	initial := st.Copy()
	chain := &delegationTestChain{bc, initial, st}
	poolCfg := core.DefaultTxPoolConfig
	poolCfg.Journal = ""
	e.txPool = core.NewTxPool(poolCfg, cfg, chain)
	t.Cleanup(e.txPool.Stop)
	api := ethapi.NewPublicTransactionPoolAPI(e.APIBackend, new(ethapi.AddrLocker))
	var old types.Transactions
	for _, n := range []uint64{0, 1, 3} {
		tx, err := types.SignTx(types.NewTransaction(n, common.HexToAddress("0x234567"), big.NewInt(1), 21000, fee, nil), signer, owner)
		if err != nil {
			t.Fatal(err)
		}
		old = append(old, tx)
	}
	for _, err := range e.txPool.AddRemotesSync(old) {
		if err != nil {
			t.Fatal(err)
		}
	}
	if p, q := e.txPool.Stats(); p != 2 || q != 1 {
		t.Fatal("expected both pending and queued transactions", p, q)
	}
	authorize := func(n uint64, to common.Address) *types.Transaction {
		t.Helper()
		id := uint256.MustFromBig(cfg.ChainID)
		auth, err := eth.SignSetCode(owner, eth.SetCodeAuthorization{ChainID: *id, Nonce: n, Address: ethcommon.Address(to)})
		if err != nil {
			t.Fatal(err)
		}
		unsigned := types.NewTypedTransaction(&eth.SetCodeTx{
			ChainID: id, Nonce: n, To: ethcommon.Address(account), Gas: 200000,
			GasFeeCap: uint256.MustFromBig(fee), GasTipCap: uint256.MustFromBig(fee),
			Value: new(uint256.Int), AuthList: []eth.SetCodeAuthorization{auth},
		})
		tx, err := types.SignTx(unsigned, signer, sponsor)
		if err != nil {
			t.Fatal(err)
		}
		return tx
	}
	txs := types.Transactions{authorize(0, impl), authorize(1, common.Address{}), payment}
	h := parent.Header()
	h.Number, h.ParentHash, h.Time = big.NewInt(1), parent.Hash(), parent.Time()+1000
	h.SetExecutionFees(cfg, parent.Header())
	core.PrepareExecutionState(cfg, h, st)
	gp := new(core.GasPool).AddGas(h.GasLimit)
	var receipts types.Receipts
	want := eth.AddressToEIP7851Delegation(ethcommon.Address(target))
	for i, tx := range txs {
		raw, err := tx.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		hash, err := api.SendRawTransaction(t.Context(), raw)
		if err != nil || hash != tx.Hash() || !e.txPool.Has(hash) {
			t.Fatalf("submit %d: %v", i, err)
		}
		st.Prepare(hash, common.Hash{}, i)
		r, err := core.ApplyTransaction(cfg, bc, nil, gp, st, h, e.txPool.Get(hash), &h.GasUsed, vm.Config{})
		if err != nil || r.Status != types.ReceiptStatusSuccessful {
			t.Fatalf("transaction %d: %v, %v", i, r, err)
		}
		receipts = append(receipts, r)
		if !bytes.Equal(st.GetCode(account), want) || st.GetNonce(account) != 1 {
			t.Fatalf("delegation changed after transaction %d", i)
		}
	}
	if receipts[2].GasUsed >= 90000 {
		t.Fatal("delegated contract was charged a flat transfer fee")
	}
	if st.GetBalance(account).Cmp(big.NewInt(params.Ether+42)) != 0 ||
		st.GetState(account, common.Hash{}) != common.BigToHash(big.NewInt(42)) ||
		st.GetState(target, common.Hash{}) != (common.Hash{}) {
		t.Fatal("payment, balance or execution context changed")
	}
	if _, err := core.ApplyTransaction(cfg, bc, nil, gp, st.Copy(), h, old[1], new(uint64), vm.Config{}); !errors.Is(err, ethcore.ErrSenderNoEOA) {
		t.Fatal("block accepted original ECDSA key", err)
	}
	e.engine.Finalize(bc, h, st, txs, nil, 0)
	proposed := types.NewBlock(h, txs, nil, receipts, new(trie.Trie))
	var block types.Block
	if err := rlp.DecodeBytes(proposed.EncodeToBytes(), &block); err != nil {
		t.Fatal(err)
	}
	replay := initial.Copy()
	got, _, gas, err := bc.Processor().Process(&block, replay, vm.Config{})
	if err != nil || gas != h.GasUsed || replay.IntermediateRoot(true) != block.Root() ||
		types.DeriveSha(got, new(trie.Trie)) != block.ReceiptHash() || !bytes.Equal(replay.GetCode(account), want) {
		t.Fatalf("block replay failed: %v", err)
	}
	e.txPool.ResetHead(h)
	// Once the delegation is canonical, normal contract gas is enough
	// even at admission. Rollback must evict the now-underfunded payment.
	nextPayment, err := types.SignNativePQTx(types.NewTransaction(1, account, big.NewInt(42), 90000, fee, nil), cfg.ChainID, pq)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.txPool.AddLocal(nextPayment); err != nil {
		t.Fatal("delegated contract admission", err)
	}
	for _, tx := range old {
		if e.txPool.Has(tx.Hash()) {
			t.Fatalf("disabled sender nonce %d survived pool reset", tx.Nonce())
		}
	}
	if err := e.txPool.AddLocal(old[1]); !errors.Is(err, ethcore.ErrSenderNoEOA) {
		t.Fatal("pool accepted old key", err)
	}
	e.txPool.ResetHead(parent.Header())
	if e.txPool.Has(nextPayment.Hash()) {
		t.Fatal("stale contract gas limit survived the return to a plain account")
	}
	if err := e.txPool.AddLocal(old[0]); err != nil {
		t.Fatal("original state did not restore sender eligibility", err)
	}
}

func TestTraceCallSelfDelegation(t *testing.T) {
	t.Run("Newchain genesis", func(t *testing.T) {
		client, e := traceCallClient(t)
		checkSelfDelegationRPC(t, client, e, true)
	})
	t.Run("custom fork at block one", func(t *testing.T) {
		client, e := traceCallClientAt(t, big.NewInt(1))
		checkSelfDelegationRPC(t, client, e, false)
	})
}

func checkSelfDelegationRPC(t *testing.T, client *rpc.Client, e *Ethereum, atGenesis bool) {
	t.Helper()
	var forks struct {
		Current, Next *struct{ ActivationBlock uint64 }
	}
	if err := client.Call(&forks, "eth_config"); err != nil || forks.Current == nil || forks.Current.ActivationBlock != 0 ||
		(atGenesis && forks.Next != nil) || (!atGenesis && (forks.Next == nil || forks.Next.ActivationBlock != 1)) {
		t.Fatal("RPC fork schedule", err)
	}
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	a := crypto.PubkeyToAddress(key.PublicKey)
	impl := ethcommon.HexToAddress("0x5501")
	args := map[string]any{"to": a, "gas": "0x20000"}
	overrides := map[string]any{
		a.Hex():    map[string]any{"code": hexutil.Bytes(eth.AddressToEIP7702Delegation(impl))},
		impl.Hex(): map[string]any{"code": "0x615502a7fe"},
	}
	var result struct {
		Failed     bool
		Gas        uint64
		StructLogs []struct{ Op string }
	}
	trace := map[string]any{"stateOverrides": overrides}
	for _, ref := range []string{"latest", "pending"} {
		active := atGenesis || ref == "pending"
		if err := client.Call(&result, "debug_traceCall", args, ref, trace); err != nil || result.Failed == active {
			t.Fatalf("delegation at %s: failed=%v, err=%v", ref, result.Failed, err)
		}
		if active && (result.Gas != 30103 || len(result.StructLogs) != 2 || result.StructLogs[1].Op != "SETSELFDELEGATE") {
			t.Fatalf("delegation trace at %s: %+v", ref, result)
		}
	}
	digest := crypto.Keccak256([]byte("stateful recovery"))
	sig, err := crypto.Sign(digest, key)
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 128)
	copy(payload, digest)
	payload[63] = sig[64] + 27
	copy(payload[64:], sig[:64])
	// This in-process RPC fixture has no miner to supply a gas ceiling.
	recovery := map[string]any{"to": common.HexToAddress("0x01"), "data": hexutil.Bytes(payload), "gas": "0x20000"}
	overrides[a.Hex()] = map[string]any{"code": hexutil.Bytes(eth.AddressToEIP7851Delegation(impl))}
	for _, ref := range []string{"latest", "pending"} {
		want := "0x"
		if !atGenesis && ref == "latest" {
			want = common.BytesToHash(a.Bytes()).Hex()
		}
		var got string
		if err := client.Call(&got, "eth_call", recovery, ref, overrides); err != nil || got != want {
			t.Fatalf("ecrecover at %s: %q, %v", ref, got, err)
		}
	}
	var estimate hexutil.Uint64
	if err := client.Call(&estimate, "eth_estimateGas", recovery); err != nil {
		t.Fatal(err)
	}
	var intrinsic uint64 = 21000
	for _, b := range payload {
		if b == 0 {
			intrinsic += 4
		} else {
			intrinsic += 16
		}
	}
	if uint64(estimate) != intrinsic+6100 {
		t.Fatalf("pending recovery gas %d, want %d", estimate, intrinsic+6100)
	}
	st, err := e.blockchain.State()
	if err != nil || st.GetNonce(a) != 0 || len(st.GetCode(a)) != 0 {
		t.Fatal("RPC simulation leaked into canonical state", err)
	}
}
