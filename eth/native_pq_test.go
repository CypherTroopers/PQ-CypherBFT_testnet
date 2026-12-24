package eth

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/common/hexutil"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/state"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/core/vm"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/internal/ethapi"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/rlp"
	"github.com/cypherium/cypher/rpc"
	"github.com/cypherium/cypher/trie"
	ethcommon "github.com/ethereum/go-ethereum/common"
	ethcore "github.com/ethereum/go-ethereum/core"
	eth "github.com/ethereum/go-ethereum/core/types"
	leanpq "leanvm.org/go"
)

// Give the regular pool an in-memory parent with funded test accounts.
type pqTestParent struct {
	*core.BlockChain
	head    *types.Block
	initial *state.StateDB
}

func (p pqTestParent) CurrentBlock() *types.Block                  { return p.head }
func (p pqTestParent) StateAt(common.Hash) (*state.StateDB, error) { return p.initial.Copy(), nil }

// Exercise the wire decoder as well as native and migrated receipt fields.
func checkBlockReceipts(t *testing.T, client *rpc.Client, block *types.Block) func(int, map[string]interface{}) {
	t.Helper()
	var raw []json.RawMessage
	if err := client.Call(&raw, "eth_getBlockReceipts", block.Hash()); err != nil || len(raw) != len(block.Transactions()) {
		t.Fatalf("block %d: %d receipts: %v", block.NumberU64(), len(raw), err)
	}
	return func(i int, single map[string]interface{}) {
		t.Helper()
		want, err := json.Marshal(single)
		if err != nil || !bytes.Equal(raw[i], want) {
			t.Fatalf("individual and bulk receipts disagree at block %d index %d: %v", block.NumberU64(), i, err)
		}
		var receipt types.Receipt
		tx := block.Transactions()[i]
		if err := json.Unmarshal(raw[i], &receipt); err != nil || receipt.Type != tx.Type() || receipt.TxHash != tx.Hash() || receipt.TransactionIndex != uint(i) {
			t.Fatalf("receipt decoding at block %d index %d: %v", block.NumberU64(), i, err)
		}
	}
}

func TestNativePQTransferEstimates(t *testing.T) {
	client, e := traceCallClientWithForks(t, nil, common.Big0, common.Big0)
	e.config.RPCGasCap = 50_000_000
	recipient := common.HexToAddress("0x21345")
	for kind := byte(0x44); kind <= 0x4d; kind++ {
		// The in-process backend has no miner to supply a pending gas ceiling.
		args := map[string]any{"to": recipient, "gas": "0x1000000", "pqType": hexutil.Uint64(kind)}
		var gas hexutil.Uint64
		if err := client.Call(&gas, "eth_estimateGas", args); err != nil || uint64(gas) != types.TransferGas(kind) {
			t.Fatalf("estimate %#x: %d %v", kind, gas, err)
		}
		var trace struct{ Gas uint64 }
		if err := client.Call(&trace, "debug_traceCall", args, "latest"); err != nil || trace.Gas != uint64(gas) {
			t.Fatalf("trace %#x: %d %v", kind, trace.Gas, err)
		}
		args["gas"] = gas - 1
		var output hexutil.Bytes
		if err := client.Call(&output, "eth_call", args, "latest"); err == nil {
			t.Fatalf("simulated underfunded gas limit %#x", kind)
		}
	}
	for _, invalid := range []string{"0x0", "0x6", "0x4e", "0x144"} {
		var gas hexutil.Uint64
		if err := client.Call(&gas, "eth_estimateGas", map[string]any{"to": recipient, "gas": "0x1000000", "pqType": invalid}); err == nil {
			t.Fatalf("accepted pqType %s", invalid)
		}
	}
	// ECDSA, a precompile and an empty-calldata contract retain normal EVM gas.
	for _, tc := range []struct {
		to   common.Address
		hint bool
		code string
		gas  uint64
	}{
		{recipient, false, "", 21000},
		{common.HexToAddress("0x04"), true, "", 21015},
		{recipient, true, "0x60015000", 21005},
	} {
		args := map[string]any{"to": tc.to}
		if tc.hint {
			args["pqType"] = "0x44"
		}
		opts := map[string]any{}
		if tc.code != "" {
			opts["stateOverrides"] = map[string]any{tc.to.Hex(): map[string]any{"code": tc.code}}
		}
		var trace struct{ Gas uint64 }
		if err := client.Call(&trace, "debug_traceCall", args, "latest", opts); err != nil || trace.Gas != tc.gas {
			t.Fatalf("normal execution gas at %s: %d %v", tc.to.Hex(), trace.Gas, err)
		}
	}
}

// Exercise all 110 directed pairs and 11 self-transfers, both kinds of
// Ethereum envelopes and each of the single-signature PQ envelopes.
func TestNativePQSharedLedger(t *testing.T) {
	client, e := traceCallClient(t)
	bc := e.blockchain
	cfg := bc.Config()
	if !cfg.IsNativePQ(big.NewInt(0)) || params.LegacyMainnetChainConfig.IsNativePQ(big.NewInt(0)) {
		t.Fatal("genesis activation")
	}
	ec, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ml, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	lean, err := leanpq.GenerateSphincsSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	defer lean.Close()
	_, slh, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)
	if err != nil {
		t.Fatal(err)
	}
	keys := []any{ec, ml, lean, &slh}
	kinds := []byte{2, types.NativePQTxType, types.LeanSphincsTxType, types.SLHDSATxType}
	for _, kind := range []byte{types.Falcon512TxType, types.Falcon1024TxType, types.MAYO1TxType, types.SQIsignLevel1TxType, types.SQIsignLevel5TxType} {
		key, err := types.GenerateExperimentalPQKey(kind)
		if err != nil {
			t.Fatal(err)
		}
		defer key.Close()
		kinds = append(kinds, kind)
		keys = append(keys, key)
	}
	for _, p := range []struct {
		kind   byte
		params mldsa.Parameters
	}{{types.MLDSA65TxType, mldsa.MLDSA65()}, {types.MLDSA87TxType, mldsa.MLDSA87()}} {
		key, err := mldsa.GenerateKey(p.params)
		if err != nil {
			t.Fatal(err)
		}
		kinds = append(kinds, p.kind)
		keys = append(keys, key)
	}
	signer := types.NewEIP155Signer(cfg.ChainID)
	parent := bc.CurrentBlock()
	st, err := bc.StateAt(parent.Root())
	if err != nil {
		t.Fatal(err)
	}
	price := big.NewInt(params.TransferGasPrice)
	addresses := []common.Address{crypto.PubkeyToAddress(ec.PublicKey)}
	for i, key := range keys[1:] {
		tx, err := types.SignNativePQTx(types.NewTransaction(0, addresses[0], nil, 21000, price, nil), cfg.ChainID, key)
		if err != nil {
			t.Fatal(err)
		}
		pub, _ := tx.NativePQSignature()
		addr, err := types.NativePQAddress(kinds[i+1], pub)
		if err != nil {
			t.Fatal(err)
		}
		addresses = append(addresses, addr)
	}
	for _, addr := range addresses {
		st.SetBalance(addr, new(big.Int).Mul(big.NewInt(500), big.NewInt(params.Ether)))
	}
	reverter := common.HexToAddress("0x70007")
	st.SetCode(reverter, common.FromHex("0x5f5ffd"))
	st.Finalise(false)
	api := ethapi.NewPublicTransactionPoolAPI(e.APIBackend, new(ethapi.AddrLocker))
	pool := core.DefaultTxPoolConfig
	pool.Journal = ""
	var initial *state.StateDB
	var h *types.Header
	var gp *core.GasPool
	var pending types.Transactions
	var receipts types.Receipts
	start := func() {
		initial = st.Copy()
		h = parent.Header()
		h.Number, h.ParentHash, h.Time, h.GasUsed = new(big.Int).Add(parent.Number(), big.NewInt(1)), parent.Hash(), parent.Time()+1000, 0
		h.SetExecutionFees(cfg, parent.Header())
		gp = new(core.GasPool).AddGas(h.GasLimit)
		if e.txPool != nil {
			e.txPool.Stop()
		}
		e.txPool = core.NewTxPool(pool, cfg, pqTestParent{bc, parent, initial})
		pending, receipts = nil, nil
		core.PrepareExecutionState(cfg, h, st)
	}
	start()
	t.Cleanup(func() { e.txPool.Stop() })
	sign := func(i int, to *common.Address, value *big.Int, gas uint64, fee *big.Int, data []byte) *types.Transaction {
		t.Helper()
		nonce := st.GetNonce(addresses[i])
		var unsigned, signed *types.Transaction
		if to == nil {
			unsigned = types.NewContractCreation(nonce, value, gas, fee, data)
		} else {
			unsigned = types.NewTransaction(nonce, *to, value, gas, fee, data)
		}
		var err error
		if i == 0 {
			if to != nil && len(data) == 0 {
				unsigned = types.NewTypedTransaction(&eth.DynamicFeeTx{ChainID: cfg.ChainID, Nonce: nonce, GasTipCap: fee, GasFeeCap: fee, Gas: gas, To: (*ethcommon.Address)(to), Value: value})
			}
			signed, err = types.SignTx(unsigned, signer, ec)
		} else {
			signed, err = types.SignNativePQTx(unsigned, cfg.ChainID, keys[i])
		}
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	submit := func(i int, tx *types.Transaction, success bool) *types.Receipt {
		t.Helper()
		raw, err := tx.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		hash, err := api.SendRawTransaction(t.Context(), raw)
		if err != nil || hash != tx.Hash() {
			t.Fatalf("pool %d at nonce %d: %v", i, tx.Nonce(), err)
		}
		got := e.txPool.Get(hash)
		if got == nil {
			t.Fatal("missing from pool")
		}
		from, err := types.Sender(signer, got)
		if err != nil || from != addresses[i] {
			t.Fatal("pool sender", err)
		}
		rpcTx, err := api.GetTransactionByHash(t.Context(), hash)
		if err != nil || rpcTx == nil || rpcTx.From != from || byte(rpcTx.Type) != tx.Type() {
			t.Fatal("pending RPC", err)
		}
		if i != 0 {
			packed, err := json.Marshal(rpcTx)
			if err != nil {
				t.Fatal(err)
			}
			// Blockscout's transaction converter accepts explicit nulls
			// for absent ECDSA values. Omitted keys break its import.
			var fields map[string]json.RawMessage
			if err = json.Unmarshal(packed, &fields); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"v", "r", "s"} {
				if string(fields[name]) != "null" {
					t.Fatalf("expected explicit null for PQ RPC field %s", name)
				}
			}
			var read types.Transaction
			if err = json.Unmarshal(packed, &read); err != nil || read.Hash() != hash || rpcTx.V != nil || rpcTx.R != nil || rpcTx.S != nil {
				t.Fatal("RPC envelope", err)
			}
			if _, err := types.Sender(signer, &read); err != nil {
				t.Fatal(err)
			}
		}
		st.Prepare(hash, common.Hash{}, len(pending))
		r, err := core.ApplyTransaction(cfg, bc, nil, gp, st, h, got, &h.GasUsed, vm.Config{})
		if err != nil || (r.Status == types.ReceiptStatusSuccessful) != success || r.Type != tx.Type() {
			t.Fatal("execution", err)
		}
		pending = append(pending, got)
		receipts = append(receipts, r)
		return r
	}
	var accountIndex supplyAccountIndex
	finish := func() {
		t.Helper()
		e.engine.Finalize(bc, h, st, pending, nil, 0)
		b := types.NewBlock(h, pending, nil, receipts, new(trie.Trie))
		encoded, err := rlp.EncodeToBytes(b)
		if err != nil {
			t.Fatal(err)
		}
		var imported types.Block
		if err := rlp.DecodeBytes(encoded, &imported); err != nil {
			t.Fatal(err)
		}
		if types.DeriveSha(imported.Transactions(), new(trie.Trie)) != b.TxHash() {
			t.Fatal("transaction root")
		}
		processor := core.NewStateProcessor(cfg, bc, e.engine)
		checked := initial.Copy()
		replayed, _, gas, err := processor.Process(&imported, checked, vm.Config{})
		if err != nil || gas != h.GasUsed || len(replayed) != len(receipts) || types.DeriveSha(replayed, new(trie.Trie)) != b.ReceiptHash() {
			t.Fatal("replay", err)
		}
		if checked.IntermediateRoot(true) != b.Root() {
			t.Fatal("state root")
		}
		for _, version := range []int{66, 68, 69} {
			wire, err := encodeReceipts(version, receipts)
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := decodeReceipts(version, wireMsg(t, ReceiptsMsg, []rlp.RawValue{wire}))
			if err != nil || len(decoded) != 1 || types.DeriveSha(types.Receipts(decoded[0]), new(trie.Trie)) != b.ReceiptHash() {
				t.Fatalf("eth/%d receipts: %v", version, err)
			}
		}
		rawdb.WriteBlock(e.chainDb, b)
		rawdb.WriteCanonicalHash(e.chainDb, b.Hash(), b.NumberU64())
		rawdb.WriteReceipts(e.chainDb, b.Hash(), b.NumberU64(), receipts)
		rawdb.WriteTxLookupEntries(e.chainDb, b)
		checkReceipt := checkBlockReceipts(t, client, b)
		for j, tx := range pending {
			sender, err := types.Sender(signer, tx)
			if err != nil {
				t.Fatal(err)
			}
			r, err := api.GetTransactionReceipt(t.Context(), tx.Hash())
			if err != nil || r["from"] != sender || r["type"] != hexutil.Uint64(tx.Type()) || r["gasUsed"] != hexutil.Uint64(receipts[j].GasUsed) {
				t.Fatal("receipt RPC", err)
			}
			checkReceipt(j, r)
			if tx.To() == nil && r["contractAddress"] != receipts[j].ContractAddress {
				t.Fatal("stored creation address")
			}
			record, err := api.GetTransactionByHash(t.Context(), tx.Hash())
			if err != nil || record == nil || record.From != sender || record.Hash != tx.Hash() || record.BlockHash == nil || *record.BlockHash != b.Hash() || record.GasPrice.ToInt().Cmp(tx.GasPrice()) != 0 {
				t.Fatal("confirmed transaction RPC", err)
			}
			raw, err := api.GetRawTransactionByHash(t.Context(), tx.Hash())
			if err != nil || crypto.Keccak256Hash(raw) != tx.Hash() {
				t.Fatal("raw RPC", err)
			}
		}
		root, err := st.Commit(true)
		if err != nil || root != b.Root() {
			t.Fatal("commit", err)
		}
		st, err = bc.StateAt(root)
		if err != nil {
			t.Fatal(err)
		}
		counts, err := accountIndex.snapshot(t.Context(), bc, b)
		if err != nil {
			t.Fatal("mixed signature counts", err)
		}
		for _, label := range supplySchemes {
			if counts[label] != 1 {
				t.Fatalf("block %d: expected one sender per scheme, got %v", b.NumberU64(), counts)
			}
		}
		parent = b
		t.Logf("block %d, %d transactions, gas %d, matched state and receipt roots", b.NumberU64(), len(pending), gas)
	}

	amount := new(big.Int).Mul(big.NewInt(100), big.NewInt(params.Ether))
	wantGas := []uint64{21000, 709875, 1287000, 1488750, 303188, 586313, 370125, 62813, 117750, 996563, 1363688}
	var totalGas uint64
	for i := range addresses {
		if types.TransferGas(kinds[i]) != wantGas[i] {
			t.Fatalf("wrong transfer tariff for scheme %#x", kinds[i])
		}
		totalGas += wantGas[i] * uint64(len(addresses))
		if i != 0 {
			for _, limit := range []uint64{params.TxGas, wantGas[i] - 1} {
				short := sign(i, &addresses[0], amount, limit, price, nil)
				if err := e.txPool.AddRemote(short); !errors.Is(err, core.ErrIntrinsicGas) {
					t.Fatalf("pool accepted gas %d for %#x: %v", limit, kinds[i], err)
				}
				if _, err := core.ApplyTransaction(cfg, bc, nil, gp, st.Copy(), h, short, new(uint64), vm.Config{}); !errors.Is(err, core.ErrIntrinsicGas) {
					t.Fatalf("block accepted gas %d for %#x: %v", limit, kinds[i], err)
				}
			}
			badPrice := sign(i, &addresses[0], amount, wantGas[i], big.NewInt(2e9), nil)
			if err := e.txPool.AddRemote(badPrice); !errors.Is(err, core.ErrTransferPrice) {
				t.Fatal("transfer price", err)
			}
			if _, err := core.ApplyTransaction(cfg, bc, nil, gp, st.Copy(), h, badPrice, new(uint64), vm.Config{}); !errors.Is(err, core.ErrTransferPrice) {
				t.Fatal("block price", err)
			}
			raw, _ := sign(i, &addresses[0], amount, wantGas[i], price, nil).MarshalBinary()
			raw[len(raw)-1] ^= 1
			var invalid types.Transaction
			if err := invalid.UnmarshalBinary(raw); err != nil {
				t.Fatal(err)
			}
			if _, err := api.SendRawTransaction(t.Context(), raw); err == nil {
				t.Fatal("bad signature entered pool")
			}
			if _, err := core.ApplyTransaction(cfg, bc, nil, gp, st.Copy(), h, &invalid, new(uint64), vm.Config{}); err == nil {
				t.Fatal("bad signature executed")
			}
			foreign := *cfg
			foreign.PQActivationKeyHeight = nil
			valid := sign(i, &addresses[0], amount, wantGas[i], price, nil)
			if _, err := core.ApplyTransaction(&foreign, bc, nil, gp, st.Copy(), h, valid, new(uint64), vm.Config{}); err == nil {
				t.Fatal("disabled transaction executed")
			}
		}
	}
	// Every round interleaves all signature types in nonce order. The first
	// round pays fees only, since a self-transfer preserves the principal.
	for round := range addresses {
		for i, from := range addresses {
			j := (i + round) % len(addresses)
			to := addresses[j]
			before := new(big.Int).Set(st.GetBalance(from))
			receiver := new(big.Int).Set(st.GetBalance(to))
			// Over-provision all but the first round and check the refund.
			fee := new(big.Int).Mul(new(big.Int).SetUint64(wantGas[i]), price)
			send := sign(i, &to, amount, wantGas[i]+uint64(round), price, nil)
			r := submit(i, send, true)
			before.Sub(before, fee)
			if i == j {
				receiver.Sub(receiver, fee)
			} else {
				before.Sub(before, amount)
				receiver.Add(receiver, amount)
			}
			if r.GasUsed != wantGas[i] || st.GetBalance(from).Cmp(before) != 0 || st.GetBalance(to).Cmp(receiver) != 0 || st.GetNonce(from) != send.Nonce()+1 {
				t.Fatalf("balance or fee %d -> %d", i, j)
			}
			if _, err := core.ApplyTransaction(cfg, bc, nil, gp, st.Copy(), h, send, new(uint64), vm.Config{}); !errors.Is(err, core.ErrNonceTooLow) {
				t.Fatalf("replayed nonce: %v", err)
			}
			t.Logf("%#x -> %#x: 100 BFT, gas %d, fee %s wei", kinds[i], kinds[j], r.GasUsed, fee)
		}
	}
	if len(pending) != 121 || h.GasUsed != totalGas {
		t.Fatal("missing transfer or unexpected gas")
	}
	for i, from := range addresses {
		fee := new(big.Int).Mul(new(big.Int).SetUint64(wantGas[i]), price)
		want := new(big.Int).Mul(big.NewInt(500), big.NewInt(params.Ether))
		want.Sub(want, new(big.Int).Mul(fee, big.NewInt(int64(len(addresses)))))
		if want.Cmp(st.GetBalance(from)) != 0 || st.GetNonce(from) != uint64(len(addresses)) {
			t.Fatal("final sender balance or nonce")
		}
	}
	testPooledTransactionExchange(t, pending)
	finish()
	start()
	// The init code returns a contract which records CALLER, ORIGIN and
	// the first calldata word, then emits one log.
	runtime := common.FromHex("0x335f55326001555f356002555f5fa000")
	init := append([]byte{0x60, byte(len(runtime)), 0x60, 10, 0x5f, 0x39, 0x60, byte(len(runtime)), 0x5f, 0xf3}, runtime...)
	var contracts []common.Address
	var deploymentGas, callGas uint64
	for i, from := range addresses {
		create := sign(i, nil, big.NewInt(7), 300000, price, init)
		r := submit(i, create, true)
		addr := crypto.CreateAddress(from, create.Nonce())
		if r.ContractAddress != addr || !bytes.Equal(st.GetCode(addr), runtime) || st.GetBalance(addr).Cmp(big.NewInt(7)) != 0 {
			t.Fatal("CREATE", i)
		}
		if i > 0 && r.GasUsed != deploymentGas {
			t.Fatal("creation gas mismatch")
		}
		deploymentGas = r.GasUsed
		contracts = append(contracts, addr)
	}
	finish()
	start()
	// Every signer calls a contract created by every signer. Gas differs for
	// the initial write and later writes, so compare like-for-like per round.
	for round := range addresses {
		for i, from := range addresses {
			addr := contracts[(i+1+round)%len(contracts)]
			word := common.BigToHash(big.NewInt(42))
			r := submit(i, sign(i, &addr, big.NewInt(3), 200000, price, word[:]), true)
			if st.GetState(addr, common.Hash{}) != from.Hash() || st.GetState(addr, common.BigToHash(big.NewInt(1))) != from.Hash() ||
				st.GetState(addr, common.BigToHash(big.NewInt(2))) != word || len(r.Logs) != 1 || st.GetBalance(addr).Cmp(big.NewInt(10+3*int64(round))) != 0 {
				t.Fatalf("CALL from %d", i)
			}
			if i > 0 && r.GasUsed != callGas {
				t.Fatal("call gas mismatch")
			}
			callGas = r.GasUsed
		}
	}
	for i, from := range addresses {
		before := new(big.Int).Set(st.GetBalance(from))
		fail := submit(i, sign(i, &reverter, big.NewInt(12), 50000, price, []byte{1}), false)
		before.Sub(before, new(big.Int).Mul(price, new(big.Int).SetUint64(fail.GasUsed)))
		if st.GetBalance(from).Cmp(before) != 0 || st.GetBalance(reverter).Sign() != 0 {
			t.Fatal("revert balance", i)
		}
	}
	finish()
	t.Logf("all %d accounts: CREATE %d, repeat CALL %d gas", len(keys), deploymentGas, callGas)

	// Each account contributes an independent sequence with a transfer, a
	// creation and a call. Rotate their order while preserving sender nonces.
	start()
	for pass := range 3 {
		for i := range addresses {
			switch (i + pass) % 3 {
			case 0:
				submit(i, sign(i, &addresses[(i+1)%len(addresses)], amount, wantGas[i], price, nil), true)
			case 1:
				submit(i, sign(i, nil, big.NewInt(7), 300000, price, init), true)
			case 2:
				submit(i, sign(i, &contracts[i], big.NewInt(3), 200000, price, []byte{1}), true)
			}
		}
	}
	finish()
	t.Run("all_signer_sets", func(t *testing.T) {
		testAllSignerSets(t, e, initial, h, pending, len(keys))
	})
}

// Each non-empty subset is a different block built on the same parent.
// Decode before replay so the importing node must verify the signatures
// again, independently of the sender cache used to construct the block.
func testAllSignerSets(t *testing.T, e *Ethereum, parent *state.StateDB, header *types.Header, all types.Transactions, count int) {
	bc := e.blockchain
	processor := core.NewStateProcessor(bc.Config(), bc, e.engine)
	validator := core.NewBlockValidator(bc.Config(), bc, e.engine)
	var blocks, transactions int
	for mask := 1; mask < 1<<count; mask++ {
		var selection types.Transactions
		for i, tx := range all {
			if mask&(1<<(i%count)) != 0 {
				selection = append(selection, tx)
			}
		}
		h := types.CopyHeader(header)
		h.GasUsed = 0
		built := parent.Copy()
		receipts, _, gas, err := processor.Process(types.NewBlock(h, selection, nil, nil, new(trie.Trie)), built, vm.Config{})
		if err != nil || len(receipts) != len(selection) {
			t.Fatalf("set %#x execution: %v", mask, err)
		}
		for i, r := range receipts {
			if r.Status != types.ReceiptStatusSuccessful || r.Type != selection[i].Type() || r.TxHash != selection[i].Hash() {
				t.Fatalf("set %#x receipt %d", mask, i)
			}
		}
		h.GasUsed = gas
		h.Root = built.IntermediateRoot(true)
		block := types.NewBlock(h, selection, nil, receipts, new(trie.Trie))
		wire, err := rlp.EncodeToBytes(block)
		if err != nil {
			t.Fatal(err)
		}
		var imported types.Block
		if err = rlp.DecodeBytes(wire, &imported); err != nil || types.DeriveSha(imported.Transactions(), new(trie.Trie)) != block.TxHash() {
			t.Fatalf("set %#x transaction root: %v", mask, err)
		}
		replayed := parent.Copy()
		got, _, used, err := processor.Process(&imported, replayed, vm.Config{})
		if err != nil {
			t.Fatalf("set %#x replay: %v", mask, err)
		}
		if err = validator.ValidateState(&imported, replayed, got, used); err != nil {
			t.Fatalf("set %#x state: %v", mask, err)
		}
		blocks++
		transactions += len(selection)
	}
	t.Logf("%d signer sets, %d replayed transactions", blocks, transactions)
}

// The wallet supplies only public, signed transactions. Use existing accounts
// with nonzero nonces and state so an accidental migration to a new address,
// or a reset of existing storage, cannot pass this test.
func TestNativePQSetKeyWallet(t *testing.T) {
	dir := os.Getenv("BFT_WALLET_VECTORS")
	if dir == "" {
		t.Skip("run make test-pq for wallet interoperability")
	}
	client, e := traceCallClientWithForks(t, nil, new(big.Int), new(big.Int))
	bc := e.blockchain
	cfg := bc.Config()
	parent := bc.CurrentBlock()
	st, err := bc.StateAt(parent.Root())
	if err != nil {
		t.Fatal(err)
	}
	var head map[string]any
	if err := client.Call(&head, "eth_getBlockByNumber", "latest", false); err != nil || head["setKeyProfile"] != types.SetKeyProfile || head["metaMaskSetKey"] != true {
		t.Fatal("Set-key capability", err)
	}
	type account struct {
		Address common.Address
		Binding hexutil.Bytes
		Vectors []struct {
			Raw  hexutil.Bytes
			Hash common.Hash
		}
	}
	var accounts [10]account
	var balances [10]*big.Int
	for i := range accounts {
		item := &accounts[i]
		b, err := os.ReadFile(filepath.Join(dir, "set-key-"+strconv.Itoa(0x44+i)+".json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, item); err != nil || len(item.Vectors) != 3 || len(item.Binding) != 64 || item.Address == (common.Address{}) {
			t.Fatal("wallet vectors", err)
		}
		balances[i] = big.NewInt(params.Ether)
		st.SetBalance(item.Address, new(big.Int).Set(balances[i]))
		st.SetNonce(item.Address, 3)
		st.SetState(item.Address, common.Hash{}, common.HexToHash("0x42"))
	}
	destination := common.HexToAddress("0x1111111111111111111111111111111111111111")
	contract := common.HexToAddress("0x2222222222222222222222222222222222222222")
	st.SetCode(contract, common.FromHex("0x335f5500")) // store CALLER
	st.Finalise(true)
	pool := core.DefaultTxPoolConfig
	pool.Journal = ""
	api := ethapi.NewPublicTransactionPoolAPI(e.APIBackend, new(ethapi.AddrLocker))
	t.Cleanup(func() {
		if e.txPool != nil {
			e.txPool.Stop()
		}
	})
	slot := common.HexToHash("0x4cf110af0614b7abfdf5bfd60516d2af6541bc1d8bea938b4179b8d8c495c500")
	second := common.BigToHash(new(big.Int).Add(slot.Big(), common.Big1))
	// The same decoded transaction and cached proofs must be evaluated
	// against each chain's activation, block timestamp and current state.
	trial := new(types.Transaction)
	if err := trial.UnmarshalBinary(accounts[0].Vectors[0].Raw); err != nil {
		t.Fatal(err)
	}
	if _, err := types.Sender(types.NewEIP155Signer(cfg.ChainID), trial); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name         string
		enable, meta *big.Int
		timeMS       uint64
		want         error
	}{
		{"off", nil, nil, parent.Time(), ethcore.ErrTxTypeNotSupported},
		{"raw only", common.Big0, nil, parent.Time(), ethcore.ErrTxTypeNotSupported},
		{"pending activation", common.Big0, big.NewInt(2), parent.Time(), ethcore.ErrTxTypeNotSupported},
		{"expired", common.Big0, common.Big0, 2000000001000, core.ErrFrameExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile := *cfg
			profile.SetKeyBlock, profile.MetaMaskSetKeyBlock = tc.enable, tc.meta
			previous := parent.Header()
			previous.Time = tc.timeMS
			h := types.CopyHeader(previous)
			h.Number = common.Big1
			h.SetExecutionFees(&profile, previous)
			tmp := core.NewTxPool(pool, &profile, pqTestParent{bc, types.NewBlockWithHeader(previous), st.Copy()})
			defer tmp.Stop()
			if err := tmp.AddRemote(trial); !errors.Is(err, tc.want) || tmp.Has(trial.Hash()) {
				t.Fatal("pool", err)
			}
			body := types.NewBlock(h, types.Transactions{trial}, nil, nil, new(trie.Trie))
			if err := core.ValidateExecutionBody(&profile, body); !errors.Is(err, tc.want) {
				t.Fatal("body", err)
			}
			if _, err := core.ApplyTransaction(&profile, bc, nil, new(core.GasPool).AddGas(h.GasLimit), st.Copy(), h, trial, &h.GasUsed, vm.Config{}); !errors.Is(err, tc.want) || h.GasUsed != 0 {
				t.Fatal("execution", err)
			}
		})
	}
	var accountIndex supplyAccountIndex
	for phase := 0; phase < 3; phase++ {
		initial := st.Copy()
		h := parent.Header()
		h.Number, h.ParentHash, h.Time, h.GasUsed = new(big.Int).Add(parent.Number(), common.Big1), parent.Hash(), parent.Time()+1000, 0
		h.SetExecutionFees(cfg, parent.Header())
		gp := new(core.GasPool).AddGas(h.GasLimit)
		if e.txPool != nil {
			e.txPool.Stop()
		}
		e.txPool = core.NewTxPool(pool, cfg, pqTestParent{bc, parent, initial})
		core.PrepareExecutionState(cfg, h, st)
		var txs types.Transactions
		var receipts types.Receipts
		for i, acc := range accounts {
			if phase == 0 {
				if _, err := api.SendRawTransaction(t.Context(), acc.Vectors[1].Raw); !errors.Is(err, core.ErrFrameAuthority) {
					t.Fatalf("unregistered key %d: %v", i, err)
				}
			}
			input := acc.Vectors[phase]
			hash, err := api.SendRawTransaction(t.Context(), input.Raw)
			if err != nil || hash != input.Hash {
				t.Fatalf("pool %d/%d: %v", i, phase, err)
			}
			tx := e.txPool.Get(hash)
			if tx == nil || tx.FrameScheme() != byte(0x44+i) || tx.Type() != types.FrameTxType || tx.Nonce() != uint64(phase+3) {
				t.Fatalf("pool metadata %d/%d", i, phase)
			}
			pending, err := api.GetTransactionByHash(t.Context(), hash)
			if err != nil || pending == nil || pending.From != acc.Address || pending.SetKey != (phase == 0) || byte(pending.PQType) != tx.FrameScheme() || !bytes.Equal(pending.FrameRaw, input.Raw) || pending.V != nil {
				t.Fatal("pending RPC", err)
			}
			packed, err := json.Marshal(pending)
			if err != nil {
				t.Fatal(err)
			}
			var read types.Transaction
			if err := json.Unmarshal(packed, &read); err != nil || read.Hash() != hash {
				t.Fatal("JSON round trip", err)
			}
			st.Prepare(hash, common.Hash{}, i)
			r, err := core.ApplyTransaction(cfg, bc, nil, gp, st, h, tx, &h.GasUsed, vm.Config{})
			if err != nil || r.Status != types.ReceiptStatusSuccessful || r.Type != tx.Type() {
				t.Fatalf("execution %d/%d: %v", i, phase, err)
			}
			if phase == 0 && (r.GasUsed < 74200 || r.GasUsed > types.SetKeyGas) || phase == 1 && r.GasUsed != types.TransferGas(tx.FrameScheme()) {
				t.Fatalf("gas %d/%d: %d", i, phase, r.GasUsed)
			}
			if phase == 2 && st.GetState(contract, common.Hash{}) != common.BytesToHash(acc.Address[:]) {
				t.Fatal("CALLER changed")
			}
			balances[i].Sub(balances[i], new(big.Int).Mul(new(big.Int).SetUint64(r.GasUsed), tx.GasPrice()))
			balances[i].Sub(balances[i], tx.Value())
			txs = append(txs, tx)
			receipts = append(receipts, r)
		}
		t.Run("pooled frames "+strconv.Itoa(phase), func(t *testing.T) {
			testPooledTransactionExchange(t, txs)
		})
		e.engine.Finalize(bc, h, st, txs, nil, 0)
		b := types.NewBlock(h, txs, nil, receipts, new(trie.Trie))
		raw, err := rlp.EncodeToBytes(b)
		if err != nil {
			t.Fatal(err)
		}
		var imported types.Block
		if err := rlp.DecodeBytes(raw, &imported); err != nil || types.DeriveSha(imported.Transactions(), new(trie.Trie)) != b.TxHash() {
			t.Fatal("block round trip", err)
		}
		replayed, _, gas, err := bc.Processor().Process(&imported, initial, vm.Config{})
		if err != nil || gas != h.GasUsed || initial.IntermediateRoot(true) != b.Root() || types.DeriveSha(replayed, new(trie.Trie)) != b.ReceiptHash() {
			t.Fatal("block replay", err)
		}
		for _, version := range []int{66, 68, 69} {
			wire, err := encodeReceipts(version, receipts)
			if err != nil {
				t.Fatal(err)
			}
			rs, err := decodeReceipts(version, wireMsg(t, ReceiptsMsg, []rlp.RawValue{wire}))
			if err != nil || len(rs) != 1 || types.DeriveSha(types.Receipts(rs[0]), new(trie.Trie)) != b.ReceiptHash() {
				t.Fatal("receipt sync", version, err)
			}
		}
		rawdb.WriteBlock(e.chainDb, b)
		rawdb.WriteCanonicalHash(e.chainDb, b.Hash(), b.NumberU64())
		rawdb.WriteReceipts(e.chainDb, b.Hash(), b.NumberU64(), receipts)
		rawdb.WriteTxLookupEntries(e.chainDb, b)
		checkReceipt := checkBlockReceipts(t, client, b)
		root, err := st.Commit(true)
		if err != nil || root != b.Root() {
			t.Fatal("commit", err)
		}
		st, err = bc.StateAt(root)
		if err != nil {
			t.Fatal(err)
		}
		for i, acc := range accounts {
			address := acc.Address
			if st.GetBalance(address).Cmp(balances[i]) != 0 || st.GetNonce(address) != uint64(phase+4) ||
				!bytes.Equal(st.GetCode(address), common.FromHex("0xef01010000000000000000000000000000000000008141")) ||
				st.GetState(address, slot) != common.Hash(acc.Binding[:32]) || st.GetState(address, second) != common.Hash(acc.Binding[32:]) ||
				st.GetState(address, common.Hash{}) != common.HexToHash("0x42") {
				t.Fatalf("persisted account %d/%d", i, phase)
			}
			r, err := api.GetTransactionReceipt(t.Context(), txs[i].Hash())
			if err != nil || r["from"] != address || r["type"] != hexutil.Uint64(types.FrameTxType) {
				t.Fatal("receipt RPC", err)
			}
			checkReceipt(i, r)
		}
		counts, err := accountIndex.snapshot(t.Context(), bc, b)
		if err != nil || counts["ECDSA"] != 0 {
			t.Fatal("Set-key retained a former signer", err, counts)
		}
		for i := range accounts {
			if counts[supplySchemes[byte(0x44+i)]] != 1 {
				t.Fatalf("Set-key phase %d: expected one account per PQ scheme, got %v", phase, counts)
			}
		}
		parent = b
		t.Logf("Set-key phase %d: %d transactions, gas %d, replay and committed state matched", phase, len(txs), gas)
	}
	if st.GetBalance(destination).Cmp(big.NewInt(1230)) != 0 || st.GetBalance(contract).Cmp(big.NewInt(1230)) != 0 {
		t.Fatal("recipient balances")
	}
}
