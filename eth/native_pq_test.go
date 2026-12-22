package eth

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"errors"
	"math/big"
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
	"github.com/cypherium/cypher/trie"
	ethcommon "github.com/ethereum/go-ethereum/common"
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

// Exercise a shared ledger with all twelve directed pairs, both kinds of
// Ethereum envelopes and each of the single-signature PQ envelopes.
func TestNativePQSharedLedger(t *testing.T) {
	_, e := traceCallClient(t)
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
		for j, tx := range pending {
			sender, err := types.Sender(signer, tx)
			if err != nil {
				t.Fatal(err)
			}
			r, err := api.GetTransactionReceipt(t.Context(), tx.Hash())
			if err != nil || r["from"] != sender || r["type"] != hexutil.Uint64(tx.Type()) || r["gasUsed"] != hexutil.Uint64(receipts[j].GasUsed) {
				t.Fatal("receipt RPC", err)
			}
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
		parent = b
		t.Logf("block %d, %d transactions, gas %d, matched state and receipt roots", b.NumberU64(), len(pending), gas)
	}

	amount := new(big.Int).Mul(big.NewInt(100), big.NewInt(params.Ether))
	fee := new(big.Int).Mul(big.NewInt(21000), price)
	for i, from := range addresses {
		if i != 0 {
			badPrice := sign(i, &addresses[0], amount, 21000, big.NewInt(2e9), nil)
			if err := e.txPool.AddRemote(badPrice); !errors.Is(err, core.ErrTransferPrice) {
				t.Fatal("transfer price", err)
			}
			if _, err := core.ApplyTransaction(cfg, bc, nil, gp, st.Copy(), h, badPrice, new(uint64), vm.Config{}); !errors.Is(err, core.ErrTransferPrice) {
				t.Fatal("block price", err)
			}
			raw, _ := sign(i, &addresses[0], amount, 21000, price, nil).MarshalBinary()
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
			valid := sign(i, &addresses[0], amount, 21000, price, nil)
			if _, err := core.ApplyTransaction(&foreign, bc, nil, gp, st.Copy(), h, valid, new(uint64), vm.Config{}); err == nil {
				t.Fatal("disabled transaction executed")
			}
		}
		for j, to := range addresses {
			if i == j {
				continue
			}
			before := new(big.Int).Set(st.GetBalance(from))
			receiver := new(big.Int).Set(st.GetBalance(to))
			send := sign(i, &to, amount, 21000, price, nil)
			r := submit(i, send, true)
			before.Sub(before, amount).Sub(before, fee)
			receiver.Add(receiver, amount)
			if r.GasUsed != 21000 || st.GetBalance(from).Cmp(before) != 0 || st.GetBalance(to).Cmp(receiver) != 0 || st.GetNonce(from) != send.Nonce()+1 {
				t.Fatalf("balance or fee %d -> %d", i, j)
			}
			if _, err := core.ApplyTransaction(cfg, bc, nil, gp, st.Copy(), h, send, new(uint64), vm.Config{}); !errors.Is(err, core.ErrNonceTooLow) {
				t.Fatalf("replayed nonce: %v", err)
			}
			t.Logf("%#x -> %#x: 100 BFT, gas %d, fee %s wei", kinds[i], kinds[j], r.GasUsed, fee)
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
	for i, from := range addresses {
		addr := contracts[(i+1)%len(contracts)]
		word := common.BigToHash(big.NewInt(42))
		r := submit(i, sign(i, &addr, big.NewInt(3), 200000, price, word[:]), true)
		if st.GetState(addr, common.Hash{}) != from.Hash() || st.GetState(addr, common.BigToHash(big.NewInt(1))) != from.Hash() ||
			st.GetState(addr, common.BigToHash(big.NewInt(2))) != word || len(r.Logs) != 1 || st.GetBalance(addr).Cmp(big.NewInt(10)) != 0 {
			t.Fatalf("CALL from %d", i)
		}
		if i > 0 && r.GasUsed != callGas {
			t.Fatal("call gas mismatch")
		}
		callGas = r.GasUsed
		before := new(big.Int).Set(st.GetBalance(from))
		fail := submit(i, sign(i, &reverter, big.NewInt(12), 50000, price, []byte{1}), false)
		before.Sub(before, new(big.Int).Mul(price, new(big.Int).SetUint64(fail.GasUsed)))
		if st.GetBalance(from).Cmp(before) != 0 || st.GetBalance(reverter).Sign() != 0 {
			t.Fatal("revert balance", i)
		}
	}
	finish()
	t.Logf("all four accounts: CREATE %d, CALL %d gas", deploymentGas, callGas)
}
