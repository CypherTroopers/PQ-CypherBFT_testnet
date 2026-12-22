//go:build dualaccount

package eth

import (
	"bytes"
	"crypto/mldsa"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/common/hexutil"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/state"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/core/vm"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/internal/ethapi"
	"github.com/cypherium/cypher/rlp"
	"github.com/cypherium/cypher/trie"
	"github.com/ethereum/go-ethereum/accounts/abi"
	ethcommon "github.com/ethereum/go-ethereum/common"
)

// Only the funded parent state is synthetic. The pool, RPC decoder,
// transaction processor and imported block use the normal execution paths.
type dualPoolChain struct {
	*core.BlockChain
	initial *state.StateDB
	head    *types.Block
}

func (c dualPoolChain) CurrentBlock() *types.Block { return c.head }

func (c dualPoolChain) StateAt(common.Hash) (*state.StateDB, error) {
	return c.initial.Copy(), nil
}

// Run after make dual-wallet. Both contracts are created with signed Newchain
// transactions using the same bytecode as the local MetaMask client.
func TestEVMDualAccount(t *testing.T) {
	client, e := traceCallClient(t)
	e.config.RPCGasCap = 16_777_216
	cfg := e.blockchain.Config()
	parent := e.blockchain.CurrentBlock()
	st, err := e.blockchain.StateAt(parent.Root())
	if err != nil {
		t.Fatal(err)
	}
	h := parent.Header()
	h.ParentHash, h.Number, h.Time = parent.Hash(), big.NewInt(1), parent.Time()+1000
	h.SetExecutionFees(cfg, parent.Header())
	signer := types.NewEIP155Signer(cfg.ChainID)
	ec, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pq, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	owner := crypto.PubkeyToAddress(ec.PublicKey)
	public := pq.PublicKey().Bytes()
	st.SetBalance(owner, new(big.Int).Exp(big.NewInt(10), big.NewInt(22), nil))
	// SSTORE(0, calldataload(0)) and a reverting contract.
	target, fail := common.HexToAddress("0x11001"), common.HexToAddress("0x11002")
	st.SetCode(target, common.FromHex("0x5f355f5500"))
	st.SetCode(fail, common.FromHex("0x5f5ffd"))
	st.Finalise(false)
	initial := st.Copy()
	poolConfig := core.DefaultTxPoolConfig
	poolConfig.Journal = ""
	e.txPool = core.NewTxPool(poolConfig, cfg, dualPoolChain{e.blockchain, initial, parent})
	t.Cleanup(func() { e.txPool.Stop() })
	api := ethapi.NewPublicTransactionPoolAPI(e.APIBackend, new(ethapi.AddrLocker))
	core.PrepareExecutionState(cfg, h, st)
	load := func(name string) (abi.ABI, []byte) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("../build/bin/dual", name+".json"))
		if err != nil {
			t.Fatal("run make dual-wallet", err)
		}
		var artifact struct {
			ABI      json.RawMessage
			Bytecode hexutil.Bytes
		}
		if err := json.Unmarshal(data, &artifact); err != nil {
			t.Fatal(err)
		}
		contract, err := abi.JSON(bytes.NewReader(artifact.ABI))
		if err != nil {
			t.Fatal(err)
		}
		return contract, artifact.Bytecode
	}
	pack := func(a abi.ABI, name string, args ...any) []byte {
		t.Helper()
		b, err := a.Pack(name, args...)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var pending types.Transactions
	var receipts types.Receipts
	gp := new(core.GasPool).AddGas(h.GasLimit)
	submit := func(to common.Address, value int64, input []byte, success bool) *types.Receipt {
		t.Helper()
		nonce := st.GetNonce(owner)
		var tx *types.Transaction
		if to == (common.Address{}) {
			tx = types.NewContractCreation(nonce, big.NewInt(value), 16_000_000, big.NewInt(2e9), input)
		} else {
			tx = types.NewTransaction(nonce, to, big.NewInt(value), 4_000_000, big.NewInt(2e9), input)
		}
		signed, err := types.SignTx(tx, signer, ec)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := signed.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		hash, err := api.SendRawTransaction(t.Context(), raw)
		if err != nil || hash != signed.Hash() {
			t.Fatal("signed transaction admission", err)
		}
		wire := e.txPool.Get(hash)
		if wire == nil || wire.Hash() != hash {
			t.Fatal("transaction missing from the pool")
		}
		st.Prepare(wire.Hash(), common.Hash{}, len(pending))
		r, err := core.ApplyTransaction(cfg, e.blockchain, nil, gp, st, h, wire, &h.GasUsed, vm.Config{})
		if err != nil {
			t.Fatal(err)
		}
		if (r.Status == types.ReceiptStatusSuccessful) != success {
			t.Fatalf("tx %d to %s status %d, gas %d", nonce, to, r.Status, r.GasUsed)
		}
		pending = append(pending, wire)
		receipts = append(receipts, r)
		return r
	}
	replay := func() *types.Block {
		t.Helper()
		// Round-trip the signed operations exactly as a later node receives them.
		e.engine.Finalize(e.blockchain, h, st, pending, nil, 0)
		proposed := types.NewBlock(h, pending, nil, receipts, new(trie.Trie))
		encoded, err := rlp.EncodeToBytes(proposed)
		if err != nil {
			t.Fatal(err)
		}
		var imported types.Block
		if err := rlp.DecodeBytes(encoded, &imported); err != nil {
			t.Fatal(err)
		}
		processor := core.NewStateProcessor(cfg, e.blockchain, e.engine)
		replayed, _, gas, err := processor.Process(&imported, initial, vm.Config{})
		if err != nil || gas != h.GasUsed || len(replayed) != len(receipts) || initial.IntermediateRoot(true) != proposed.Root() {
			t.Fatal("importing dual operations produced different state or gas", err)
		}
		if types.DeriveSha(replayed, new(trie.Trie)) != proposed.ReceiptHash() {
			t.Fatal("receipt root changed on replay")
		}
		t.Logf("matched state, gas and receipts for %d signed transactions after block replay", len(pending))
		rawdb.WriteBlock(e.chainDb, proposed)
		rawdb.WriteCanonicalHash(e.chainDb, proposed.Hash(), proposed.NumberU64())
		return proposed
	}
	// A transfer recipient is classified using code at the last committed
	// head. The wallet also waits for the deployment receipt before funding.
	nextBlock := func() common.Hash {
		t.Helper()
		parent = replay()
		root, err := st.Commit(true)
		if err != nil || root != parent.Root() {
			t.Fatal("commit mismatch", err)
		}
		st, err = e.blockchain.StateAt(root)
		if err != nil {
			t.Fatal(err)
		}
		e.txPool.Stop()
		initial = st.Copy()
		e.txPool = core.NewTxPool(poolConfig, cfg, dualPoolChain{e.blockchain, initial, parent})
		h = parent.Header()
		h.Number, h.ParentHash, h.Time, h.GasUsed = new(big.Int).Add(parent.Number(), big.NewInt(1)), parent.Hash(), parent.Time()+1000, 0
		h.SetExecutionFees(cfg, parent.Header())
		core.PrepareExecutionState(cfg, h, st)
		pending, receipts, gp = nil, nil, new(core.GasPool).AddGas(h.GasLimit)
		return parent.Hash()
	}
	epABI, entryCode := load("EntryPoint")
	accABI, accountCode := load("DualAccount")
	entryReceipt := submit(common.Address{}, 0, entryCode, true)
	entry := entryReceipt.ContractAddress
	accountReceipt := submit(common.Address{}, 0, append(accountCode, pack(accABI, "", ethcommon.Address(entry), ethcommon.Address(owner), public)...), true)
	account := accountReceipt.ContractAddress
	if st.GetCodeSize(account) == 0 || st.GetCodeSize(entry) == 0 {
		t.Fatal("missing account or EntryPoint")
	}
	t.Logf("deployment gas: EntryPoint %d, account %d", entryReceipt.GasUsed, accountReceipt.GasUsed)
	nextBlock()
	submit(account, 1e18, nil, true)
	destination := common.HexToAddress("0xabc123")
	transfer := pack(accABI, "execute", ethcommon.Address(destination), big.NewInt(123), []byte{})
	submit(account, 0, transfer, false) // Even the owner may not call execute directly.
	if st.GetBalance(destination).Sign() != 0 {
		t.Fatal("direct transfer succeeded")
	}

	ref := nextBlock().Hex()
	query := func(data []byte) common.Hash {
		t.Helper()
		var result common.Hash
		if err := client.Call(&result, "eth_call", map[string]string{"to": entry.Hex(), "data": hexutil.Encode(data)}, ref); err != nil {
			t.Fatal(err)
		}
		return result
	}
	type userOp struct {
		Sender                      ethcommon.Address
		Nonce                       *big.Int
		InitCode, CallData          []byte
		AccountGasLimits            [32]byte
		PreVerificationGas          *big.Int
		GasFees                     [32]byte
		PaymasterAndData, Signature []byte
	}
	pair := func(a, b int64) [32]byte {
		return [32]byte(common.BigToHash(new(big.Int).Add(new(big.Int).Lsh(big.NewInt(a), 128), big.NewInt(b))))
	}
	op := userOp{Sender: ethcommon.Address(account), Nonce: new(big.Int), CallData: transfer,
		AccountGasLimits: pair(120000, 150000), PreVerificationGas: big.NewInt(240000), GasFees: pair(1e9, 2e9)}
	if query(pack(epABI, "getNonce", op.Sender, new(big.Int))) != (common.Hash{}) {
		t.Fatal("initial nonce")
	}
	handle := func(o userOp) []byte { return pack(epABI, "handleOps", []userOp{o}, ethcommon.Address(owner)) }
	sign := func(o *userOp, key *mldsa.PrivateKey) common.Hash {
		t.Helper()
		hash := query(pack(epABI, "getUserOpHash", *o))
		sig, err := crypto.Sign(hash[:], ec)
		if err != nil {
			t.Fatal(err)
		}
		pqSig, err := crypto.SignEVMDual(hash, owner, sig, key)
		if err != nil {
			t.Fatal(err)
		}
		o.Signature = bytes.Join([][]byte{sig, key.PublicKey().Bytes(), pqSig}, nil)
		return hash
	}
	hash := sign(&op, pq)
	// Verification and simulation exercise the same precompile with overrides.
	trace := func(o userOp, valid bool) {
		t.Helper()
		var frame struct {
			Error  string
			Output string
		}
		args := map[string]string{"from": owner.Hex(), "to": entry.Hex(), "data": hexutil.Encode(handle(o)), "gas": "0x3d0900"}
		opts := map[string]any{"tracer": "callTracer", "stateOverrides": map[string]any{}}
		if err := client.Call(&frame, "debug_traceCall", args, ref, opts); err != nil {
			t.Fatal(err)
		}
		if valid && frame.Error != "" || !valid && (frame.Error == "" || !strings.Contains(frame.Output, "41413234")) {
			out := common.FromHex(frame.Output)
			if len(out) >= 104 {
				t.Fatalf("expected valid=%t or AA24, got %q with status %q", valid, frame.Error, out[100:104])
			}
			t.Fatalf("expected valid=%t or AA24, got %q", valid, frame.Error)
		}
	}
	trace(op, true)
	bad := op
	bad.Signature = bytes.Clone(op.Signature)
	bad.Signature[len(bad.Signature)-1] ^= 1
	trace(bad, false)
	before := new(big.Int).Set(st.GetBalance(account))
	reject := func(o userOp) {
		t.Helper()
		submit(entry, 0, handle(o), false)
		if st.GetBalance(account).Cmp(before) != 0 || st.GetBalance(destination).Sign() != 0 {
			t.Fatal("failed validation modified account funds")
		}
	}
	reject(bad)
	for _, s := range [][]byte{nil, op.Signature[:65], op.Signature[65:], append(bytes.Clone(op.Signature), 0)} {
		bad = op
		bad.Signature = s
		reject(bad)
	}
	for _, i := range []int{0, 64, 65} {
		bad = op
		bad.Signature = bytes.Clone(op.Signature)
		bad.Signature[i] ^= 1
		reject(bad)
	}
	bad = op
	bad.CallData = pack(accABI, "execute", ethcommon.Address(destination), big.NewInt(124), []byte{})
	reject(bad)
	bad = op
	bad.GasFees = pair(1e9, 3e9)
	reject(bad)
	bad = op
	other, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	sign(&bad, other) // A matching signature from a different PQ key must fail.
	reject(bad)

	checkEvent := func(receipt *types.Receipt, hash common.Hash, success bool) {
		t.Helper()
		event := epABI.Events["UserOperationEvent"]
		for _, log := range receipt.Logs {
			if log.Address == entry && len(log.Topics) == 4 && log.Topics[0] == common.Hash(event.ID) && log.Topics[1] == hash && log.Topics[2] == account.Hash() {
				values, err := event.Inputs.NonIndexed().Unpack(log.Data)
				if err != nil || len(values) != 4 || values[1] != success {
					t.Fatal("UserOperationEvent success mismatch", err)
				}
				return
			}
		}
		t.Fatal("missing UserOperationEvent")
	}
	r := submit(entry, 0, handle(op), true)
	checkEvent(r, hash, true)
	if st.GetBalance(destination).Cmp(big.NewInt(123)) != 0 {
		t.Fatal("transfer missing")
	}
	t.Logf("signed CPH transfer gas %d", r.GasUsed)
	submit(entry, 0, handle(op), false)
	if st.GetBalance(destination).Cmp(big.NewInt(123)) != 0 {
		t.Fatal("nonce replay")
	}
	op.Nonce = big.NewInt(1)
	value := common.HexToHash("0x1234")
	op.CallData = pack(accABI, "execute", ethcommon.Address(target), new(big.Int), value[:])
	hash = sign(&op, pq)
	r = submit(entry, 0, handle(op), true)
	checkEvent(r, hash, true)
	if st.GetState(target, common.Hash{}) != value {
		t.Fatal("contract storage unchanged")
	}
	t.Logf("signed contract call gas %d", r.GasUsed)
	op.Nonce = big.NewInt(2)
	op.CallData = pack(accABI, "execute", ethcommon.Address(fail), new(big.Int), []byte{})
	hash = sign(&op, pq)
	// A successful outer receipt can contain a failed operation.
	checkEvent(submit(entry, 0, handle(op), true), hash, false)

	replay()

}
