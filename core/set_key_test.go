package core

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"math/big"
	"testing"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/core/vm"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/rlp"
	"github.com/cypherium/cypher/trie"
	ethcommon "github.com/ethereum/go-ethereum/common"
	ethcore "github.com/ethereum/go-ethereum/core"
	eth "github.com/ethereum/go-ethereum/core/types"
	"github.com/holiman/uint256"
	lean "leanvm.org/go"
)

// Independently encode the draft's raw secp256k1 and leanSPHINCS claims.
// The EIP-712 path uses the real browser worker in TestNativePQSetKeyWallet.
func testKeyFrame(t *testing.T, owner *ecdsa.PrivateKey, nonce uint64, current, next *lean.SphincsSecretKey) *types.Transaction {
	t.Helper()
	address := crypto.PubkeyToAddress(owner.PublicKey)
	var signers = []*lean.SphincsSecretKey{current}
	gas, value := types.TransferGas(types.LeanSphincsTxType), uint64(13)
	target := common.HexToAddress("0x21345").Bytes()
	var data []byte
	verifier := common.HexToAddress("0x81a3")
	pub := func(key *lean.SphincsSecretKey) []byte {
		p, err := key.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		return p[:]
	}
	if next != nil {
		signers = append(signers, next)
		gas, value, target = 80000, 0, nil
		data = append(append([]byte{1}, verifier[:]...), pub(next)...)
	}
	encode := func(digest *[40]byte) []byte {
		var frames [][]any
		for _, k := range signers {
			id, fee, width, size := verifier, uint64(23500), 40, uint32(6772)
			var key, proof []byte
			if k == nil {
				id, fee, width, size = common.HexToAddress("0x81a1"), 3000, 32, 65
				key = common.LeftPadBytes(address[:], 32)
			} else {
				key = pub(k)
			}
			flags := uint64(0)
			if digest == nil {
				flags = 64
				proof = binary.BigEndian.AppendUint32(nil, size)
			} else if k == nil {
				sig, err := crypto.Sign(digest[:32], owner)
				if err != nil {
					t.Fatal(err)
				}
				proof = append([]byte{sig[64]}, sig[:64]...)
			} else {
				sig, err := k.Sign(*digest)
				if err != nil {
					t.Fatal(err)
				}
				proof = sig[:]
			}
			claim := append([]byte{byte(len(key)), byte(width)}, key...)
			claim = append(claim, make([]byte, width)...)
			frames = append(frames, []any{uint64(3), flags, id, [2]uint64{fee, 0}, uint64(0), append(claim, proof...)})
		}
		frames = append(frames, []any{uint64(1), uint64(3), []byte{}, [2]uint64{5000, 0}, uint64(0), []byte{}},
			[]any{uint64(2), uint64(0), target, [2]uint64{gas, 0}, value, data})
		payload, err := rlp.EncodeToBytes([]any{uint64(1616666), []uint64{}, nonce, address, frames, [2]uint64{gas * 1000000000, 1000000000}, []uint64{}})
		if err != nil {
			t.Fatal(err)
		}
		return append([]byte{6}, payload...)
	}
	digest := [40]byte(sha3.SumSHAKE256(encode(nil), 40))
	raw := encode(&digest)
	tx := new(types.Transaction)
	if err := tx.UnmarshalBinary(raw); err != nil || tx.Hash() != common.Hash(digest[:32]) || int(tx.Size()) != len(raw) {
		t.Fatal("transaction encoding", err)
	}
	return tx
}

func TestNativePQSetKey(t *testing.T) {
	cfg := *params.MainnetChainConfig
	cfg.SetKeyBlock = big.NewInt(2)
	if cfg.IsSetKey(common.Big1) || !cfg.IsSetKey(big.NewInt(2)) || cfg.IsMetaMaskSetKey(big.NewInt(2)) {
		t.Fatal("fork boundary")
	}
	for _, invalid := range []func(*params.ChainConfig){
		func(c *params.ChainConfig) { c.ChainID = common.Big1 },
		func(c *params.ChainConfig) { c.MetaMaskSetKeyBlock = common.Big1 },
		func(c *params.ChainConfig) { c.SelfDelegationBlock = nil },
		func(c *params.ChainConfig) { c.RNetQUICKeyHeight = nil },
		func(c *params.ChainConfig) { c.SetKeyBlock = big.NewInt(-1) },
	} {
		c := cfg
		invalid(&c)
		if c.CheckConfigForkOrder() == nil {
			t.Fatal("inconsistent Set-key schedule allowed")
		}
	}
	owner, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	account := crypto.PubkeyToAddress(owner.PublicKey)
	key, err := lean.GenerateSphincsSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	second, err := lean.GenerateSphincsSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	register := testKeyFrame(t, owner, 0, nil, key)
	pay := testKeyFrame(t, owner, 1, key, nil)
	rotate := testKeyFrame(t, owner, 2, key, second)
	replaced := testKeyFrame(t, owner, 3, second, nil)
	signer := types.NewEIP155Signer(cfg.ChainID)
	if _, err := types.Sender(types.NewEIP155Signer(big.NewInt(1)), register); !errors.Is(err, types.ErrInvalidChainId) {
		t.Fatal("foreign chain", err)
	}
	if _, err := types.SignTx(pay, signer, owner); err == nil {
		t.Fatal("signed an existing frame as a legacy transaction")
	}
	raw, _ := register.MarshalBinary()
	for _, offset := range []int{1, len(raw) - 1} {
		var changed types.Transaction
		modified := common.CopyBytes(raw)
		modified[offset] ^= 1
		if changed.UnmarshalBinary(modified) == nil {
			if _, err := types.Sender(signer, &changed); err == nil {
				t.Fatal("accepted modified registration")
			}
		}
	}
	if from, err := types.Sender(signer, register); err != nil || from != account {
		t.Fatal("proof", err)
	}
	st := executionState(t)
	st.SetBalance(account, big.NewInt(params.Ether))
	st.Finalise(true)
	head := executionHeader(400600)
	head.Number = big.NewInt(1)
	pool := &TxPool{chainconfig: &cfg, signer: signer, currentState: st, gasPrice: common.Big1, all: newTxLookup(), locals: newAccountSet(signer), pendingNonces: newTxNoncer(st), pending: make(map[common.Address]*txList), queue: make(map[common.Address]*txList)}
	pool.priced = newTxPricedList(pool.all)
	pool.setNextBlock(head)
	apply := func(tx *types.Transaction, expected error) {
		t.Helper()
		balance, nonce, used := new(big.Int).Set(st.GetBalance(account)), st.GetNonce(account), head.GasUsed
		st.Prepare(tx.Hash(), common.Hash{}, 0)
		r, err := ApplyTransaction(&cfg, nil, &head.Coinbase, new(GasPool).AddGas(head.GasLimit), st, head, tx, &head.GasUsed, vm.Config{})
		if expected != nil {
			if !errors.Is(err, expected) || r != nil || nonce != st.GetNonce(account) || balance.Cmp(st.GetBalance(account)) != 0 || used != head.GasUsed {
				t.Fatalf("expected rejection %v, got %v", expected, err)
			}
		} else if err != nil || r.Status != types.ReceiptStatusSuccessful {
			t.Fatal("execution failed", err)
		}
	}
	apply(register, ethcore.ErrTxTypeNotSupported)
	body := types.NewBlock(head, types.Transactions{register}, nil, nil, new(trie.Trie))
	if !errors.Is(ValidateExecutionBody(&cfg, body), ethcore.ErrTxTypeNotSupported) {
		t.Fatal("accepted frame before activation")
	}
	head.Number = big.NewInt(2)
	if err := pool.validateTx(register, false); err != nil {
		t.Fatal(err)
	}
	apply(pay, ErrFrameAuthority)
	old := func(n uint64) *types.Transaction {
		tx, err := types.SignTx(types.NewTransaction(n, common.HexToAddress("0x21345"), common.Big1, 21000, big.NewInt(params.TransferGasPrice), nil), signer, owner)
		if err != nil {
			t.Fatal(err)
		}
		return tx
	}
	put := func(tx *types.Transaction, queue bool) {
		lists := pool.pending
		if queue {
			lists = pool.queue
		}
		if lists[account] == nil {
			lists[account] = newTxList(!queue)
		}
		lists[account].Add(tx, 10)
		pool.all.Add(tx, false)
		pool.priced.Put(tx)
	}
	put(old(0), false)
	put(old(1), false)
	put(old(4), true)
	st.SetCode(account, eth.AddressToEIP7702Delegation(ethcommon.HexToAddress("0x15000")))
	apply(register, ErrFrameAuthority)
	st.SetCode(account, nil)
	st.Finalise(true)
	apply(register, nil)
	if !bytes.Equal(st.GetCode(account), keyedCode) || st.GetNonce(account) != 1 {
		t.Fatal("failed to register")
	}
	pool.setNextBlock(head)
	if pool.pending[account] != nil || pool.queue[account] != nil || pool.all.Count() != 0 {
		t.Fatal("stale ECDSA queue")
	}
	if !errors.Is(pool.validateTx(old(1), true), ethcore.ErrSenderNoEOA) {
		t.Fatal("old key accepted in pool")
	}
	apply(old(1), ethcore.ErrSenderNoEOA)
	apply(register, ErrFrameAuthority)
	apply(testKeyFrame(t, owner, 1, second, nil), ErrFrameAuthority)
	apply(testKeyFrame(t, owner, 1, nil, second), ErrFrameAuthority)
	// An unrelated sponsor cannot replace or clear the account via EIP-7702.
	sponsor, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	st.SetBalance(crypto.PubkeyToAddress(sponsor.PublicKey), big.NewInt(params.Ether))
	id := uint256.MustFromBig(cfg.ChainID)
	auth, err := eth.SignSetCode(owner, eth.SetCodeAuthorization{ChainID: *id, Nonce: 1, Address: ethcommon.HexToAddress("0x15200")})
	if err != nil {
		t.Fatal(err)
	}
	sponsored, err := types.SignTx(types.NewTypedTransaction(&eth.SetCodeTx{
		ChainID: id, Gas: 150000, GasTipCap: uint256.NewInt(1e9), GasFeeCap: uint256.NewInt(1e9), Value: new(uint256.Int),
		To: ethcommon.Address(account), AuthList: []eth.SetCodeAuthorization{auth},
	}), signer, sponsor)
	if err != nil {
		t.Fatal(err)
	}
	apply(sponsored, nil)
	if !bytes.Equal(st.GetCode(account), keyedCode) || st.GetNonce(account) != 1 {
		t.Fatal("revived old authority")
	}
	// Receiving from a normal MetaMask account still uses the original
	// address and the same fixed transfer price.
	for _, price := range []int64{2 * params.TransferGasPrice, params.TransferGasPrice} {
		incoming, err := types.SignTx(types.NewTransaction(1, account, big.NewInt(500), 21000, big.NewInt(price), nil), signer, sponsor)
		if err != nil {
			t.Fatal(err)
		}
		if price != params.TransferGasPrice {
			apply(incoming, ErrTransferPrice)
			continue
		}
		before, used := new(big.Int).Set(st.GetBalance(account)), head.GasUsed
		apply(incoming, nil)
		if st.GetBalance(account).Cmp(before.Add(before, big.NewInt(500))) != 0 || head.GasUsed-used != 21000 || !bytes.Equal(st.GetCode(account), keyedCode) {
			t.Fatal("incoming ordinary transfer")
		}
	}
	if err := pool.validateTx(pay, false); err != nil {
		t.Fatal("registered payment", err)
	}
	apply(pay, nil)
	apply(pay, ErrNonceTooLow)
	put(rotate, false)
	stale := testKeyFrame(t, owner, 3, key, nil)
	put(stale, false)
	put(testKeyFrame(t, owner, 5, key, nil), true)
	apply(replaced, ErrFrameAuthority)
	apply(rotate, nil)
	pool.setNextBlock(head)
	if pool.pending[account] != nil || pool.queue[account] != nil || pool.all.Count() != 0 {
		t.Fatal("stale PQ queue")
	}
	apply(stale, ErrFrameAuthority)
	apply(replaced, nil)
	if st.GetNonce(account) != 4 || st.GetBalance(common.HexToAddress("0x21345")).Uint64() != 26 {
		t.Fatal("same-block account state")
	}
}
