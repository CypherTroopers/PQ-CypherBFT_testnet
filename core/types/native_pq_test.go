package types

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
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/rlp"
	leanpq "leanvm.org/go"
)

func TestNativePQEnvelopes(t *testing.T) {
	ml, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	ml65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	ml87, err := mldsa.GenerateKey(mldsa.MLDSA87())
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
	chainID := big.NewInt(params.NewchainID)
	signer := NewEIP155Signer(chainID)
	to := common.HexToAddress("0x1111111111111111111111111111111111111111")
	cases := []struct {
		name string
		kind byte
		key  any
	}{
		{"ML-DSA-44", NativePQTxType, ml}, {"leanSPHINCS", LeanSphincsTxType, lean}, {"SLH-DSA", SLHDSATxType, &slh},
		{"Falcon-padded-512", 0x47, nil}, {"Falcon-padded-1024", 0x48, nil}, {"MAYO-1", 0x49, nil},
		{"SQIsign-p324-3", 0x4a, nil}, {"SQIsign-p664-17", 0x4b, nil},
		{"ML-DSA-65", 0x4c, ml65}, {"ML-DSA-87", 0x4d, ml87},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.key == nil {
				k, err := GenerateExperimentalPQKey(tc.kind)
				if err != nil {
					t.Fatal(err)
				}
				defer k.Close()
				tc.key = k
			}
			tx, err := SignNativePQTx(NewTransaction(9, to, big.NewInt(27), 91234, big.NewInt(1e9), []byte{1, 2}), chainID, tc.key)
			if err != nil {
				t.Fatal(err)
			}
			pub, sig := tx.NativePQSignature()
			want, err := NativePQAddress(tc.kind, pub)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := tx.MarshalBinary()
			if err != nil || raw[0] != tc.kind || len(raw) != int(tx.Size()) || crypto.Keccak256Hash(raw) != tx.Hash() ||
				!bytes.Equal(Transactions{tx}.GetRlp(0), raw) {
				t.Fatal("envelope hash, size or trie encoding", err)
			}
			wire, err := rlp.EncodeToBytes(tx)
			if err != nil {
				t.Fatal(err)
			}
			js, err := json.Marshal(tx)
			if err != nil {
				t.Fatal(err)
			}
			for _, decode := range []func(*Transaction) error{
				func(d *Transaction) error { return d.UnmarshalBinary(raw) },
				func(d *Transaction) error { return rlp.DecodeBytes(wire, d) },
				func(d *Transaction) error { return json.Unmarshal(js, d) },
			} {
				got := new(Transaction)
				if err := decode(got); err != nil {
					t.Fatal(err)
				}
				out, err := got.MarshalBinary()
				if err != nil || !bytes.Equal(raw, out) || got.Hash() != tx.Hash() || got.Type() != tc.kind ||
					got.ChainId().Cmp(chainID) != 0 || !got.Protected() || got.EffectiveGasPrice(big.NewInt(10)).Cmp(tx.GasPrice()) != 0 {
					t.Fatal("round-trip", err)
				}
				from, err := Sender(signer, got)
				if err != nil || from != want {
					t.Fatal("wrong sender", err)
				}
				if _, err := Sender(NewEIP155Signer(big.NewInt(16166)), got); !errors.Is(err, ErrInvalidChainId) {
					t.Fatal("cross-chain sender", err)
				}
				if _, err := Sender(HomesteadSigner{}, got); err == nil {
					t.Fatal("accepted as ECDSA")
				}
			}
			msg, err := tx.AsMessage(signer)
			if err != nil {
				t.Fatal(err)
			}
			// A wallet, RPC client or EVM caller must not be able to mutate a verified transaction.
			pub[0] ^= 1
			sig[0] ^= 1
			msg.Data()[0] ^= 1
			msg.Value().SetUint64(100)
			*msg.To() = common.Address{}
			changed, err := tx.MarshalBinary()
			if err != nil || !bytes.Equal(raw, changed) {
				t.Fatal("aliased authenticated fields")
			}
			if _, err := tx.WithSignature(signer, make([]byte, 65)); err == nil {
				t.Fatal("ECDSA replacement")
			}
			if _, err := SignNativePQTx(tx, chainID, tc.key); err == nil {
				t.Fatal("signed input")
			}
			reject := func(name string, bad []byte) {
				t.Helper()
				var d Transaction
				if d.UnmarshalBinary(bad) == nil {
					if _, err := Sender(signer, &d); err == nil {
						t.Fatalf("accepted modified %s", name)
					}
				}
			}
			for name, mutate := range map[string]func(*nativePQEnvelope){
				"chain":           func(p *nativePQEnvelope) { p.ChainID++ },
				"nonce":           func(p *nativePQEnvelope) { p.Nonce++ },
				"gas":             func(p *nativePQEnvelope) { p.Gas++ },
				"price":           func(p *nativePQEnvelope) { p.GasPrice.SetUint64(42) },
				"destination":     func(p *nativePQEnvelope) { p.To = nil },
				"value":           func(p *nativePQEnvelope) { p.Value.SetUint64(2) },
				"input":           func(p *nativePQEnvelope) { p.Input[0] ^= 1 },
				"key":             func(p *nativePQEnvelope) { p.PublicKey[0] ^= 1 },
				"signature":       func(p *nativePQEnvelope) { p.Signature[0] ^= 1 },
				"short-key":       func(p *nativePQEnvelope) { p.PublicKey = p.PublicKey[1:] },
				"empty-key":       func(p *nativePQEnvelope) { clear(p.PublicKey) },
				"extra-signature": func(p *nativePQEnvelope) { p.Signature = append(p.Signature, 0) },
				"overflow":        func(p *nativePQEnvelope) { p.Value.Lsh(big.NewInt(1), 256) },
				"unknown":         func(p *nativePQEnvelope) { p.kind = 0x4e },
				"scheme": func(p *nativePQEnvelope) {
					p.kind = LeanSphincsTxType
					if tc.kind == LeanSphincsTxType {
						p.kind = SLHDSATxType
					}
				},
			} {
				var p nativePQEnvelope
				if err := rlp.DecodeBytes(raw[1:], &p); err != nil {
					t.Fatal(err)
				}
				p.kind = tc.kind
				mutate(&p)
				bad, err := p.encode()
				if err != nil {
					t.Fatal(err)
				}
				reject(name, bad)
			}
			reject("trailing bytes", append(bytes.Clone(raw), 0x80))
			reject("truncated", raw[:len(raw)-1])
			t.Logf("type %#x, %d public-key bytes, %d signature bytes, %d raw bytes", tc.kind, len(pub), len(sig), len(raw))
		})
	}
}

func TestNativePQSigningLimits(t *testing.T) {
	ml, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	tx := NewContractCreation(0, nil, 123456, big.NewInt(1e9), []byte{0})
	for _, chain := range []*big.Int{nil, big.NewInt(0), big.NewInt(1), big.NewInt(16166), new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 64), big.NewInt(params.NewchainID))} {
		if _, err := SignNativePQTx(tx, chain, ml); !errors.Is(err, ErrInvalidChainId) {
			t.Fatal("wrong chain", err)
		}
	}
	_, other, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128f)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := GenerateExperimentalPQKey(0x4e); err == nil {
		t.Fatal("unknown signature type")
	}
	closed, err := GenerateExperimentalPQKey(MAYO1TxType)
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	for _, k := range []any{nil, &other, new(mldsa.PrivateKey), (*leanpq.SphincsSecretKey)(nil), new(slhdsa.PrivateKey), (*ExperimentalPQKey)(nil), new(ExperimentalPQKey), closed} {
		if _, err := SignNativePQTx(tx, big.NewInt(params.NewchainID), k); err == nil {
			t.Fatal("accepted wrong key")
		}
	}
}

// make test-pq supplies only the signed transactions produced by the real
// wallet worker. This test never receives a seed, key file or password.
func TestNativePQWalletInterop(t *testing.T) {
	dir := os.Getenv("BFT_WALLET_VECTORS")
	if dir == "" {
		t.Skip("run make test-pq for wallet interoperability")
	}
	signer := NewEIP155Signer(big.NewInt(params.NewchainID))
	for kind := byte(0x44); kind <= 0x4d; kind++ {
		b, err := os.ReadFile(filepath.Join(dir, strconv.Itoa(int(kind))+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var rows []struct {
			Address common.Address
			Raw     hexutil.Bytes
		}
		if err := json.Unmarshal(b, &rows); err != nil || len(rows) != 3 {
			t.Fatalf("%#x wallet vectors: %v", kind, err)
		}
		for i, row := range rows {
			var tx Transaction
			if err := tx.UnmarshalBinary(row.Raw); err != nil {
				t.Fatal(err)
			}
			from, err := Sender(signer, &tx)
			if err != nil || from != row.Address || from != rows[0].Address || tx.Type() != kind || tx.Nonce() != uint64(i) ||
				tx.Value().Cmp(big.NewInt(123)) != 0 || tx.GasPrice().Cmp(big.NewInt(1e9)) != 0 {
				t.Fatalf("%#x transaction %d: %v", kind, i, err)
			}
			data := []string{"", "60006000f3", "12345678"}
			to := tx.To()
			if (to == nil) != (i == 1) || (to != nil && *to != common.HexToAddress("0x1111111111111111111111111111111111111111")) ||
				!bytes.Equal(tx.Data(), common.FromHex(data[i])) {
				t.Fatalf("%#x transaction %d destination or calldata mismatch", kind, i)
			}
		}
	}
}
