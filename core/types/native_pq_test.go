package types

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
	for _, tc := range []struct {
		name string
		kind byte
		key  any
	}{{"ML-DSA-44", NativePQTxType, ml}, {"leanSPHINCS", LeanSphincsTxType, lean}, {"SLH-DSA", SLHDSATxType, &slh}} {
		t.Run(tc.name, func(t *testing.T) {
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
				"unknown":         func(p *nativePQEnvelope) { p.kind = 0x47 },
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
	other, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []any{nil, other, new(mldsa.PrivateKey), (*leanpq.SphincsSecretKey)(nil), new(slhdsa.PrivateKey)} {
		if _, err := SignNativePQTx(tx, big.NewInt(params.NewchainID), k); err == nil {
			t.Fatal("accepted wrong key")
		}
	}
}
