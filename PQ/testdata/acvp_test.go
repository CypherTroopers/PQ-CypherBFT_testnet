// The runner overlays only this additional _test.go file into Go's
// crypto/internal/fips140/mldsa tests. No library source is replaced.
package mldsa_test

import (
	"bytes"
	"crypto"
	"crypto/fips140"
	core "crypto/internal/fips140/mldsa"
	"crypto/mldsa"
	_ "crypto/sha256"
	"crypto/sha3"
	_ "crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

type acvpCase struct {
	TcID                                                        int
	Seed, PK, SK, Message, Context, Mu, Signature, Rnd, HashAlg string
	TestPassed                                                  *bool
}

type acvpGroup struct {
	TgID                                      int
	ParameterSet, SignatureInterface, PreHash string
	Deterministic, ExternalMu                 bool
	Tests                                     []acvpCase
}

type acvpSet struct {
	VsID                      int
	Algorithm, Mode, Revision string
	TestGroups                []acvpGroup
}

func readACVP(t *testing.T, mode, kind string) acvpSet {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(os.Getenv("ACVP_DIR"), "nist-"+mode+"-"+kind+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var set acvpSet
	if err := json.Unmarshal(raw, &set); err != nil {
		t.Fatal(err)
	}
	if set.VsID == 0 || set.Algorithm != "ML-DSA" || set.Revision != "FIPS204" || set.Mode != mode {
		t.Fatalf("unexpected metadata in %s %s", mode, kind)
	}
	return set
}

func acvpBytes(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic("invalid hex in pinned ACVP input")
	}
	return b
}

// Format M' for HashML-DSA only in the vector adapter (FIPS 204, Algorithms
// 4 and 5). Go's public ML-DSA API has no native HashML-DSA interface.
func hashMessage(t *testing.T, v acvpCase) []byte {
	msg, ctx := acvpBytes(v.Message), acvpBytes(v.Context)
	// Last arc of the NIST digest OID 2.16.840.1.101.3.4.2.n.
	h, ok := map[string]struct {
		arc byte
		id  crypto.Hash
	}{
		"SHA2-256": {1, crypto.SHA256}, "SHA2-384": {2, crypto.SHA384},
		"SHA2-512": {3, crypto.SHA512}, "SHA2-224": {4, crypto.SHA224},
		"SHA2-512/224": {5, crypto.SHA512_224}, "SHA2-512/256": {6, crypto.SHA512_256},
		"SHA3-224": {7, crypto.SHA3_224}, "SHA3-256": {8, crypto.SHA3_256},
		"SHA3-384": {9, crypto.SHA3_384}, "SHA3-512": {10, crypto.SHA3_512},
		"SHAKE-128": {11, 0}, "SHAKE-256": {12, 0},
	}[v.HashAlg]
	if !ok || len(ctx) > 255 {
		t.Fatal("unexpected hash or context in HashML-DSA vector")
	}
	formatted := append([]byte{1, byte(len(ctx))}, ctx...)
	formatted = append(formatted, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, h.arc)
	switch h.arc {
	case 11:
		return append(formatted, sha3.SumSHAKE128(msg, 32)...)
	case 12:
		return append(formatted, sha3.SumSHAKE256(msg, 64)...)
	default:
		digest := h.id.New()
		digest.Write(msg)
		return digest.Sum(formatted)
	}
}

// Algorithms 7 and 8. An internal message is already M', with no further
// context prefix. ACVP also supplies cases in which mu is the input.
func representative(t *testing.T, g acvpGroup, v acvpCase, pk []byte) []byte {
	if g.SignatureInterface == "internal" && g.ExternalMu {
		if len(v.Mu) != 128 {
			t.Fatal("expected 64-byte mu")
		}
		return acvpBytes(v.Mu)
	}
	msg := acvpBytes(v.Message)
	if g.SignatureInterface == "external" && g.PreHash == "preHash" {
		msg = hashMessage(t, v)
	} else if g.SignatureInterface != "internal" {
		t.Fatal("unexpected signature interface")
	}
	return sha3.SumSHAKE256(append(sha3.SumSHAKE256(pk, 64), msg...), 64)
}

func checkACVP44(t *testing.T, mode string, g acvpGroup, v, want acvpCase) {
	t.Helper()
	pure := g.SignatureInterface == "external" && g.PreHash == "pure"
	switch mode {
	case "keyGen":
		seed, pk, sk := acvpBytes(v.Seed), acvpBytes(want.PK), acvpBytes(want.SK)
		key, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
		if err != nil || len(seed) != 32 || !bytes.Equal(key.Bytes(), seed) || len(pk) != 1312 || !bytes.Equal(key.PublicKey().Bytes(), pk) {
			t.Fatal("crypto/mldsa.NewPrivateKey seed or public key mismatch")
		}
		expanded, err := core.NewPrivateKey44(seed)
		if err != nil || len(sk) != 2560 || !bytes.Equal(core.TestingOnlyPrivateKeySemiExpandedBytes(expanded), sk) {
			t.Fatal("FIPS 204 encoded secret key mismatch")
		}
	case "sigGen":
		// The ACVP prompt contains sk, not a seed. Sign ignores its io.Reader.
		// Use the same Go implementation and its test-only sk and rnd hooks.
		key, err := core.TestingOnlyNewPrivateKeyFromSemiExpanded(acvpBytes(v.SK))
		if err != nil {
			t.Fatal(err)
		}
		rnd := acvpBytes(v.Rnd)
		if (g.Deterministic && len(rnd) != 0) || (!g.Deterministic && len(rnd) != 32) {
			t.Fatal("invalid ACVP rnd")
		}
		var sig []byte
		if pure {
			msg, ctx := acvpBytes(v.Message), string(acvpBytes(v.Context))
			if g.Deterministic {
				sig, err = core.SignDeterministic(key, msg, ctx)
			} else {
				sig, err = core.TestingOnlySignWithRandom(key, msg, ctx, rnd)
			}
			pub, e := mldsa.NewPublicKey(mldsa.MLDSA44(), key.PublicKey().Bytes())
			if e != nil || mldsa.Verify(pub, msg, sig, &mldsa.Options{Context: ctx}) != nil {
				t.Fatal("crypto/mldsa rejected generated signature")
			}
		} else {
			mu := representative(t, g, v, key.PublicKey().Bytes())
			if g.Deterministic {
				sig, err = core.SignExternalMuDeterministic(key, mu)
			} else {
				sig, err = core.TestingOnlySignExternalMuWithRandom(key, mu, rnd)
			}
			if core.VerifyExternalMu(key.PublicKey(), mu, sig) != nil {
				t.Fatal("Go rejected generated external-mu signature")
			}
		}
		if err != nil || len(sig) != 2420 || !bytes.Equal(sig, acvpBytes(want.Signature)) {
			t.Fatal("signature differs from expectedResults")
		}
	case "sigVer":
		pk, sig := acvpBytes(v.PK), acvpBytes(v.Signature)
		var err error
		if pure {
			pub, e := mldsa.NewPublicKey(mldsa.MLDSA44(), pk)
			if e != nil {
				t.Fatal(e)
			}
			err = mldsa.Verify(pub, acvpBytes(v.Message), sig, &mldsa.Options{Context: string(acvpBytes(v.Context))})
		} else {
			pub, e := core.NewPublicKey44(pk)
			if e != nil {
				t.Fatal(e)
			}
			err = core.VerifyExternalMu(pub, representative(t, g, v, pk), sig)
		}
		t.Logf("ACVP_VERIFIED=%t", err == nil)
		if want.TestPassed == nil || (err == nil) != *want.TestPassed {
			t.Fatalf("unexpected verification decision, accepted=%t", err == nil)
		}
	default:
		t.Fatalf("unknown operation %q", mode)
	}
}

func TestCypherACVP44(t *testing.T) {
	t.Logf("GO_FIPS_RUNTIME=%t", fips140.Enabled())
	for _, mode := range []string{"keyGen", "sigGen", "sigVer"} {
		prompt, answer := readACVP(t, mode, "prompt"), readACVP(t, mode, "expectedResults")
		if prompt.VsID != answer.VsID {
			t.Fatal("wrong vsId")
		}
		answers := make(map[[2]int]acvpCase)
		for _, g := range answer.TestGroups {
			for _, v := range g.Tests {
				id := [2]int{g.TgID, v.TcID}
				if _, ok := answers[id]; ok {
					t.Fatalf("duplicate expected result %v", id)
				}
				answers[id] = v
			}
		}
		count := 0
		for _, g := range prompt.TestGroups {
			if g.ParameterSet != "ML-DSA-44" {
				continue
			}
			for _, v := range g.Tests {
				id := [2]int{g.TgID, v.TcID}
				want, ok := answers[id]
				if !ok {
					t.Fatalf("missing or reused %s answer %v", mode, id)
				}
				delete(answers, id)
				t.Run(fmt.Sprintf("%s/tg%d/tc%d", mode, g.TgID, v.TcID), func(t *testing.T) { checkACVP44(t, mode, g, v, want) })
				count++
			}
		}
		if count != map[string]int{"keyGen": 25, "sigGen": 120, "sigVer": 60}[mode] {
			t.Fatalf("incomplete %s, ran %d", mode, count)
		}
	}
}
