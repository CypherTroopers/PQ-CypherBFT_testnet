//go:build nist

// Run with bash PQ/nist_test.sh. The test binary and its matching qc worker
// are built next to each other in a temporary directory.
package pq

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha3"
	"errors"
	"fmt"
	"math/big"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/crypto/bls"
	"github.com/cypherium/cypher/log"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
)

func requireOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func corrupt(input []byte) []byte {
	changed := bytes.Clone(input)
	changed[len(changed)/2] ^= 1
	return changed
}

// These timings are observational. No elapsed time determines acceptance.
func measure(t *testing.T, operation string, fn func()) {
	t.Helper()
	const repetitions = 100
	started := time.Now()
	for range repetitions {
		fn()
	}
	t.Logf("MEASURE %s_ns %d", operation, time.Since(started).Nanoseconds()/repetitions)
}

func TestMLDSA44API(t *testing.T) {
	opts := &mldsa.Options{Context: voteDomain}
	msg := []byte("disposable ML-DSA-44 message")
	sk, err := mldsa.GenerateKey(mldsa.MLDSA44())
	requireOK(t, err)
	pk := sk.PublicKey()
	sig, err := sk.Sign(nil, msg, opts)
	requireOK(t, err)

	t.Run("sizes", func(t *testing.T) {
		if len(pk.Bytes()) != 1312 || len(sig) != 2420 || len(sk.Bytes()) != 32 {
			t.Fatal("wrong ML-DSA-44 key, signature or seed size")
		}
	})
	t.Run("restore_seed", func(t *testing.T) {
		restored, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), sk.Bytes())
		requireOK(t, err)
		if !restored.Equal(sk) || !bytes.Equal(restored.PublicKey().Bytes(), pk.Bytes()) {
			t.Fatal("seed restoration failed")
		}
		a, err := sk.SignDeterministic(msg, opts)
		requireOK(t, err)
		b, err := restored.SignDeterministic(msg, opts)
		requireOK(t, err)
		if !bytes.Equal(a, b) {
			t.Fatal("deterministic signatures differ")
		}
		requireOK(t, mldsa.Verify(pk, msg, b, opts))
	})
	t.Run("randomized_sign_matching_context", func(t *testing.T) {
		other, err := sk.Sign(nil, msg, opts)
		requireOK(t, err)
		if bytes.Equal(sig, other) {
			t.Fatal("randomized signatures repeated")
		}
		requireOK(t, mldsa.Verify(pk, msg, sig, opts))
		requireOK(t, mldsa.Verify(pk, msg, other, opts))
	})
	t.Run("context_limits", func(t *testing.T) {
		atLimit := &mldsa.Options{Context: strings.Repeat("X", 255)}
		tooLong := &mldsa.Options{Context: atLimit.Context + "X"}
		valid, err := sk.Sign(nil, msg, atLimit)
		requireOK(t, err)
		requireOK(t, mldsa.Verify(pk, msg, valid, atLimit))
		if _, err := sk.Sign(nil, msg, tooLong); err == nil || mldsa.Verify(pk, msg, valid, tooLong) == nil {
			t.Fatal("accepted a 256-byte context")
		}
	})
	for _, tc := range []struct {
		name               string
		message, signature []byte
		options            *mldsa.Options
	}{
		{"wrong_context", msg, sig, &mldsa.Options{Context: domain}},
		{"wrong_message", corrupt(msg), sig, opts},
		{"bad_signature", msg, corrupt(sig), opts},
		{"zero_signature", msg, make([]byte, len(sig)), opts},
		{"short_signature", msg, sig[:len(sig)-1], opts},
		{"long_signature", msg, append(bytes.Clone(sig), 0), opts},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if mldsa.Verify(pk, tc.message, tc.signature, tc.options) == nil {
				t.Fatal("invalid input accepted")
			}
		})
	}
	for _, size := range []int{1311, 1313} {
		t.Run(fmt.Sprintf("public_key_%d", size), func(t *testing.T) {
			if _, err := mldsa.NewPublicKey(mldsa.MLDSA44(), append(pk.Bytes(), 0)[:size]); err == nil {
				t.Fatal("incorrect public key length accepted")
			}
		})
	}
	measure(t, "keygen", func() { _, err := mldsa.GenerateKey(mldsa.MLDSA44()); requireOK(t, err) })
	measure(t, "sign", func() { _, err := sk.Sign(nil, msg, opts); requireOK(t, err) })
	measure(t, "verify", func() { requireOK(t, mldsa.Verify(pk, msg, sig, opts)) })
}

func TestCypherBFT(t *testing.T) {
	requireOK(t, bls.Init(bls.CurveFp254BNb))
	// Boundary values for the same two sizes exercised in TestPQHotStuff.
	for _, tc := range []struct{ seats, quorum int }{{7, 5}, {21, 14}} {
		t.Run(fmt.Sprint(tc.seats), func(t *testing.T) { checkCommittee(t, tc.seats, tc.quorum) })
	}
}

func checkCommittee(t *testing.T, n, q int) {
	cfg := &params.ChainConfig{ChainID: big.NewInt(3), PQRegistrationStartKeyHeight: big.NewInt(2),
		PQRegistrationEndKeyHeight: big.NewInt(4), PQActivationKeyHeight: big.NewInt(6)}
	requireOK(t, cfg.CheckPQWindow())
	keys := make([]*mldsa.PrivateKey, n)
	if !t.Run("wallet", func(t *testing.T) {
		dir, password := t.TempDir(), rand.Text()
		addr, err := NewAccount(dir, password)
		requireOK(t, err)
		accounts, err := ListAccounts(dir)
		requireOK(t, err)
		if len(accounts) != 1 || accounts[0] != addr {
			t.Fatal("created wallet not listed")
		}
		if _, err := OpenAccount(dir, addr, password+"!"); err == nil {
			t.Fatal("wrong password accepted")
		}
		keys[0], err = OpenAccount(dir, addr, password)
		requireOK(t, err)
		if Address(keys[0].PublicKey().Bytes()) != addr {
			t.Fatal("restored a different wallet")
		}
	}) {
		return
	}

	anchor := NewEnrollment(common.HexToHash("0x01"))
	legacy := new(bftview.Committee)
	entries := make([]types.PQRegistration, n)
	var committee *bftview.Committee
	if !t.Run("enroll_and_translate", func(t *testing.T) {
		for i := range keys {
			var err error
			if i > 0 {
				keys[i], err = mldsa.GenerateKey(mldsa.MLDSA44())
				requireOK(t, err)
			}
			var old bls.SecretKey
			old.SetByCSPRNG()
			entries[i], err = anchor.Register(cfg, &old, keys[i])
			requireOK(t, err)
			legacy.List = append(legacy.List, &common.Cnode{Public: old.GetPublicKey().SerializeToHexStr(), Address: fmt.Sprintf("127.0.0.1:%d", 9000+i)})
		}
		parent := &types.KeyBlockHeader{Number: big.NewInt(1), CommitteeHash: legacy.RlpHash()}
		confirmed, err := anchor.Apply(cfg, parent, legacy.List, entries)
		requireOK(t, err)
		committee, err = confirmed.Translate(legacy)
		requireOK(t, err)
		for i, key := range keys {
			if committee.List[i].Public != fmt.Sprintf("%x", key.PublicKey().Bytes()) {
				t.Fatalf("incorrect binding at seat %d", i)
			}
		}
	}) {
		return
	}

	view := bftview.View{TxNumber: 20, KeyNumber: 6, LeaderIndex: 1, NoDone: true, CommitteeHash: committee.RlpHash()}
	voters, err := NewVoters(cfg, view, committee)
	requireOK(t, err)
	msg := []byte("synthetic key rotation")
	sigs := make([][]byte, n)
	if !t.Run("votes", func(t *testing.T) {
		// Include the last seat to exercise every mask byte, including
		// the partially occupied final byte of a 21-member committee.
		for i := range keys {
			if i >= q-1 && i != n-1 {
				continue
			}
			_, sig, err := voters.Sign(keys[i], voters.ids[i], Prepare, msg, nil)
			requireOK(t, err)
			if !voters.Verify(i, Prepare, msg, nil, sig) {
				t.Fatalf("rejected seat %d", i)
			}
			sigs[i] = sig
		}
		for _, phase := range []Phase{NewView, Proposal} {
			_, sig, err := voters.Sign(keys[1], voters.Leader(), phase, msg, nil)
			requireOK(t, err)
			if !voters.Verify(1, phase, msg, nil, sig) || voters.Verify(1, Prepare, msg, nil, sig) {
				t.Fatal("invalid phase binding")
			}
		}
	}) {
		return
	}
	cert, mask, err := voters.Pack(sigs)
	requireOK(t, err)
	if !t.Run("valid_qc", func(t *testing.T) {
		if len(cert) != 2420*q || len(mask) != (n+7)/8 || mask[(n-1)/8]&(1<<((n-1)%8)) == 0 ||
			!voters.VerifyQC(Prepare, msg, cert, mask, q) {
			t.Fatal("rejected threshold QC")
		}
		measure(t, "qc_verify", func() {
			if !voters.VerifyQC(Prepare, msg, cert, mask, q) {
				t.Fatal("QC verification failed")
			}
		})
	}) {
		return
	}

	t.Run("registration_vote_contexts", func(t *testing.T) {
		// Keep each message and key fixed and change only the context.
		entry := entries[0]
		challenge, err := anchor.challenge(cfg, entry)
		requireOK(t, err)
		key := keys[0]
		requireOK(t, anchor.verify(cfg, entry))
		digest := voters.digest(Prepare, msg, nil)
		if mldsa.Verify(key.PublicKey(), challenge, entry.Proof, &mldsa.Options{Context: voteDomain}) == nil ||
			mldsa.Verify(key.PublicKey(), digest, sigs[0], &mldsa.Options{Context: domain}) == nil {
			t.Fatal("reused signature across contexts")
		}
		entry.Proof, err = key.Sign(nil, challenge, &mldsa.Options{Context: voteDomain})
		requireOK(t, err)
		wrong, err := key.Sign(nil, digest, &mldsa.Options{Context: domain})
		requireOK(t, err)
		if anchor.verify(cfg, entry) == nil || voters.Verify(0, Prepare, msg, nil, wrong) {
			t.Fatal("accepted wrong signing context")
		}
	})
	other := *cfg
	other.ChainID = big.NewInt(4)
	t.Run("registration_chain_id", func(t *testing.T) {
		if anchor.verify(&other, entries[0]) == nil {
			t.Fatal("registration replayed across chains")
		}
	})
	wrongView, badHash := view, view
	wrongView.TxNumber++
	badHash.CommitteeHash[0] ^= 1
	for _, tc := range []struct {
		name   string
		config *params.ChainConfig
		view   bftview.View
	}{
		{"chain_id", &other, view}, {"view", cfg, wrongView}, {"committee_hash", cfg, badHash},
	} {
		t.Run(tc.name, func(t *testing.T) {
			different, err := NewVoters(tc.config, tc.view, committee)
			requireOK(t, err)
			if different.Verify(0, Prepare, msg, nil, sigs[0]) || different.VerifyQC(Prepare, msg, cert, mask, q) {
				t.Fatal("replay accepted")
			}
		})
	}
	t.Run("phase", func(t *testing.T) {
		if voters.Verify(0, NewView, msg, nil, sigs[0]) || voters.VerifyQC(NewView, msg, cert, mask, q) {
			t.Fatal("Prepare replayed in NewView")
		}
	})
	t.Run("duplicate_member", func(t *testing.T) {
		duplicate := committee.Copy()
		duplicate.List[1] = duplicate.List[0]
		dupView := view
		dupView.CommitteeHash = duplicate.RlpHash()
		if _, err := NewVoters(cfg, dupView, duplicate); err == nil {
			t.Fatal("duplicate roster key accepted")
		}
	})
	reject := func(name string, badQC, badMask []byte) {
		t.Run(name, func(t *testing.T) {
			if voters.VerifyQC(Prepare, msg, badQC, badMask, q) {
				t.Fatal("invalid QC accepted")
			}
			if _, err := voters.PrepareAudit(msg, badQC, badMask, q); err == nil {
				t.Fatal("invalid audit input accepted")
			}
		})
	}
	duplicate := bytes.Clone(cert)
	copy(duplicate[len(sigs[0]):], sigs[0])
	reject("duplicate_signer", duplicate, mask)
	sigs[n-1] = nil
	short, fewer, err := voters.Pack(sigs)
	requireOK(t, err)
	reject("below_quorum", short, fewer)
	reject("short_mask", cert, mask[:len(mask)-1])
	reject("long_mask", cert, append(bytes.Clone(mask), 0))
	padding := bytes.Clone(mask)
	padding[len(padding)-1] |= 0x80
	// Match the inflated popcount with an extra entry. All legitimate
	// seats still verify, so ignoring the padding would accept this QC.
	reject("mask_padding", append(bytes.Clone(cert), sigs[0]...), padding)
	wrongSeat := bytes.Clone(mask)
	wrongSeat[0] &^= 1
	wrongSeat[q/8] |= 1 << (q % 8)
	reject("mask_wrong_signer", cert, wrongSeat)
	reject("mask_count", cert, fewer)
	reject("tampered_qc", corrupt(cert), mask)

	audit, err := voters.PrepareAudit(msg, cert, mask, q)
	requireOK(t, err)
	// Re-sign exactly the same vote. Both QCs must be independently valid,
	// but their randomized signatures bind them to different statements.
	_, fresh, err := voters.Sign(keys[0], voters.ids[0], Prepare, msg, nil)
	requireOK(t, err)
	second := bytes.Clone(cert)
	copy(second, fresh)
	otherAudit, err := voters.PrepareAudit(msg, second, mask, q)
	requireOK(t, err)
	commitment := sha3.Sum256(cert)
	public, err := voters.PreparePublicAudit(msg, commitment, mask, q)
	requireOK(t, err)
	if len(public.witness) != 0 || !bytes.Equal(public.statement, audit.statement) ||
		len(public.statement) != 4+64+32+4+32+len(mask)+n*mldsa.MLDSA44PublicKeySize || public.ID() != audit.ID() {
		t.Fatal("detached verifier input differs from canonical public data")
	}
	for _, m := range [][]byte{fewer, padding, mask[:len(mask)-1], append(bytes.Clone(mask), 0)} {
		if _, err := voters.PreparePublicAudit(msg, commitment, m, q); err == nil {
			t.Fatal("malformed or insufficient detached signer mask accepted")
		}
	}
	if _, err := voters.PreparePublicAudit(msg, commitment, mask, q-1); err == nil {
		t.Fatal("detached quorum downgrade accepted")
	}
	wrong, err := voters.PreparePublicAudit(msg, commitment, wrongSeat, q)
	requireOK(t, err)
	checkProof(t, audit, public, otherAudit, wrong)
}

func checkProof(t *testing.T, audit, public, other, wrong *Audit) {
	var proof []byte
	if !t.Run("proof_generate", func(t *testing.T) {
		// Read the worker duration before the mandatory self-check. No
		// changes to the worker or the production verification path.
		previous := log.Root().GetHandler()
		defer log.Root().SetHandler(previous)
		log.Root().SetHandler(log.FuncHandler(func(r *log.Record) error {
			if r.Msg == "zk-STARK proof generated" {
				for i := 0; i+1 < len(r.Ctx); i += 2 {
					if elapsed, ok := r.Ctx[i+1].(time.Duration); r.Ctx[i] == "elapsed" && ok {
						t.Logf("MEASURE prove_ms %d", elapsed.Milliseconds())
					}
				}
			}
			return nil
		}))
		started := time.Now()
		var err error
		proof, err = audit.Prove(t.Context())
		requireOK(t, err)
		if len(proof) == 0 || len(proof) > MaxAuditProof {
			t.Fatal("invalid proof length")
		}
		t.Logf("MEASURE prove_and_check_ns %d", time.Since(started).Nanoseconds())
		t.Logf("MEASURE proof_bytes %d", len(proof))
	}) {
		return
	}
	if !t.Run("proof_verify", func(t *testing.T) {
		started := time.Now()
		requireOK(t, public.Verify(t.Context(), proof))
		t.Logf("MEASURE proof_verify_ns %d", time.Since(started).Nanoseconds())
	}) {
		return
	}
	reject := func(t *testing.T, a *Audit, candidate []byte) {
		t.Helper()
		err := a.Verify(t.Context(), candidate)
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 {
			t.Fatalf("expected verifier rejection (exit 1), got %v", err)
		}
		// Timeouts, missing workers and crashes must never pass as rejections.
		requireOK(t, public.Verify(t.Context(), proof))
	}
	t.Run("proof_tamper", func(t *testing.T) {
		reject(t, audit, corrupt(proof))
	})
	t.Run("proof_binding", func(t *testing.T) {
		if audit.ID() == other.ID() {
			t.Fatal("two distinct certificates produced the same audit ID")
		}
		reject(t, other, proof)
		reject(t, wrong, proof)
	})
}
