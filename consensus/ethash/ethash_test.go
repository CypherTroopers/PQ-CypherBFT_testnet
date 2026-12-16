package ethash

import (
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/types"
)

func TestDatasetStorageAndProof(t *testing.T) {
	// A file in place of a directory reliably fails even when running as root.
	dir := t.TempDir()
	blocked := filepath.Join(dir, "blocked")
	if err := os.WriteFile(blocked, nil, 0600); err != nil {
		t.Fatal(err)
	}
	// Force publication to fail after the temporary DAG has been generated.
	late := t.TempDir()
	if err := os.Mkdir(filepath.Join(late, fmt.Sprintf("full-R%d-0000000000000000", algorithmRevision)), 0700); err != nil {
		t.Fatal(err)
	}
	verifier := NewTester()
	defer verifier.Close()
	for _, tc := range []struct {
		name   string
		path   string
		mapped bool
	}{
		{"disk", dir, true},
		{"reload", dir, true},
		{"memory", "", false},
		{"create_failure", blocked, false},
		{"rename_failure", late, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			d := new(dataset)
			d.generate(tc.path, 1, true)
			t.Cleanup(d.finalizer)
			if (d.mmap != nil) != tc.mapped {
				t.Errorf("mapped = %t, want %t", d.mmap != nil, tc.mapped)
			}
			if got := 4 * len(d.dataset); got != 32*1024 {
				t.Errorf("test DAG has %d bytes, want 32768", got)
			}
			if entries, err := os.ReadDir("."); err != nil || len(entries) != 0 {
				t.Errorf("unexpected working directory writes: %v, %v", entries, err)
			}
			if entries, err := os.ReadDir(late); err != nil || len(entries) != 1 {
				t.Errorf("temporary DAG left after failed save: %v, %v", entries, err)
			}
			// Difficulty one isolates full-DAG versus light verification.
			c := types.NewCandidate(common.Hash{}, big.NewInt(1), 1, 0, nil,
				[]byte{127, 0, 0, 1}, "miner", "reward", 9200)
			for nonce := uint64(0); nonce < 12; nonce++ {
				digest, _ := hashimotoFull(d.dataset, c.HashNoNonce().Bytes(), nonce)
				c.KeyCandidate.Nonce = types.EncodeNonce(nonce)
				c.KeyCandidate.MixDigest = common.BytesToHash(digest)
				if err := verifier.VerifyCandidate(nil, c); err != nil {
					t.Fatalf("nonce %d: %v", nonce, err)
				}
			}
			c.KeyCandidate.MixDigest[0] ^= 1
			if err := verifier.VerifyCandidate(nil, c); err != errInvalidMixDigest {
				t.Fatalf("altered digest: got %v, want invalid mix digest", err)
			}
		})
	}
}
