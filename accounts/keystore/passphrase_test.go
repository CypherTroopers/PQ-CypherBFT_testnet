// Copyright 2016 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package keystore

import (
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/cypherium/cypher/common"
)

const (
	veryLightScryptN = 2
	veryLightScryptP = 1
)

// Tests that a json key file can be decrypted and encrypted in multiple rounds.
func TestKeyEncryptDecrypt(t *testing.T) {
	keyjson := []byte(loadKeyVectors(t).Light)
	password := ""
	address := common.HexToAddress("45dea0fb0bba44f4fcf290bba71fd57d7117cbb8")

	// Do a few rounds of decryption and encryption
	for i := 0; i < 3; i++ {
		// Try a bad password first
		if _, err := DecryptKey(keyjson, password+"bad"); err == nil {
			t.Errorf("test %d: json key decrypted with bad password", i)
		}
		// Decrypt with the correct password
		key, err := DecryptKey(keyjson, password)
		if err != nil {
			t.Fatalf("test %d: json key failed to decrypt: %v", i, err)
		}
		if key.Address != address {
			t.Errorf("test %d: key address mismatch: have %x, want %x", i, key.Address, address)
		}
		// Recrypt with a new password and start over
		password += "new data appended"
		if keyjson, err = EncryptKey(key, password, veryLightScryptN, veryLightScryptP); err != nil {
			t.Errorf("test %d: failed to recrypt key %v", i, err)
		}
	}
}

// Confine reader replacement to this non-parallel test. No production hook.
func TestWalletEntropyFailure(t *testing.T) {
	source := rand.Reader
	defer func() { rand.Reader = source }()
	for _, n := range []int64{0, 31, 32, 47} {
		dir := t.TempDir()
		pass := rand.Text()
		rand.Reader = io.LimitReader(source, n)
		func() {
			defer func() {
				if recover() != nil {
					t.Errorf("an incomplete salt or IV caused a panic after %d bytes", n)
				}
			}()
			if _, err := EncryptDataV3([]byte("test input"), []byte(pass), veryLightScryptN, veryLightScryptP, ""); err == nil {
				t.Errorf("accepted incomplete salt or IV after %d bytes", n)
			}
			rand.Reader = io.LimitReader(source, n)
			a, err := StoreKey(dir, pass, veryLightScryptN, veryLightScryptP, "")
			if err == nil || a.URL.Path != "" {
				t.Errorf("account returned with incomplete entropy after %d bytes", n)
			}
		}()
		rand.Reader = source
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Fatal("failed generation left files")
		}
	}
}

func TestWalletPublishFailure(t *testing.T) {
	dir := t.TempDir()
	key, err := newKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer zeroKey(key.PrivateKey)
	dest := filepath.Join(dir, "reserved")
	if err := os.Mkdir(dest, 0700); err != nil {
		t.Fatal(err)
	}
	ks := keyStorePassphrase{dir, veryLightScryptN, veryLightScryptP, false}
	if ks.StoreKey(dest, key, rand.Text()) == nil {
		t.Fatal("unexpected success")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "reserved" || !entries[0].IsDir() {
		t.Fatal("temporary key file left after a failed publish")
	}
}

func TestDirectICAPIncompleteEntropy(t *testing.T) {
	if key := NewKeyForDirectICAP(io.LimitReader(rand.Reader, 1)); key != nil {
		t.Fatal("accepted incomplete randomness")
	}
}
