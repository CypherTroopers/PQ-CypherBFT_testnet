package pq

import (
	"crypto/mldsa"
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/cypherium/cypher/common"
)

func TestPQEntropyFailure(t *testing.T) {
	source := rand.Reader
	defer func() { rand.Reader = source }()
	pass := rand.Text()
	for _, create := range []func(string, string) (common.Address, error){NewAccount, NewNativeAccount} {
		dir := t.TempDir()
		rand.Reader = io.LimitReader(source, saltSize-1)
		a, err := create(dir, pass)
		rand.Reader = source
		if err == nil || a != (common.Address{}) {
			t.Fatal("wallet created with short salt")
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Fatal("failed PQ generation left files")
		}
	}
}

func TestParallelPQWallets(t *testing.T) {
	for _, native := range []bool{false, true} {
		create, open, version := NewAccount, OpenAccount, walletVersion
		if native {
			create, open, version = NewNativeAccount, OpenNativeAccount, nativeWalletVersion
		}
		dir := t.TempDir()
		var wg sync.WaitGroup
		for range 2 {
			wg.Go(func() {
				pass := rand.Text()
				addr, err := create(dir, pass)
				if err != nil {
					t.Error("account generation failed")
					return
				}
				path := filepath.Join(dir, filename(addr))
				st, err := os.Stat(path)
				if err != nil || st.Mode().Perm() != 0600 || st.Size() != int64(len(version)+saltSize+12+32+16) {
					t.Error("unexpected encrypted wallet format or permissions")
					return
				}
				key, err := open(dir, addr, pass)
				if err != nil {
					t.Error("wallet restore failed")
					return
				}
				msg := []byte("wallet signature check")
				opts := &mldsa.Options{Context: "wallet-test"}
				sig, err := key.Sign(nil, msg, opts)
				if err != nil || mldsa.Verify(key.PublicKey(), msg, sig, opts) != nil || mldsa.Verify(key.PublicKey(), []byte("wrong"), sig, opts) == nil {
					t.Error("restored key verification failed")
				}
			})
		}
		wg.Wait()
		if got, err := ListAccounts(dir); err != nil || len(got) != 2 {
			t.Fatal("missing parallel wallet")
		}
	}
}
