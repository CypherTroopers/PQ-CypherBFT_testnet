package pq

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha3"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/crypto"
	"golang.org/x/crypto/scrypt"
)

// Address identifies a validator wallet only. It has no EVM signing authority.
func Address(public []byte) common.Address {
	digest := sha3.Sum256(append([]byte("Cypherium/validator/ML-DSA-44/v1"), public...))
	return common.BytesToAddress(digest[:])
}

// ValidPayout excludes the empty address and the validator's own PQ identifier.
// A 20-byte address by itself cannot prove control of an EVM account.
func ValidPayout(signer, payout common.Address) bool {
	return payout != (common.Address{}) && payout != signer
}

// ValidRewardAddress checks the public roster and PoW candidate encoding.
func ValidRewardAddress(public, payout string) bool {
	return common.IsHexAddress(payout) && ValidPayout(Address(common.Hex2Bytes(public)), common.HexToAddress(payout))
}

// Store a version, random salt and AES-GCM sealed seed. Bind the wallet
// address and version to the ciphertext. No key material enters eth.accounts.
const walletVersion = "CPH-PQ-1"
const nativeWalletVersion = "CPH-TX-1"
const saltSize = 32

func walletCipher(password string, salt []byte) (cipher.AEAD, error) {
	if password == "" {
		return nil, errors.New("empty PQ wallet passphrase")
	}
	key, err := scrypt.Key([]byte(password), salt, 1<<17, 8, 1, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(b)
}

// ValidPublicKey accepts a single canonical representation for committee
// comparisons. Validator addresses and payout addresses are independent.
func ValidPublicKey(public string) bool {
	return parsePublicKey(public) != nil
}

func parsePublicKey(public string) *mldsa.PublicKey {
	if len(public) != 2*mldsa.MLDSA44PublicKeySize {
		return nil
	}
	raw, err := hex.DecodeString(public)
	if err != nil || hex.EncodeToString(raw) != public || bytes.Equal(raw, make([]byte, len(raw))) {
		return nil
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA44(), raw)
	if err != nil {
		return nil
	}
	return key
}

func filename(addr common.Address) string { return hex.EncodeToString(addr[:]) + ".pq" }

func NewAccount(dir, password string) (common.Address, error) {
	return newAccount(dir, password, walletVersion, Address)
}

// NewNativeAccount creates a spending key. Its authenticated wallet format
// and address are separate from validator and ERC-4337 co-signing keys.
func NewNativeAccount(dir, password string) (common.Address, error) {
	return newAccount(dir, password, nativeWalletVersion, crypto.NativePQAddress)
}

func newAccount(dir, password, version string, address func([]byte) common.Address) (common.Address, error) {
	var zero common.Address
	sk, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return zero, err
	}
	addr := address(sk.PublicKey().Bytes())
	seed := sk.Bytes()
	defer clear(seed)
	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return zero, errors.New("PQ wallet: secure salt unavailable")
	}
	aead, err := walletCipher(password, salt)
	if err != nil {
		return zero, err
	}
	data := aead.Seal(append([]byte(version), salt...), nil, seed, append([]byte(version), addr[:]...))
	if err = os.MkdirAll(dir, 0700); err != nil {
		return zero, err
	}
	tmp, err := os.CreateTemp(dir, ".pq-*")
	if err != nil {
		return zero, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if _, err = tmp.Write(data); err != nil {
		return zero, err
	}
	if err = tmp.Sync(); err != nil {
		return zero, err
	}
	if err = tmp.Close(); err != nil {
		return zero, err
	}
	// Publish only a complete file and never replace an existing wallet.
	if err = os.Link(tmp.Name(), filepath.Join(dir, filename(addr))); err != nil {
		return zero, err
	}
	d, err := os.Open(dir)
	if err != nil {
		return zero, err
	}
	defer d.Close()
	return addr, d.Sync()
}

func ListAccounts(dir string) ([]common.Address, error) {
	entries, err := os.ReadDir(dir)
	result := make([]common.Address, 0)
	if errors.Is(err, os.ErrNotExist) {
		return result, nil
	}
	if err != nil {
		return nil, err
	}
	for _, f := range entries {
		name := strings.TrimSuffix(f.Name(), ".pq")
		if len(name) != 40 || !common.IsHexAddress(name) || !f.Type().IsRegular() {
			continue
		}
		addr := common.HexToAddress(name)
		if f.Name() == filename(addr) {
			result = append(result, addr)
		}
	}
	return result, nil
}

func OpenAccount(dir string, addr common.Address, password string) (*mldsa.PrivateKey, error) {
	return openAccount(dir, addr, password, walletVersion, Address)
}

func OpenNativeAccount(dir string, addr common.Address, password string) (*mldsa.PrivateKey, error) {
	return openAccount(dir, addr, password, nativeWalletVersion, crypto.NativePQAddress)
}

func openAccount(dir string, addr common.Address, password, version string, address func([]byte) common.Address) (*mldsa.PrivateKey, error) {
	f, err := os.Open(filepath.Join(dir, filename(addr)))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 256))
	if err != nil {
		return nil, err
	}
	offset := len(version) + saltSize
	if len(data) != offset+12+mldsa.PrivateKeySize+16 || !bytes.HasPrefix(data, []byte(version)) {
		return nil, fmt.Errorf("invalid PQ wallet %s", addr.Hex())
	}
	aead, err := walletCipher(password, data[len(version):offset])
	if err != nil {
		return nil, err
	}
	seed, err := aead.Open(nil, nil, data[offset:], append([]byte(version), addr[:]...))
	if err != nil {
		return nil, errors.New("wrong PQ passphrase or corrupt wallet")
	}
	defer clear(seed)
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
	if err != nil {
		return nil, err
	}
	if address(key.PublicKey().Bytes()) != addr {
		return nil, errors.New("PQ wallet address mismatch")
	}
	return key, nil
}
