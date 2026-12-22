// Copyright 2016 The go-ethereum Authors
// This file is part of go-ethereum.
//
// go-ethereum is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// go-ethereum is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with go-ethereum. If not, see <http://www.gnu.org/licenses/>.

package main

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"io/ioutil"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/common/hexutil"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/internal/cmdtest"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/rpc"
	"github.com/docker/docker/pkg/reexec"
	gethversion "github.com/ethereum/go-ethereum/version"
	cli "gopkg.in/urfave/cli.v1"
)

func TestEVMDualKey(t *testing.T) {
	dir := t.TempDir()
	flags := flag.NewFlagSet("evm-key", flag.ContinueOnError)
	for _, f := range app.Flags {
		f.Apply(flags)
	}
	if err := flags.Parse([]string{"--datadir", dir, "--nat", "none", "--bootnodes", "", "--discovery.dns", ""}); err != nil {
		t.Fatal(err)
	}
	ctx := cli.NewContext(app, flags, nil)
	mining, err := pqKeyDirectory(ctx, "pq")
	if err != nil || mining != filepath.Join(dir, "keystore", "pq") {
		t.Fatalf("unexpected mining directory %q: %v", mining, err)
	}
	signing, err := pqKeyDirectory(ctx, "evm-pq")
	if err != nil || signing != filepath.Join(dir, "keystore", "evm-pq") {
		t.Fatalf("unexpected signing directory %q: %v", signing, err)
	}
	password := rand.Text()
	id, err := pq.NewAccount(signing, password)
	if err != nil {
		t.Fatal(err)
	}
	if accounts, err := pq.ListAccounts(mining); err != nil || len(accounts) != 0 {
		t.Fatal("EVM key appeared in the mining wallet list", err)
	}
	key, err := pq.OpenAccount(signing, id, password)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	owner := crypto.PubkeyToAddress(ec.PublicKey)
	digest := crypto.Keccak256Hash([]byte("disposable operation"))
	sig, err := crypto.Sign(digest[:], ec)
	if err != nil {
		t.Fatal(err)
	}
	coSig, err := crypto.SignEVMDual(digest, owner, sig, key)
	if err != nil || !crypto.VerifyEVMDualSignature(digest, owner, key.PublicKey().Bytes(), sig, coSig) {
		t.Fatal("failed to sign with an encrypted EVM key", err)
	}
}

func TestEVMDualUserOp(t *testing.T) {
	ec, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	other, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	r := dualRequest{
		ChainID:    params.NewchainID,
		EntryPoint: common.HexToAddress(strings.Repeat("11", 20)), Sender: common.HexToAddress(strings.Repeat("22", 20)),
		Owner: crypto.PubkeyToAddress(ec.PublicKey), PQKeyHash: crypto.Keccak256Hash(key.PublicKey().Bytes()),
		To: common.HexToAddress(strings.Repeat("33", 20)), Nonce: 9007199254740993,
		Value: (*hexutil.Big)(big.NewInt(1234567890123456789)), VerificationGasLimit: 120000,
		CallGasLimit: 150000, PreVerificationGas: 240000, MaxFeePerGas: (*hexutil.Big)(big.NewInt(2e9)), MaxPriorityFeePerGas: (*hexutil.Big)(big.NewInt(1e9)),
	}
	file := filepath.Join(t.TempDir(), "request.json")
	save := func(v any) {
		t.Helper()
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	// Independent ethers v6 TypedDataEncoder hashes. Include non-aligned
	// execute arguments and integers that must never go through a float.
	for _, tc := range []struct {
		data []byte
		hash string
	}{
		{[]byte{}, "0x5aa8d507f4472e2e10284f5c13b68375812d3293c87eefbde7d27992d3d44f3b"},
		{common.FromHex("0x1234abcd"), "0x161e1191406aa4bd2ef4c3cf47b7d82b05b0b6caf86210b6f70ea9351ac514ad"},
		{bytes.Repeat([]byte{0x33}, 33), "0x8c9ef877a8e3af41e12d71a596c0e013c5ee1160637552ef3c3a922b697acbf1"},
	} {
		r.Data = tc.data
		r.UserOpHash, err = r.operationHash()
		if err != nil || r.UserOpHash.Hex() != tc.hash {
			t.Fatalf("EIP-712 hash %s: %v", r.UserOpHash.Hex(), err)
		}
		r.ECDSA, err = crypto.Sign(r.UserOpHash[:], ec)
		if err != nil {
			t.Fatal(err)
		}
		r.ECDSA[64] += 27
		save(r)
		parsed, err := readDualRequest(file)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := parsed.cosign(key)
		if err != nil || !crypto.VerifyEVMDualPayload(r.UserOpHash, r.Owner, r.PQKeyHash, sig) {
			t.Fatal("invalid dual payload", err)
		}
		if _, err := parsed.cosign(other); err == nil {
			t.Fatal("signed with incorrect PQ key")
		}
		parsed.Nonce++
		if _, err := parsed.cosign(key); err == nil {
			t.Fatal("signed after operation changed")
		}
	}
	for name, mutate := range map[string]func(*dualRequest){
		"chain":         func(v *dualRequest) { v.ChainID++ },
		"EntryPoint":    func(v *dualRequest) { v.EntryPoint[0] ^= 1 },
		"account":       func(v *dualRequest) { v.Sender[0] ^= 1 },
		"owner":         func(v *dualRequest) { v.Owner[0] ^= 1 },
		"nonce":         func(v *dualRequest) { v.Nonce++ },
		"recipient":     func(v *dualRequest) { v.To[0] ^= 1 },
		"value":         func(v *dualRequest) { v.Value = (*hexutil.Big)(big.NewInt(1234567890123456790)) },
		"calldata":      func(v *dualRequest) { v.Data = v.Data[:32] },
		"verification":  func(v *dualRequest) { v.VerificationGasLimit++ },
		"gas":           func(v *dualRequest) { v.CallGasLimit++ },
		"overhead":      func(v *dualRequest) { v.PreVerificationGas++ },
		"cost":          func(v *dualRequest) { v.MaxFeePerGas = (*hexutil.Big)(big.NewInt(2e9 + 1)) },
		"oversized fee": func(v *dualRequest) { v.MaxFeePerGas = (*hexutil.Big)(new(big.Int).Lsh(big.NewInt(1), 130)) },
		"signature":     func(v *dualRequest) { v.ECDSA = nil },
		"parity":        func(v *dualRequest) { v.ECDSA = bytes.Clone(v.ECDSA); v.ECDSA[64] = 37 },
	} {
		changed := r
		mutate(&changed)
		save(changed)
		if _, err := readDualRequest(file); err == nil {
			t.Errorf("accepted changed %s", name)
		}
	}
}

func tmpdir(t *testing.T) string {
	dir, err := ioutil.TempDir("", "cypher-test")
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

type testgeth struct {
	*cmdtest.TestCmd

	// template variables for expect
	Datadir   string
	Etherbase string
}

func init() {
	// Run the app if we've been exec'd as "cypher-test" in runGeth.
	reexec.Register("cypher-test", func() {
		if err := app.Run(os.Args); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	})
}

func TestMain(m *testing.M) {
	// check if we have been reexec'd
	if reexec.Init() {
		return
	}
	os.Exit(m.Run())
}

// spawns cypher with the given command line args. If the args don't set --datadir, the
// child g gets a temporary data directory.
func runGeth(t *testing.T, args ...string) *testgeth {
	tt := &testgeth{}
	tt.TestCmd = cmdtest.NewTestCmd(t, tt)
	for i, arg := range args {
		switch {
		case arg == "-datadir" || arg == "--datadir":
			if i < len(args)-1 {
				tt.Datadir = args[i+1]
			}
		case arg == "-etherbase" || arg == "--etherbase":
			if i < len(args)-1 {
				tt.Etherbase = args[i+1]
			}
		}
	}
	if tt.Datadir == "" {
		tt.Datadir = tmpdir(t)
		tt.Cleanup = func() { os.RemoveAll(tt.Datadir) }
		args = append([]string{"-datadir", tt.Datadir}, args...)
		// Remove the temporary datadir if something fails below.
		defer func() {
			if t.Failed() {
				tt.Cleanup()
			}
		}()
	}

	// Boot "cypher". This actually runs the test binary but the TestMain
	// function will prevent any tests from running.
	tt.Run("cypher-test", args...)

	return tt
}

func TestProtocolVersionSelection(t *testing.T) {
	config := filepath.Join(t.TempDir(), "cypher.toml")
	if err := os.WriteFile(config, []byte("[Eth]\nProtocolStage = 1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"default", nil, "69 68 67 66"},
		{"configured", []string{"--config", config}, "66 65 64 63"},
		{"override", []string{"--config", config, "--eth.stage", "2"}, "68 67 66 65 64"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"--networkid", "16166"}, tc.args...)
			cmd := runGeth(t, append(args, "version")...)
			_, got := cmd.ExpectRegexp(`(?ms)^Protocol Versions: \[([0-9 ]+)\]\n.*^Network Id: 16166\n.*\z`)
			cmd.ExpectExit()
			if cmd.Err != nil || got[1] != tc.want {
				t.Fatalf("advertised %q, want %q (exit %v)", got[1], tc.want, cmd.Err)
			}
		})
	}
}

func TestGethVersionMetadata(t *testing.T) {
	release := fmt.Sprintf("%d.%d.%d", gethversion.Major, gethversion.Minor, gethversion.Patch)
	display, archive := release, release
	if gethversion.Meta != "" {
		display += "-" + gethversion.Meta
	}
	if gethversion.Meta != "stable" {
		archive += "-" + gethversion.Meta
	}
	cfg := defaultNodeConfig()
	if name := cfg.NodeName(); !strings.HasPrefix(name, "Geth/v"+display) || !strings.Contains(name, "(cypherium-v"+params.CypherVersion+")/") {
		t.Errorf("unexpected client name %q for go-ethereum %s", name, display)
	}
	if got := params.ArchiveVersion("abcdef123456"); got != archive+"-abcdef12" {
		t.Errorf("unexpected archive version %q for go-ethereum %s", got, release)
	}
	cmd := runGeth(t, "version")
	_, got := cmd.ExpectRegexp(`(?ms)^Version: ([^\n]+)\n.*^Cypher Version: ([^\n]+)\n.*\z`)
	cmd.ExpectExit()
	if cmd.Err != nil || got[1] != display || got[2] != params.CypherVersion {
		t.Fatalf("unexpected CLI versions %q, %q (exit %v)", got[1], got[2], cmd.Err)
	}
}

func TestDiscoveryFlags(t *testing.T) {
	config := filepath.Join(t.TempDir(), "discovery.toml")
	if err := os.WriteFile(config, []byte("[Node.P2P]\nDiscoveryV5 = false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		args        []string
		off, v4, v5 bool
	}{
		{"default", nil, false, true, true},
		{"v4-only", []string{"--discovery.v5=false"}, false, true, false},
		{"v5-only", []string{"--discovery.v4=false"}, false, false, true},
		{"aliases", []string{"--discv4=false", "--discv5=false"}, false, false, false},
		{"legacy", []string{"--v5disc=false"}, false, true, false},
		{"config", []string{"--config", config}, false, true, false},
		{"override", []string{"--config", config, "--discovery.v5"}, false, true, true},
		{"disabled", []string{"--nodiscover", "--v5disc"}, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"--nat", "none", "--bootnodes", "", "--discovery.dns", ""}, tc.args...)
			cmd := runGeth(t, append(args, "dumpconfig")...)
			cmd.ExpectRegexp(fmt.Sprintf(`(?ms)^NoDiscovery = %t\nDiscoveryV4 = %t\nDiscoveryV5 = %t\n.*\z`, tc.off, tc.v4, tc.v5))
			cmd.ExpectExit()
			if cmd.Err != nil {
				t.Fatal(cmd.Err)
			}
		})
	}
}

// waitForEndpoint attempts to connect to an RPC endpoint until it succeeds.
func waitForEndpoint(t *testing.T, endpoint string, timeout time.Duration) {
	probe := func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		c, err := rpc.DialContext(ctx, endpoint)
		if c != nil {
			_, err = c.SupportedModules()
			c.Close()
		}
		return err == nil
	}

	start := time.Now()
	for {
		if probe() {
			return
		}
		if time.Since(start) > timeout {
			t.Fatal("endpoint", endpoint, "did not open within", timeout)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func TestNativePQWallet(t *testing.T) {
	dir := t.TempDir()
	flags := flag.NewFlagSet("native-wallet", flag.ContinueOnError)
	for _, f := range app.Flags {
		f.Apply(flags)
	}
	if err := flags.Parse([]string{"--datadir", dir, "--nat", "none", "--bootnodes", "", "--discovery.dns", ""}); err != nil {
		t.Fatal(err)
	}
	keydir, err := pqKeyDirectory(cli.NewContext(app, flags, nil), "native-pq")
	if err != nil || keydir != filepath.Join(dir, "keystore", "native-pq") {
		t.Fatalf("unexpected spending directory %q: %v", keydir, err)
	}
	pass := rand.Text()
	addr, err := pq.NewNativeAccount(keydir, pass)
	if err != nil {
		t.Fatal(err)
	}
	key, err := pq.OpenNativeAccount(keydir, addr, pass)
	if err != nil {
		t.Fatal(err)
	}
	pub := key.PublicKey().Bytes()
	if crypto.NativePQAddress(pub) != addr || pq.Address(pub) == addr {
		t.Fatal("spending and validator addresses must use separate domains")
	}
	if _, err := pq.OpenNativeAccount(keydir, addr, rand.Text()); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	if _, err := pq.OpenAccount(keydir, addr, pass); err == nil {
		t.Fatal("opened spending wallet as validator")
	}
	validator, err := pq.NewAccount(keydir, pass)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pq.OpenNativeAccount(keydir, validator, pass); err == nil {
		t.Fatal("opened validator wallet as spending wallet")
	}
}

func TestNativePQInputs(t *testing.T) {
	for in, want := range map[string]string{
		"0": "0", "0.000000000000000001": "1", "100": "100000000000000000000",
		"1.000000000000000001": "1000000000000000001",
	} {
		if got, err := parseNativeAmount(in); err != nil || got.String() != want {
			t.Errorf("amount %q: %v, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "+1", "-0", "1.", ".2", "0x1", "1e3", "3 4", "0.0000000000000000001", strings.Repeat("9", 60)} {
		if _, err := parseNativeAmount(in); err == nil {
			t.Errorf("invalid amount %q accepted", in)
		}
	}
	valid := common.HexToAddress("0xAbCdEf").Hex()
	for _, in := range []string{valid, strings.ToLower(valid), strings.ToUpper(valid)} {
		if _, err := nativeAddress(in); err != nil {
			t.Errorf("valid destination %q: %v", in, err)
		}
	}
	for _, in := range []string{"", "0xa1", common.Address{}.Hex(), "0x" + strings.Repeat("0", 34) + "aBcDeF"} {
		if _, err := nativeAddress(in); err == nil {
			t.Errorf("invalid destination %q accepted", in)
		}
	}
}
