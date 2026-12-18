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
	"context"
	"fmt"
	"io/ioutil"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cypherium/cypher/internal/cmdtest"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/rpc"
	"github.com/docker/docker/pkg/reexec"
	gethversion "github.com/ethereum/go-ethereum/version"
)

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
