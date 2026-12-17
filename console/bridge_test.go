// Copyright 2020 The go-ethereum Authors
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

package console

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/internal/jsre"
	"github.com/cypherium/cypher/rpc"
	"github.com/dop251/goja"
)

type consoleReadAPI struct{}

func (consoleReadAPI) Coinbase() (common.Address, error) {
	return common.Address{}, errors.New("etherbase must be explicitly specified")
}

func (consoleReadAPI) GetProof(addr common.Address, keys []string, block rpc.BlockNumber) (map[string]common.Hash, error) {
	if addr != common.HexToAddress("0x1234") || keys == nil || len(keys) != 0 {
		return nil, errors.New("incorrect account proof request")
	}
	switch block {
	case rpc.LatestBlockNumber:
		return map[string]common.Hash{"storageHash": common.HexToHash("0x01")}, nil
	case 42:
		return map[string]common.Hash{"storageHash": common.HexToHash("0x02")}, nil
	}
	return nil, errors.New("state unavailable")
}

func TestConsoleReadBindings(t *testing.T) {
	t.Chdir("..")
	server := rpc.NewServer()
	defer server.Stop()
	if err := server.RegisterName("eth", consoleReadAPI{}); err != nil {
		t.Fatal(err)
	}
	client := rpc.DialInProc(server)
	defer client.Close()
	var out bytes.Buffer
	js, err := New(Config{DataDir: t.TempDir(), Client: client, Printer: &out})
	if err != nil {
		t.Fatal(err)
	}
	defer js.Stop(false)
	js.Evaluate("var addr = '0x0000000000000000000000000000000000001234'")
	for _, tt := range []struct{ code, want string }{
		{"eth.storageRoot(addr)", common.HexToHash("0x01").Hex()},
		{"eth.storageRoot(addr, 42)", common.HexToHash("0x02").Hex()},
		{"var hash; eth.storageRoot(addr, function(e, h) { if (!e) hash = h; }); hash", common.HexToHash("0x01").Hex()},
		{"eth.storageRoot(addr, 43)", "state unavailable"},
		{"eth.coinbase", "etherbase must be explicitly specified"},
		{"eth", "coinbase: <unavailable>"},
		{"({ordinary: undefined})", "ordinary: undefined"},
	} {
		out.Reset()
		js.Evaluate(tt.code)
		if !strings.Contains(out.String(), tt.want) {
			t.Errorf("%s: want %q, got %.160s", tt.code, tt.want, out.String())
		}
	}
}

// TestUndefinedAsParam ensures that personal functions can receive
// `undefined` as a parameter.
func TestUndefinedAsParam(t *testing.T) {
	b := bridge{}
	call := jsre.Call{}
	call.Arguments = []goja.Value{goja.Undefined()}

	b.UnlockAccount(call)
	b.Sign(call)
	b.Sleep(call)
}

// TestNullAsParam ensures that personal functions can receive
// `null` as a parameter.
func TestNullAsParam(t *testing.T) {
	b := bridge{}
	call := jsre.Call{}
	call.Arguments = []goja.Value{goja.Null()}

	b.UnlockAccount(call)
	b.Sign(call)
	b.Sleep(call)
}
