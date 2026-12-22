package eth

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/accounts/keystore"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/consensus/ethash"
	"github.com/cypherium/cypher/console"
	"github.com/cypherium/cypher/console/prompt"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/vm"
	"github.com/cypherium/cypher/internal/ethapi"
	"github.com/cypherium/cypher/miner"
	"github.com/cypherium/cypher/node"
	"github.com/cypherium/cypher/p2p"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/rpc"
)

type miningPrompter struct {
	prompt.UserPrompter
	inputs          []string
	confirm         bool
	answers         []bool
	passwordPrompts int
	pass            string
}

func (p *miningPrompter) PromptInput(string) (string, error) {
	if len(p.inputs) == 0 {
		return "", errors.New("unexpected question")
	}
	answer := p.inputs[0]
	p.inputs = p.inputs[1:]
	return answer, nil
}
func (p *miningPrompter) PromptConfirm(string) (bool, error) {
	if len(p.answers) == 0 {
		return p.confirm, nil
	}
	answer := p.answers[0]
	p.answers = p.answers[1:]
	return answer, nil
}
func (p *miningPrompter) PromptPassword(string) (string, error) {
	p.passwordPrompts++
	return p.pass, nil
}

// Exercise the JS prompts, real IPC methods, encrypted wallet and first
// work item without any external peers, discovery, HTTP or real PoW.
func TestPQMiningIPC(t *testing.T) {
	t.Chdir("..")
	stack, err := node.New(&node.Config{Name: "pq-test", DataDir: t.TempDir(), IPCPath: "miner.ipc", P2P: p2p.Config{NoDiscovery: true, NoDial: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer bftview.SetCommitteeConfig(nil, nil, nil)
	defer bftview.SetServerInfo("", "")
	defer bftview.SetServerCoinBase(common.Address{})
	defer stack.Close()
	ks := stack.AccountManager().Backends(keystore.KeyStoreType)[0].(*keystore.KeyStore)
	input := &miningPrompter{UserPrompter: prompt.Stdin, pass: rand.Text(), confirm: true}
	incumbent, err := pq.NewAccount(ks.PQDirectory(), input.pass)
	if err != nil {
		t.Fatal(err)
	}
	key, err := pq.OpenAccount(ks.PQDirectory(), incumbent, input.pass)
	if err != nil {
		t.Fatal(err)
	}
	ip := net.IPv4(127, 0, 0, 1)
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	cfg := *params.MainnetChainConfig
	cfg.RnetPort = strconv.Itoa(socket.LocalAddr().(*net.UDPAddr).Port - params.RNetQUICPortOffset)
	cfg.GenCommittee = make(params.GenesisCommittee)
	for i := range 4 {
		cfg.GenCommittee[i] = common.Cnode{Public: common.HexString(key.PublicKey().Bytes()), CoinBase: params.TrustedAddressList[i].Hex()}
		key, err = mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
	}
	db := rawdb.NewMemoryDatabase()
	if _, _, err := core.SetupGenesisBlocks(db, &core.GenesisKey{Config: &cfg, Difficulty: big.NewInt(131072)}, &core.Genesis{Config: &cfg, Difficulty: big.NewInt(131072), GasLimit: params.GenesisGasLimit}); err != nil {
		t.Fatal(err)
	}
	engine := &observedSealer{Engine: ethash.NewFaker(), began: make(chan struct{}), abort: make(chan struct{})}
	defer engine.Close()
	e := &Ethereum{config: &DefaultConfig, chainDb: db, engine: engine, extIP: ip, gasPrice: big.NewInt(1), eventMux: stack.EventMux(), accountManager: stack.AccountManager(), p2pServer: stack.Server(), protocolManager: &ProtocolManager{peers: newPeerSet()}}
	e.keyBlockChain, err = core.NewKeyBlockChain(e, db, nil, &cfg, engine, e.eventMux)
	if err != nil {
		t.Fatal(err)
	}
	defer e.keyBlockChain.Stop()
	bftview.SetCommitteeConfig(db, e.keyBlockChain, nil)
	e.blockchain, err = core.NewBlockChain(db, &core.CacheConfig{TrieDirtyDisabled: true}, &cfg, engine, vm.Config{}, nil, nil, e.keyBlockChain)
	if err != nil {
		t.Fatal(err)
	}
	tc := core.DefaultTxPoolConfig
	tc.Journal = ""
	e.txPool = core.NewTxPool(tc, &cfg, e.blockchain)
	defer e.txPool.Stop()
	e.candidatePool = core.NewCandidatePool(e, e.eventMux, db)
	e.miner = miner.New(e, &cfg, e.eventMux, engine, ip)
	socket.Close()
	e.reconfig, err = reconfig.New(stack, &cfg, e)
	if err != nil {
		t.Fatal(err)
	}
	e.APIBackend = &EthAPIBackend{eth: e}
	api := NewPrivateMinerAPI(e)
	stack.RegisterAPIs([]rpc.API{
		{Namespace: "miner", Service: api},
		{Namespace: "eth", Service: NewPublicEthereumAPI(e)},
		{Namespace: "eth", Service: ethapi.NewPublicAccountAPI(e.accountManager)},
	})
	if err := stack.Start(); err != nil {
		t.Fatal(err)
	}
	defer api.Stop()
	ipc, err := rpc.DialIPC(t.Context(), stack.IPCEndpoint())
	if err != nil {
		t.Fatal(err)
	}
	defer ipc.Close()
	var out bytes.Buffer
	js, err := console.New(console.Config{DataDir: t.TempDir(), Client: ipc, Printer: &out, Prompter: input})
	if err != nil {
		t.Fatal(err)
	}
	defer js.Stop(false)
	run := func(code, want string) {
		t.Helper()
		out.Reset()
		js.Evaluate(code)
		if strings.Contains(out.String(), input.pass) || !strings.Contains(strings.ToLower(out.String()), strings.ToLower(want)) {
			t.Fatalf("unexpected console response for %s", code)
		}
	}
	payout := common.HexToAddress("0x9876")
	var result string
	if ipc.Call(&result, "miner_start", 1, incumbent, input.pass) == nil || e.IsMining() {
		t.Fatal("missing payout was accepted")
	}
	for _, invalid := range []common.Address{{}, incumbent} {
		if ipc.Call(&result, "miner_start", 1, incumbent, input.pass, invalid) == nil || e.IsMining() {
			t.Fatal("invalid payout accepted")
		}
	}
	input.inputs = []string{"1", payout.Hex()}
	input.confirm = false
	run("miner.start()", "undefined")
	if e.IsMining() || e.ServiceIsRunning() {
		t.Fatal("mining after cancellation")
	}
	input.inputs = []string{"0", payout.Hex()}
	input.confirm = true
	run("miner.start()", "Mining started")
	select {
	case <-engine.began:
	case <-time.After(5 * time.Second):
		t.Fatal("no initial candidate")
	}
	signer := pq.Address(e.miner.GetPubKey())
	if signer == incumbent || engine.first.PubKey != common.HexString(e.miner.GetPubKey()) || common.HexToAddress(engine.first.Coinbase) != payout {
		t.Fatal("wrong first candidate or payout")
	}
	run("eth.miningAddress", signer.Hex())
	run("eth.coinbase", payout.Hex())
	run(fmt.Sprintf("miner.setEtherbase(%q)", signer.Hex()), "false")
	run("eth.coinbase", payout.Hex())
	other := common.HexToAddress("0xabba")
	run(fmt.Sprintf("miner.setEtherbase(%q)", other.Hex()), "true")
	run("eth.coinbase", other.Hex())
	run("eth.miningAddress", signer.Hex())
	if err := ipc.Call(&result, "eth_previewPQMove", incumbent); err == nil {
		t.Fatal("move preview available before stopping mining")
	}
	run(fmt.Sprintf("miner.movePQEndpoint(%q)", incumbent.Hex()), "stop mining")
	run("miner.stop()", "")
	run(fmt.Sprintf("miner.movePQEndpoint(%q)", signer.Hex()), "not a current committee member")
	accounts, err := pq.ListAccounts(ks.PQDirectory())
	if err != nil {
		t.Fatal(err)
	}
	choice := strconv.Itoa(slices.Index(accounts, incumbent) + 1)
	move := func(answers []bool, reward, want string, prompts int) {
		t.Helper()
		input.inputs = []string{choice}
		if reward != "" {
			input.inputs = append(input.inputs, reward)
		}
		input.answers = answers
		input.passwordPrompts = 0
		run("miner.movePQEndpoint()", want)
		if len(input.inputs) != 0 || len(input.answers) != 0 || input.passwordPrompts != prompts {
			t.Fatal("wrong number of prompts for a PQ move")
		}
	}
	endpoint := func() string {
		t.Helper()
		// Check the local binding independently of the public status, which
		// must never expose even a locally known validator address.
		return e.keyBlockChain.CurrentCommittee()[0].Address
	}
	move([]bool{false}, "", "undefined", 0)
	move([]bool{true, true}, incumbent.Hex(), "separate nonzero", 0)
	move([]bool{true, true, false}, payout.Hex(), "undefined", 0)
	pass := input.pass
	input.pass = rand.Text()
	move([]bool{true, true, true}, payout.Hex(), "wrong PQ passphrase", 1)
	input.pass = pass
	if endpoint() != "" || e.IsMining() || e.ServiceIsRunning() {
		t.Fatal("cancelled or invalid move changed state")
	}
	move([]bool{true, false}, "", "saved locally", 1)
	if endpoint() != "127.0.0.1:"+cfg.RnetPort || e.IsMining() || e.ServiceIsRunning() {
		t.Fatal("move without restart")
	}
	local := endpoint()
	for _, check := range []struct {
		method string
		args   []any
	}{
		{"eth_pqCommitteeStatus", nil},
		{"eth_committeeMembers", []any{"latest"}},
		{"eth_committeeMembers", []any{"0x0"}},
		{"reconfig_members", []any{"latest"}},
		{"reconfig_members", []any{"0x0"}},
		{"reconfig_roleList", nil},
		{"reconfig_leader", nil},
	} {
		var raw json.RawMessage
		if err := ipc.Call(&raw, check.method, check.args...); err != nil {
			t.Fatal(check.method, err)
		}
		if !bytes.Contains(raw, []byte(cfg.GenCommittee[0].Public)) || bytes.Contains(raw, []byte(ip.String())) ||
			bytes.Contains(raw, []byte("localEndpoint")) || bytes.Contains(raw, []byte("endpoint")) {
			t.Fatal("committee status must retain identities and hide addresses", check.method)
		}
	}
	if endpoint() != local {
		t.Fatal("public query mutated the actual route")
	}
	if err := ipc.Call(&result, "eth_previewPQMove", signer); err == nil {
		t.Fatal("non-member obtained a move preview")
	}
	remote, err := stack.Attach()
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	if err := remote.Call(&result, "eth_previewPQMove", incumbent); err == nil {
		t.Fatal("non-IPC caller obtained a move preview")
	}
	move([]bool{true, true, true}, other.Hex(), "Mining started", 1)
	if !strings.Contains(out.String(), endpoint()) || !strings.Contains(out.String(), other.Hex()) {
		t.Fatal("missing move summary")
	}
	run("eth.miningAddress", incumbent.Hex())
	run("eth.coinbase", other.Hex())
	run("eth.pqCommitteeStatus().localSignerReady", "true")
	run("miner.stop()", "")
	run(fmt.Sprintf("miner.movePQEndpoint(%q)", incumbent.Hex()), "saved locally")
	run(fmt.Sprintf("miner.start(1,%q,%q)", incumbent.Hex(), payout.Hex()), "Mining started")
	run("eth.miningAddress", incumbent.Hex())
	run("eth.coinbase", payout.Hex())
	run("eth.pqCommitteeStatus().localSignerReady", "true")
	run("miner.stop()", "")
	if e.IsMining() || e.ServiceIsRunning() || engine.starts.Load() != 1 {
		t.Fatal("miner did not stop cleanly")
	}
}
