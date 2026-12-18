package reconfig

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/mldsa"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/accounts"
	"github.com/cypherium/cypher/accounts/keystore"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/consensus/ethash"
	"github.com/cypherium/cypher/console"
	"github.com/cypherium/cypher/console/prompt"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/core/vm"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/crypto/bls"
	"github.com/cypherium/cypher/event"
	"github.com/cypherium/cypher/internal/ethapi"
	"github.com/cypherium/cypher/miner"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/reconfig/hotstuff"
	"github.com/cypherium/cypher/rlp"
	"github.com/cypherium/cypher/rnet"
	"github.com/cypherium/cypher/rnet/network"
	"github.com/cypherium/cypher/rpc"
)

type viewSealCounter struct {
	*ethash.Ethash
	checks int
}

func (e *viewSealCounter) VerifyCandidate(reader types.KeyChainReader, c *types.Candidate) error {
	e.checks++
	return e.Ethash.VerifyCandidate(reader, c)
}

func TestCandidatePoWInput(t *testing.T) {
	engine := ethash.NewTester()
	defer engine.Close()
	engine.SetThreads(1)
	for _, width := range []int{64, mldsa.MLDSA44PublicKeySize} {
		c := types.NewCandidate(common.HexToHash("0x01"), big.NewInt(2), 3, 5, nil,
			[]byte{127, 0, 0, 1}, strings.Repeat("12", width), common.HexToAddress("0x1234").Hex(), 9200)
		c.KeyCandidate.BlockType = 0
		raw, err := rlp.EncodeToBytes(c)
		if err != nil || len(raw) == 0 || c.HashNoNonce() != crypto.Keccak256Hash(raw) {
			t.Fatalf("PoW input does not match the encoded candidate (%d byte key): %v", width, err)
		}
		hash := c.HashNoNonce()
		c.KeyCandidate.Nonce[0]++
		c.KeyCandidate.MixDigest[0]++
		if c.HashNoNonce() != hash {
			t.Fatal("seal was included in its own PoW input")
		}
		c.KeyCandidate.ParentHash[0]++
		if c.HashNoNonce() == hash {
			t.Fatal("PoW input ignored the parent")
		}
		c.KeyCandidate.ParentHash[0]--
		c.PubKey = strings.Repeat("34", width)
		if c.HashNoNonce() == hash {
			t.Fatal("PoW input ignored the validator")
		}
		c.KeyCandidate.BlockType = types.PowReconfig
		sealed, err := engine.SealCandidate(c, nil)
		if err != nil || sealed == nil || engine.VerifyCandidate(nil, sealed) != nil {
			t.Fatal("PoW seal did not verify", width, err)
		}
		raw = sealed.EncodeToBytes()
		for _, change := range []func(*types.Candidate){
			func(x *types.Candidate) { x.PubKey = strings.Repeat("12", width) },
			func(x *types.Candidate) { x.Coinbase = common.HexToAddress("0x9876").Hex() },
			func(x *types.Candidate) { x.IP[3]++ },
			func(x *types.Candidate) { x.Port++ },
			func(x *types.Candidate) { x.KeyCandidate.ParentHash[0]++ },
		} {
			altered := types.DecodeToCandidate(raw)
			change(altered)
			if engine.VerifyCandidate(nil, altered) == nil {
				t.Fatal("altered candidate retained its PoW", width)
			}
		}
	}
}

func TestPQCommitteeStatusSnapshot(t *testing.T) {
	head := types.NewKeyBlock(&types.KeyBlockHeader{Number: big.NewInt(2)})
	current := func() *types.KeyBlock { return head }
	calls := 0
	status, err := stablePQStatus(current, func(h *types.KeyBlock) (*PQStatus, error) {
		calls++
		switch calls {
		case 1:
			// A head change can invalidate a lookup even before it finishes.
			head = types.NewKeyBlock(&types.KeyBlockHeader{Number: big.NewInt(3)})
			return nil, types.ErrUnknownAncestor
		case 2:
			// Even a successful read must be discarded on a same-height reorg.
			head = types.NewKeyBlock(&types.KeyBlockHeader{Number: big.NewInt(3), ParentHash: h.Hash()})
		}
		return &PQStatus{KeyHeight: h.NumberU64(), Active: h.ParentHash() != (common.Hash{})}, nil
	})
	if err != nil || status == nil || status.KeyHeight != 3 || !status.Active || calls != 3 {
		t.Fatal("returned stale committee status", status, calls, err)
	}
	status, err = stablePQStatus(current, func(*types.KeyBlock) (*PQStatus, error) {
		return nil, types.ErrUnknownAncestor
	})
	if status != nil || err != types.ErrUnknownAncestor {
		t.Fatal("hid a stable ancestor error", status, err)
	}
	calls = 0
	status, err = stablePQStatus(current, func(h *types.KeyBlock) (*PQStatus, error) {
		calls++
		head = types.NewKeyBlock(&types.KeyBlockHeader{Number: big.NewInt(3), ParentHash: h.Hash()})
		return &PQStatus{}, nil
	})
	if err == nil || status != nil || calls != 3 {
		t.Fatal("did not bound retries during continuous head changes", calls, err)
	}
}

func TestPQWindow(t *testing.T) {
	off := *params.MainnetChainConfig
	if off.RNetQUICKeyHeight != nil || off.RNetQUICActive(^uint64(0)) || off.HasPQRegistration() || off.PQRegistrationOpen(1) || off.PQMiningActive(^uint64(0)) {
		t.Fatal("enabled in mainnet defaults")
	}
	cfg := off
	cfg.PQRegistrationStartKeyHeight = big.NewInt(9)
	if cfg.CheckConfigForkOrder() == nil {
		t.Fatal("one-sided schedule")
	}
	for _, end := range []*big.Int{big.NewInt(-1), big.NewInt(8), new(big.Int).SetUint64(^uint64(0)), new(big.Int).Lsh(big.NewInt(1), 64)} {
		cfg.PQRegistrationEndKeyHeight = end
		if cfg.CheckPQWindow() == nil || cfg.PQRegistrationOpen(9) {
			t.Fatal("bad end", end)
		}
	}
	cfg.PQRegistrationEndKeyHeight = big.NewInt(11)
	for n := uint64(0); n < 14; n++ {
		if cfg.PQRegistrationOpen(n) != (n >= 9 && n <= 11) {
			t.Fatal(n)
		}
	}
	if off.CheckPQCompatibility(&cfg, 8) != nil || off.CheckPQCompatibility(&cfg, 9) == nil || cfg.CheckPQCompatibility(&off, 11) == nil {
		t.Fatal("retroactive schedule change")
	}
	active := cfg
	active.PQActivationKeyHeight = big.NewInt(11)
	if active.CheckPQWindow() == nil || cfg.PQMiningActive(12) {
		t.Fatal("overlapping or implicit activation")
	}
	active.PQActivationKeyHeight = big.NewInt(12)
	if active.CheckPQWindow() == nil {
		t.Fatal("schedule skipped dual signing")
	}
	active.PQActivationKeyHeight = big.NewInt(13)
	if active.PQMiningActive(12) || !active.PQMiningActive(13) || active.CheckPQCompatibility(&cfg, 13) == nil ||
		cfg.CheckPQCompatibility(&active, 12) != nil {
		t.Fatal("invalid mining boundary")
	}
	for _, height := range []uint64{0, 9, 10, 11, 12, 13, ^uint64(0)} {
		if active.PQConsensusActive(height, false) != (height >= 12) ||
			active.PQConsensusActive(height, true) != (height >= 11) ||
			active.PQDualActive(height, true) != (height == 11) || active.PQDualActive(height, false) != (height == 12) ||
			cfg.PQDualActive(height, true) != (height >= 11) || cfg.PQDualActive(height, false) != (height >= 12) ||
			off.PQConsensusActive(height, false) || off.PQDualActive(height, true) {
			t.Fatal("wrong consensus boundary", height)
		}
	}
	quic := active
	for _, q := range []*big.Int{big.NewInt(-1), big.NewInt(9), big.NewInt(12), new(big.Int).Lsh(big.NewInt(1), 64)} {
		quic.RNetQUICKeyHeight = q
		if quic.CheckPQWindow() == nil {
			t.Fatal("invalid transport cutover", q)
		}
	}
	quic.RNetQUICKeyHeight = big.NewInt(10)
	if quic.CheckPQWindow() != nil || quic.RNetQUICActive(9) || !quic.RNetQUICActive(10) || !quic.RNetQUICActive(12) ||
		quic.PQMiningActive(10) || !quic.PQMiningActive(13) || quic.CheckPQCompatibility(&active, 9) != nil ||
		quic.CheckPQCompatibility(&active, 10) == nil || active.CheckPQCompatibility(&quic, 10) == nil {
		t.Fatal("transport and signing boundaries are not independent")
	}
	off.RNetQUICKeyHeight = big.NewInt(10)
	if off.CheckPQWindow() == nil {
		t.Fatal("transport preflight without a registration window")
	}
	cfg.PQRegistrationStartKeyHeight = big.NewInt(0)
	if cfg.CheckPQWindow() == nil {
		t.Fatal("genesis cannot carry registrations")
	}
}

type pqPrompter struct{ prompt.UserPrompter }

func (pqPrompter) PromptPassword(label string) (string, error) {
	if strings.Contains(label, "Ed25519") {
		return "miner", nil
	}
	return "wallet", nil
}

func TestPQAddressConsole(t *testing.T) {
	t.Chdir("..")
	store := keystore.NewKeyStore(t.TempDir(), keystore.LightScryptN, keystore.LightScryptP)
	manager := accounts.NewManager(&accounts.Config{}, store)
	defer manager.Close()
	b := &ReconfigBackend{service: &Service{}, accountManager: manager}
	server := rpc.NewServer()
	defer server.Stop()
	for _, a := range b.apis() {
		if err := server.RegisterName(a.Namespace, a.Service); err != nil {
			t.Fatal(err)
		}
	}
	if err := server.RegisterName("eth", ethapi.NewPublicAccountAPI(manager)); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(t.TempDir(), "wallet.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go server.ServeListener(listener)
	evaluator := func(client *rpc.Client) func(string) string {
		t.Cleanup(client.Close)
		var out bytes.Buffer
		js, err := console.New(console.Config{DataDir: t.TempDir(), Client: client, Printer: &out, Prompter: pqPrompter{prompt.Stdin}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { js.Stop(false) })
		return func(code string) string {
			out.Reset()
			js.Evaluate(code)
			return strings.ToLower(out.String())
		}
	}
	ipc := func() func(string) string {
		client, err := rpc.DialIPC(context.Background(), sock)
		if err != nil {
			t.Fatal(err)
		}
		return evaluator(client)
	}
	eval := ipc()
	// The RPC still takes its historical string argument. Both JS accessors
	// must work against that API, including when attaching to an older node.
	id := NewPublicReconfigAPI(b).Id("")
	if got := eval("reconfig.id"); !strings.Contains(got, strings.ToLower(fmt.Sprintf("%q", id))) {
		t.Error("reconfig.id", got)
	}
	if got := eval("var nodeID; reconfig.getId(function(e, id) { if (!e) nodeID = id; }); typeof nodeID === 'string' && nodeID === reconfig.id"); !strings.Contains(got, "true") {
		t.Error("reconfig.getId callback", got)
	}
	if got := eval("eth.miningAddress === null && eth.pqAccounts.length === 0"); !strings.Contains(got, "true") {
		t.Fatal("idle miner or empty wallet list", got)
	}
	for i, code := range []string{"var pqAddress = personal.newPQAccount()", "personal.newPQAccount()"} {
		got := eval(code)
		list, err := pq.ListAccounts(store.PQDirectory())
		if err != nil || len(list) != i+1 || strings.Count(got, "0x") != 1 || strings.Contains(got, "undefined") {
			t.Fatal("wallet creation should display one address", err, got)
		}
		if i == 0 && !strings.Contains(got, strings.ToLower(list[0].Hex())) {
			t.Fatal("wallet address missing", got)
		}
	}
	if got := eval("eth.pqAccounts.indexOf(pqAddress) >= 0 && eth.pqAccounts.length === 2 && eth.accounts.length === 0"); !strings.Contains(got, "true") {
		t.Fatal("account lists or assignment", got)
	}
	if got := eval("var ordinary = 1"); !strings.Contains(got, "undefined") || strings.Contains(got, "0x") {
		t.Fatal("wallet result leaked into another evaluation", got)
	}
	if got := eval("var invalid = personal.newPQAccount('')"); !strings.Contains(got, "empty pq wallet passphrase") || strings.Contains(got, "0x") {
		t.Fatal("failed wallet creation", got)
	}
	reconnected := ipc()
	if got := reconnected("eth"); !strings.Contains(got, "pqaccounts:") || !strings.Contains(got, "miningaddress:") {
		t.Fatal("missing IPC properties after reconnect", got)
	}
	if got := reconnected("eth.pqAccounts.length === 2 && eth.pqAccounts.join() === personal.listPQAccounts().join()"); !strings.Contains(got, "true") {
		t.Fatal("wallet list after reconnect", got)
	}

	// Deliberately expose all registered services to each test transport.
	http := httptest.NewServer(server)
	defer http.Close()
	ws := httptest.NewServer(server.WebsocketHandler([]string{"*"}))
	defer ws.Close()
	for _, url := range []string{http.URL, "ws" + strings.TrimPrefix(ws.URL, "http"), ""} {
		var client *rpc.Client
		if url == "" {
			client = rpc.DialInProc(server)
		} else if client, err = rpc.Dial(url); err != nil {
			t.Fatal(err)
		}
		for _, method := range []string{"eth_pqAccounts", "eth_miningAddress"} {
			if err := client.Call(nil, method); err == nil || !strings.Contains(err.Error(), "local IPC") {
				t.Fatal("expected IPC restriction", url, method, err)
			}
		}
		if got := evaluator(client)("'pqAccounts' in eth || 'miningAddress' in eth"); !strings.Contains(got, "false") {
			t.Fatal("local properties visible outside IPC", url, got)
		}
	}
}

func checkMiningAddress(t *testing.T, client *rpc.Client, want common.Address) {
	t.Helper()
	var got *common.Address
	if err := client.Call(&got, "eth_miningAddress"); err != nil {
		t.Fatal(err)
	}
	if want == (common.Address{}) {
		if got != nil {
			t.Fatalf("stopped miner returned %s, want null", got)
		}
	} else if got == nil || *got != want {
		t.Fatalf("mining address %v, want %s", got, want)
	}
}

// Use temporary IPC and the worker's loopback UDP probe, without starting nodes.
func TestPQEnrollment(t *testing.T) {
	t.Chdir("..") // Load the bundled JavaScript source maps from the repository root.
	if err := bls.Init(bls.CurveFp254BNb); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{4, 7, 21} {
		t.Run(fmt.Sprint(n), func(t *testing.T) { exerciseEnrollment(t, n) })
	}
}

// Run the actual pacemaker against the current roster, with its own view
// and ACK map so no test timeout can enqueue work on the running fixture.
func checkLeaderTimeouts(t *testing.T, s *Service) {
	t.Helper()
	roster, local := bftview.GetCurrentMember(), bftview.IamMember()
	if roster == nil || local < 0 || len(roster.List) < 2 {
		t.Fatal("missing local or remote seat")
	}
	remote := (local + 1) % len(roster.List)
	for _, tc := range []struct {
		name   string
		index  int
		silent bool
	}{
		{"localLeader", local, false},
		{"healthyPeer", remote, false},
		{"silentPeer", remote, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				probe := &Service{keyService: s.keyService, netService: &netService{serverID: s.Self()}}
				probe.currentView.LeaderIndex = uint(tc.index)
				// A stale entry can survive earlier rotations, even for this node.
				ack := probe.netService.getAckInfo(roster.List[tc.index].Address)
				timer := &paceMakerTimer{service: probe, startTime: time.Now()}
				done := make(chan struct{})
				go func() { defer close(done); timer.loopTimer() }()
				defer func() { timer.close(); <-done }()

				time.Sleep(params.AckTimeout - time.Second)
				synctest.Wait()
				if probe.GetCurrentView().NoDone {
					t.Fatal("leader changed before the heartbeat deadline")
				}
				if tc.index == remote && !tc.silent {
					ack.setAckTime(time.Now())
				}
				time.Sleep(2 * time.Second)
				synctest.Wait()
				if probe.GetCurrentView().NoDone != tc.silent {
					t.Fatal("only a silent remote leader should time out")
				}
				if !tc.silent {
					time.Sleep(params.PaceMakerTimeout - params.AckTimeout)
					synctest.Wait()
					if !probe.GetCurrentView().NoDone {
						t.Fatal("normal idle rotation did not occur")
					}
				}
			})
		})
	}
}

func exerciseEnrollment(t *testing.T, n int) {
	cfg := *params.MainnetChainConfig
	lateRegistration := n == 4 || n == 21
	if lateRegistration {
		// Also exercise modern ECDSA transactions and status receipts.
		// These EVM settings exist only in this in-memory fixture.
		cfg = *params.TestChainConfig
		cfg.MuirGlacierBlock, cfg.EIP2565Block, cfg.FixedTransferBlock = big.NewInt(0), big.NewInt(0), big.NewInt(0)
		cfg.BerlinBlock, cfg.LondonBlock, cfg.ShanghaiBlock = big.NewInt(1), big.NewInt(1), big.NewInt(1)
		cfg.CancunBlock, cfg.PragueBlock, cfg.OsakaBlock = big.NewInt(1), big.NewInt(1), big.NewInt(1)
	}
	cfg.PQRegistrationStartKeyHeight = big.NewInt(1)
	cfg.PQRegistrationEndKeyHeight = big.NewInt(1)
	if lateRegistration {
		// Confirm the last binding in the final registration block.
		cfg.PQRegistrationEndKeyHeight = big.NewInt(2)
	}
	cfg.PQActivationKeyHeight = big.NewInt(4)
	cfg.GenCommittee = make(params.GenesisCommittee)
	store := keystore.NewKeyStore(t.TempDir(), keystore.LightScryptN, keystore.LightScryptP)
	miner, err := store.NewAccount25519("miner")
	if err != nil {
		t.Fatal(err)
	}
	_, secret, err := store.GetKeyPair(miner, "miner")
	if err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	keys := make([]bls.SecretKey, n)
	for i := range keys {
		addr := params.TrustedAddressList[i%len(params.TrustedAddressList)]
		if i == 0 {
			if keys[i].Deserialize(secret) != nil {
				t.Fatal("bad key")
			}
			addr = miner.Address
		} else {
			keys[i].SetByCSPRNG()
		}
		cfg.GenCommittee[i] = common.Cnode{Public: keys[i].GetPublicKey().SerializeToHexStr(), CoinBase: addr.Hex(), Address: fmt.Sprintf("127.0.0.1:%d", 9000+i)}
	}
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	bftview.SetCommitteeConfig(db, nil, nil)
	defer bftview.SetCommitteeConfig(nil, nil, nil)
	defer bftview.SetServerInfo("", "")
	defer bftview.SetServerCoinBase(common.Address{})
	genesis := (&core.GenesisKey{Config: &cfg, Difficulty: big.NewInt(131072)}).MustCommit(db)
	user, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	alloc := core.GenesisAlloc{crypto.PubkeyToAddress(user.PublicKey): {Balance: big.NewInt(params.Ether)}}
	(&core.Genesis{Config: &cfg, Difficulty: big.NewInt(131072), GasLimit: 8000000, Alloc: alloc}).MustCommit(db)
	h := genesis.Header()
	legacy, err := rlp.EncodeToBytes([]any{h.ParentHash, h.Difficulty, h.Number, h.Time, h.BlockType, h.MixDigest, h.Nonce, h.CommitteeHash, h.T_Number})
	encoded, encErr := rlp.EncodeToBytes(h)
	if err != nil || encErr != nil || !bytes.Equal(legacy, encoded) || crypto.Keccak256Hash(legacy) != genesis.Hash() {
		t.Fatal("legacy key header changed")
	}
	manager := accounts.NewManager(&accounts.Config{}, store)
	defer manager.Close()
	b := &ReconfigBackend{chainDb: db, eventMux: new(event.TypeMux), accountManager: manager, engine: ethash.NewFaker(), calcGasLimitFunc: func(block *types.Block) uint64 { return block.GasLimit() }}
	defer b.eventMux.Stop()
	kbc, err := core.NewKeyBlockChain(b, db, nil, &cfg, b.engine, b.eventMux)
	if err != nil {
		t.Fatal(err)
	}
	defer kbc.Stop()
	b.keyBlockchain = kbc
	bftview.SetCommitteeConfig(db, kbc, nil)
	bc, err := core.NewBlockChain(db, &core.CacheConfig{TrieDirtyDisabled: true}, &cfg, b.engine, vm.Config{}, nil, nil, kbc)
	if err != nil {
		t.Fatal(err)
	}
	defer bc.Stop()
	b.blockchain = bc
	self := cfg.GenCommittee[0]
	payout := common.HexToAddress("0x9876")
	transport := newRunningTestNetService(time.Second)
	defer transport.StartStop(false)
	transport.serverAddress, transport.serverID = self.Address, self.Address
	transport.kbc, transport.bc = kbc, bc
	transport.gossipMsg = make(map[common.Hash]*msgHeadInfo)
	sent := make(chan []byte, n)
	network.RegisterMessage(&networkMsg{})
	transport.sendRawFn = func(_ context.Context, _ *network.ServerIdentity, msg interface{}, _ bool) error {
		envelope, ok := msg.(*networkMsg)
		if !ok || envelope.Hmsg == nil {
			return nil
		}
		raw, err := network.Marshal(msg)
		if err == nil && envelope.Hmsg.Code == msgEnrollment {
			sent <- raw
		}
		return err
	}
	s := &Service{bc: bc, kbc: kbc, netService: transport, hotstuffMsgQ: common.QueueNew()}
	b.service = s
	s.protocolMng = hotstuff.NewHotstuffProtocolManager(s, nil, nil)
	s.pacetMakerTimer = &paceMakerTimer{service: s, config: &cfg, beStop: true}
	s.keyService = newKeyService(s, b, &cfg)
	start := &common.NodeConfig{Public: self.Public, Private: common.HexString(secret), Coinbase: self.CoinBase}
	if err := s.start(start); err != nil {
		t.Fatal("BLS startup", err)
	}
	defer s.stop()
	bftview.SetServerCoinBase(payout)
	checkQUICSigner(t, s, false)
	t.Run("BLSHeartbeat", func(t *testing.T) { checkLeaderTimeouts(t, s) })
	api := &pqEnrollmentAPI{b}
	if _, err := (&pqWalletAPI{b}).NewPQAccount(context.Background(), "no"); err == nil {
		t.Fatal("non-IPC access")
	}
	server := rpc.NewServer()
	defer server.Stop()
	for _, a := range b.apis() {
		if err := server.RegisterName(a.Namespace, a.Service); err != nil {
			t.Fatal(err)
		}
	}
	socket := filepath.Join(t.TempDir(), "pq.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go server.ServeListener(listener)
	client, err := rpc.DialIPC(context.Background(), socket)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	checkMiningAddress(t, client, miner.Address)
	var output bytes.Buffer
	js, err := console.New(console.Config{DataDir: t.TempDir(), Client: client, Printer: &output, Prompter: pqPrompter{prompt.Stdin}})
	if err != nil {
		t.Fatal(err)
	}
	defer js.Stop(false)
	js.Evaluate("var pqAddress = personal.newPQAccount()")
	var addr common.Address
	list, err := pq.ListAccounts(store.PQDirectory())
	if err != nil || len(list) != 1 || !strings.Contains(strings.ToLower(output.String()), strings.ToLower(list[0].Hex())) {
		t.Fatal("JS wallet creation", err, output.String())
	}
	addr = list[0]
	output.Reset()
	js.Evaluate(fmt.Sprintf("eth.miningAddress.toLowerCase() === '%s' && eth.pqAccounts[0] === pqAddress", strings.ToLower(miner.Address.Hex())))
	if !strings.Contains(output.String(), "true") {
		t.Fatal("JS mining account or wallet", output.String())
	}
	output.Reset()
	js.Evaluate("personal.listPQAccounts()")
	if !strings.Contains(strings.ToLower(output.String()), strings.ToLower(addr.Hex())) {
		t.Fatal("JS account list", output.String())
	}
	var accountsPQ []common.Address
	if err := client.Call(&accountsPQ, "personal_listPQAccounts"); err != nil || len(accountsPQ) != 1 || accountsPQ[0] != addr || addr == (common.Address{}) || addr == miner.Address {
		t.Fatal("wallet listing", err)
	}
	if got := store.Accounts(); len(got) != 1 || got[0] != miner {
		t.Fatal("expected exactly one mining wallet after PQ creation")
	}
	var result PQSubmission
	if err := client.Call(&result, "eth_registerPQKey", common.Address{}, addr, "miner", "wallet"); err == nil {
		t.Fatal("missing mining address selected the only local key")
	}
	if err := client.Call(&result, "eth_registerPQKey", miner.Address, addr, "miner", "incorrect"); err == nil {
		t.Fatal("wrong password accepted")
	}
	if n == 7 {
		output.Reset()
		js.Evaluate(fmt.Sprintf("eth.registerPQKey('%s','%s').pending", miner.Address.Hex(), addr.Hex()))
		if !strings.Contains(output.String(), "true") {
			t.Fatal("JS submission", output.String())
		}
	} else {
		if err := client.Call(&result, "eth_registerPQKey", miner.Address, addr, "miner", "wallet"); err != nil {
			t.Fatal(err)
		}
		if !result.Pending || result.Sent != n-1 || result.Failed != 0 || result.Validator != self.Public {
			t.Fatalf("submission %+v", result)
		}
	}
	var status PQStatus
	if err := client.Call(&status, "eth_pqCommitteeStatus"); err != nil || status.Registered != 0 || !status.Open {
		t.Fatal("pending counted as finalized", err)
	}
	// Feed the serialized enrollment into a separate leader's pool.
	leader := newKeyService(s, b, &cfg)
	_, message, err := network.Unmarshal(<-sent)
	if err != nil {
		t.Fatal(err)
	}
	receiving := &Service{keyService: leader, runningState: 1}
	inbound := &netService{backend: receiving}
	inbound.handleNetworkMsgAck(&network.Envelope{Msg: message})
	state, err := kbc.EnrollmentAt(h)
	if err != nil {
		t.Fatal(err)
	}
	members := kbc.CurrentCommittee()
	pqKeys := map[string]*mldsa.PrivateKey{common.HexString(s.pqKey.PublicKey().Bytes()): s.pqKey}
	for i := n - 1; i >= 1; i-- {
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		r, err := state.Register(&cfg, &keys[i], key)
		if err != nil {
			t.Fatal(err)
		}
		pqKeys[common.HexString(r.Public)] = key
		data, err := rlp.EncodeToBytes(r)
		if err != nil || len(data) > maxEnrollmentFrame {
			t.Fatal("encoding", err)
		}
		leader.receiveEnrollment(data)
	}
	keyBlock, _, _, err := leader.tryProposalChangeCommittee(1, true)
	if err != nil {
		t.Fatal(err)
	}
	off := cfg
	off.PQRegistrationStartKeyHeight, off.PQRegistrationEndKeyHeight = nil, nil
	off.PQActivationKeyHeight = nil
	disabled := newKeyService(s, b, &off)
	disabled.receiveEnrollment(message.(*networkMsg).Hmsg.DataA)
	original, _, _, err := disabled.tryProposalChangeCommittee(1, true)
	if err != nil || len(original.Header().PQRegistrations) != 0 || original.CommitteeHash() != keyBlock.CommitteeHash() {
		t.Fatal("disabled registration affected committee rotation", err)
	}
	valid := keyBlock.Header()
	if len(valid.PQRegistrations) != n || valid.PQRegistrations[0].Validator != self.Public {
		t.Fatal("missing or reordered registrations", len(valid.PQRegistrations))
	}
	if err := kbc.ValidateRegistrations(valid); err != nil {
		t.Fatal(err)
	}
	partial, err := state.Apply(&cfg, h, members, valid.PQRegistrations[:n-1])
	if err != nil {
		t.Fatal(err)
	}
	partialCM, err := partial.Translate(&bftview.Committee{List: members})
	if err != nil || len(partialCM.List) != n || !pq.Inactive(partialCM.In().Public) ||
		pq.ValidPublicKey(partialCM.In().Public) || members[n-1].Public != valid.PQRegistrations[n-1].Validator {
		t.Fatal("unenrolled seat changed membership or became a signer", err)
	}
	oldRoster := &bftview.Committee{List: members}
	dualView := bftview.View{KeyNumber: cfg.PQRegistrationEndKeyHeight.Uint64(), LeaderIndex: 1, CommitteeHash: oldRoster.RlpHash()}
	paired, err := pq.NewDualVoters(&cfg, dualView, partialCM, oldRoster)
	if err != nil || paired.Size() != n || !paired.Dual() {
		t.Fatal("dual roster shrank the quorum for an absent binding", err)
	}
	dualView.LeaderIndex = uint(n - 1)
	if _, err := pq.NewDualVoters(&cfg, dualView, partialCM, oldRoster); err == nil {
		t.Fatal("inactive dual leader accepted")
	}
	if paired.Index(members[n-1].Address, valid.PQRegistrations[n-1].Public) >= 0 {
		t.Fatal("unconfirmed binding gained a dual vote")
	}
	view := bftview.View{KeyNumber: cfg.PQActivationKeyHeight.Uint64() - 1, LeaderIndex: 1}
	snapshot, err := pq.NewVoters(&cfg, view, partialCM)
	if err != nil || snapshot.Size() != n {
		t.Fatal("unenrolled slot shrank quorum denominator", err)
	}
	if _, _, err := snapshot.Sign(pqKeys[common.HexString(valid.PQRegistrations[n-1].Public)], members[n-1].Address, pq.NewView, view.EncodeToBytes(), nil); err == nil {
		t.Fatal("unenrolled validator signed")
	}
	view.LeaderIndex = uint(n - 1)
	if _, err := pq.NewVoters(&cfg, view, partialCM); err == nil {
		t.Fatal("unenrolled validator became leader")
	}
	for name, change := range map[string]func(*types.KeyBlockHeader){
		"proof":     func(k *types.KeyBlockHeader) { k.PQRegistrations[0].Proof[0] ^= 1 },
		"approval":  func(k *types.KeyBlockHeader) { k.PQRegistrations[0].Approval[0] ^= 1 },
		"outsider":  func(k *types.KeyBlockHeader) { k.PQRegistrations[0].Validator = "00" },
		"duplicate": func(k *types.KeyBlockHeader) { k.PQRegistrations[1] = k.PQRegistrations[0] },
		"late":      func(k *types.KeyBlockHeader) { k.Number.SetUint64(3) },
		"parent":    func(k *types.KeyBlockHeader) { k.ParentHash[0] ^= 1 },
	} {
		bad := keyBlock.Header()
		change(bad)
		if kbc.ValidateRegistrations(bad) == nil {
			t.Fatal("accepted", name)
		}
	}
	if _, err := pq.NewEnrollment(common.HexToHash("0x01")).Apply(&cfg, h, members, valid.PQRegistrations); err == nil {
		t.Fatal("replayed on another ancestry")
	}
	pair, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	first, err := state.Register(&cfg, &keys[0], pair)
	if err != nil {
		t.Fatal(err)
	}
	second, err := state.Register(&cfg, &keys[1], pair)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := state.Apply(&cfg, h, members, []types.PQRegistration{first, second}); err == nil {
		t.Fatal("one PQ wallet bound to two validators")
	}
	other := cfg
	other.ChainID = big.NewInt(500000)
	if _, err := state.Apply(&other, h, members, valid.PQRegistrations); err == nil {
		t.Fatal("cross-chain replay")
	}
	if _, err := state.Apply(&off, h, members, valid.PQRegistrations); err == nil {
		t.Fatal("registration accepted when disabled")
	}
	tampered := keyBlock.Header()
	tampered.PQRegistrations[0].Proof[0] ^= 1
	if leader.verifyKeyBlock(types.NewKeyBlock(tampered), nil, &bftview.View{KeyHash: genesis.Hash(), LeaderIndex: 1}) == nil {
		t.Fatal("invalid Prepare accepted")
	}
	// Build the normal transaction envelope and use a real BLS QC, with no PQ vote.
	txs := &txService{bc: bc, kbc: kbc, cph: b, config: &cfg}
	signers := make(map[string]*bls.SecretKey)
	for i := range keys {
		signers[cfg.GenCommittee[i].Public] = &keys[i]
	}
	signed := func(k *types.KeyBlock, votes int) *types.Block {
		t.Helper()
		raw, err := txs.tryProposalNewKeyBlock(k)
		if err != nil {
			t.Fatal(err)
		}
		block := types.DecodeToBlock(raw)
		if block.Coinbase() != payout {
			t.Fatal("payout override lost")
		}
		mask := make([]byte, (n+7)/8)
		digest := crypto.Keccak256(raw)
		var sig bls.Sign
		for i, m := range kbc.CurrentCommittee()[:votes] {
			sig.Add(signers[m.Public].SignHash(digest))
			mask[i/8] |= 1 << uint(i%8)
		}
		block.SetSignature(sig.Serialize(), mask)
		return block
	}
	threshold := hotstuff.CalcThreshold(n)
	legacyOnly := signed(original, threshold)
	if bc.Validator().VerifySignature(signed(keyBlock, threshold-1)) == nil {
		t.Fatal("registration proofs counted as BLS votes")
	}
	bad := types.NewKeyBlock(tampered).WithBody(keyBlock.InPubKey(), keyBlock.InAddress(), "", "", keyBlock.LeaderPubKey(), keyBlock.LeaderAddress())
	if bc.Validator().VerifySignature(signed(bad, threshold)) == nil {
		t.Fatal("BLS quorum accepted an invalid registration")
	}
	if lateRegistration {
		// The leader still has the last request pending for key block 2.
		next := bftview.LoadMember(1, keyBlock.Hash(), true)
		h := keyBlock.Header()
		h.PQRegistrations = h.PQRegistrations[:n-1]
		keyBlock = types.NewKeyBlock(h).WithBody(keyBlock.InPubKey(), keyBlock.InAddress(), "", "", keyBlock.LeaderPubKey(), keyBlock.LeaderAddress())
		if !next.StoreWithoutCallback(keyBlock) {
			t.Fatal("could not save first committee")
		}
	}
	block := signed(keyBlock, threshold)
	if err := bc.Validator().VerifySignature(block); err != nil {
		t.Fatal(err)
	}
	if _, err := bc.InsertChain(types.Blocks{block}); err != nil {
		t.Fatal(err)
	}
	if kbc.CurrentBlock().Hash() != keyBlock.Hash() {
		t.Fatal("key block not canonical")
	}
	statusAfter, err := api.PqCommitteeStatus()
	if err != nil || statusAfter.Open != lateRegistration || statusAfter.Registered != len(keyBlock.Header().PQRegistrations) ||
		statusAfter.RegistrationsComplete == lateRegistration {
		t.Fatal("finalized status", statusAfter, err)
	}
	var public string
	if err := client.Call(&public, "eth_getPQKey", miner.Address); err != nil || !strings.EqualFold(public, "0x"+hex.EncodeToString(valid.PQRegistrations[0].Public)) {
		t.Fatal("lookup failed", err)
	}
	if !statusAfter.LocalSignerReady || statusAfter.Active {
		t.Fatal("registered signer not ready for handover")
	}
	checkMiningAddress(t, client, miner.Address)
	output.Reset()
	js.Evaluate(fmt.Sprintf("eth.pqCommitteeStatus().registered === %d && eth.getPQKey('%s') === '%s'", statusAfter.Registered, miner.Address.Hex(), public))
	if !strings.Contains(output.String(), "true") {
		t.Fatal("JS status/lookup", output.String())
	}
	legacyBlock := block
	if statusAfter.Open {
		post, _, _, err := leader.tryProposalChangeCommittee(1, true)
		if err != nil || len(post.Header().PQRegistrations) != n-statusAfter.Registered {
			t.Fatal("unexpected final BLS registration count", err)
		}
		legacyBlock = signed(post, threshold)
		if _, err := bc.InsertChain(types.Blocks{legacyBlock}); err != nil {
			t.Fatal("BLS production through enrollment", err)
		}
	}
	if status, err := api.PqCommitteeStatus(); err != nil || !status.RegistrationsComplete || status.Open || status.Active ||
		status.DualSigning || !status.NextKeyDualSigning {
		t.Fatal("unexpected readiness at last BLS height", err)
	}
	// The seven-seat case exercises a BLS restart. Reopen the database
	// with a cold registry before restarting the heartbeat. Resetting the
	// process-wide committee while it is being read is not a live rotation.
	if n == 7 {
		s.stop()
	}
	bftview.SetCommitteeConfig(db, nil, nil)
	restored, err := core.NewKeyBlockChain(b, db, nil, &cfg, b.engine, b.eventMux)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Stop()
	cold, err := restored.EnrollmentAt(restored.CurrentBlock().Header())
	if err != nil || pq.Address(cold.Public(self.Public)) != addr {
		t.Fatal("database replay", err)
	}
	bftview.SetCommitteeConfig(db, kbc, nil)
	if n == 7 {
		if s.pqKey != nil || s.start(start) != nil {
			t.Fatal("BLS restart did not lock the PQ wallet")
		}
		bftview.SetServerCoinBase(payout)
		if err := client.Call(&result, "eth_registerPQKey", miner.Address, addr, "miner", "wallet"); err != nil || result.Pending || result.Sent != 0 {
			t.Fatal("could not reopen the exact confirmed binding without resubmitting", err)
		}
		if _, _, err := s.keyService.registrationHead(); err == nil {
			t.Fatal("reopening a key reopened enrollment")
		}
	}
	exercisePQCutover(t, b, client, addr, legacyBlock, signers, pqKeys, user)
	checkMiningAddress(t, client, common.Address{})
	var audits []qcAuditFrame
	t.Run("audit", func(t *testing.T) { audits = exerciseQCAudit(t, b, pqKeys) })
	t.Run("candidate", func(t *testing.T) {
		exercisePQCandidate(t, b, server, client, valid.PQRegistrations, miner.Address, addr, pqKeys)
	})
	t.Run("disabled", func(t *testing.T) { replayPQHistory(t, b, alloc, legacyOnly, nil) })
	t.Run("sync", func(t *testing.T) { replayPQHistory(t, b, alloc, nil, audits) })
}

// Replay from genesis with no wallet, pending messages, registration cache,
// or candidate in the receiving database. Only the original genesis roster
// and the transaction blocks are supplied to the importer.
func replayPQHistory(t *testing.T, source *ReconfigBackend, alloc core.GenesisAlloc, legacyOnly *types.Block, audits []qcAuditFrame) {
	config := *source.keyBlockchain.Config()
	cfg := &config
	if legacyOnly != nil {
		cfg.PQRegistrationStartKeyHeight, cfg.PQRegistrationEndKeyHeight, cfg.PQActivationKeyHeight = nil, nil, nil
	}
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	bftview.SetCommitteeConfig(db, nil, nil)
	defer bftview.SetCommitteeConfig(source.chainDb, source.keyBlockchain, nil)
	(&core.GenesisKey{Config: cfg, Difficulty: big.NewInt(131072)}).MustCommit(db)
	(&core.Genesis{Config: cfg, Difficulty: big.NewInt(131072), GasLimit: 8000000, Alloc: alloc}).MustCommit(db)
	peer := &ReconfigBackend{chainDb: db, engine: ethash.NewFaker(), eventMux: new(event.TypeMux)}
	defer peer.eventMux.Stop()
	kbc, err := core.NewKeyBlockChain(peer, db, nil, cfg, peer.engine, peer.eventMux)
	if err != nil {
		t.Fatal(err)
	}
	defer kbc.Stop()
	peer.keyBlockchain = kbc
	bftview.SetCommitteeConfig(db, kbc, nil)
	bc, err := core.NewBlockChain(db, &core.CacheConfig{TrieDirtyDisabled: true}, cfg, peer.engine, vm.Config{}, nil, nil, kbc)
	if err != nil {
		t.Fatal(err)
	}
	defer bc.Stop()
	peer.blockchain = bc
	service := &Service{kbc: kbc}
	bc.ProcInsertDone = func(block *types.Block) {
		if block.BlockType() == types.Key_Block {
			service.saveCommittee(types.DecodeToKeyBlock(block.KeyInfo()))
		}
	}
	if legacyOnly != nil {
		if voters, err := service.PQVoters(nil); err != nil || voters != nil {
			t.Fatal("disabled service selected PQ votes", err)
		}
		if err := bc.Validator().VerifySignature(source.blockchain.GetBlockByNumber(1)); err == nil {
			t.Fatal("registration accepted with PQ disabled")
		}
		if _, err := bc.InsertChain(types.Blocks{legacyOnly}); err != nil || bc.CurrentBlock().Hash() != legacyOnly.Hash() ||
			kbc.CurrentBlock().Hash() != types.DecodeToKeyBlock(legacyOnly.KeyInfo()).Hash() {
			t.Fatal("legacy BLS import with PQ disabled", err)
		}
		return
	}
	var blocks types.Blocks
	for i := uint64(1); i <= source.blockchain.CurrentBlockN(); i++ {
		block := source.blockchain.GetBlockByNumber(i)
		blocks = append(blocks, types.DecodeToBlock(block.EncodeToBytes()))
	}
	if i, err := bc.InsertChain(blocks); err != nil {
		t.Fatal("history import", i, err)
	}
	bftview.SetCommitteeConfig(db, kbc, nil)
	cm, err := kbc.PQMiningCommittee(kbc.CurrentBlock())
	if err != nil || bc.CurrentBlock().Hash() != source.blockchain.CurrentBlock().Hash() ||
		kbc.CurrentBlock().Hash() != source.keyBlockchain.CurrentBlock().Hash() || cm.RlpHash() != kbc.CurrentBlock().CommitteeHash() {
		t.Fatal("head or committee mismatch after replay", err)
	}
	for i, block := range blocks {
		if err := bc.Validator().VerifySignature(bc.GetBlockByNumber(block.NumberU64())); err != nil {
			t.Fatal("reloaded signature", i, err)
		}
	}
	// Reconstruct from the receiving database after sync. Neither the
	// sender's in-memory roster nor its signer set is an input to auditAt.
	receiver := &netService{bc: bc, kbc: kbc}
	for _, frame := range audits {
		job, err := receiver.auditAt(frame.Height)
		if err != nil || frame.KeyHash != job.frame.KeyHash || frame.BlockHash != job.frame.BlockHash ||
			frame.Statement != job.frame.Statement {
			t.Fatal("audit statement changed during sync", frame.Height, err)
		}
		if len(frame.Proof) != 0 {
			if err := job.audit.Verify(t.Context(), frame.Proof); err != nil {
				t.Fatal("synced verifier rejected the original proof", frame.Height, err)
			}
			t.Logf("verified original proof after sync at key height %d", frame.Height)
		}
	}
}

// Import the same proposal first with an insufficient certificate and
// then with both signatures from each selected seat.
func testDualBlock(t *testing.T, b *ReconfigBackend, block *types.Block, legacy map[string]*bls.SecretKey, keys map[string]*mldsa.PrivateKey) {
	t.Helper()
	bc, chain := b.blockchain, b.keyBlockchain
	if bc.Validator().VerifySignature(block) == nil {
		t.Fatal("BLS-only QC accepted during dual signing")
	}
	block = block.CopyOrg()
	v, err := bc.PQBlockVoters(block)
	if err != nil || v == nil || !v.Dual() {
		t.Fatal("dual committee missing", err)
	}
	view := v.View()
	state := view.EncodeToBytes()
	live, err := b.service.PQVoters(state)
	if err != nil || live == nil || !live.Dual() {
		t.Fatal("live phase disagrees with block import", err)
	}
	pub, sig, err := b.service.SignPQ(live, pq.NewView, state, nil)
	if err != nil || !v.Verify(v.Index(b.service.Self(), pub), pq.NewView, state, nil, sig) {
		t.Fatal("live NewView did not use both keys", err)
	}
	cm, err := chain.PQSigningCommittee(chain.CurrentBlock())
	if err != nil {
		t.Fatal(err)
	}
	old := chain.CurrentCommittee()
	q := hotstuff.CalcThreshold(v.Size())
	raw := block.EncodeToBytes()
	sigs := make([][]byte, v.Size())
	var single []byte
	for j := 0; j < q; j++ {
		i := (bftview.IamMember() + j) % v.Size()
		m := cm.List[i]
		if j == 0 {
			_, sigs[i], err = b.service.SignPQ(v, pq.Prepare, raw, nil)
		} else {
			_, sigs[i], err = v.SignDual(keys[m.Public], m.Address, pq.Prepare, raw, nil, func(msg []byte) []byte {
				return legacy[old[i].Public].SignHash(crypto.Keccak256(msg)).Serialize()
			})
		}
		if err != nil || !v.Verify(i, pq.Prepare, raw, nil, sigs[i]) {
			t.Fatal("invalid dual vote", i, err)
		}
	}
	for _, sig := range sigs {
		if sig != nil {
			single = append(single, sig[:mldsa.MLDSA44SignatureSize]...)
		}
	}
	cert, mask, err := v.Pack(sigs)
	if err != nil {
		t.Fatal(err)
	}
	// Setting a future activation after dual signing has started must
	// not change the bytes signed by earlier views on the same chain.
	unscheduled := *chain.Config()
	unscheduled.PQActivationKeyHeight = nil
	earlier, err := pq.NewDualVoters(&unscheduled, view, cm, bftview.GetCurrentMember())
	if err != nil || !earlier.VerifyQC(pq.Prepare, raw, cert, mask, q) {
		t.Fatal("scheduling a future cutover invalidated a dual certificate", err)
	}
	corrupt := bytes.Clone(cert)
	corrupt[len(corrupt)-1] ^= 1
	altered := bytes.Clone(cert)
	altered[0] ^= 1
	prev, key := bc.CurrentBlock().Hash(), chain.CurrentBlock().Hash()
	events := make(chan core.ChainEvent, 8)
	sub := bc.SubscribeChainEvent(events)
	defer sub.Unsubscribe()
	for _, wrong := range [][]byte{single, corrupt, altered} {
		bad := block.CopyOrg()
		bad.SetSignature(wrong, mask)
		if bc.Validator().VerifySignature(bad) == nil {
			t.Fatal("missing or invalid dual component accepted")
		}
		if _, err := bc.InsertBlock(bad); !errors.Is(err, types.ErrInvalidSignature) {
			t.Fatal("bad dual certificate reached local Decide", err)
		}
		if _, err := bc.InsertChain(types.Blocks{bad}); !errors.Is(err, types.ErrInvalidSignature) {
			t.Fatal("bad dual certificate accepted by peer import", err)
		}
		if rawdb.ReadBlock(b.chainDb, bad.Hash(), bad.NumberU64()) != nil ||
			bc.CurrentBlock().Hash() != prev || chain.CurrentBlock().Hash() != key {
			t.Fatal("invalid dual certificate changed persistent history or a head")
		}
	}
	block.SetSignature(cert, mask)
	if _, err := bc.InsertChain(types.Blocks{block}); err != nil {
		t.Fatal("failed to import dual certificate", err)
	}
	// The same feed drives both eth_subscribe(newHeads) and new block filters.
	select {
	case ev := <-events:
		if ev.Hash != block.Hash() || ev.Block == nil || ev.Block.Hash() != ev.Hash || len(events) != 0 {
			t.Fatal("unexpected canonical chain events", ev.Hash, len(events))
		}
	default:
		t.Fatal("missing canonical chain event")
	}

	// ETH import can win the race with Prepare validation. Reject the
	// late proposal, and distinguish it from a conflict at the same height.
	check := &txService{bc: bc, kbc: chain}
	late := block.CopyOrg()
	if err := check.verifyTxBlock(late); err != hotstuff.ErrOldState {
		t.Fatal("did not reject the exact committed proposal as stale", err)
	}
	different := late.Header()
	different.ParentHash[0] ^= 1
	otherTx := types.NewTransaction(9, common.Address{}, common.Big1, 21000, common.Big1, nil)
	for _, conflict := range []*types.Block{late.WithSeal(different), late.WithBody([]*types.Transaction{otherTx}, nil), block} {
		if err := check.verifyTxBlock(conflict); err == nil || err == hotstuff.ErrOldState {
			t.Fatal("misclassified different proposal bytes", err)
		}
	}
}

// A dual-signed rotation still carries the BLS mining roster. The pool
// must reject a candidate the rotation verifier could never install.
func checkDualCandidate(t *testing.T, b *ReconfigBackend) {
	t.Helper()
	chain := b.keyBlockchain
	parent := chain.CurrentBlock()
	var secret bls.SecretKey
	secret.SetByCSPRNG()
	pub := secret.GetPublicKey().SerializeToHexStr()
	addr := common.HexToAddress("0x5678").Hex()
	newCandidate := func() *types.Candidate {
		return types.NewCandidate(parent.Hash(), big.NewInt(1), parent.NumberU64()+1, parent.T_Number(), nil,
			[]byte{127, 0, 0, 1}, pub, addr, 9300)
	}
	for _, change := range []func(*types.Candidate){
		func(c *types.Candidate) { c.PubKey = "invalid" },
		func(c *types.Candidate) { c.PubKey = strings.Repeat("0", len(pub)) },
		func(c *types.Candidate) { c.Coinbase = "invalid" },
		func(c *types.Candidate) { c.KeyCandidate.ParentHash[0] ^= 1 },
		func(c *types.Candidate) { c.KeyCandidate.Number.Add(c.KeyCandidate.Number, common.Big1) },
	} {
		c := newCandidate()
		change(c)
		if chain.ValidateMiningCandidate(parent, c) == nil {
			t.Fatal("ineligible BLS candidate passed dual admission")
		}
	}
	c := newCandidate()
	if err := chain.ValidateMiningCandidate(parent, c); err != nil {
		t.Fatal("valid BLS candidate rejected in dual mode", err)
	}
	cm := bftview.GetCurrentMember().Copy()
	in := &common.Cnode{Address: "127.0.0.1:9300", Public: pub, CoinBase: addr}
	out := cm.Add(in, 1, "")
	c.KeyCandidate.CommitteeHash = cm.RlpHash()
	k := types.NewKeyBlock(c.KeyCandidate).WithBody(pub, addr, out.Public, out.CoinBase, cm.Leader().Public, cm.Leader().CoinBase)
	derived, err := chain.DerivePQCommittee(k, in.Address)
	if err != nil || derived.RlpHash() != cm.RlpHash() {
		t.Fatal("BLS PoW rotation failed during dual signing", err)
	}
	state, err := chain.EnrollmentAt(parent.Header())
	if err != nil {
		t.Fatal(err)
	}
	signers, err := state.Translate(derived)
	if err != nil || len(signers.List) != len(cm.List) || !pq.Inactive(signers.In().Public) {
		t.Fatal("unregistered entrant changed quorum or gained a vote", err)
	}
}

// Exercise the real key proposal, HotStuff dispatch, local Decide and canonical
// callbacks. Other voters have ephemeral keys. No network nodes are started.
func exercisePQCutover(t *testing.T, b *ReconfigBackend, client *rpc.Client, addr common.Address, historical *types.Block,
	legacy map[string]*bls.SecretKey, keys map[string]*mldsa.PrivateKey, user *ecdsa.PrivateKey) {
	s, chain, bc := b.service, b.keyBlockchain, b.blockchain
	cfg := chain.Config()
	parent := chain.CurrentBlock()
	old := bftview.GetCurrentMember()
	if old == nil || parent.NumberU64() != cfg.PQRegistrationEndKeyHeight.Uint64() {
		t.Fatal("missing final enrollment roster")
	}
	n := len(old.List)
	q := hotstuff.CalcThreshold(n)
	b.candidatePool = core.NewCandidatePool(b, b.eventMux, b.chainDb)
	s.keyService = newKeyService(s, b, cfg)
	poolCfg := core.DefaultTxPoolConfig
	poolCfg.Journal = ""
	b.txPool = core.NewTxPool(poolCfg, cfg, bc)
	defer b.txPool.Stop()
	s.txService = newTxService(s, b, cfg)
	defer func() { bc.ProcInsertDone = nil }()
	payout := bftview.GetServerCoinBase()
	cfg.RnetPort = "9000"
	pow := miner.New(b, cfg, b.eventMux, b.engine, net.IPv4(127, 0, 0, 1))
	pow.Start(legacy[bftview.GetServerInfo(bftview.PublicKey)].GetPublicKey().Serialize(), payout)
	defer pow.Stop()
	s.setMiningKey = pow.SetPubKey
	recipient := common.HexToAddress("0x4321")
	transfer := func(nonce uint64) common.Hash {
		t.Helper()
		tx, err := types.SignTx(types.NewTransaction(nonce, recipient, big.NewInt(3), 21000, big.NewInt(1e9), nil),
			types.MakeSigner(cfg, new(big.Int).Add(bc.CurrentBlock().Number(), common.Big1)), user)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.txPool.AddLocal(tx); err != nil {
			t.Fatal("ordinary transfer", err)
		}
		return tx.Hash()
	}
	blsSign := func(block *types.Block) {
		mask := make([]byte, (n+7)/8)
		var sig bls.Sign
		digest := crypto.Keccak256(block.CopyOrg().EncodeToBytes())
		for i, m := range old.List[:q] {
			sig.Add(legacy[m.Public].SignHash(digest))
			mask[i/8] |= 1 << (i % 8)
		}
		block.SetSignature(sig.Serialize(), mask)
	}
	// A normal block on the last enrollment parent is still BLS. The next
	// rotation on exactly the same parent already requires both signatures.
	initial := transfer(0)
	raw, err := s.txService.tryProposalNewBlock(types.Normal_Block)
	if err != nil {
		t.Fatal("legacy proposal", err)
	}
	baseline := types.DecodeToBlock(raw)
	blsSign(baseline)
	if voters, err := bc.PQBlockVoters(baseline); err != nil || voters != nil {
		t.Fatal("ordinary BLS vote prematurely changed scheme", err)
	}
	if _, err := bc.InsertChain(types.Blocks{baseline}); err != nil {
		t.Fatal("BLS transfer at enrollment end", err)
	}
	api := &pqEnrollmentAPI{b}
	checkDualCandidate(t, b)
	for !cfg.PQTransitionParent(chain.CurrentBlockN()) {
		key, _, _, err := s.keyService.tryProposalChangeCommittee(1, true)
		if err != nil || len(key.Header().PQRegistrations) != 0 {
			t.Fatal("dual key proposal", err)
		}
		input, err := s.txService.tryProposalNewKeyBlock(key)
		if err != nil {
			t.Fatal(err)
		}
		envelope := types.DecodeToBlock(input)
		blsSign(envelope)
		testDualBlock(t, b, envelope, legacy, keys)
		parent, old = chain.CurrentBlock(), bftview.GetCurrentMember()
		if parent.Hash() != key.Hash() || pq.ValidPublicKey(key.LeaderPubKey()) {
			t.Fatal("dual key did not retain the legacy roster")
		}
		if status, err := api.PqCommitteeStatus(); err != nil || !status.DualSigning || status.Active ||
			status.NextKeyDualSigning == cfg.PQTransitionParent(chain.CurrentBlockN()) {
			t.Fatal("wrong dual signing status", err)
		}
		checkMiningAddress(t, client, common.HexToAddress(cfg.GenCommittee[0].CoinBase))
	}
	first := transfer(1)
	raw, err = s.txService.tryProposalNewBlock(types.Normal_Block)
	if err != nil {
		t.Fatal("dual proposal", err)
	}
	pre := types.DecodeToBlock(raw)
	blsSign(pre)
	testDualBlock(t, b, pre, legacy, keys)
	pre = bc.CurrentBlock()
	s.hotstuffMsgQ.Init()
	if next := s.keyService.getNextLeaderIndex(uint(n - 1)); next == 0 || next >= uint(n) {
		t.Fatal("timeout selected an ordinary BLS view during the transition", next)
	}
	s.currentView.LeaderIndex = uint(bftview.IamMember())
	s.currentView.NoDone = n == 7 // exercise the timeout and normal changes
	state, id, number := s.CurrentState()
	if id != s.Self() || s.currentView.LeaderIndex == 0 {
		t.Fatal("fixture did not select the local key leader")
	}
	voters, err := s.PQVoters(state)
	if err != nil || voters == nil || voters.Size() != n {
		t.Fatal("no PQ voters", err)
	}
	cm, err := chain.PQSigningCommittee(parent)
	if err != nil || old.RlpHash() != parent.CommitteeHash() {
		t.Fatal("BLS roster changed", err)
	}
	pop := func(code uint32) *hotstuff.HotstuffMessage {
		t.Helper()
		item, ok := s.hotstuffMsgQ.PopFront().(*hotstuffMsg)
		if !ok || item.hMsg.Code != code {
			t.Fatal("missing self-delivery", hotstuff.ReadableMsgType(code))
		}
		return item.hMsg
	}
	unlocked := s.pqKey
	s.pqKey = nil
	if err := s.handleProtocolMessage(&hotstuff.HotstuffMessage{Code: hotstuff.MsgStartNewView}); err == nil || s.hotstuffMsgQ.Len() != 0 {
		t.Fatal("missing local key allowed a BLS fallback")
	}
	s.pqKey = unlocked
	if err := s.handleProtocolMessage(&hotstuff.HotstuffMessage{Code: hotstuff.MsgStartNewView}); err != nil {
		t.Fatal("start transition", err)
	}
	own := pop(hotstuff.MsgNewView)
	if len(own.DataB) != mldsa.MLDSA44SignatureSize {
		t.Fatal("BLS used during activation")
	}
	deliver := func(m *hotstuff.HotstuffMessage) {
		t.Helper()
		frame, err := network.Marshal(&networkMsg{Hmsg: m})
		if err != nil {
			t.Fatal(err)
		}
		_, msg, err := network.Unmarshal(frame)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.handleProtocolMessage(msg.(*networkMsg).Hmsg); err != nil && !errors.Is(err, hotstuff.ErrInsufficientQC) {
			t.Fatal(hotstuff.ReadableMsgType(m.Code), err)
		}
	}
	sendPeers := func(phase pq.Phase, data []byte, count int) {
		t.Helper()
		for _, member := range cm.List {
			if member.Address == id || count == 0 {
				continue
			}
			pub, sig, err := voters.Sign(keys[member.Public], member.Address, phase, data, nil)
			if err != nil {
				t.Fatal(err)
			}
			msg := &hotstuff.HotstuffMessage{ViewId: own.ViewId, Number: number, Id: member.Address, PubKey: pub}
			if phase == pq.NewView {
				msg.Code, msg.DataA, msg.DataB = hotstuff.MsgNewView, state, sig
			} else {
				msg.Code, msg.DataC = hotstuff.MsgVotePrepare, sig
			}
			deliver(msg)
			count--
		}
	}
	deliver(own)
	sendPeers(pq.NewView, state, q)
	prepare := pop(hotstuff.MsgPrepare)
	activation := types.DecodeToBlock(prepare.DataB)
	wrong := activation.CopyOrg()
	blsSign(wrong)
	if bc.Validator().VerifySignature(wrong) == nil {
		t.Fatal("accepted a BLS QC on the activation key block")
	}
	deliver(prepare)
	deliver(pop(hotstuff.MsgVotePrepare))
	sendPeers(pq.Prepare, prepare.DataB, n-2)
	decide := pop(hotstuff.MsgDecide)
	activation.SetSignature(decide.DataB, decide.DataC)
	if err := bc.Validator().VerifySignature(activation); err != nil {
		t.Fatal("peer verifier rejected transition", err)
	}
	bad := activation.CopyOrg()
	bad.SetSignature(bytes.Clone(decide.DataB), decide.DataC)
	bad.SignInfo().Signature[0] ^= 1
	if bc.Validator().VerifySignature(bad) == nil {
		t.Fatal("accepted altered transition")
	}
	if _, err := bc.InsertBlock(bad); !errors.Is(err, types.ErrInvalidSignature) ||
		rawdb.ReadBlock(b.chainDb, bad.Hash(), bad.NumberU64()) != nil || chain.CurrentBlockN() != parent.NumberU64() || bc.CurrentBlock().Hash() != pre.Hash() {
		t.Fatal("invalid local QC reached the database or changed a head", err)
	}
	s.netService.audit = newQCAuditor()
	defer func() { s.netService.audit = nil }()
	deliver(decide)
	select {
	case <-s.netService.audit.wake:
	default:
		t.Fatal("canonical rotation never scheduled an audit")
	}
	if chain.CurrentBlockN() != cfg.PQActivationKeyHeight.Uint64() || bc.CurrentBlock().Hash() != activation.Hash() || !s.consensusReady() ||
		bftview.IamMember() != 0 || !bytes.Equal(pow.GetPubKey(), s.pqKey.PublicKey().Bytes()) ||
		pow.GetCoinbase() != payout || bftview.GetServerCoinBase() != payout || pq.Address(pow.GetPubKey()) != addr {
		t.Fatal("live handover changed identity, state or payout")
	}
	checkMiningAddress(t, client, addr)
	if s.protocolMng.SignHash(state) != nil {
		t.Fatal("legacy signer not retired")
	}
	s.applyPQHead(chain.CurrentBlock())
	if public, err := api.GetPQKey(addr.Hex()); err != nil || public == nil || *public != "0x"+common.HexString(pow.GetPubKey()) {
		t.Fatal("PQ address lookup", err)
	}
	status, err := api.PqCommitteeStatus()
	checkQUICSigner(t, s, true)
	t.Run("PQHeartbeat", func(t *testing.T) { checkLeaderTimeouts(t, s) })
	if err != nil || status.Transport != nil || !status.Active || !status.LocalSignerReady || status.Registered != n {
		t.Fatal("post-activation status", err)
	}
	native, err := chain.PQMiningCommittee(chain.CurrentBlock())
	if err != nil || len(native.List) != n {
		t.Fatal("native roster missing", err)
	}
	for i, m := range cm.List {
		if node, _ := native.Get(m.Public, bftview.PublicKey); node == nil || node.CoinBase != old.List[i].CoinBase || node.Address != old.List[i].Address {
			t.Fatal("member changed during translation", i)
		}
	}
	// Drive the first ordinary view from the canonical callback's queued
	// event, with a real pending ECDSA transaction and the same running miner.
	finishAudit, stopAudit := auditDuringTransfer(t, s)
	defer stopAudit()
	second := transfer(2)
	state, id, number = s.CurrentState()
	voters, err = s.PQVoters(state)
	if err != nil || voters == nil || id != s.Self() || !pow.Mining() {
		t.Fatal("automatic view did not select the new leader", err)
	}
	cm = native
	if err := s.handleProtocolMessage(pop(hotstuff.MsgStartNewView)); err != nil {
		t.Fatal("first PQ view", err)
	}
	own = pop(hotstuff.MsgNewView)
	deliver(own)
	sendPeers(pq.NewView, state, q)
	prepare = pop(hotstuff.MsgPrepare)
	post := types.DecodeToBlock(prepare.DataB)
	wrong = post.CopyOrg()
	blsSign(wrong)
	if bc.Validator().VerifySignature(wrong) == nil {
		t.Fatal("accepted BLS after activation")
	}
	h := post.Header()
	h.KeyHash = parent.Hash()
	wrong = post.WithSeal(h)
	blsSign(wrong)
	if bc.Validator().VerifySignature(wrong) == nil {
		t.Fatal("accepted stale key reference")
	}
	deliver(prepare)
	deliver(pop(hotstuff.MsgVotePrepare))
	sendPeers(pq.Prepare, prepare.DataB, n-2)
	deliver(pop(hotstuff.MsgDecide))
	finishAudit()
	select {
	case <-s.netService.audit.wake:
		t.Fatal("ordinary transfer triggered a key QC audit")
	default:
	}
	if bc.CurrentBlock().Hash() != post.Hash() || post.Coinbase() != payout {
		t.Fatal("PQ transfer did not finalize with the original payout")
	}
	for i, block := range []*types.Block{baseline, pre, post} {
		receipts := bc.GetReceiptsByHash(block.Hash())
		if len(receipts) != 1 || receipts[0].TxHash != []common.Hash{initial, first, second}[i] || receipts[0].GasUsed != 21000 {
			t.Fatal("ordinary transfer receipt", i)
		}
		sender := crypto.PubkeyToAddress(user.PublicKey)
		before, err := bc.StateAt(bc.GetBlockByHash(block.ParentHash()).Root())
		if err != nil {
			t.Fatal(err)
		}
		after, err := bc.StateAt(block.Root())
		if err != nil {
			t.Fatal(err)
		}
		spent := new(big.Int).Sub(before.GetBalance(sender), after.GetBalance(sender))
		if spent.Cmp(big.NewInt(3+21000*params.TransferGasPrice)) != 0 || after.GetNonce(sender) != uint64(i+1) ||
			after.GetBalance(recipient).Cmp(big.NewInt(int64(3*(i+1)))) != 0 {
			t.Fatal("transfer balance, fee or nonce mismatch", i)
		}
		if cfg.IsByzantium(block.Number()) {
			if receipts[0].Status != types.ReceiptStatusSuccessful {
				t.Fatal("failed transfer", i)
			}
		} else if len(receipts[0].PostState) != common.HashLength {
			t.Fatal("missing pre-Byzantium receipt root", i)
		}
	}
	pow.Stop()
	s.stop() // Join the heartbeat before clearing the committee cache.
	bftview.SetCommitteeConfig(b.chainDb, chain, nil)
	for _, block := range []*types.Block{historical, baseline, pre, activation, post} {
		fromDisk := rawdb.ReadBlock(b.chainDb, block.Hash(), block.NumberU64())
		if fromDisk == nil || bc.Validator().VerifySignature(fromDisk) != nil {
			t.Fatal("historical signature reload", block.NumberU64())
		}
	}
}

func signPQBlock(t *testing.T, bc *core.BlockChain, post *types.Block, native *bftview.Committee, keys map[string]*mldsa.PrivateKey) {
	t.Helper()
	group, err := bc.PQBlockVoters(post)
	if err != nil || group == nil {
		t.Fatal("no native transaction committee", err)
	}
	n := len(native.List)
	q := hotstuff.CalcThreshold(n)
	raw := post.EncodeToBytes()
	sigs := make([][]byte, n)
	for i, member := range native.List[:q] {
		_, sigs[i], err = group.Sign(keys[member.Public], member.Address, pq.Prepare, raw, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	cert, mask, err := group.Pack(sigs)
	if err != nil {
		t.Fatal(err)
	}
	post.SetSignature(cert, mask)
}

// Expose only the wallet/transport part of miner.start to a temporary IPC client.
type candidateTestAPI struct{ backend *ReconfigBackend }

func (a *candidateTestAPI) Open(ctx context.Context, address common.Address, password string) ([]byte, error) {
	return a.backend.StartPQCandidate(ctx, address, password)
}

func exercisePQCandidate(t *testing.T, b *ReconfigBackend, server *rpc.Server, client *rpc.Client, registrations []types.PQRegistration, old, incumbent common.Address, keys map[string]*mldsa.PrivateKey) {
	s, chain := b.service, b.keyBlockchain
	bftview.SetCommitteeConfig(b.chainDb, chain, nil)
	netService := s.netService
	netService.StartStop(false)
	netService.sendRawFn = func(context.Context, *network.ServerIdentity, interface{}, bool) error { return nil }
	s.setRunState(0)
	defer s.stop()
	if err := server.RegisterName("candidateTest", &candidateTestAPI{b}); err != nil {
		t.Fatal(err)
	}
	var addr common.Address
	if err := client.Call(&addr, "personal_newPQAccount", "candidate"); err != nil {
		t.Fatal(err)
	}
	var pub []byte
	open := func(a common.Address, password string) error {
		return client.Call(&pub, "candidateTest_open", a, password)
	}
	if _, err := b.StartPQCandidate(context.Background(), addr, "candidate"); err == nil {
		t.Fatal("PQ mining should require local IPC")
	}
	current := chain.CurrentBlock()
	chain.CurrentBlockStore(chain.GetBlockByNumber(current.NumberU64() - 1))
	if err := open(addr, "candidate"); err == nil || b.ServiceIsRunning() {
		t.Fatal("registration alone enabled PQ mining")
	}
	chain.CurrentBlockStore(current)
	if err := open(incumbent, "wallet"); err != nil || !s.consensusReady() || bftview.IamMember() != 0 {
		t.Fatal("incumbent could not restart with PQ wallet", err)
	}
	checkMiningAddress(t, client, incumbent)
	s.stop()
	checkMiningAddress(t, client, common.Address{})
	netService.serverAddress, netService.serverID = "127.0.0.1:9200", "127.0.0.1:9200"
	// Continue directly from the first canonical PQ roster.
	cfg := chain.Config()
	parent := chain.CurrentBlock()
	roster, err := chain.PQMiningCommittee(parent)
	if err != nil {
		t.Fatal(err)
	}
	missing := types.NewKeyBlock(parent.Header())
	missing.SetCommitteeHash(common.Hash{})
	chain.CurrentBlockStore(missing)
	if err := open(addr, "candidate"); err == nil || b.ServiceIsRunning() {
		t.Fatal("height without an authenticated PQ committee started the miner")
	}
	chain.CurrentBlockStore(parent)
	bftview.SetServerInfo(roster.Leader().Address, roster.Leader().Public)
	if bftview.IamMember() != 0 {
		t.Fatal("leader not recognized")
	}
	if err := s.start(&common.NodeConfig{}); err == nil || open(old, "miner") == nil || open(addr, "wrong") == nil {
		t.Fatal("accepted a BLS start, Ed25519 wallet or wrong passphrase")
	}
	checkMiningAddress(t, client, common.Address{})
	if err := open(addr, "candidate"); err != nil {
		t.Fatal(err)
	}
	if !s.isPQCandidate() || s.consensusReady() || !b.ServiceIsRunning() || bftview.IamMember() >= 0 ||
		pq.Address(pub) != addr || bftview.GetServerInfo(bftview.PublicKey) != common.HexString(pub) {
		t.Fatal("incorrect mining identity, stale member cache or BLS enabled")
	}
	s.stop()
	if b.ServiceIsRunning() || open(addr, "candidate") != nil {
		t.Fatal("could not restart the candidate")
	}

	// Exercise the real worker and local pool, with a fake seal and a loopback
	// connectivity probe. Test sealing and peer validation separately below.
	cfg.RnetPort = "9200"
	b.candidatePool = core.NewCandidatePool(b, b.eventMux, b.chainDb)
	local := b.candidatePool
	probed := make(chan string, 1)
	local.CheckMinerPort = func(a string, _, _ uint64) { probed <- a }
	pow := miner.New(b, cfg, b.eventMux, ethash.NewFaker(), net.IPv4(127, 0, 0, 1))
	pow.Start(pub, addr)
	defer pow.Stop()
	select {
	case a := <-probed:
		local.CheckMinerMsgAck(a, b.blockchain.CurrentBlockN(), parent.NumberU64())
	case <-time.After(3 * time.Second):
		t.Fatal("worker never submitted a local candidate")
	}
	if got := local.Content(); len(got) != 1 || got[0].PubKey != common.HexString(pub) || got[0].Coinbase != addr.Hex() {
		t.Fatal("local candidate did not carry the wallet key and address")
	}
	payout := common.HexToAddress("0x9876")
	pow.SetCoinbase(payout)
	bftview.SetServerCoinBase(payout)
	checkMiningAddress(t, client, addr)
	if !bytes.Equal(pow.GetPubKey(), pub) || pow.GetCoinbase() != payout {
		t.Fatal("payout override changed the worker's identity")
	}
	pow.Stop()

	// Run real Ethash with its reduced test dataset and difficulty one.
	engine := ethash.NewTester()
	defer engine.Close()
	engine.SetThreads(1)
	b.engine = engine
	b.candidatePool = core.NewCandidatePool(b, b.eventMux, b.chainDb)
	s.keyService = newKeyService(s, b, cfg)
	pool := b.candidatePool
	var probe string
	pool.CheckMinerPort = func(a string, _, _ uint64) { probe = a }
	c := types.NewCandidate(parent.Hash(), big.NewInt(1), parent.NumberU64()+1, parent.T_Number(), nil,
		[]byte{127, 0, 0, 1}, common.HexString(pub), payout.Hex(), 9200)
	stop := make(chan struct{})
	timer := time.AfterFunc(5*time.Second, func() { close(stop) })
	defer timer.Stop()
	sealed, err := engine.SealCandidate(c, stop)
	if err != nil || sealed == nil {
		t.Fatal("failed to seal candidate", err)
	}
	encoded := sealed.EncodeToBytes()
	decode := func() *types.Candidate {
		candidate := types.DecodeToCandidate(encoded)
		if candidate == nil {
			t.Fatal("candidate did not round-trip")
		}
		return candidate
	}
	if err := engine.VerifyCandidate(chain, decode()); err != nil {
		t.Fatal(err)
	}
	if err := chain.ValidateMiningCandidate(chain.Genesis(), decode()); err == nil {
		t.Fatal("native key admitted before activation")
	}
	for _, change := range []func(*types.Candidate){
		func(x *types.Candidate) { x.PubKey = roster.Leader().Public },
		func(x *types.Candidate) { x.Coinbase = addr.Hex() },
	} {
		invalid := decode()
		change(invalid)
		if engine.VerifyCandidate(chain, invalid) == nil {
			t.Fatal("seal accepted changed identity or payout")
		}
	}
	for _, invalid := range []string{registrations[0].Validator, roster.Leader().Public, strings.ToUpper(c.PubKey), c.PubKey[2:]} {
		x := decode()
		x.PubKey = invalid
		if pool.AddLocal(x) == nil || probe != "" {
			t.Fatal("invalid candidate reached the port check")
		}
	}
	// The original trust rule checks the incumbent coinbases, even if the
	// candidate itself would be trusted. Keep the global trust list intact.
	untrusted := roster.Copy()
	for i := 0; i < params.NonTrustedCountThresold; i++ {
		member := *untrusted.List[i]
		member.CoinBase = common.BigToAddress(big.NewInt(int64(i + 1))).Hex()
		untrusted.List[i] = &member
	}
	blocked := types.NewKeyBlock(parent.Header())
	blocked.SetCommitteeHash(untrusted.RlpHash())
	if !untrusted.StoreWithoutCallback(blocked) {
		t.Fatal("test committee unavailable")
	}
	chain.CurrentBlockStore(blocked)
	waiting := decode()
	waiting.KeyCandidate.ParentHash = blocked.Hash()
	waiting.Coinbase = params.TrustedAddressList[0].Hex()
	waiting.IP = []byte{127, 0, 0, 2}
	if err := pool.AddLocal(waiting); err != nil {
		t.Fatal(err)
	}
	pool.CheckMinerMsgAck(probe, b.blockchain.CurrentBlockN(), parent.NumberU64())
	if len(pool.Content()) != 0 {
		t.Fatal("PQ candidate bypassed TrustedAddressList")
	}
	chain.CurrentBlockStore(parent)
	probe = ""
	if err := pool.AddRemote(decode(), false); err != nil || probe != "127.0.0.1:9200" || len(pool.Content()) != 0 {
		t.Fatal("port probe bypassed or missing", err)
	}
	pool.CheckQUICMinerAck("127.0.0.1:9201", c.PubKey, parent.NumberU64())
	pool.CheckQUICMinerAck(probe, roster.Leader().Public, parent.NumberU64())
	pool.CheckQUICMinerAck(probe, c.PubKey, parent.NumberU64()-1)
	if len(pool.Content()) != 0 {
		t.Fatal("mismatched QUIC candidate reply accepted")
	}
	pool.CheckQUICMinerAck(probe, c.PubKey, parent.NumberU64())
	pool.CheckMinerMsgAck(probe, b.blockchain.CurrentBlockN(), parent.NumberU64())
	if len(pool.Content()) != 1 || s.keyService.getBestCandidate(true) == nil {
		t.Fatal("valid candidate was not admitted")
	}
	view := &bftview.View{KeyNumber: parent.NumberU64(), KeyHash: parent.Hash(), LeaderIndex: 1}
	// Count the attachments reaching the engine independently of the chain's
	// positive cache. A bad relay must not suppress a valid one from the same key.
	counter := &viewSealCounter{Ethash: engine}
	observer := &Service{kbc: chain, keyService: newKeyService(s, b, cfg)}
	observer.keyService.engine = counter
	badSeal := decode()
	badSeal.KeyCandidate.MixDigest[0] ^= 1
	badData := badSeal.EncodeToBytes()
	for round := 1; round <= 2; round++ {
		extras := [][]byte{badData, encoded, bytes.Clone(encoded), bytes.Clone(badData)}
		if err := observer.OnNewView(view.EncodeToBytes(), extras); err != nil {
			t.Fatal(err)
		}
		if counter.checks != 2*round {
			t.Fatalf("round %d: checked %d seals, want two distinct attachments per view", round, counter.checks)
		}
	}
	for _, normal := range []bool{true, false} {
		block, next, _, err := s.keyService.tryProposalChangeCommittee(1, normal)
		if err != nil || !block.HasNewNode() || next.In().Public != c.PubKey || next.In().CoinBase != payout.Hex() ||
			len(next.List) != len(registrations) || next.RlpHash() != block.CommitteeHash() {
			t.Fatal("committee replacement lost the PQ key or payout", err)
		}
		if err := s.keyService.verifyKeyBlock(block, decode(), view); err != nil {
			t.Fatal("replica rejected a valid PoW replacement", err)
		}
		if err := s.keyService.verifyKeyBlock(block, nil, view); err == nil {
			t.Fatal("accepted missing candidate")
		}
		if !normal {
			bad := block.WithBody(registrations[0].Validator, block.InAddress(), block.OutPubKey(), block.OutAddress(0), block.LeaderPubKey(), block.LeaderAddress())
			if chain.ValidateKeyBlock(bad) == nil {
				t.Fatal("sync accepted swapped incoming key")
			}
			raw, err := s.txService.tryProposalNewKeyBlock(block)
			if err != nil {
				t.Fatal(err)
			}
			proposal := types.DecodeToBlock(raw)
			signPQBlock(t, b.blockchain, proposal, roster, keys)
			b.blockchain.ProcInsertDone = s.procBlockDone
			defer func() { b.blockchain.ProcInsertDone = nil }()
			if _, err := b.blockchain.InsertChain(types.Blocks{proposal}); err != nil {
				t.Fatal("signed key block storage", err)
			}
			if !s.consensusReady() || bftview.IamMember() != len(registrations)-1 || bftview.GetServerCoinBase() != payout {
				t.Fatal("incoming member was not recognized")
			}
			state, _, _ := s.CurrentState()
			group, err := s.PQVoters(state)
			if err != nil || group == nil {
				t.Fatal("incoming validator has no authenticated view", err)
			}
			public, vote, err := s.SignPQ(group, pq.NewView, state, nil)
			if err != nil || !bytes.Equal(public, pub) || !group.Verify(len(registrations)-1, pq.NewView, state, nil, vote) {
				t.Fatal("new member could not vote without restarting", err)
			}
			s.stop()
			bftview.SetCommitteeConfig(b.chainDb, chain, nil)
			stored, err := chain.PQMiningCommittee(chain.CurrentBlock())
			if err != nil || stored.In().Public != c.PubKey || stored.In().CoinBase != payout.Hex() || bftview.IamMember() != len(registrations)-1 {
				t.Fatal("membership was not recovered from disk", err)
			}
			if err := open(addr, "candidate"); err != nil || !s.consensusReady() {
				t.Fatal("new member did not resume voting", err)
			}
		}
	}
}

func checkQUICSigner(t *testing.T, s *Service, pqActive bool) {
	t.Helper()
	id := s.netService.quicIdentity()
	if id.Public == "" || pq.ValidPublicKey(id.Public) != pqActive {
		t.Fatal("unexpected transport identity")
	}
	d := crypto.Keccak256([]byte("test transport binding"))
	sig, err := s.signQUIC(id, d)
	if err != nil || !verifyQUICSignature(id.Public, d, sig) || verifyQUICSignature(id.Public, d, nil) {
		t.Fatal("incorrect validator delegation", err)
	}
	d[0] ^= 1
	if verifyQUICSignature(id.Public, d, sig) {
		t.Fatal("accepted modified certificate binding")
	}
	d[0] ^= 1
	sig[0] ^= 1
	if verifyQUICSignature(id.Public, d, sig) {
		t.Fatal("accepted modified transport signature")
	}
	if _, err := s.signQUIC(network.QUICIdentity{Address: "127.0.0.1:999", Public: id.Public}, d); err == nil {
		t.Fatal("signed an alternate endpoint")
	}
}

// Test the production service against independently keyed loopback peers.
// Only the transport and a memory database run here, never a mining node.
type quicReceiver chan *networkMsg

func (ch quicReceiver) networkMsgAck(_ *network.ServerIdentity, m *networkMsg) { ch <- m }

func TestQUICCutover(t *testing.T) {
	if err := bls.Init(bls.CurveFp254BNb); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{7, 21} {
		t.Run(fmt.Sprint(size), func(t *testing.T) { exerciseQUICCutover(t, size) })
	}
}

func exerciseQUICCutover(t *testing.T, size int) {
	cfg := *params.MainnetChainConfig
	cfg.PQRegistrationStartKeyHeight = big.NewInt(1)
	cfg.RNetQUICKeyHeight = big.NewInt(2)
	cfg.PQRegistrationEndKeyHeight = big.NewInt(2)
	cfg.PQActivationKeyHeight = big.NewInt(4)
	cfg.GenCommittee = make(params.GenesisCommittee)
	bind := func(port int) *net.UDPConn {
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	// Reserve the local legacy socket so no test peer can use its port.
	base := bind(0)
	defer base.Close()
	localPort := base.LocalAddr().(*net.UDPAddr).Port
	peers := make([]*net.UDPConn, size)
	keys := make([]bls.SecretKey, size)
	for i := range keys {
		port := 0
		if i == 0 {
			port = localPort + params.RNetQUICPortOffset
		}
		peers[i] = bind(port)
		defer peers[i].Close()
		key := &keys[i]
		key.SetByCSPRNG()
		cfg.GenCommittee[i] = common.Cnode{
			Address:  fmt.Sprintf("127.0.0.1:%d", peers[i].LocalAddr().(*net.UDPAddr).Port-params.RNetQUICPortOffset),
			CoinBase: params.TrustedAddressList[i%len(params.TrustedAddressList)].Hex(), Public: key.GetPublicKey().SerializeToHexStr(),
		}
	}
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	bftview.SetCommitteeConfig(db, nil, nil)
	defer bftview.SetCommitteeConfig(nil, nil, nil)
	defer bftview.SetServerInfo("", "")
	genesis := (&core.GenesisKey{Config: &cfg, Difficulty: big.NewInt(131072)}).MustCommit(db)
	(&core.Genesis{Config: &cfg, Difficulty: big.NewInt(131072), GasLimit: 8_000_000}).MustCommit(db)
	b := &ReconfigBackend{chainDb: db, eventMux: new(event.TypeMux), engine: ethash.NewFaker()}
	defer b.eventMux.Stop()
	chain, err := core.NewKeyBlockChain(b, db, nil, &cfg, b.engine, b.eventMux)
	if err != nil {
		t.Fatal(err)
	}
	defer chain.Stop()
	b.keyBlockchain = chain
	bftview.SetCommitteeConfig(db, chain, nil)
	bc, err := core.NewBlockChain(db, &core.CacheConfig{TrieDirtyDisabled: true}, &cfg, b.engine, vm.Config{}, nil, nil, chain)
	if err != nil {
		t.Fatal(err)
	}
	defer bc.Stop()
	b.blockchain = bc
	b.candidatePool = core.NewCandidatePool(b, b.eventMux, db)
	b.candidatePool.CheckMinerPort = b.CheckMinerPort
	cm := bftview.GetCurrentMember()
	if cm == nil || len(cm.List) != size {
		t.Fatal("missing initial roster")
	}
	setHead := func(height int64, registrations ...types.PQRegistration) {
		h := genesis.Header()
		h.PQRegistrations = registrations
		h.Number = big.NewInt(height)
		h.ParentHash = chain.CurrentBlock().Hash()
		h.CommitteeHash = cm.RlpHash()
		block := types.NewKeyBlock(h)
		rawdb.WriteKeyBlock(db, block)
		rawdb.WriteKeyBlockHash(db, block.Hash(), uint64(height))
		if !cm.StoreWithoutCallback(block) {
			t.Fatal("cannot store test committee")
		}
		chain.CurrentBlockStore(block)
	}
	self := cfg.GenCommittee[0]
	bftview.SetServerInfo(self.Address, self.Public)
	const name = "quic-cutover"
	base.Close()
	inbox := make(quicReceiver, 32)
	n, err := newNetService(name, self.Address, &cfg, b, inbox)
	if err != nil {
		t.Fatal(err)
	}
	defer rnet.UnregisterService(name)
	s := &Service{netService: n, kbc: chain, bc: bc}
	s.protocolMng = hotstuff.NewHotstuffProtocolManager(s, nil, nil)
	s.protocolMng.UpdateKeyPair(&keys[0])
	b.service = s
	if err := s.startQUIC(); err == nil {
		n.closeTransport()
		t.Fatal("ignored occupied QUIC port")
	}
	peers[0].Close()
	if err := s.startQUIC(); err != nil {
		t.Fatal(err)
	}
	defer n.closeTransport()
	domain, err := rlp.EncodeToBytes([]any{cfg.ChainID, genesis.Hash(), cfg.RNetQUICKeyHeight})
	if err != nil {
		t.Fatal(err)
	}
	native := make([]*mldsa.PrivateKey, size)
	registrations := make([]types.PQRegistration, size)
	activated := make([]atomic.Bool, size)
	for i := range keys {
		native[i], err = mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		registrations[i], err = pq.NewEnrollment(genesis.Hash()).Register(&cfg, &keys[i], native[i])
		if err != nil {
			t.Fatal(err)
		}
	}
	remote := make([]*network.QUIC, size)
	outbox := make(quicReceiver, size*3)
	for i := 1; i < size; i++ {
		member := cfg.GenCommittee[i]
		key := &keys[i]
		remote[i], err = network.NewQUIC(peers[i], network.QUICPolicy{
			Network: domain, Local: func() network.QUICIdentity {
				if activated[i].Load() {
					return network.QUICIdentity{Address: member.Address, Public: common.HexString(registrations[i].Public)}
				}
				return network.QUICIdentity{Address: member.Address, Public: member.Public}
			},
			Sign: func(id network.QUICIdentity, digest []byte) ([]byte, error) {
				if id.Public != member.Public {
					return native[i].Sign(nil, digest, &mldsa.Options{Context: quicPQDomain})
				}
				return key.SignHash(crypto.Keccak256([]byte(quicBLSDomain), digest)).Serialize(), nil
			},
			Verify: n.verifyQUIC, Member: n.quicMember,
			Allow: func(id network.QUICIdentity, m network.Message, out bool) bool {
				return id.Address == self.Address && (id.Public == self.Public || id.Public == common.HexString(registrations[0].Public))
			},
			Lane: quicLane, Deliver: func(id network.QUICIdentity, m network.Message) {
				if msg, ok := m.(*networkMsg); ok {
					outbox <- msg
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer remote[i].Close()
	}
	var plain atomic.Int32
	n.sendRawFn = func(_ context.Context, _ *network.ServerIdentity, m interface{}, _ bool) error {
		if _, ok := m.(*networkMsg); ok {
			plain.Add(1)
		}
		return nil
	}
	n.StartStop(true)
	defer n.StartStop(false)
	if n.quicActive() || !n.server.Listening() {
		t.Fatal("KCP not listening before QUIC")
	}
	testMsg := func(code uint32) *networkMsg {
		return &networkMsg{Hmsg: &hotstuff.HotstuffMessage{Code: code, Number: 1, DataA: []byte("test")}}
	}
	other := cfg.GenCommittee[1]
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if err := remote[1].Send(ctx, self.Address, &quicHello{}); err == nil {
		t.Fatal("QUIC session established before registration")
	}
	setHead(1)
	n.procBlockDone(0, 1)
	if err := n.SendRawData(other.Address, testMsg(hotstuff.MsgVotePrepare)); err != nil || plain.Load() != 1 {
		t.Fatal("changed the KCP preflight vote", err)
	}
	if err := n.sendQUIC(ctx, other.Address, testMsg(hotstuff.MsgVotePrepare)); err == nil {
		t.Fatal("accepted a shadow vote")
	}
	var status *PQStatus
	api := &pqEnrollmentAPI{b}
	for i := 1; i < size; i++ {
		if err := remote[i].Send(ctx, self.Address, &quicHello{KeyHeight: 1}); err != nil {
			t.Fatal("preflight", i, err)
		}
	}
	for {
		status, err = api.PqCommitteeStatus()
		if err != nil || status.Transport == nil {
			t.Fatal("QUIC status", err)
		}
		if status.Transport.QUICReady {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("incomplete preflight %+v", status.Transport)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if status.Transport.Active != "KCP" || status.Transport.QUICAuthenticatedPeers != size-1 || len(inbox) != 0 || len(outbox) != 0 {
		t.Fatalf("preflight affected consensus or missed a peer %+v", status.Transport)
	}
	// One endpoint is already at Q. A notice cannot advance the local head.
	expect := func(ch quicReceiver, code uint32) {
		t.Helper()
		select {
		case m := <-ch:
			if m.Hmsg == nil || m.Hmsg.Code != code || !bytes.Equal(m.Hmsg.DataA, []byte("test")) {
				t.Fatal("unexpected message")
			}
		case <-ctx.Done():
			t.Fatal("missing message", code)
		}
	}
	hello := &quicHello{KeyHeight: 2, ParentHash: chain.CurrentBlock().Hash(), BoundaryTx: 1}
	if err := remote[1].Send(ctx, self.Address, hello); err != nil {
		t.Fatal(err)
	}
	view := testMsg(hotstuff.MsgNewView)
	for !n.useQUIC(other.Address, view) && ctx.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	if n.quicActive() || n.useQUIC(other.Address, testMsg(hotstuff.MsgVotePrepare)) || n.useQUIC(cfg.GenCommittee[2].Address, view) {
		t.Fatal("boundary hint authorized a general switch")
	}
	if err := n.SendRawData(other.Address, view); err != nil {
		t.Fatal(err)
	}
	expect(outbox, hotstuff.MsgNewView)
	for _, code := range []uint32{hotstuff.MsgPrepare, hotstuff.MsgDecide} {
		if err := remote[1].Send(ctx, self.Address, testMsg(code)); err != nil {
			t.Fatal(err)
		}
		expect(inbox, code)
	}
	setHead(2, registrations...)
	n.procBlockDone(1, 2)
	// First NewView after cutover: a different peer and a wrong boundary
	// cannot release the sender. A valid early or late notice can.
	late := cfg.GenCommittee[2]
	first := testMsg(hotstuff.MsgNewView)
	first.Hmsg.Number = 2
	wrong := *hello
	wrong.ParentHash = common.Hash{}
	if err := remote[2].Send(ctx, self.Address, &wrong); err != nil {
		t.Fatal(err)
	}
	wait, cancelWait := context.WithTimeout(ctx, 10*time.Millisecond)
	err = n.sendQUIC(wait, late.Address, first)
	cancelWait()
	if !errors.Is(err, context.DeadlineExceeded) || len(outbox) != 0 {
		t.Fatal("sent a post-cutover NewView before peer confirmation", err)
	}
	sent := make(chan error, 1)
	go func() { sent <- n.sendQUIC(ctx, late.Address, first) }()
	if err := remote[2].Send(ctx, self.Address, hello); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-sent:
		if err != nil {
			t.Fatal("first NewView failed", err)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("cutover hello failed to wake the sender")
	}
	expect(outbox, hotstuff.MsgNewView)
	early, cancelEarly := context.WithTimeout(ctx, 100*time.Millisecond)
	err = n.sendQUIC(early, other.Address, first)
	cancelEarly()
	if err != nil {
		t.Fatal("early boundary notice lost during cutover", err)
	}
	expect(outbox, hotstuff.MsgNewView)
	if !n.quicActive() || n.server.Listening() {
		t.Fatal("KCP still active")
	}
	n.kcpHandler(func(*network.Envelope) { t.Fatal("queued KCP packet reached application") })(nil)
	occupied := bind(localPort)
	defer occupied.Close()
	status, err = api.PqCommitteeStatus()
	if err != nil || status.Transport.Active != "QUIC" || status.Active || !status.Transport.QUICReady {
		t.Fatal("cutover changed consensus or lost connections", err)
	}
	for _, code := range []uint32{hotstuff.MsgNewView, hotstuff.MsgVotePrepare, hotstuff.MsgPrepare, hotstuff.MsgDecide, msgEnrollment} {
		if err := n.SendRawData(other.Address, testMsg(code)); err != nil {
			t.Fatal(err)
		}
		expect(outbox, code)
		if err := remote[1].Send(ctx, self.Address, testMsg(code)); err != nil {
			t.Fatal(err)
		}
		expect(inbox, code)
	}
	if err := n.SendRawData("127.0.0.1:65530", view); err == nil || plain.Load() != 1 {
		t.Fatal("failed QUIC send fell back to KCP")
	}
	n.StartStop(false)
	n.closeTransport()
	// The legacy port remains occupied. A restart must not even try it.
	restarted, err := newNetService(name, self.Address, &cfg, b, inbox)
	if err != nil || restarted.server != nil || !restarted.quicActive() {
		t.Fatal("restart opened KCP", err)
	}
	s.netService = restarted
	if err := s.startQUIC(); err != nil {
		t.Fatal("QUIC restart", err)
	}
	defer restarted.closeTransport()
	restarted.StartStop(true)
	defer restarted.StartStop(false)
	if err := restarted.SendRawData(other.Address, view); err != nil {
		t.Fatal("post-restart send", err)
	}
	expect(outbox, hotstuff.MsgNewView)
	t.Logf("%d bidirectional peer checks completed before switching, KCP closed and remained closed after restart", size-1)
	// Exercise the signing cutover on the same live transport. Peer 1
	// initially lags behind and presents its old certificate at the same port.
	setHead(3)
	audit := &qcAuditFrame{Height: 3, KeyHash: chain.CurrentBlock().Hash(), Proof: []byte{1}}
	dualPeer := network.QUICIdentity{Address: other.Address, Public: other.Public}
	if !restarted.allowQUIC(dualPeer, audit, true) || !restarted.allowQUIC(dualPeer, audit, false) ||
		restarted.allowQUIC(network.QUICIdentity{Address: other.Address, Public: self.Public}, audit, false) {
		t.Fatal("dual audit authorization did not require a separate current seat")
	}
	s.setRunState(1)
	if err := s.armPQKey(chain.CurrentBlock().Header(), native[0]); err != nil {
		t.Fatal(err)
	}
	cm, err = chain.PQSigningCommittee(chain.CurrentBlock())
	if err != nil {
		t.Fatal(err)
	}
	for i := 2; i < size; i++ {
		activated[i].Store(true)
	}
	setHead(4)
	s.applyPQHead(chain.CurrentBlock())
	restarted.procBlockDone(1, 4)
	checkQUICSigner(t, s, true)
	old := network.QUICIdentity{Address: other.Address, Public: other.Public}
	if restarted.allowQUIC(old, audit, false) ||
		restarted.allowQUIC(network.QUICIdentity{Address: other.Address, Public: common.HexString(registrations[1].Public)}, audit, false) ||
		restarted.allowQUIC(old, testMsg(hotstuff.MsgVotePrepare), false) ||
		restarted.allowQUIC(old, &heartBeatMsg{}, false) || restarted.allowQUIC(old, testMsg(msgEnrollment), false) {
		t.Fatal("old certificate authorized current traffic")
	}
	if err := restarted.SendRawData(other.Address, testMsg(hotstuff.MsgVotePrepare)); err == nil {
		t.Fatal("vote sent to old certificate")
	}
	if !restarted.reauthenticateQUIC(old, testMsg(hotstuff.MsgVotePrepare)) ||
		restarted.reauthenticateQUIC(old, audit) ||
		restarted.reauthenticateQUIC(network.QUICIdentity{Address: old.Address, Public: self.Public}, testMsg(hotstuff.MsgVotePrepare)) {
		t.Fatal("reauthentication must require an authorized successor and the exact old seat")
	}
	// The peer catches up while the frame is waiting. No manual disconnect
	// or preflight should be required, and no bytes may go to the old key.
	switched := time.AfterFunc(15*time.Millisecond, func() { activated[1].Store(true) })
	defer switched.Stop()
	if err := restarted.SendRawData(other.Address, testMsg(hotstuff.MsgVotePrepare)); err != nil {
		t.Fatal("stale outbound session did not renew", err)
	}
	expect(outbox, hotstuff.MsgVotePrepare)
	if peer, ok := restarted.quic.Peer(other.Address); !ok || peer.Public != common.HexString(registrations[1].Public) {
		t.Fatal("frame sent without the current delegation")
	}
	for i := 1; i < size; i++ {
		if err := remote[i].Send(ctx, self.Address, &quicHello{KeyHeight: 4}); err != nil {
			t.Fatal("native reverse dial", i, err)
		}
	}
	restarted.quicPreflight(ctx, chain.CurrentBlock())
	status, err = api.PqCommitteeStatus()
	if err != nil {
		t.Fatal(err)
	}
	if !status.Active || status.Registered != size || !status.Transport.QUICReady {
		t.Fatalf("ML-DSA-44 reauthentication failed %+v", status.Transport)
	}
	for i := 1; i < size; i++ {
		peer, ok := restarted.quic.Peer(cfg.GenCommittee[i].Address)
		if !ok || peer.Public != common.HexString(registrations[i].Public) {
			t.Fatal("old transport identity retained", i)
		}
	}
	if err := restarted.SendRawData(other.Address, testMsg(hotstuff.MsgVotePrepare)); err != nil {
		t.Fatal(err)
	}
	expect(outbox, hotstuff.MsgVotePrepare)
	if err := remote[1].Send(ctx, self.Address, testMsg(hotstuff.MsgDecide)); err != nil {
		t.Fatal(err)
	}
	expect(inbox, hotstuff.MsgDecide)
	t.Logf("%d peers reauthenticated with the enrolled ML-DSA-44 keys", size-1)
	// A non-member has to pass an authenticated port check on its own
	// endpoint. Even a valid candidate certificate has no committee rights.
	candidateKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	socket := bind(0)
	port := socket.LocalAddr().(*net.UDPAddr).Port - params.RNetQUICPortOffset
	candidate := network.QUICIdentity{Address: fmt.Sprintf("127.0.0.1:%d", port), Public: common.HexString(candidateKey.PublicKey().Bytes())}
	probes := make(chan *checkMinerMsg, 1)
	previews := make(chan *networkMsg, 2)
	listener, err := network.NewQUIC(socket, network.QUICPolicy{
		Network: domain, Local: func() network.QUICIdentity { return candidate },
		Sign: func(_ network.QUICIdentity, d []byte) ([]byte, error) {
			return candidateKey.Sign(nil, d, &mldsa.Options{Context: quicPQDomain})
		},
		Verify: restarted.verifyQUIC, Member: restarted.quicMember, Lane: quicLane,
		Allow: func(id network.QUICIdentity, m network.Message, out bool) bool {
			if preview, ok := m.(*networkMsg); ok {
				return allowQUICRoster(cm, 4, candidate, id, preview, out)
			}
			return id.Address == self.Address
		},
		Deliver: func(id network.QUICIdentity, m network.Message) {
			if probe, ok := m.(*checkMinerMsg); ok {
				probes <- probe
			}
			if preview, ok := m.(*networkMsg); ok {
				previews <- preview
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	for _, msg := range []network.Message{view, &heartBeatMsg{}, &networkMsg{Cmsg: &committeeInfo{}}, testMsg(msgEnrollment)} {
		if restarted.allowQUIC(candidate, msg, false) || restarted.allowQUIC(candidate, msg, true) {
			t.Fatal("committee privileges granted to a candidate")
		}
	}
	tx := types.NewCandidate(chain.CurrentBlock().Hash(), big.NewInt(1), 5, 0, nil, []byte{127, 0, 0, 1}, candidate.Public, params.TrustedAddressList[0].Hex(), port)
	accepted := make(chan *types.Candidate, 1)
	sub := b.candidatePool.SubscribeNewCandidatePoolEvent(accepted)
	defer sub.Unsubscribe()
	if err := b.candidatePool.AddLocal(tx); err != nil {
		t.Fatal(err)
	}
	select {
	case probe := <-probes:
		if probe.AckFlag != 111 || probe.KeyblockN != 4 || len(b.candidatePool.Content()) != 0 {
			t.Fatal("candidate bypassed port verification")
		}
		probe.AckFlag = 0
		if err := listener.Send(ctx, self.Address, probe); err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("candidate did not receive the probe")
	}
	select {
	case admitted := <-accepted:
		if admitted.Hash() != tx.Hash() || len(b.candidatePool.Content()) != 1 {
			t.Fatal("incorrect candidate promoted")
		}
	case <-ctx.Done():
		t.Fatal("missing admission after matching certificate and address")
	}
	next := cm.Copy()
	in := &common.Cnode{Public: candidate.Public, Address: candidate.Address, CoinBase: tx.Coinbase}
	if next.Add(in, 1, "") == nil {
		t.Fatal("failed to propose candidate")
	}
	header := chain.CurrentBlock().Header()
	header.ParentHash, header.Number, header.BlockType, header.CommitteeHash = chain.CurrentBlock().Hash(), big.NewInt(5), types.PowReconfig, next.RlpHash()
	block := types.NewKeyBlock(header)
	if !next.StoreWithoutCallback(block) {
		t.Fatal("proposed roster unavailable")
	}
	s.syncCommittee(next, block)
	select {
	case preview := <-previews:
		if preview.Cmsg == nil || preview.Cmsg.Committee.RlpHash() != block.CommitteeHash() ||
			restarted.allowQUIC(candidate, preview, false) || restarted.allowQUIC(candidate, view, true) {
			t.Fatal("invalid committee preview or premature voting permission")
		}
	case <-ctx.Done():
		t.Fatal("selected candidate did not receive the next roster")
	}
}
