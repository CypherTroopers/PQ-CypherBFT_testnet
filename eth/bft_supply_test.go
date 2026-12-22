package eth

import (
	"bytes"
	"crypto/mldsa"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/consensus/ethash"
	"github.com/cypherium/cypher/console"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/state"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/core/vm"
	"github.com/cypherium/cypher/event"
	"github.com/cypherium/cypher/internal/ethapi"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/rpc"
)

// Query the shipped network through the public Ethereum service and JS console.
func TestBFTSupply(t *testing.T) {
	t.Chdir("..")
	data, err := os.ReadFile("genesis.json")
	if err != nil {
		t.Fatal(err)
	}
	var tx core.Genesis
	var key core.GenesisKey
	if err := json.Unmarshal(data, &tx); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &key); err != nil {
		t.Fatal(err)
	}
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	defer bftview.SetCommitteeConfig(nil, nil, nil)
	cfg, hash, err := core.SetupGenesisBlocks(db, &key, &tx)
	if err != nil || hash != params.MainnetGenesisHash || !cfg.PQFromGenesis() {
		t.Fatal("Newchain genesis mismatch", err)
	}
	engine := ethash.NewTester()
	engine.SetThreads(1)
	defer engine.Close()
	e := &Ethereum{engine: engine, chainDb: db, eventMux: new(event.TypeMux)}
	defer e.eventMux.Stop()
	e.keyBlockChain, err = core.NewKeyBlockChain(e, db, nil, cfg, engine, e.eventMux)
	if err != nil {
		t.Fatal(err)
	}
	defer e.keyBlockChain.Stop()
	bftview.SetCommitteeConfig(db, e.keyBlockChain, nil)
	e.blockchain, err = core.NewBlockChain(db, &core.CacheConfig{TrieDirtyDisabled: true}, cfg, engine, vm.Config{}, nil, nil, e.keyBlockChain)
	if err != nil {
		t.Fatal(err)
	}
	defer e.blockchain.Stop()
	e.candidatePool = core.NewCandidatePool(e, e.eventMux, db)
	server := rpc.NewServer()
	defer server.Stop()
	if err := server.RegisterName("eth", NewPublicEthereumAPI(e)); err != nil {
		t.Fatal(err)
	}
	client := rpc.DialInProc(server)
	defer client.Close()
	var report map[string]any
	if err := client.Call(&report, "eth_BFTsupply"); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]uint64{
		"chainId": 1616666, "blockNumber": 0, "keyBlockNumber": 0, "committeeSize": 7,
		"totalSupply": 1_600_000_000, "premint": 1_600_000_000, "maxSupply": 8_000_000_000,
		"powRewardPerKeyBlock": 5, "powCap": 3_200_000_000, "powPaid": 0, "powRemaining": 3_200_000_000,
		"powCarry": 0, "aiPaid": 0, "aiRemaining": 3_200_000_000, "aiCap": 3_200_000_000,
		"powSubmissions": 0, "powSubmitters": 0, "powCandidates": 0,
		"nonTrustedMembers": 0, "nonTrustedLimit": 2,
	} {
		if report[name] != float64(want) {
			t.Errorf("%s = %v, want %d", name, report[name], want)
		}
	}
	if report["unit"] != "BFT" || report["genesisHash"] != hash.Hex() ||
		report["keyGenesisHash"] != e.keyBlockChain.Genesis().Hash().Hex() || report["committeeHash"] != tx.ExtraData {
		t.Fatal("wrong units or chain identity")
	}
	if client.Call(&report, "eth_BFTsupply", 1) == nil {
		t.Fatal("accepted extra RPC arguments")
	}
	var out bytes.Buffer
	js, err := console.New(console.Config{DataDir: t.TempDir(), Client: client, Printer: &out})
	if err != nil {
		t.Fatal(err)
	}
	defer js.Stop(false)
	out.Reset()
	js.Evaluate("eth.BFTsupply.unit")
	if !strings.Contains(out.String(), "BFT") {
		t.Fatal("wrong eth.BFTsupply unit")
	}
	out.Reset()
	js.Evaluate("eth.BFTsupply.totalSupply")
	if !strings.Contains(out.String(), "1600000000") {
		t.Fatal("missing eth.BFTsupply property")
	}

	// Exercise the real validation, pool and port-confirmation paths without
	// contacting a miner. Identical gossip must never count twice.
	pool := e.CandidatePool()
	pool.CheckMinerPort = func(string, uint64, uint64) {}
	genesis := e.KeyBlockChain().Genesis()
	candidate := func(port int) *types.Candidate {
		k, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		return types.NewCandidate(genesis.Hash(), big.NewInt(1), 1, 0, nil, []byte{127, 0, 0, 1},
			common.HexString(k.PublicKey().Bytes()), common.Address{1}.Hex(), port)
	}
	seal := func(c *types.Candidate) *types.Candidate {
		t.Helper()
		sealed, err := engine.SealCandidate(c, t.Context().Done())
		if err != nil || sealed == nil {
			t.Fatal("seal candidate", err)
		}
		return sealed
	}
	checkPool := func(received, miners, eligible int) {
		t.Helper()
		var s BFTSupply
		if err := client.Call(&s, "eth_BFTsupply"); err != nil {
			t.Fatal(err)
		}
		if s.PoWSubmissions != received || s.PoWSubmitters != miners || s.PoWCandidates != eligible {
			t.Fatalf("got %d submissions from %d keys, %d eligible", s.PoWSubmissions, s.PoWSubmitters, s.PoWCandidates)
		}
	}
	peer := candidate(9100)
	if pool.AddRemote(peer, false) == nil {
		t.Fatal("accepted unsealed candidate")
	}
	local := seal(candidate(9101))
	if err := pool.AddLocal(local); err != nil {
		t.Fatal(err)
	}
	checkPool(0, 0, 0)
	seal(peer)
	for range 2 {
		if err := pool.AddRemote(peer, false); err != nil {
			t.Fatal(err)
		}
	}
	checkPool(1, 1, 0)
	another := candidate(9102)
	another.PubKey = peer.PubKey
	if err := pool.AddRemote(seal(another), false); err != nil {
		t.Fatal(err)
	}
	checkPool(2, 1, 0)
	pool.CheckQUICMinerAck("127.0.0.1:9100", peer.PubKey, 0)
	pool.CheckQUICMinerAck("127.0.0.1:9101", local.PubKey, 0)
	checkPool(2, 1, 2)
	// Redact both RPC projections, not the PoW input or the stored candidate.
	before := peer.HashNoNonce()
	for _, content := range []any{NewPrivateMinerAPI(e).Content(), ethapi.NewPublicPowCandidateAPI(&EthAPIBackend{eth: e}).Content()} {
		raw, err := json.Marshal(content)
		if err != nil || bytes.Contains(raw, []byte("\"ip\"")) || !bytes.Contains(raw, []byte(peer.PubKey)) {
			t.Fatal("unexpected candidate RPC contents", err)
		}
	}
	if peer.HashNoNonce() != before || pool.QUICCandidate("127.0.0.1:9100", peer.PubKey) == nil {
		t.Fatal("candidate privacy changed PoW or QUIC checks")
	}
	other := types.NewKeyBlock(&types.KeyBlockHeader{Number: new(big.Int), Time: 1})
	if n, m, c := pool.PoWCounts(other); n != 0 || m != 0 || c != 0 {
		t.Fatal("counted work for a different parent at the same height")
	}
	pool.ClearObsolete(big.NewInt(1))
	checkPool(0, 0, 0)
	e.KeyBlockChain().CurrentBlockStore(other)
	defer e.KeyBlockChain().CurrentBlockStore(genesis)
	if client.Call(&report, "eth_BFTsupply") == nil {
		t.Fatal("mixed different key and transaction heads")
	}
}

func TestBFTSupplyIssuance(t *testing.T) {
	disk := rawdb.NewMemoryDatabase()
	defer disk.Close()
	db, err := state.New(common.Hash{}, state.NewDatabase(disk), nil)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	pub := common.HexString(sk.PublicKey().Bytes())
	for _, step := range []struct {
		height      uint64
		kind        uint8
		paid, carry uint64
	}{
		{1, types.PowReconfig, 5, 0},
		{2, types.TimeReconfig, 5, 5},
		{3, types.PaceReconfig, 5, 10},
		{4, types.PacePowReconfig, 20, 0},
		{640_000_000, types.TimeReconfig, 20, 3_199_999_980},
		{640_000_001, types.PowReconfig, 3_200_000_000, 0},
		{640_000_002, types.TimeReconfig, 3_200_000_000, 0},
	} {
		key := types.NewKeyBlock(&types.KeyBlockHeader{Number: new(big.Int).SetUint64(step.height), BlockType: step.kind})
		key = key.WithBody(pub, common.Address{1}.Hex(), "", "", "", "")
		h := &types.Header{BlockType: types.Key_Block, KeyInfo: key.EncodeToBytes()}
		ethash.AccumulateRewards(params.MainnetChainConfig, db, h, nil)
		s, err := supplyAt(db, step.height)
		if err != nil {
			t.Fatal(err)
		}
		if s.PoWPaid != step.paid || s.PoWRemaining != 3_200_000_000-step.paid || s.PoWCarry != step.carry ||
			s.TotalSupply != 1_600_000_000+step.paid || s.AIPaid != 0 || s.AIRemaining != 3_200_000_000 {
			t.Fatalf("key %d: unexpected supply %+v", step.height, s)
		}
	}
	if _, err := supplyAt(db, 3); err == nil {
		t.Fatal("accepted an issued total above the allocation for this height")
	}
}
