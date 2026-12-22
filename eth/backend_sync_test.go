package eth

import (
	"bytes"
	"fmt"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/consensus"
	"github.com/cypherium/cypher/consensus/ethash"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/core/vm"
	"github.com/cypherium/cypher/crypto/bls"
	"github.com/cypherium/cypher/event"
	"github.com/cypherium/cypher/miner"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
)

type observedSealer struct {
	consensus.Engine
	first  *types.Candidate
	starts atomic.Int32
	began  chan struct{}
	abort  chan struct{}
}

func (s *observedSealer) SealCandidate(c *types.Candidate, stop <-chan struct{}) (*types.Candidate, error) {
	if s.starts.Add(1) == 1 {
		s.first = c
		close(s.began)
		<-stop
		close(s.abort)
		return nil, nil
	}
	return s.Engine.SealCandidate(c, stop)
}

func TestMiningRestartResetsPayoutAndKeepsOneSealPerKey(t *testing.T) {
	if err := bls.Init(bls.CurveFp254BNb); err != nil {
		t.Fatal(err)
	}
	cfg := *params.LegacyMainnetChainConfig
	cfg.RnetPort, cfg.GenCommittee = "9200", make(params.GenesisCommittee)
	for i := range 4 {
		var sk bls.SecretKey
		sk.SetByCSPRNG()
		cfg.GenCommittee[i] = common.Cnode{Public: sk.GetPublicKey().SerializeToHexStr(),
			CoinBase: params.TrustedAddressList[i].Hex(), Address: fmt.Sprintf("127.0.0.1:%d", 9000+i)}
	}
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	bftview.SetCommitteeConfig(db, nil, nil)
	defer bftview.SetCommitteeConfig(nil, nil, nil)
	defer bftview.SetServerInfo("", "")
	defer bftview.SetServerCoinBase(common.Address{})
	(&core.GenesisKey{Config: &cfg, Difficulty: big.NewInt(131072)}).MustCommit(db)
	(&core.Genesis{Config: &cfg, Difficulty: big.NewInt(131072), GasLimit: 8000000}).MustCommit(db)
	engine := &observedSealer{Engine: ethash.NewFaker(), began: make(chan struct{}), abort: make(chan struct{})}
	defer engine.Close()
	e := &Ethereum{chainDb: db, engine: engine, gasPrice: big.NewInt(1), eventMux: new(event.TypeMux), protocolManager: new(ProtocolManager)}
	defer e.eventMux.Stop()
	var err error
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
	defer e.blockchain.Stop()
	tc := core.DefaultTxPoolConfig
	tc.Journal = ""
	e.txPool = core.NewTxPool(tc, &cfg, e.blockchain)
	defer e.txPool.Stop()
	e.candidatePool = core.NewCandidatePool(e, e.eventMux, db)
	probe := make(chan string, 1)
	e.candidatePool.CheckMinerPort = func(a string, _, _ uint64) { probe <- a }
	e.miner = miner.New(e, &cfg, e.eventMux, engine, net.IPv4(127, 0, 0, 1))
	defer e.miner.Stop()
	var sk bls.SecretKey
	sk.SetByCSPRNG()
	public := sk.GetPublicKey().Serialize()
	signer, payout := common.HexToAddress("0x9876"), common.HexToAddress("0xabba")
	check := func(want common.Address) {
		t.Helper()
		got, err := NewPublicEthereumAPI(e).Coinbase()
		if err != nil || got != want || e.miner.GetCoinbase() != want || bftview.GetServerCoinBase() != want ||
			!bytes.Equal(e.miner.GetPubKey(), public) {
			t.Fatalf("payout or identity mismatch, want %s, RPC returned %s (%v)", want, got, err)
		}
	}
	start := func() {
		t.Helper()
		bftview.SetServerInfo("127.0.0.1:9200", common.HexString(public))
		bftview.SetServerCoinBase(signer)
		if err := e.StartMining(true, signer, public); err != nil {
			t.Fatal(err)
		}
		check(signer)
	}
	post := func() {
		for range 24 {
			e.keyBlockChain.PostBlock(e.keyBlockChain.CurrentBlock())
		}
	}
	start()
	select {
	case <-engine.began:
	case <-time.After(3 * time.Second):
		t.Fatal("first seal never started")
	}
	post()
	e.SetEtherbase(payout)
	check(payout)
	select {
	case <-engine.abort:
		t.Fatal("ordinary blocks canceled PoW")
	default:
	}
	e.StopMining()
	select {
	case <-engine.abort:
	case <-time.After(3 * time.Second):
		t.Fatal("stop did not cancel PoW")
	}
	start()
	select {
	case addr := <-probe:
		e.candidatePool.CheckMinerMsgAck(addr, 0, 0)
	case <-time.After(3 * time.Second):
		t.Fatal("worker did not restart")
	}
	post()
	e.StopMining()
	start()
	post()
	e.StopMining()
	if n := engine.starts.Load(); n != 2 || len(e.candidatePool.Content()) != 1 {
		t.Fatalf("expected one canceled seal and one accepted seal, started %d", n)
	}
}

func TestConsensusSyncStateReady(t *testing.T) {
	hashA := common.HexToHash("0x01")
	hashB := common.HexToHash("0x02")
	tests := []struct {
		name  string
		state consensusSyncState
		want  bool
	}{
		{
			name:  "standalone node",
			state: consensusSyncState{standalone: true, localNumber: 10, observedNumber: 10},
			want:  true,
		},
		{
			name:  "configured network without a peer",
			state: consensusSyncState{localNumber: 10, observedNumber: 10},
		},
		{
			name:  "downloader active",
			state: consensusSyncState{downloading: true, localNumber: 10, observedNumber: 10},
		},
		{
			name:  "fetcher announcement ahead",
			state: consensusSyncState{localNumber: 10, observedNumber: 11},
		},
		{
			name: "peer total difficulty ahead",
			state: consensusSyncState{
				hasPeer: true, localNumber: 10, observedNumber: 10,
				localHash: hashA, peerHash: hashB,
				localTD: big.NewInt(10), peerTD: big.NewInt(11),
			},
		},
		{
			name: "equal total difficulty and head",
			state: consensusSyncState{
				hasPeer: true, localNumber: 10, observedNumber: 10,
				localHash: hashA, peerHash: hashA,
				localTD: big.NewInt(10), peerTD: big.NewInt(10),
			},
			want: true,
		},
		{
			name: "equal total difficulty but divergent head",
			state: consensusSyncState{
				hasPeer: true, localNumber: 10, observedNumber: 10,
				localHash: hashA, peerHash: hashB,
				localTD: big.NewInt(10), peerTD: big.NewInt(10),
			},
		},
		{
			name: "local total difficulty ahead",
			state: consensusSyncState{
				hasPeer: true, localNumber: 11, observedNumber: 11,
				localHash: hashA, peerHash: hashB,
				localTD: big.NewInt(11), peerTD: big.NewInt(10),
			},
			want: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := test.state.ready(); got != test.want {
				t.Fatalf("ready() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestRequiredObservedHeightDoesNotExpireKnownAhead(t *testing.T) {
	// The timestamp is deliberately not part of this calculation: a known
	// ahead height remains required even if start is called long after it was
	// announced.
	if got := requiredObservedHeight(10, 11); got != 11 {
		t.Fatalf("requiredObservedHeight(10, 11) = %d, want 11", got)
	}
	if got := requiredObservedHeight(12, 11); got != 12 {
		t.Fatalf("requiredObservedHeight(12, 11) = %d, want local height 12", got)
	}
}

func TestRaiseObservedHeadIsMonotonic(t *testing.T) {
	var observed uint64 = 11
	raiseObservedHead(&observed, 10)
	if observed != 11 {
		t.Fatalf("lower announcement reduced observed height to %d", observed)
	}
	raiseObservedHead(&observed, 12)
	if observed != 12 {
		t.Fatalf("higher announcement left observed height at %d, want 12", observed)
	}
}

func TestWaitForConsensusSyncRetriesUntilReady(t *testing.T) {
	calls := 0
	state, err := waitForConsensusSync(100*time.Millisecond, time.Millisecond, 0, func() consensusSyncState {
		calls++
		return consensusSyncState{standalone: true, downloading: calls < 3, localNumber: 7, observedNumber: 7}
	})
	if err != nil {
		t.Fatalf("waitForConsensusSync returned error: %v", err)
	}
	if !state.ready() || calls < 3 {
		t.Fatalf("returned before sync was ready: state=%+v calls=%d", state, calls)
	}
}

func TestWaitForConsensusSyncLatchesObservedHead(t *testing.T) {
	hash := common.HexToHash("0x01")
	calls := 0
	_, err := waitForConsensusSync(8*time.Millisecond, time.Millisecond, 0, func() consensusSyncState {
		calls++
		observed := uint64(10)
		if calls == 1 {
			observed = 11
		}
		return consensusSyncState{
			hasPeer: true, localNumber: 10, observedNumber: observed,
			localHash: hash, peerHash: hash,
			localTD: big.NewInt(10), peerTD: big.NewInt(10),
		}
	})
	if err == nil {
		t.Fatal("expected the first observed ahead height to remain required until timeout")
	}
	if calls < 2 {
		t.Fatalf("snapshot called %d times, want at least 2", calls)
	}
}

func TestWaitForConsensusSyncReleasesLatchAfterImport(t *testing.T) {
	calls := 0
	state, err := waitForConsensusSync(100*time.Millisecond, time.Millisecond, 0, func() consensusSyncState {
		calls++
		if calls == 1 {
			return consensusSyncState{standalone: true, localNumber: 10, observedNumber: 11}
		}
		return consensusSyncState{standalone: true, localNumber: 11, observedNumber: 11}
	})
	if err != nil {
		t.Fatalf("waitForConsensusSync returned error after import: %v", err)
	}
	if state.localNumber != 11 || state.observedNumber != 11 {
		t.Fatalf("state after import = %+v, want local and required observed height 11", state)
	}
}

func TestWaitForConsensusSyncRequiresPeer(t *testing.T) {
	_, err := waitForConsensusSync(5*time.Millisecond, time.Millisecond, 0, func() consensusSyncState {
		return consensusSyncState{localNumber: 7, observedNumber: 7}
	})
	if err == nil {
		t.Fatal("expected configured network without peers to time out")
	}
}

func TestWaitForConsensusSyncTimesOut(t *testing.T) {
	_, err := waitForConsensusSync(5*time.Millisecond, time.Millisecond, 0, func() consensusSyncState {
		return consensusSyncState{downloading: true}
	})
	if err == nil {
		t.Fatal("expected timeout error")
	}
}
