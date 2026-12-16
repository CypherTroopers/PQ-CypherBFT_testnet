// Copyright 2017 The cypherBFT Authors
// This file is part of the cypherBFT library.
//
// The cypherBFT library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The cypherBFT library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the cypherBFT library. If not, see <http://www.gnu.org/licenses/>.

package reconfig

import (
	"context"
	"errors"
	"math/big"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/consensus/ethash"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/event"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/reconfig/hotstuff"
	"github.com/cypherium/cypher/rnet/network"
)

func TestPublicTestnetRNetIsolation(t *testing.T) {
	cfg := *params.MainnetChainConfig
	cfg.ChainID = big.NewInt(params.TestnetChainID)
	cfg.Testnet = &params.TestnetFork{CommitteeHash: common.Hash{1}}
	cfg.GenCommittee = params.GenesisCommittee{0: {Address: "127.0.0.1:32000", CoinBase: "a", Public: "key"}}
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	bftview.SetCommitteeConfig(db, nil, nil)
	defer bftview.SetCommitteeConfig(nil, nil, nil)
	(&core.GenesisKey{Config: &cfg, Difficulty: big.NewInt(131072)}).MustCommit(db)
	b := &ReconfigBackend{chainDb: db, engine: ethash.NewFaker(), eventMux: new(event.TypeMux)}
	defer b.eventMux.Stop()
	chain, err := core.NewKeyBlockChain(b, db, nil, &cfg, b.engine, b.eventMux)
	if err != nil {
		t.Fatal(err)
	}
	defer chain.Stop()
	s := newRunningTestNetService(0)
	defer s.stopRun()
	s.kbc = chain
	heartbeat := &heartBeatMsg{BlockN: params.TestnetForkBlock}
	if network.RegisterMessage(heartbeat) == network.RegisterMessage(&testnetFrame{}) {
		t.Fatal("testnet frames must not use the mainnet message ID")
	}
	si := network.NewServerIdentity("127.0.0.1:32001")
	var frame *testnetFrame
	s.sendRawFn = func(_ context.Context, _ *network.ServerIdentity, msg interface{}, _ bool) error {
		frame, _ = msg.(*testnetFrame)
		return nil
	}
	if err := s.sendRaw(s.runCtx, si, heartbeat, false); err != nil || frame == nil {
		t.Fatalf("heartbeat was not wrapped for the fork: %v", err)
	}
	wrongID, wrongRoster := *frame, *frame
	wrongID.Network = 16166
	wrongRoster.Committee = common.Hash{2}.Bytes()
	for _, msg := range []network.Message{heartbeat, &wrongID, &wrongRoster} {
		s.handleTestnetFrame(&network.Envelope{ServerIdentity: si, Msg: msg})
		if len(s.ackMap) != 0 {
			t.Fatal("foreign heartbeat affected liveness")
		}
	}
	s.handleTestnetFrame(&network.Envelope{ServerIdentity: si, Msg: frame})
	if len(s.ackMap) != 1 {
		t.Fatal("fork heartbeat did not reach the handler")
	}
}

func TestGossipTargets(t *testing.T) {
	members := []*common.Cnode{{Address: "a"}, {Address: "b"}, {Address: "c"}, {Address: "d"}}
	if got := gossipTargets(members, "b"); !slices.Equal(got, []string{"a", "c", "d"}) {
		t.Fatalf("missing committee member in %v", got)
	}
	for _, address := range []string{"e", "f", "g", "h", "i", "j", "k", ""} {
		members = append(members, &common.Cnode{Address: address})
	}
	got := gossipTargets(members, "a")
	slices.Sort(got)
	if len(got) != len(members)/2+3 || slices.Contains(got, "a") || slices.Contains(got, "") || len(slices.Compact(got)) != len(got) {
		t.Fatalf("invalid gossip targets %v", got)
	}
}

func newRunningTestNetService(timeout time.Duration) *netService {
	s := &netService{
		serverStarted: true,
		serverAddress: "127.0.0.1:1",
		goMap:         make(map[string]*int32),
		idDataMap:     make(map[string]*common.Queue),
		ackMap:        make(map[string]*ackInfo),
		running:       true,
		sendTimeout:   timeout,
		netBlocksFn: func(*network.ServerIdentity) int {
			return 0
		},
	}
	s.runCtx, s.stopRun = context.WithCancel(context.Background())
	atomic.StoreInt32(&s.isStoping, 0)
	return s
}

func TestNetServiceStartStopRestart(t *testing.T) {
	s := &netService{
		// A miner restart reuses the listener started by the node. Leaving
		// server nil makes this test fail if StartStop attempts to start it
		// again while serverStarted is true.
		serverStarted: true,
		goMap:         make(map[string]*int32),
		idDataMap:     make(map[string]*common.Queue),
		ackMap:        make(map[string]*ackInfo),
	}
	atomic.StoreInt32(&s.isStoping, 1)
	defer s.StartStop(false)

	s.StartStop(true)
	firstRun := s.runCtx.Done()
	if firstRun == nil || channelClosed(firstRun) {
		t.Fatal("first run did not create a live stop channel")
	}

	s.StartStop(false)
	if !channelClosed(firstRun) {
		t.Fatal("stop did not signal the first run")
	}
	if atomic.LoadInt32(&s.isStoping) != 1 {
		t.Fatal("stop state was not published")
	}

	s.StartStop(true)
	secondRun := s.runCtx.Done()
	if secondRun == nil || secondRun == firstRun || channelClosed(secondRun) {
		t.Fatal("restart did not create a fresh live run")
	}

	// A duplicate start must not create another heartbeat generation or call
	// Server.Start again on the listener that is already active.
	s.StartStop(true)
	if s.runCtx.Done() != secondRun {
		t.Fatal("duplicate start replaced the active run")
	}
}

type heartbeatChain struct {
	bftview.KeyBlockChainInterface
	head *types.KeyBlock
}

func (c *heartbeatChain) CurrentBlock() *types.KeyBlock     { return c.head }
func (c *heartbeatChain) CurrentCommittee() []*common.Cnode { return nil }

type delayedGossipRoster struct {
	*heartbeatChain
	release chan struct{}
}

func (c *delayedGossipRoster) CurrentBlock() *types.KeyBlock {
	<-c.release
	return c.head
}

type gossipDeliveries struct{ count atomic.Int32 }

func (d *gossipDeliveries) networkMsgAck(*network.ServerIdentity, *networkMsg) {
	d.count.Add(1)
}

func TestGossipDeduplicatesBeforeRelay(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	head := types.NewKeyBlock(&types.KeyBlockHeader{Number: big.NewInt(3), Difficulty: big.NewInt(1)})
	chain := &delayedGossipRoster{&heartbeatChain{head: head}, make(chan struct{})}
	bftview.SetCommitteeConfig(db, chain, nil)
	defer bftview.SetCommitteeConfig(nil, nil, nil)
	peer := "127.0.0.1:2"
	if !bftview.WriteCommittee(3, head.Hash(), &bftview.Committee{List: []*common.Cnode{
		{Address: "127.0.0.1:1", Public: "self"}, {Address: peer, Public: "sender"},
		{Address: "127.0.0.1:3", Public: "other"},
	}}) {
		t.Fatal("committee setup failed")
	}
	s := newRunningTestNetService(time.Second)
	defer s.StartStop(false)
	s.gossipMsg = make(map[common.Hash]*msgHeadInfo)
	deliveries := new(gossipDeliveries)
	s.backend = deliveries
	s.sendRawFn = func(context.Context, *network.ServerIdentity, interface{}, bool) error { return nil }
	deliver := func(number uint64) {
		msg := &networkMsg{MsgFlag: Gossip_MSG, Hmsg: &hotstuff.HotstuffMessage{Code: hotstuff.MsgPrepare, Number: number}}
		s.handleNetworkMsgAck(&network.Envelope{ServerIdentity: network.NewServerIdentity(peer), Msg: msg})
	}
	// No forwarding goroutine can finish looking up the committee yet.
	// An identical copy must not consume another slot, but the next height must pass.
	for range 24 {
		deliver(23)
	}
	deliver(24)
	close(chain.release)
	if got := deliveries.count.Load(); got != 2 {
		t.Fatalf("delivered %d messages, want one per distinct proposal", got)
	}
	// A relay rejected by the roster check must not suppress a later copy
	// from an eligible sender. The listener also stays up while mining stops.
	unknown := &networkMsg{MsgFlag: Gossip_MSG, Hmsg: &hotstuff.HotstuffMessage{Code: hotstuff.MsgPrepare, Number: 25}}
	s.handleNetworkMsgAck(&network.Envelope{ServerIdentity: network.NewServerIdentity("127.0.0.1:99"), Msg: unknown})
	s.StartStop(false)
	if _, ok := s.gossipMsg[rlpHash(unknown)]; ok {
		t.Error("failed roster check cached an undeliverable relay")
	}
	before := len(s.gossipMsg)
	deliver(26)
	if len(s.gossipMsg) != before {
		t.Error("stopped relay suppressed a future retry")
	}
}

func TestHeartbeatAndVoteCancellation(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	head := types.NewKeyBlock(&types.KeyBlockHeader{Number: big.NewInt(2), Difficulty: big.NewInt(1)})
	bftview.SetCommitteeConfig(db, &heartbeatChain{head: head}, nil)
	defer bftview.SetCommitteeConfig(nil, nil, nil)
	peer := "127.0.0.1:2"
	if !bftview.WriteCommittee(2, head.Hash(), &bftview.Committee{List: []*common.Cnode{
		{Address: "127.0.0.1:1", Public: "self"}, {Address: peer, Public: "other"},
	}}) {
		t.Fatal("committee setup failed")
	}
	s := newRunningTestNetService(0)
	s.StartStop(false)
	bftview.SetServerInfo(s.serverAddress, "self")
	defer bftview.SetServerInfo("", "")
	defer s.StartStop(false)
	started := make(chan time.Duration, 3)
	var finished atomic.Int32
	s.sendRawFn = func(ctx context.Context, _ *network.ServerIdentity, msg interface{}, _ bool) error {
		defer finished.Add(1)
		deadline, ok := ctx.Deadline()
		if !ok {
			t.Error("missing deadline")
		}
		started <- time.Until(deadline)
		<-ctx.Done()
		return ctx.Err()
	}
	checkDeadline := func(want time.Duration) {
		t.Helper()
		select {
		case got := <-started:
			if got > want || got < want-500*time.Millisecond {
				t.Fatalf("remaining budget %v, want approximately %v", got, want)
			}
		case <-time.After(time.Second):
			t.Fatal("send did not start")
		}
	}
	s.StartStop(true)
	first := s.runCtx
	checkDeadline(time.Second)
	result := make(chan error, 2)
	for i, code := range []uint32{hotstuff.MsgPrepare, msgEnrollment} {
		address := []string{"127.0.0.1:3", "127.0.0.1:4"}[i]
		go func() {
			result <- s.SendRawData(address, &networkMsg{Hmsg: &hotstuff.HotstuffMessage{Code: code}})
		}()
		checkDeadline(5 * time.Second)
	}
	// Enrollment can be waiting for send results while holding muLifecycle.
	app := &Service{netService: s, runningState: 1, pacetMakerTimer: &paceMakerTimer{}}
	app.muLifecycle.Lock()
	stopped := make(chan struct{})
	go func() { app.stop(); close(stopped) }()
	select {
	case <-first.Done():
	case <-time.After(time.Second):
		app.muLifecycle.Unlock()
		t.Fatal("stop waited for the lifecycle lock before canceling writes")
	}
	app.muLifecycle.Unlock()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("stop failed to join senders")
	}
	if finished.Load() != 3 || len(s.active) != 0 || len(s.goMap) != 0 {
		t.Fatal("pending sender after stop")
	}
	for range 2 {
		if err := <-result; !errors.Is(err, errNetServiceStopped) {
			t.Fatal("unexpected stop result", err)
		}
	}
	bftview.SetServerInfo(s.serverAddress, "restarted")
	s.StartStop(true)
	if err := s.sendRawData(first, time.Now().Add(time.Second), peer, &networkMsg{}); !errors.Is(err, errNetServiceStopped) {
		t.Fatal("a previous run submitted a message after restart")
	}
}

func TestQueueDelayUsesOriginalDeadline(t *testing.T) {
	s := newRunningTestNetService(100 * time.Millisecond)
	defer s.StartStop(false)
	var busy atomic.Bool
	busy.Store(true)
	s.netBlocksFn = func(*network.ServerIdentity) int {
		if busy.Load() {
			return 2
		}
		return 0
	}
	var calls atomic.Int32
	s.sendRawFn = func(ctx context.Context, _ *network.ServerIdentity, _ interface{}, _ bool) error {
		calls.Add(1)
		return nil
	}
	const peer = "127.0.0.1:2"
	if err := s.SendRawData(peer, &networkMsg{}); !errors.Is(err, errSendResultTimeout) {
		t.Fatal("queued request did not time out", err)
	}
	busy.Store(false)
	if err := s.SendRawData(peer, &networkMsg{}); err != nil || calls.Load() != 1 {
		t.Fatal("expired request was delivered or fresh request was lost", err)
	}
}

func TestAdjustConnectCancelsOnlyRemovedPeer(t *testing.T) {
	s := newRunningTestNetService(0)
	defer s.StartStop(false)
	const peer = "127.0.0.1:2"
	started := make(chan struct{})
	var calls atomic.Int32
	s.sendRawFn = func(ctx context.Context, _ *network.ServerIdentity, _ interface{}, _ bool) error {
		if calls.Add(1) == 1 {
			close(started)
			<-ctx.Done()
			return ctx.Err()
		}
		return ctx.Err()
	}
	result := make(chan error, 1)
	go func() { result <- s.SendRawData(peer, &networkMsg{}) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("send did not start")
	}
	s.AdjustConnect(peer)
	select {
	case err := <-result:
		if err == nil || s.runCtx.Err() != nil {
			t.Fatalf("unexpected peer cancellation: send=%v run=%v", err, s.runCtx.Err())
		}
	case <-time.After(time.Second):
		t.Fatal("removed peer's write was not canceled")
	}
	for _, address := range []string{"127.0.0.1:3", peer} {
		if err := s.SendRawData(address, &networkMsg{}); err != nil {
			t.Fatalf("fresh send to %s failed: %v", address, err)
		}
	}
}

func TestSendRawDataReportsUnavailableLifecycle(t *testing.T) {
	s := &netService{serverAddress: "127.0.0.1:1"}
	atomic.StoreInt32(&s.isStoping, 1)
	if err := s.SendRawData(s.serverAddress, &networkMsg{}); err != errNetServiceStopped {
		t.Fatalf("stopped send error = %v, want %v", err, errNetServiceStopped)
	}

	s.running = true
	atomic.StoreInt32(&s.isStoping, 0)
	if err := s.SendRawData("127.0.0.1:2", &networkMsg{}); err != errSendQueueNotAvailable {
		t.Fatalf("send without an active run queue error = %v, want %v", err, errSendQueueNotAvailable)
	}
}

func TestOldSendWorkerDoesNotDeleteRestartedWorker(t *testing.T) {
	const address = "127.0.0.1:2"
	oldState := new(int32)
	newState := new(int32)
	atomic.StoreInt32(oldState, 1)
	atomic.StoreInt32(newState, 1)
	oldQueue := common.QueueNew()
	newQueue := common.QueueNew()
	stopOldRun := make(chan struct{})
	close(stopOldRun)

	s := &netService{
		goMap: map[string]*int32{
			address: newState,
		},
		idDataMap: map[string]*common.Queue{
			address: newQueue,
		},
		ackMap: make(map[string]*ackInfo),
	}
	go s.loop_iddata(address, oldQueue, oldState, stopOldRun)

	deadline := time.After(time.Second)
	for atomic.LoadInt32(oldState) != 0 {
		select {
		case <-deadline:
			t.Fatal("old worker did not exit")
		default:
			time.Sleep(time.Millisecond)
		}
	}

	s.muIdMap.Lock()
	gotState := s.goMap[address]
	gotQueue := s.idDataMap[address]
	s.muIdMap.Unlock()
	if gotState != newState || gotQueue != newQueue {
		t.Fatal("old worker removed the restarted worker state")
	}
}

func TestSendRawDataReturnsWorkerSendError(t *testing.T) {
	want := errors.New("send failed")
	s := newRunningTestNetService(time.Second)
	s.sendRawFn = func(context.Context, *network.ServerIdentity, interface{}, bool) error {
		return want
	}
	defer s.StartStop(false)

	if err := s.SendRawData("127.0.0.1:2", &networkMsg{}); err != want {
		t.Fatalf("SendRawData error = %v, want worker error %v", err, want)
	}
}

func TestSendRawDataResultTimeout(t *testing.T) {
	const timeout = 50 * time.Millisecond
	started := make(chan struct{})
	release := make(chan struct{})
	s := newRunningTestNetService(timeout)
	s.sendRawFn = func(context.Context, *network.ServerIdentity, interface{}, bool) error {
		close(started)
		<-release
		return nil
	}
	defer s.StartStop(false)

	begin := time.Now()
	err := s.SendRawData("127.0.0.1:2", &networkMsg{})
	elapsed := time.Since(begin)
	close(release)
	if err != errSendResultTimeout {
		t.Fatalf("SendRawData error = %v, want %v", err, errSendResultTimeout)
	}
	select {
	case <-started:
	default:
		t.Fatal("worker did not invoke the send API")
	}
	if elapsed < timeout || elapsed > 10*timeout {
		t.Fatalf("SendRawData timeout elapsed = %v, want approximately %v", elapsed, timeout)
	}
}

func TestSendRawDataParallelStartsAllPeersTogether(t *testing.T) {
	addresses := []string{"127.0.0.1:2", "127.0.0.1:3", "127.0.0.1:4"}
	started := make(chan struct{}, len(addresses))
	release := make(chan struct{})
	s := newRunningTestNetService(time.Second)
	s.sendRawFn = func(context.Context, *network.ServerIdentity, interface{}, bool) error {
		started <- struct{}{}
		<-release
		return nil
	}
	defer s.StartStop(false)

	resultCh := make(chan []error, 1)
	go func() {
		resultCh <- s.sendRawDataParallel(addresses, &networkMsg{})
	}()
	deadline := time.After(500 * time.Millisecond)
	for range addresses {
		select {
		case <-started:
		case <-deadline:
			close(release)
			t.Fatal("parallel broadcast did not start every peer before one send completed")
		}
	}
	close(release)
	results := <-resultCh
	if len(results) != len(addresses) {
		t.Fatalf("parallel results length = %d, want %d", len(results), len(addresses))
	}
	for i, err := range results {
		if err != nil {
			t.Fatalf("parallel result[%d] = %v, want nil", i, err)
		}
	}
}

func TestStopAfterWorkerWakePreventsSend(t *testing.T) {
	const address = "127.0.0.1:2"
	checkedBlocks := make(chan struct{})
	releaseBlocks := make(chan struct{})
	var checkOnce sync.Once
	var sendCalls int32
	s := newRunningTestNetService(time.Second)
	s.netBlocksFn = func(*network.ServerIdentity) int {
		checkOnce.Do(func() { close(checkedBlocks) })
		<-releaseBlocks
		return 0
	}
	s.sendRawFn = func(context.Context, *network.ServerIdentity, interface{}, bool) error {
		atomic.AddInt32(&sendCalls, 1)
		return nil
	}

	resultCh := make(chan error, 1)
	go func() {
		resultCh <- s.SendRawData(address, &networkMsg{})
	}()
	select {
	case <-checkedBlocks:
	case <-time.After(time.Second):
		t.Fatal("worker did not reach the pre-send network check")
	}
	s.muIdMap.Lock()
	workerState := s.goMap[address]
	s.muIdMap.Unlock()
	if workerState == nil {
		t.Fatal("worker state was not installed")
	}

	run := s.runCtx
	stopped := make(chan struct{})
	go func() {
		s.StartStop(false)
		close(stopped)
	}()
	select {
	case <-run.Done():
	case <-time.After(time.Second):
		close(releaseBlocks)
		t.Fatal("stop failed to cancel the worker")
	}
	select {
	case <-stopped:
		close(releaseBlocks)
		t.Fatal("stop did not join the worker")
	default:
	}
	close(releaseBlocks)
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("stop stalled after worker release")
	}
	select {
	case err := <-resultCh:
		if err != errNetServiceStopped {
			t.Fatalf("send racing with stop error = %v, want %v", err, errNetServiceStopped)
		}
	case <-time.After(time.Second):
		t.Fatal("send did not return after stop")
	}

	deadline := time.After(time.Second)
	for atomic.LoadInt32(workerState) != 0 {
		select {
		case <-deadline:
			t.Fatal("stopped worker did not exit")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	if got := atomic.LoadInt32(&sendCalls); got != 0 {
		t.Fatalf("send API called %d times after stop, want 0", got)
	}
}

func TestAckInfoTimesAreConcurrentSafe(t *testing.T) {
	const address = "127.0.0.1:2"
	s := &netService{ackMap: make(map[string]*ackInfo)}
	a := s.getAckInfo(address)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				now := time.Now()
				switch i % 4 {
				case 0:
					a.setAckTime(now)
				case 1:
					_ = s.GetAckTime(address)
				case 2:
					a.setSendTime(now)
					_ = a.sendTime()
				case 3:
					s.ResetAckTime(address)
				}
			}
		}(i)
	}
	wg.Wait()
	if a.ackTime().IsZero() {
		t.Fatal("ack time was not recorded")
	}
}
