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
	"fmt"
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/log"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/reconfig/hotstuff"
	"github.com/cypherium/cypher/rlp"
	"github.com/cypherium/cypher/rnet"
	"github.com/cypherium/cypher/rnet/network"
	"golang.org/x/crypto/sha3"
)

type serviceCallback interface {
	networkMsgAck(si *network.ServerIdentity, msg *networkMsg)
}

const Gossip_MSG = 8

const (
	defaultSendResultTimeout = network.DefaultSendTimeout
	heartbeatSendTimeout     = time.Second
)

var (
	errNetServiceStopped     = errors.New("reconfig network service is stopped")
	errSendQueueNotAvailable = errors.New("reconfig send queue is not available")
	errSendResultTimeout     = errors.New("reconfig send result timed out")
	errSendMessageIgnored    = errors.New("reconfig send message is stale")
	errGossipRoster          = errors.New("cannot establish gossip sender's committee membership")
)

type heartBeatMsg struct {
	BlockN uint64
}
type checkMinerMsg struct {
	BlockN    uint64
	KeyblockN uint64
	AckFlag   uint64
}

type ackInfo struct {
	mu        sync.RWMutex
	ackTm     time.Time
	sendTm    time.Time
	isSending *int32 //atomic int
}

func (a *ackInfo) ackTime() time.Time {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.ackTm
}

func (a *ackInfo) setAckTime(now time.Time) {
	a.mu.Lock()
	a.ackTm = now
	a.mu.Unlock()
}

func (a *ackInfo) sendTime() time.Time {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.sendTm
}

func (a *ackInfo) setSendTime(now time.Time) {
	a.mu.Lock()
	a.sendTm = now
	a.mu.Unlock()
}

type sendRequest struct {
	ctx      context.Context
	cancel   context.CancelFunc
	msg      *networkMsg
	resultCh chan error
}

func (r *sendRequest) complete(err error) {
	select {
	case r.resultCh <- err:
	default:
	}
}

func sendResult(err error) error {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return errSendResultTimeout
	case errors.Is(err, context.Canceled):
		return errNetServiceStopped
	default:
		return err
	}
}

type msgHeadInfo struct {
	blockN    uint64
	keyblockN uint64
}

type netService struct {
	*rnet.ServiceProcessor // We need to embed the ServiceProcessor, so that incoming messages are correctly handled.
	server                 *rnet.Server
	quic                   *network.QUIC
	audit                  *qcAuditor
	kcpClosed              sync.Once
	quicOnly               atomic.Bool
	quicWake               chan struct{}
	recoveryMu             sync.Mutex
	recoveryPeers          map[string]uint64
	boundaryPeers          map[network.QUICIdentity]quicHello
	boundaryWake           chan struct{}
	routes                 *validatorRoutes
	serverAddress          string
	serverID               string
	gossipMsg              map[common.Hash]*msgHeadInfo
	muGossip               sync.Mutex

	goMap     map[string]*int32 //atomic int
	idDataMap map[string]*common.Queue
	ackMap    map[string]*ackInfo
	muIdMap   sync.Mutex
	active    map[string]*sendRequest
	runMu     sync.Mutex // serialize start and stop, including the join
	lifecycle sync.RWMutex
	runCtx    context.Context
	stopRun   context.CancelFunc
	workers   sync.WaitGroup

	backend       serviceCallback
	curBlockN     uint64
	curKeyBlockN  uint64
	isStoping     int32
	running       bool
	serverStarted bool
	sendTimeout   time.Duration
	sendRawFn     func(context.Context, *network.ServerIdentity, interface{}, bool) error
	netBlocksFn   func(*network.ServerIdentity) int
	candidatepool *core.CandidatePool
	bc            *core.BlockChain
	kbc           *core.KeyBlockChain
}

func newNetService(sName, sIp string, chainConfig *params.ChainConfig, backend *ReconfigBackend, callback serviceCallback) (*netService, error) {
	if err := chainConfig.CheckPQWindow(); err != nil {
		return nil, err
	}
	msgType := network.RegisterMessage(&networkMsg{})
	heartbeatType := network.RegisterMessage(&heartBeatMsg{})
	probeType := network.RegisterMessage(&checkMinerMsg{})
	s := new(netService)
	// After a restart at or beyond the boundary, never bind a plaintext socket.
	if !chainConfig.RNetQUICActive(backend.KeyBlockChain().CurrentBlockN()) {
		registerService := func(c *rnet.Context) (rnet.Service, error) {
			n := &netService{ServiceProcessor: rnet.NewServiceProcessor(c)}
			n.RegisterProcessorFunc(msgType, n.kcpHandler(n.handleNetworkMsgAck))
			n.RegisterProcessorFunc(heartbeatType, n.kcpHandler(n.handleHeartBeatMsgAck))
			n.RegisterProcessorFunc(probeType, n.kcpHandler(n.handleCheckMinerMsgAck))
			return n, nil
		}
		rnet.RegisterNewService(sName, registerService)
		var listen string
		if host, _, _ := net.SplitHostPort(sIp); chainConfig.RNetQUICKeyHeight != nil && net.ParseIP(host).IsLoopback() {
			listen = sIp
		}
		server, err := rnet.ListenKCP(sIp, listen)
		if err != nil {
			return nil, err
		}
		s = server.Service(sName).(*netService)
		s.server = server
	}
	s.quicOnly.Store(s.server == nil)
	s.serverID = sIp
	s.serverAddress = sIp

	s.gossipMsg = make(map[common.Hash]*msgHeadInfo)
	s.goMap = make(map[string]*int32)
	s.idDataMap = make(map[string]*common.Queue)
	s.ackMap = make(map[string]*ackInfo)
	s.backend = callback
	s.candidatepool = backend.CandidatePool()
	s.bc = backend.BlockChain()
	s.kbc = backend.KeyBlockChain()
	if chainConfig.PQFromGenesis() {
		var err error
		s.routes, err = newValidatorRoutes(backend.ChainDb(), chainConfig, s.kbc.Genesis().Hash(), sIp, backend.rnetPeers)
		if err != nil {
			return nil, err
		}
	}
	if chainConfig.HasPQSchedule() {
		s.audit = newQCAuditor()
	}
	atomic.StoreInt32(&s.isStoping, 1)

	return s, nil
}

// Check the canonical head again on delivery. A handler or queued frame can
// outlive the socket from which it was read.
func (s *netService) kcpHandler(fn func(*network.Envelope)) func(*network.Envelope) {
	return func(env *network.Envelope) {
		if !s.quicActive() {
			fn(env)
		}
	}
}

func (s *netService) quicActive() bool {
	return s.quicOnly.Load() || (s.kbc != nil && s.kbc.Config().RNetQUICKeyHeight != nil &&
		s.kbc.Config().RNetQUICActive(s.kbc.CurrentBlockN()))
}

func (s *netService) closeKCP() {
	s.kcpClosed.Do(func() {
		if s.server != nil {
			if err := s.server.Close(); err != nil {
				log.Error("Closing RNet KCP listener", "err", err)
			}
		}
	})
}

func (s *netService) closeTransport() {
	s.closeKCP()
	if s.quic != nil {
		s.quic.Close()
	}
}

// cancelSends also works while a startup replay or PQ submission is holding
// Service.muLifecycle and waiting for transport results.
func (s *netService) cancelSends() {
	s.lifecycle.RLock()
	defer s.lifecycle.RUnlock()
	if s.stopRun != nil {
		s.stopRun()
	}
}

func (s *netService) StartStop(isStart bool) {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	s.lifecycle.Lock()
	if isStart {
		defer s.lifecycle.Unlock()
		if s.running {
			return
		}
		// Mining stop does not stop the network listener.
		if !s.serverStarted && !s.quicActive() {
			if !s.server.Listening() {
				s.server.Start()
			}
			s.serverStarted = true
		}
		ctx, cancel := context.WithCancel(context.Background())
		s.runCtx, s.stopRun = ctx, cancel
		s.running = true
		atomic.StoreInt32(&s.isStoping, 0)
		if s.quic != nil {
			if s.routes != nil {
				s.workers.Go(func() { s.routeLoop(ctx) })
			}
			s.workers.Go(func() { s.quicLoop(ctx) })
		}
		if s.audit != nil {
			s.workers.Go(func() { s.auditLoop(ctx) })
		}
		s.workers.Go(func() { s.heartBeat_Loop(ctx) })
		return
	}

	atomic.StoreInt32(&s.isStoping, 1)
	if !s.running {
		s.lifecycle.Unlock()
		return
	}
	s.running = false
	s.stopRun()
	s.runCtx, s.stopRun = nil, nil
	s.lifecycle.Unlock()

	// No new workers can enter this run. Never wait with a lock needed
	// by a sender, or publish a new run before the last one has exited.
	s.workers.Wait()
	if s.quic != nil {
		s.quic.Reset()
		s.recoveryMu.Lock()
		clear(s.boundaryPeers)
		s.recoveryMu.Unlock()
	}
}

// ----------------------------------------------------------------------------------------------------
func (s *netService) CheckMinerPort(addr string, blockN uint64, keyblockN uint64, ackFlag uint64) {
	msg := &checkMinerMsg{BlockN: blockN, KeyblockN: keyblockN, AckFlag: ackFlag}
	log.Info("CheckMinerPort", "msg", msg)
	si := network.NewServerIdentity(addr)
	// Candidate probes also run before mining. Preserve those standalone
	// checks, but cancel any probes issued by an active mining run.
	s.lifecycle.RLock()
	defer s.lifecycle.RUnlock()
	if !s.running {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), defaultSendResultTimeout)
			defer cancel()
			s.sendRaw(ctx, si, msg, true)
		}()
		return
	}
	ctx, cancel := context.WithTimeout(s.runCtx, defaultSendResultTimeout)
	s.workers.Go(func() {
		defer cancel()
		s.sendRaw(ctx, si, msg, true)
	})
}

func (s *netService) handleCheckMinerMsgAck(env *network.Envelope) {
	msg, ok := env.Msg.(*checkMinerMsg)
	if !ok {
		log.Error("handleCheckMinerMsgAck failed to cast to ")
		return
	}
	si := env.ServerIdentity
	address := si.Address.String()
	log.Debug("handleCheckMinerMsgAck Recv", "blockN", msg.BlockN, "keyblockN", msg.KeyblockN, "ackFlag", msg.AckFlag)
	if msg.AckFlag == 111 {
		s.CheckMinerPort(address, s.bc.CurrentBlockN(), s.kbc.CurrentBlockN(), 0)
	} else {
		s.candidatepool.CheckMinerMsgAck(address, msg.BlockN, msg.KeyblockN)
	}
}

// ----------------------------------------------------------------------------------------------------
func (s *netService) AdjustConnect(outAddress string) {
	s.setIsRunning(outAddress, false)
}

func (s *netService) procBlockDone(blockN, keyblockN uint64) {

	atomic.StoreUint64(&s.curBlockN, blockN)
	previous := atomic.SwapUint64(&s.curKeyBlockN, keyblockN)
	if s.quic != nil && previous != keyblockN {
		if previous == s.kbc.Config().RNetQUICKeyHeight.Uint64() {
			s.recoveryMu.Lock()
			clear(s.boundaryPeers)
			s.recoveryMu.Unlock()
		}
		if s.quicActive() && !s.quicOnly.Swap(true) {
			s.recoveryMu.Lock()
			clear(s.recoveryPeers)
			s.recoveryMu.Unlock()
			s.runMu.Lock()
			s.closeKCP()
			s.runMu.Unlock()
		}
		select {
		case s.quicWake <- struct{}{}:
		default:
		}
	}

	//clear old cache of gossipMsg
	s.muGossip.Lock()
	for k, h := range s.gossipMsg {
		if (h.blockN > 0 && h.blockN < blockN) || (h.keyblockN > 0 && h.keyblockN < keyblockN) {
			delete(s.gossipMsg, k)
		}
	}
	s.muGossip.Unlock()
	s.ResetAckTime("")
}

func (s *netService) handleNetworkMsgAck(env *network.Envelope) {
	msg, ok := env.Msg.(*networkMsg)
	if !ok {
		log.Error("handleNetworkMsgReq failed to cast to ")
		return
	}
	if msg.Cmsg == nil && msg.Bmsg == nil && msg.Hmsg == nil {
		log.Error("handleNetworkMsgReq nil message")
		return
	}
	si := env.ServerIdentity
	// Enrollment is point-to-point. It cannot acknowledge a leader, enter
	// the HotStuff queue or trigger a gossip relay.
	if msg.Hmsg != nil && msg.Hmsg.Code == msgEnrollment {
		if msg.MsgFlag == 0 && msg.Cmsg == nil && msg.Bmsg == nil {
			s.backend.networkMsgAck(si, msg)
		}
		return
	}
	address := si.Address.String()
	//	log.Info("handleNetworkMsgReq Recv", "from address", address)
	s.getAckInfo(address).setAckTime(time.Now())

	if s.IgnoreMsg(msg) {
		return
	}

	if (msg.MsgFlag & Gossip_MSG) > 0 {
		hash := rlpHash(msg)
		s.lifecycle.RLock()
		active := s.running && s.runCtx.Err() == nil
		s.muGossip.Lock()
		m, seen := s.gossipMsg[hash]
		if !seen && active {
			// Claim before scheduling the relay. Several peers can deliver the
			// same signed message before the first relay goroutine even runs.
			m = s.getMsgHeadInfo(msg)
			s.gossipMsg[hash] = m
		}
		s.muGossip.Unlock()
		if !seen && active {
			// Never delay local HotStuff handling while waiting on the network.
			s.workers.Go(func() {
				for _, err := range s.broadcast(address, msg) {
					if errors.Is(err, errGossipRoster) {
						// No eligible relay yet. Permit a later valid sender, but
						// do not remove a replacement or a leader's local retry.
						s.muGossip.Lock()
						if s.gossipMsg[hash] == m {
							delete(s.gossipMsg, hash)
						}
						s.muGossip.Unlock()
					}
					if err != nil {
						log.Warn("Gossip_MSG broadcast failed", "error", err)
					}
				}
			})
		}
		s.lifecycle.RUnlock()
		if seen {
			log.Info("Gossip_MSG Recv Same", "hash", hash, "keyblockN", m.keyblockN, "blockN", m.blockN)
			return
		}
	}
	s.backend.networkMsgAck(si, msg)
}

func (s *netService) broadcast(fromAddr string, msg *networkMsg) []error {
	mb := msg.GetCommittee()
	if mb == nil {
		err := fmt.Errorf("%w: no current committee", errGossipRoster)
		log.Error("broadcast", "error", err)
		return []error{err}
	}
	if fromAddr != "" {
		p, _ := mb.Get(fromAddr, bftview.Address)
		if p == nil {
			err := errGossipRoster
			log.Error("broadcast", "error", err)
			return []error{err}
		}
	} else {
		// Local broadcasts (including deliberate leader retries) always send.
		// Received frames were marked by the reader and must stay immutable.
		msg.MsgFlag = Gossip_MSG
		hash := rlpHash(msg)
		hInfo := s.getMsgHeadInfo(msg)
		s.muGossip.Lock()
		s.gossipMsg[hash] = hInfo
		s.muGossip.Unlock()
		log.Info("Gossip_MSG broadcast", "hash", hash, "keyblockN", hInfo.keyblockN, "blockN", hInfo.blockN)
	}

	targets := gossipTargets(mb.List, s.serverAddress)
	if fromAddr != "" && s.quicActive() {
		// The authenticated sender already has this exact frame.
		for i, addr := range targets {
			if addr == fromAddr {
				targets = append(targets[:i], targets[i+1:]...)
				break
			}
		}
	}
	return s.sendRawDataParallel(targets, msg)
}

// Sample only peers we can send to. Sampling the entire roster and then
// dropping self could omit a voter even when the fanout covers all peers.
func gossipTargets(members []*common.Cnode, self string) []string {
	addresses := make([]string, 0, len(members))
	for _, member := range members {
		if member.Address != "" && member.Address != self {
			addresses = append(addresses, member.Address)
		}
	}
	fanout := len(members)/2 + 3
	if len(addresses) <= fanout {
		return addresses
	}
	rand.Shuffle(len(addresses), func(i, j int) {
		addresses[i], addresses[j] = addresses[j], addresses[i]
	})
	return addresses[:fanout]
}

func (s *netService) sendRawDataParallel(addresses []string, msg *networkMsg) []error {
	if len(addresses) == 0 {
		return nil
	}
	s.lifecycle.RLock()
	run := s.runCtx
	s.lifecycle.RUnlock()
	deadline := time.Now().Add(s.sendResultTimeout())
	results := make([]error, len(addresses))
	var wg sync.WaitGroup
	wg.Add(len(addresses))
	for i, address := range addresses {
		go func(i int, address string) {
			defer wg.Done()
			err := s.sendRawData(run, deadline, address, msg)
			if err != nil {
				err = fmt.Errorf("send gossip to recipient %d: %w", i, err)
			}
			results[i] = err
		}(i, address)
	}
	wg.Wait()
	return results
}

func (s *netService) sendResultTimeout() time.Duration {
	if s.sendTimeout > 0 {
		return s.sendTimeout
	}
	return defaultSendResultTimeout
}

func (s *netService) sendRaw(ctx context.Context, si *network.ServerIdentity, msg interface{}, beforeConnect bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.useQUIC(si.Address.String(), msg) {
		return s.sendQUIC(ctx, si.Address.String(), msg)
	}
	if s.sendRawFn != nil {
		return s.sendRawFn(ctx, si, msg, beforeConnect)
	}
	return s.SendRawContext(ctx, si, msg, beforeConnect)
}

func (s *netService) netBlocks(si *network.ServerIdentity) int {
	if s.quicActive() {
		return 0
	}
	if s.netBlocksFn != nil {
		return s.netBlocksFn(si)
	}
	return s.GetNetBlocks(si)
}

func (s *netService) SendRawData(address string, msg *networkMsg) error {
	s.lifecycle.RLock()
	run := s.runCtx
	s.lifecycle.RUnlock()
	return s.sendRawData(run, time.Now().Add(s.sendResultTimeout()), address, msg)
}

func (s *netService) sendRawData(run context.Context, deadline time.Time, address string, msg *networkMsg) error {
	s.lifecycle.RLock()
	if !s.running || s.runCtx != run || atomic.LoadInt32(&s.isStoping) != 0 {
		s.lifecycle.RUnlock()
		return errNetServiceStopped
	}
	if run == nil {
		s.lifecycle.RUnlock()
		return errSendQueueNotAvailable
	}
	if run.Err() != nil {
		s.lifecycle.RUnlock()
		return errNetServiceStopped
	}
	if address == s.serverAddress {
		s.lifecycle.RUnlock()
		return nil
	}
	ctx, cancel := context.WithDeadline(run, deadline)
	defer cancel()
	// QUIC has a bounded writer per priority, rather than one blocking queue
	// for every message to the same peer.
	if s.useQUIC(address, msg) {
		s.workers.Add(1)
		s.lifecycle.RUnlock()
		defer s.workers.Done()
		if s.IgnoreMsg(msg) {
			return errSendMessageIgnored
		}
		return sendResult(s.sendQUIC(ctx, address, msg))
	}
	request := &sendRequest{ctx: ctx, cancel: cancel, msg: msg, resultCh: make(chan error, 1)}
	err := s.enqueueSend(address, request, run.Done())
	s.lifecycle.RUnlock()
	if err != nil {
		return err
	}
	select {
	case err := <-request.resultCh:
		return sendResult(err)
	case <-ctx.Done():
		// Prefer a completed result when Stop and completion race.
		select {
		case err := <-request.resultCh:
			return sendResult(err)
		default:
			return sendResult(ctx.Err())
		}
	}
}

// enqueueSend is called with lifecycle held, so a stop cannot race with
// establishing the worker and accepting its message.
func (s *netService) enqueueSend(address string, request *sendRequest, stopCh <-chan struct{}) error {
	if stopCh == nil || channelClosed(stopCh) {
		return errNetServiceStopped
	}
	s.muIdMap.Lock()
	if s.goMap == nil {
		s.goMap = make(map[string]*int32)
	}
	if s.idDataMap == nil {
		s.idDataMap = make(map[string]*common.Queue)
	}
	isRunning := s.goMap[address]
	q := s.idDataMap[address]
	startWorker := isRunning == nil || atomic.LoadInt32(isRunning) != 1
	if startWorker {
		isRunning = new(int32)
		atomic.StoreInt32(isRunning, 1)
		q = common.QueueNew()
		if q == nil {
			s.muIdMap.Unlock()
			return errSendQueueNotAvailable
		}
		s.goMap[address] = isRunning
		s.idDataMap[address] = q
	} else if q == nil {
		s.muIdMap.Unlock()
		return errSendQueueNotAvailable
	}
	q.PushBack(request)
	s.muIdMap.Unlock()

	if startWorker {
		s.workers.Go(func() { s.loop_iddata(address, q, isRunning, stopCh) })
	}
	return nil
}

func (s *netService) loop_iddata(address string, q *common.Queue, isRunning *int32, stopCh <-chan struct{}) {
	log.Debug("loop_iddata start", "address", address)
	si := network.NewServerIdentity(address)

	for atomic.LoadInt32(isRunning) == 1 && !channelClosed(stopCh) {
		if s.netBlocks(si) > 1 {
			if waitForStop(stopCh, 5*time.Millisecond) {
				break
			}
			continue
		}
		s.muIdMap.Lock()
		currentWorker := s.goMap[address]
		currentQueue := s.idDataMap[address]
		if currentWorker != isRunning || currentQueue != q {
			s.muIdMap.Unlock()
			break
		}
		request, _ := q.PopFront().(*sendRequest)
		if request != nil {
			if s.active == nil {
				s.active = make(map[string]*sendRequest)
			}
			s.active[address] = request
		}
		s.muIdMap.Unlock()
		if request == nil {
			// QUIC owns its writers. Retire this KCP worker once the legacy
			// queue is drained, without clearing the new heartbeat state.
			if s.quicActive() || waitForStop(stopCh, 5*time.Millisecond) {
				break
			}
			continue
		}
		// The run context cancels queued and in-flight writes. AdjustConnect
		// can cancel just this peer without taking a lock across network I/O.
		var err error
		switch {
		case channelClosed(stopCh) || atomic.LoadInt32(isRunning) != 1:
			err = errNetServiceStopped
		case request.ctx.Err() != nil:
			err = request.ctx.Err()
		case s.IgnoreMsg(request.msg):
			err = errSendMessageIgnored
		default:
			err = s.sendRaw(request.ctx, si, request.msg, false)
		}
		s.muIdMap.Lock()
		if s.active[address] == request {
			delete(s.active, address)
		}
		s.muIdMap.Unlock()
		request.complete(err)
		if err == errSendMessageIgnored || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			continue
		}
		if err != nil {
			log.Warn("SendRawData", "couldn't send to", address, "error", err)
		}
		if waitForStop(stopCh, 5*time.Millisecond) {
			break
		}
	}
	atomic.StoreInt32(isRunning, 0)

	s.muIdMap.Lock()
	// Complete queued requests from this worker generation. On miner Stop the
	// callers also observe stopCh; this completion additionally covers a peer
	// worker stopped by AdjustConnect.
	drainErr := errSendQueueNotAvailable
	if channelClosed(stopCh) {
		drainErr = errNetServiceStopped
	}
	for {
		rawRequest := q.PopFront()
		if rawRequest == nil {
			break
		}
		if request, ok := rawRequest.(*sendRequest); ok && request != nil {
			request.complete(drainErr)
		}
	}
	// A stop/start can install a new worker before this old goroutine exits.
	// Only clean up entries that still belong to this exact worker generation.
	if s.goMap[address] == isRunning && s.idDataMap[address] == q {
		delete(s.goMap, address)
		delete(s.idDataMap, address)
		if !s.quicActive() {
			delete(s.ackMap, address)
		}
	}
	s.muIdMap.Unlock()

	log.Debug("loop_iddata exit", "id", address)
}

func (s *netService) getMsgHeadInfo(msg *networkMsg) *msgHeadInfo {
	hInfo := new(msgHeadInfo)
	if msg.Cmsg != nil {
		hInfo.keyblockN = msg.Cmsg.KeyNumber
		hInfo.blockN = 0
	} else if msg.Bmsg != nil {
		hInfo.keyblockN = msg.Bmsg.KeyNumber
		hInfo.blockN = 0
	} else if msg.Hmsg != nil {
		hInfo.keyblockN = 0
		hInfo.blockN = msg.Hmsg.Number
	}
	return hInfo
}

func (s *netService) IgnoreMsg(m *networkMsg) bool {
	if m.Cmsg != nil {
		if m.Cmsg.KeyNumber < atomic.LoadUint64(&s.curKeyBlockN) {
			return true
		}
	} else if m.Bmsg != nil {
		if m.Bmsg.KeyNumber < atomic.LoadUint64(&s.curKeyBlockN) {
			return true
		}
	} else if m.Hmsg != nil {
		if m.Hmsg.Code != msgEnrollment && m.Hmsg.Number < atomic.LoadUint64(&s.curBlockN) {
			return true
		}
	}
	return false
}

// ------------------------------------------------------------------------------------------
func (s *netService) isRunning(id string) int32 {
	s.muIdMap.Lock()
	isRunning, ok := s.goMap[id]
	s.muIdMap.Unlock()
	if ok {
		return atomic.LoadInt32(isRunning)
	}
	return 0
}

func (s *netService) setIsRunning(id string, isStart bool) {
	if isStart {
		// SendRawData is the only path that starts a worker because it can
		// atomically enqueue the first message and report any failure.
		return
	}
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	s.muIdMap.Lock()
	isRunning, ok := s.goMap[id]
	if ok && isRunning != nil && atomic.LoadInt32(isRunning) == 1 {
		atomic.StoreInt32(isRunning, 2)
		if request := s.active[id]; request != nil {
			request.cancel()
		}
	}
	s.muIdMap.Unlock()
}

// -------------------------------------------------------------------------------------------------------------------------------------------
func (s *netService) handleHeartBeatMsgAck(env *network.Envelope) {
	_, ok := env.Msg.(*heartBeatMsg)
	if !ok {
		log.Error("handleNetworkMsgReq failed to cast to ")
		return
	}
	si := env.ServerIdentity
	address := si.Address.String()
	//log.Info("handleHeartBeatMsgAck Recv", "from address", address, "blockN", msg.blockN)
	s.getAckInfo(address).setAckTime(time.Now())
}

func (s *netService) getAckInfo(addr string) *ackInfo {
	s.muIdMap.Lock()
	if s.ackMap == nil {
		s.ackMap = make(map[string]*ackInfo)
	}
	a := s.ackMap[addr]
	if a == nil {
		a = new(ackInfo)
		a.isSending = new(int32)
		a.setAckTime(time.Now())
		s.ackMap[addr] = a
	}
	s.muIdMap.Unlock()
	return a
}

func (s *netService) heartBeat_Loop(run context.Context) {
	stopCh := run.Done()
	heatBeatTimeout := params.HeatBeatTimeout
	for !channelClosed(stopCh) {
		mb := bftview.GetCurrentMember()
		if mb == nil || (s.quicActive() && !inRoster(mb, s.quicIdentity(), false)) {
			if waitForStop(stopCh, 200*time.Millisecond) {
				return
			}
			continue
		}
		now := time.Now()
		msg := &heartBeatMsg{BlockN: atomic.LoadUint64(&s.curBlockN)}
		for _, node := range mb.List {
			if channelClosed(stopCh) {
				return
			}
			if node.Address == "" || IsSelf(node.Address) {
				continue
			}
			addr := node.Address
			a := s.getAckInfo(addr)
			if now.Sub(a.sendTime()) <= heatBeatTimeout || !atomic.CompareAndSwapInt32(a.isSending, 0, 1) {
				continue
			}
			si := network.NewServerIdentity(addr)
			s.muIdMap.Lock()
			q := s.idDataMap[addr]
			busy := s.active[addr] != nil || (q != nil && q.Len() != 0)
			s.muIdMap.Unlock()
			if !s.quicActive() && (busy || s.netBlocks(si) != 0) {
				atomic.StoreInt32(a.isSending, 0)
				continue
			}
			a.setSendTime(now)
			ctx, cancel := context.WithTimeout(run, heartbeatSendTimeout)
			s.workers.Go(func() {
				defer atomic.StoreInt32(a.isSending, 0)
				defer cancel()
				if err := s.sendRaw(ctx, si, msg, false); err != nil && run.Err() == nil {
					log.Debug("Heartbeat send failed", "err", err)
				}
			})
		}
		if waitForStop(stopCh, 500*time.Millisecond) {
			return
		}
	}
}

func channelClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func waitForStop(stopCh <-chan struct{}, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-stopCh:
		return true
	case <-timer.C:
		return false
	}
}

func (s *netService) GetAckTime(addr string) time.Time {
	return s.getAckInfo(addr).ackTime()
}

func (s *netService) ResetAckTime(addr string) {
	now := time.Now()

	s.muIdMap.Lock()
	if addr != "" {
		a, ok := s.ackMap[addr]
		if ok {
			a.setAckTime(now)
		}
	} else {
		for _, a := range s.ackMap {
			a.setAckTime(now)
		}
	}
	s.muIdMap.Unlock()
}

// --------------------------------------------------------------------------------------------------------------------------
func rlpHash(x interface{}) (h common.Hash) {
	hw := sha3.NewLegacyKeccak256()
	rlp.Encode(hw, x)
	hw.Sum(h[:0])
	return h
}

func IsSelf(addr string) bool {
	return addr == bftview.GetServerAddress()
}

// quicHello is a transport preflight. It has no HotStuff, heartbeat or
// enrollment semantics. Its hint is only used to time boundary traffic.
type quicHello struct {
	KeyHeight  uint64
	ParentHash common.Hash
	BoundaryTx uint64
}

func (s *Service) startQUIC() error {
	n := s.netService
	addr, err := network.QUICAddress(n.serverAddress)
	if err != nil {
		return err
	}
	cfg := n.kbc.Config()
	domain, err := rlp.EncodeToBytes([]any{cfg.ChainID, n.kbc.Genesis().Hash(), cfg.RNetQUICKeyHeight})
	if err != nil {
		return err
	}
	// A public address may be mapped by NAT. Loopback always stays local.
	if !addr.IP.IsLoopback() {
		addr.IP = nil
	}
	socket, err := net.ListenUDP("udp", addr)
	if err != nil {
		if n.routes != nil {
			return fmt.Errorf("RNet QUIC (rnetport + 10): %w", privateTransportError{err})
		}
		return fmt.Errorf("RNet QUIC (rnetport + 10): %w", err)
	}
	if n.routes != nil {
		network.RegisterMessage(&routeFrame{})
	}
	network.RegisterMessage(&quicHello{})
	network.RegisterMessage(&qcAuditFrame{})
	n.quicWake = make(chan struct{}, 1)
	n.recoveryPeers = make(map[string]uint64)
	n.boundaryPeers = make(map[network.QUICIdentity]quicHello)
	n.boundaryWake = make(chan struct{})
	ready := make(chan struct{})
	defer close(ready)
	n.quic, err = network.NewQUIC(socket, network.QUICPolicy{
		Network: domain, CommitteeSize: bftview.GetServerCommitteeLen(), Local: n.quicIdentity,
		Sign: func(id network.QUICIdentity, digest []byte) ([]byte, error) {
			if !cfg.RNetQUICReady(n.kbc.CurrentBlockN()) {
				return nil, errors.New("RNet QUIC preflight has not started")
			}
			return s.signQUIC(id, digest)
		},
		Verify: func(id network.QUICIdentity, digest, sig []byte) bool {
			<-ready // Publish the transport before a probe can request a reply.
			return n.verifyQUIC(id, digest, sig)
		},
		Member: n.quicMember, Allow: n.allowQUIC, Reauthenticate: n.reauthenticateQUIC,
		Lane: quicLane, Deliver: n.deliverQUIC,
	})
	if err == nil && n.routes != nil {
		bftview.SetRouteResolver(n.routes.resolve)
	}
	return err
}

func (s *netService) quicIdentity() network.QUICIdentity {
	id := network.QUICIdentity{Address: s.serverAddress}
	if atomic.LoadInt32(&s.isStoping) == 0 {
		id.Public = bftview.GetServerInfo(bftview.PublicKey)
	}
	return id
}

func inRoster(cm *bftview.Committee, id network.QUICIdentity, syncing bool) bool {
	if cm == nil || id.Public == "" || pq.Inactive(id.Public) {
		return false
	}
	for _, m := range cm.List {
		if m != nil && m.Public == id.Public && (m.Address == id.Address || (syncing && m.Address == "")) {
			return true
		}
	}
	return false
}

func (s *netService) quicMember(id network.QUICIdentity) bool {
	head := s.kbc.CurrentBlock()
	h := head.NumberU64()
	cm := bftview.LoadMember(h, head.Hash(), false)
	if s.routes != nil {
		if cm == nil || !s.routes.validAddress(id.Address) {
			return false
		}
		if m, _ := cm.Get(id.Public, bftview.PublicKey); m != nil {
			// A changed endpoint gets TLS for route exchange only.
			return s.routes.member(cm, id)
		}
		if owner, _ := cm.Get(id.Address, bftview.Address); owner != nil {
			return false
		}
		return h > 0 && inRoster(bftview.LoadMember(h-1, head.ParentHash(), false), id, false)
	}
	if inRoster(cm, id, true) {
		return true
	}
	if h > 0 && inRoster(bftview.LoadMember(h-1, head.ParentHash(), false), id, true) {
		return true
	}
	if s.kbc.Config().PQTransitionParent(h) && pq.ValidPublicKey(id.Public) {
		next, err := s.kbc.PQSigningCommittee(head)
		return err == nil && inRoster(next, id, true)
	}
	return false
}

func (s *netService) verifyQUIC(id network.QUICIdentity, digest, sig []byte) bool {
	head := s.kbc.CurrentBlock()
	h := head.NumberU64()
	cfg := s.kbc.Config()
	if !cfg.RNetQUICReady(h) || (cfg.PQFromGenesis() && id.Public != "" && !pq.ValidPublicKey(id.Public)) ||
		!verifyQUICSignature(id.Public, digest, sig) {
		return false
	}
	if s.quicMember(id) {
		return true
	}
	// A candidate cannot displace a connection at an incumbent's endpoint.
	if cm := bftview.LoadMember(h, head.Hash(), false); cm != nil {
		for _, m := range cm.List {
			if m != nil && (m.Address == id.Address || m.Public == id.Public) {
				return false
			}
		}
	}
	// Non-voters can check ports only after cutover, with the current key type.
	return cfg.RNetQUICActive(h) && (id.Public == "" || cfg.PQMiningActive(h) == pq.ValidPublicKey(id.Public))
}

func quicLane(message network.Message) network.QUICLane {
	switch m := message.(type) {
	case *heartBeatMsg:
		return network.QUICControl
	case *quicHello, *checkMinerMsg, *routeFrame:
		return network.QUICCommittee
	case *qcAuditFrame:
		return network.QUICBulk
	case *networkMsg:
		if m.Hmsg == nil {
			if m.MsgFlag == 0 && (m.Cmsg == nil) != (m.Bmsg == nil) {
				return network.QUICCommittee
			}
			break
		}
		h := m.Hmsg
		if m.Cmsg != nil || m.Bmsg != nil || (m.MsgFlag != 0 && m.MsgFlag != Gossip_MSG) {
			break
		}
		if h.Code == msgEnrollment && m.MsgFlag == 0 && len(h.DataA) <= maxEnrollmentFrame &&
			len(h.DataB)+len(h.DataC)+len(h.DataD)+len(h.DataE)+len(h.DataF) == 0 {
			return network.QUICCommittee
		}
		if h.Code > hotstuff.MsgDecide {
			break // Internal timer and proposal events are never wire messages.
		}
		switch h.Code {
		case hotstuff.MsgNewView, hotstuff.MsgVotePrepare, hotstuff.MsgVotePreCommit, hotstuff.MsgVoteCommit:
			return network.QUICControl
		default:
			return network.QUICProposal
		}
	}
	return network.QUICBulk + 1
}

func (s *netService) useQUIC(addr string, msg network.Message) bool {
	if s.quicActive() {
		return true
	}
	if s.quic == nil {
		return false
	}
	m, ok := msg.(*networkMsg)
	if !ok || m.Hmsg == nil || m.Hmsg.Code != hotstuff.MsgNewView || m.Hmsg.Number == 0 {
		return false
	}
	s.recoveryMu.Lock()
	defer s.recoveryMu.Unlock()
	return s.recoveryPeers[addr] == m.Hmsg.Number
}

// Transport errors can include both socket endpoints. Keep errors.Is/As
// useful to the caller without passing addresses up to consensus logs.
type privateTransportError struct{ cause error }

func (e privateTransportError) Error() string { return fmt.Sprintf("RNet transport failure (%T)", e.cause) }
func (e privateTransportError) Unwrap() error { return e.cause }

func (s *netService) sendQUIC(ctx context.Context, address string, msg network.Message) error {
	if s.quic == nil {
		return errors.New("RNet QUIC is required but unavailable")
	}
	if address == s.serverAddress {
		if probe, ok := msg.(*checkMinerMsg); ok && probe.AckFlag == 111 {
			s.candidatepool.CheckQUICMinerAck(address, s.quicIdentity().Public, s.kbc.CurrentBlockN())
		}
		return nil
	}
	if m, ok := msg.(*networkMsg); ok && m.Hmsg != nil && m.Hmsg.Code == hotstuff.MsgNewView {
		if err := s.waitQUICBoundary(ctx, address, m.Hmsg.Number); err != nil {
			return err
		}
	}
	err := s.quic.Send(ctx, address, msg)
	if err != nil && s.routes != nil {
		return privateTransportError{err}
	}
	return err
}

// Only the first NewView after KCP retirement can reach a leader which still
// rejects votes on its shadow socket. Wait for its authenticated cutover hello.
// A hint only affects timing; Send still checks the live roster and session.
func (s *netService) waitQUICBoundary(ctx context.Context, address string, number uint64) error {
	head := s.kbc.CurrentBlock()
	h := head.NumberU64()
	if h == 0 || h != s.kbc.Config().RNetQUICKeyHeight.Uint64() || number < 2 || number-2 != head.T_Number() {
		return nil
	}
	cm := bftview.LoadMember(h, head.Hash(), false)
	if cm == nil {
		return types.ErrInvalidCommittee
	}
	peer, _ := cm.Get(address, bftview.Address)
	if peer == nil {
		return types.ErrInvalidCommittee
	}
	id := network.QUICIdentity{Address: address, Public: peer.Public}
	expected := quicHello{KeyHeight: h, ParentHash: head.ParentHash(), BoundaryTx: number - 1}
	// The hello is a timing hint, not an extra vote or a new prerequisite
	// for liveness. Retain the normal send path if the notice was lost.
	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()
	for {
		s.recoveryMu.Lock()
		seen, wake := s.boundaryPeers[id], s.boundaryWake
		s.recoveryMu.Unlock()
		if seen == expected {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		case <-wake:
		}
	}
}

// Validators can finalize the first native key a few milliseconds apart.
// Only retry a stale delegation from the immediately preceding roster at
// the same endpoint, and only for a frame allowed to the confirmed successor.
// The transport must authenticate it and authorize the frame again.
func (s *netService) reauthenticateQUIC(old network.QUICIdentity, msg network.Message) bool {
	head := s.kbc.CurrentBlock()
	h := head.NumberU64()
	if h == 0 || !s.kbc.Config().PQTransitionParent(h-1) ||
		!inRoster(bftview.LoadMember(h-1, head.ParentHash(), false), old, false) {
		return false
	}
	cm := bftview.LoadMember(h, head.Hash(), false)
	if !inRoster(cm, s.quicIdentity(), false) {
		return false
	}
	for _, m := range cm.List {
		if m != nil && m.Address == old.Address && m.Public != old.Public && pq.ValidPublicKey(m.Public) {
			return s.allowQUIC(network.QUICIdentity{Address: m.Address, Public: m.Public}, msg, true)
		}
	}
	return false
}

// Check the roster on each frame, including on connections established
// before a rotation. A valid certificate alone confers no voting rights.
func (s *netService) allowQUIC(id network.QUICIdentity, message network.Message, outbound bool) bool {
	head := s.kbc.CurrentBlock()
	h := head.NumberU64()
	cfg := s.kbc.Config()
	if !cfg.RNetQUICReady(h) {
		return false
	}
	active := cfg.RNetQUICActive(h)
	if probe, ok := message.(*checkMinerMsg); ok {
		if !active || (probe.AckFlag != 111 && probe.AckFlag != 0) {
			return false
		}
		if outbound == (probe.AckFlag == 111) {
			return s.candidatepool != nil && s.candidatepool.QUICCandidate(id.Address, id.Public) != nil
		}
		return true // request at the candidate, or its reply to the requester
	}
	local := s.quicIdentity()
	if local.Public == "" || id.Public == "" || quicLane(message) > network.QUICBulk {
		return false
	}
	cm := bftview.LoadMember(h, head.Hash(), false)
	if f, ok := message.(*routeFrame); ok {
		return s.routes != nil && active && f.Head == head.Hash() && len(f.Records) > 0 && len(f.Records) <= routeFrameLimit &&
			(!f.Request || len(f.Records) <= routeRecordLimit) && id.Public != local.Public && inRoster(cm, local, false) && s.routes.member(cm, id)
	}
	if s.routes != nil && cm != nil {
		if m, _ := cm.Get(id.Public, bftview.PublicKey); m != nil && m.Address != id.Address {
			return false
		}
	}
	current := inRoster(cm, id, false) && inRoster(cm, local, false)
	if _, hello := message.(*quicHello); hello {
		if current {
			return true
		}
		// Include a replaced member for the cutover block's final replay.
		if h > 0 && h == cfg.RNetQUICKeyHeight.Uint64() {
			old := bftview.LoadMember(h-1, head.ParentHash(), false)
			return inRoster(old, id, false) && inRoster(old, local, false)
		}
		return false
	}
	if f, ok := message.(*qcAuditFrame); ok {
		return active && current && s.audit != nil && id.Public != local.Public && h > 0 && cfg.PQConsensusActive(h, false) &&
			f.Height == h && f.KeyHash == head.Hash() && len(f.Proof) > 0 && len(f.Proof) <= pq.MaxAuditProof
	}
	if _, heartbeat := message.(*heartBeatMsg); heartbeat {
		return active && current
	}
	m, ok := message.(*networkMsg)
	if !ok {
		return false
	}
	if m.Hmsg == nil {
		return active && allowQUICRoster(cm, h, local, id, m, outbound)
	}
	msg := m.Hmsg
	if !active {
		// Never carry ordinary pre-cutover traffic over the shadow transport.
		// The leader may have committed the cutover while a replica missed it.
		if !current || h+1 != cfg.RNetQUICKeyHeight.Uint64() || msg.Number == 0 || msg.Number-1 != s.bc.CurrentBlockN() {
			return false
		}
		if outbound {
			return s.useQUIC(id.Address, m)
		}
		s.recoveryMu.Lock()
		boundary := s.recoveryPeers[id.Address]
		s.recoveryMu.Unlock()
		return boundary == msg.Number && m.MsgFlag == 0 && (msg.Code == hotstuff.MsgPrepare || msg.Code == hotstuff.MsgDecide)
	}
	if current {
		return true
	}
	// The first ML-DSA key block can land at different times on replicas.
	// Only its recovery replies can arrive from the newly translated roster.
	if !outbound && cfg.PQTransitionParent(h) && (msg.Code == hotstuff.MsgPrepare || msg.Code == hotstuff.MsgDecide) &&
		msg.Number > 0 && msg.Number-1 == s.bc.CurrentBlockN() && inRoster(cm, local, false) {
		next, err := s.kbc.PQSigningCommittee(head)
		return err == nil && inRoster(next, id, false)
	}
	if h == 0 || msg.Number == 0 || msg.Number-1 != head.T_Number() || !inRoster(cm, local, false) {
		return false
	}
	previous := bftview.LoadMember(h-1, head.ParentHash(), false)
	return inRoster(previous, id, false) && ((!outbound && msg.Code == hotstuff.MsgNewView) ||
		(outbound && (msg.Code == hotstuff.MsgPrepare || msg.Code == hotstuff.MsgDecide)))
}

// syncCommittee announces a proposed replacement during Prepare. Only
// current members can send it. The selected candidate can cache the roster
// for its own next key block without gaining any voting or relay privileges.
func allowQUICRoster(cm *bftview.Committee, height uint64, local, peer network.QUICIdentity, m *networkMsg, outbound bool) bool {
	from, to := peer, local
	if outbound {
		from, to = local, peer
	}
	if !inRoster(cm, from, true) || to.Public == "" {
		return false
	}
	var next *common.Cnode
	var number uint64
	var hash common.Hash
	switch {
	case m.Cmsg != nil:
		number, hash = m.Cmsg.KeyNumber, m.Cmsg.KeyHash
		if roster := m.Cmsg.Committee; roster != nil {
			if len(roster.List) == 0 || len(roster.List) != len(cm.List) {
				return false
			}
			for _, member := range roster.List {
				if member == nil {
					return false
				}
			}
			next = roster.In()
		}
	case m.Bmsg != nil && m.Bmsg.Node != nil:
		number, hash, next = m.Bmsg.KeyNumber, m.Bmsg.KeyHash, m.Bmsg.Node
	default:
		return false
	}
	if inRoster(cm, to, true) {
		return true
	}
	if next == nil || number == 0 || number-1 != height || hash == (common.Hash{}) ||
		next.Address != to.Address || next.Public != to.Public {
		return false
	}
	if outbound {
		approved := bftview.LoadMember(number, hash, true)
		return approved != nil && len(approved.List) > 0 && approved.In() != nil && *approved.In() == *next
	}
	// The recipient's normal Store path checks the canonical committee hash.
	return true
}

func (s *netService) deliverQUIC(id network.QUICIdentity, message network.Message) {
	env := &network.Envelope{ServerIdentity: network.NewServerIdentity(id.Address), Msg: message}
	switch msg := message.(type) {
	case *routeFrame:
		select {
		case s.routes.inbox <- routeInput{id, msg}:
		default: // The next preflight retries without blocking a vote.
		}
	case *quicHello:
		head := s.kbc.CurrentBlock()
		q := s.kbc.Config().RNetQUICKeyHeight.Uint64()
		if q == 0 || msg.KeyHeight != q || msg.BoundaryTx == 0 {
			return
		}
		before := head.NumberU64()+1 == q && msg.ParentHash == head.Hash() && msg.BoundaryTx-1 == s.bc.CurrentBlockN()
		after := head.NumberU64() == q && msg.ParentHash == head.ParentHash() && msg.BoundaryTx-1 == head.T_Number()
		if before || after {
			s.recoveryMu.Lock()
			if before {
				s.recoveryPeers[id.Address] = msg.BoundaryTx
			}
			if s.boundaryPeers[id] != *msg {
				s.boundaryPeers[id] = *msg
				close(s.boundaryWake)
				s.boundaryWake = make(chan struct{})
			}
			s.recoveryMu.Unlock()
		}
	case *qcAuditFrame:
		s.audit.offer(id.Public, msg)
	case *heartBeatMsg:
		s.handleHeartBeatMsgAck(env)
	case *checkMinerMsg:
		if msg.AckFlag == 111 {
			s.CheckMinerPort(id.Address, s.bc.CurrentBlockN(), s.kbc.CurrentBlockN(), 0)
		} else {
			s.candidatepool.CheckQUICMinerAck(id.Address, id.Public, msg.KeyblockN)
		}
	case *networkMsg:
		if !s.quicActive() {
			// A recovery response must reach the normal signature checks, but
			// cannot acknowledge a heartbeat or trigger KCP gossip.
			s.backend.networkMsgAck(env.ServerIdentity, msg)
			return
		}
		s.handleNetworkMsgAck(env)
	}
}

func (s *netService) quicLoop(ctx context.Context) {
	if s.routes != nil && s.routes.discovery != nil {
		defer s.routes.discovery.forgetLocal()
	}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		head := s.kbc.CurrentBlock()
		h := head.NumberU64()
		cfg := s.kbc.Config()
		if cfg.RNetQUICReady(h) {
			s.quicPreflight(ctx, head)
		}
		select {
		case <-ctx.Done():
			return
		case <-s.quicWake:
		case <-ticker.C:
		}
	}
}

// Connect the full roster without changing the existing gossip fanout. The
// height hint never decides a cutover: only the local canonical key head can.
func (s *netService) quicPreflight(ctx context.Context, head *types.KeyBlock) {
	if s.routes != nil {
		s.discoverRoutes(ctx, head)
		return
	}
	h := head.NumberU64()
	cm := bftview.LoadMember(h, head.Hash(), true)
	id := s.quicIdentity()
	if !inRoster(cm, id, false) {
		return
	}
	hello := &quicHello{KeyHeight: h}
	rosters := []*bftview.Committee{cm}
	if h > 0 && h == s.kbc.Config().RNetQUICKeyHeight.Uint64() {
		hello.ParentHash, hello.BoundaryTx = head.ParentHash(), head.T_Number()+1
		if old := bftview.LoadMember(h-1, head.ParentHash(), true); inRoster(old, id, false) {
			rosters = append(rosters, old)
		}
	}
	seen := map[string]bool{id.Address: true}
	var wg sync.WaitGroup
	for _, roster := range rosters {
		for _, member := range roster.List {
			if member == nil || member.Address == "" || seen[member.Address] || pq.Inactive(member.Public) {
				continue
			}
			addr := member.Address
			seen[addr] = true
			// A lagging peer may have presented the previous key on this
			// socket. Reauthenticate only that direction after rotation.
			if peer, ok := s.quic.Peer(addr); ok && peer.Public != member.Public && !s.reauthenticateQUIC(peer, hello) {
				s.quic.Disconnect(addr)
			}
			wg.Go(func() {
				sendCtx, cancel := context.WithTimeout(ctx, defaultSendResultTimeout)
				defer cancel()
				if err := s.sendQUIC(sendCtx, addr, hello); err != nil && ctx.Err() == nil {
					log.Debug("RNet QUIC preflight", "peer", addr, "err", err)
				}
			})
		}
	}
	wg.Wait()
}

func (s *netService) readQUICStatus(cm *bftview.Committee, status *RNetStatus) {
	if s.quic == nil || !inRoster(cm, s.quicIdentity(), false) {
		return
	}
	for _, m := range cm.List {
		if m == nil || m.Address == s.serverAddress || m.Address == "" || pq.Inactive(m.Public) {
			continue
		}
		if remote, ok := s.quic.Peer(m.Address); ok {
			status.QUICConnectedPeers++
			if remote.Public == m.Public && s.quic.Incoming(remote) {
				status.QUICAuthenticatedPeers++
			}
		}
	}
	status.QUICReady = len(cm.List) > 1 && status.QUICAuthenticatedPeers == len(cm.List)-1
}

// Exchange route records only between authenticated PQ seats at the same
// key head. The sender's own record is first. Relayed records are hints.
type routeFrame struct {
	Head    common.Hash
	Request bool
	Records []byte
}

type routeInput struct {
	from  network.QUICIdentity
	frame *routeFrame
}

const (
	routeFrameLimit  = 256 << 10
	routeRecordLimit = 6 << 10 // one ML-DSA-44 key, signature and endpoint
)

// A new endpoint may complete TLS and exchange routes before it can vote.
// All other frames still require the installed route for this public key.
func (r *validatorRoutes) member(cm *bftview.Committee, id network.QUICIdentity) bool {
	if cm == nil || id.Public == "" || !r.validAddress(id.Address) {
		return false
	}
	found := false
	for _, m := range cm.List {
		if m == nil || (m.Address == id.Address && m.Public != id.Public) {
			return false
		}
		found = found || m.Public == id.Public
	}
	return found
}

func (n *netService) routeMessage(head *types.KeyBlock, cm *bftview.Committee, request bool) *routeFrame {
	id := n.quicIdentity()
	self := n.routes.lookup(id.Public)
	if self == nil || self.Address != id.Address || !inRoster(cm, id, false) {
		return nil
	}
	records := []*signedEndpoint{self}
	if !request {
		for _, m := range cm.List {
			if m != nil && m.Public != id.Public {
				if e := n.routes.lookup(m.Public); e != nil {
					records = append(records, e)
				}
			}
		}
	}
	raw, err := rlp.EncodeToBytes(records)
	if err != nil {
		return nil
	}
	if len(raw) > routeFrameLimit {
		raw, _ = rlp.EncodeToBytes(records[:1])
	}
	return &routeFrame{Head: head.Hash(), Request: request, Records: raw}
}

func (n *netService) sendRoute(ctx context.Context, address string, f *routeFrame) bool {
	if f == nil || address == "" || address == n.serverAddress {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, defaultSendResultTimeout)
	defer cancel()
	return n.quic.Send(ctx, address, f) == nil
}

// Bootstrap from local hints, then use previously authenticated routes.
// Missing or replaced endpoints do not prevent dialing the rest of the set.
func (n *netService) discoverRoutes(ctx context.Context, head *types.KeyBlock) {
	cm := bftview.LoadMember(head.NumberU64(), head.Hash(), false)
	if !inRoster(cm, n.quicIdentity(), false) {
		if d := n.routes.discovery; d != nil {
			d.forgetLocal()
		}
		return
	}
	targets := make(map[string]bool)
	missing := make(map[string]bool)
	var connected []string
	for _, m := range cm.List {
		if m.Address == n.serverAddress {
			continue
		}
		if m.Address == "" {
			missing[m.Public] = true
			continue
		}
		remote, ok := n.quic.Peer(m.Address)
		if !ok || remote.Public != m.Public || !n.quic.Incoming(remote) {
			targets[m.Address] = true
		} else {
			connected = append(connected, m.Address)
		}
	}
	if d := n.routes.discovery; d != nil {
		d.discover(ctx, head.Hash(), cm, targets, len(targets) != 0 || len(missing) != 0)
	}
	if len(targets) == 0 && len(missing) == 0 {
		return
	}
	// A candidate may already have incoming validator sessions when it
	// joins. Solicit at most one signed record per missing seat.
	if len(missing) > 0 {
		for _, id := range n.quic.IncomingIdentities() {
			if missing[id.Public] && n.routes.member(cm, id) && n.quic.Incoming(id) {
				targets[id.Address] = true
				delete(missing, id.Public)
			}
		}
	}
	// A node with no seed list can still learn new endpoints through a
	// previously authenticated peer. Ask one at a time in rotation.
	if len(connected) > 0 {
		targets[connected[n.routes.nextPeer%uint64(len(connected))]] = true
		n.routes.nextPeer++
	}
	for _, addr := range n.routes.seeds {
		targets[addr] = true
	}
	f := n.routeMessage(head, cm, true)
	var group sync.WaitGroup
	for addr := range targets {
		group.Go(func() { n.sendRoute(ctx, addr, f) })
	}
	group.Wait()
}

func (n *netService) routeLoop(ctx context.Context) {
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case in := <-n.routes.inbox:
			n.receiveRoute(ctx, in)
		}
	}
}

func (n *netService) receiveRoute(ctx context.Context, in routeInput) {
	head := n.kbc.CurrentBlock()
	if head.Hash() != in.frame.Head {
		return
	}
	cm := bftview.LoadMember(head.NumberU64(), head.Hash(), false)
	local := n.quicIdentity()
	if !inRoster(cm, local, false) || !n.routes.member(cm, in.from) || local.Public == in.from.Public {
		return
	}
	var records []signedEndpoint
	if rlp.DecodeBytes(in.frame.Records, &records) != nil || len(records) == 0 || len(records) > len(cm.List) ||
		(in.frame.Request && len(records) != 1) {
		return
	}
	owner := &records[0]
	if owner.Public != in.from.Public || owner.Address != in.from.Address || !n.routes.valid(owner) {
		return
	}
	prev := n.routes.lookup(owner.Public)
	if prev != nil && (owner.Revision < prev.Revision || (owner.Revision == prev.Revision && owner.Address != prev.Address)) {
		return
	}

	// The peer must answer a separate outbound TLS handshake at its signed
	// endpoint. A forwarded address or inbound connection alone cannot install it.
	peer, ok := n.quic.Peer(owner.Address)
	if !ok || in.frame.Request {
		if !n.sendRoute(ctx, owner.Address, n.routeMessage(head, cm, false)) {
			return
		}
		peer, ok = n.quic.Peer(owner.Address)
	}
	if !ok || peer != in.from || ctx.Err() != nil || n.kbc.CurrentBlock().Hash() != head.Hash() {
		return
	}
	if prev == nil || prev.Revision != owner.Revision {
		if n.routes.store(cm, owner) != nil {
			return
		}
		if prev != nil && prev.Address != owner.Address {
			n.quic.Disconnect(prev.Address)
		}
		select {
		case n.quicWake <- struct{}{}:
		default:
		}
	}
	// Ask each newly discovered signer directly. Neither a relay nor its
	// signature can replace the owner's authenticated reverse connection.
	for i := 1; i < len(records) && ctx.Err() == nil; i++ {
		e := &records[i]
		m, _ := cm.Get(e.Public, bftview.PublicKey)
		if m == nil || e.Public == local.Public || e.Public == owner.Public {
			continue
		}
		known := n.routes.lookup(e.Public)
		if known != nil && known.Revision >= e.Revision {
			continue
		}
		if n.routes.valid(e) && n.routes.member(cm, network.QUICIdentity{Public: e.Public, Address: e.Address}) {
			n.sendRoute(ctx, e.Address, n.routeMessage(head, cm, true))
		}
	}
}
