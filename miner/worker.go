package miner

import (
	"bytes"
	"math/big"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/reconfig/bftview"

	"github.com/cypherium/cypher/consensus"
	"github.com/cypherium/cypher/consensus/ethash"
	"github.com/cypherium/cypher/ethdb"
	"github.com/cypherium/cypher/event"
	"github.com/cypherium/cypher/log"
	"github.com/cypherium/cypher/p2p/netutil"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/rnet/network"
)

const (
	resultQueueSize = 10
	// The number is referenced from the size of tx pool.
	chainHeadChanSize = 10
)

// Agent can register themself with the worker
type Agent interface {
	Work() chan<- *Work
	SetReturnCh(chan<- *Result)
	Start()
	Stop()
}

// Work is the workers current environment and holds
// all of the current state information
type Work struct {
	config *params.ChainConfig
	signer types.Signer

	keyBlock  *types.KeyBlock // todo: should be the latest key block header
	candidate *types.Candidate

	createdAt time.Time
	cancel    chan struct{}
	probedAt  time.Time // Nonzero after local submission, protected by worker.mu.
}

type Result struct {
	Work      *Work
	Candidate *types.Candidate
}

// worker is the main object which takes care of applying messages to the new state
type worker struct {
	config *params.ChainConfig
	engine consensus.Engine

	candidatePool *core.CandidatePool
	mu            sync.Mutex

	// autoCommit loop
	mux        *event.TypeMux
	lifecycle  sync.Mutex
	keyHeadSub event.Subscription
	commitDone chan struct{}

	agents map[Agent]struct{}
	recv   chan *Result

	eth     Backend
	chain   *core.KeyBlockChain // todo: should be the key block
	chainDb ethdb.Database

	pubKey   []byte
	coinBase common.Address
	current  *Work // Protected by mu, including across miner.stop/start.
	// A standby reservation lasts only for this signer and confirmed key.
	reservedAt  common.Hash
	reservedPub string

	IP []byte

	running int32 // The indicator whether the pow engine is running or not.
}

func newWorker(config *params.ChainConfig, engine consensus.Engine, eth Backend, mux *event.TypeMux, candidatePool *core.CandidatePool, extIP net.IP) *worker {
	worker := &worker{
		config:        config,
		engine:        engine,
		eth:           eth,
		mux:           mux,
		chainDb:       eth.ChainDb(),
		recv:          make(chan *Result, resultQueueSize),
		chain:         eth.KeyBlockChain(),
		agents:        make(map[Agent]struct{}),
		IP:            make(net.IP, len(extIP)),
		candidatePool: candidatePool,
	}

	copy(worker.IP, extIP)
	go worker.wait()

	return worker
}

func (self *worker) checkPort() bool {
	port, _ := strconv.Atoi(self.config.RnetPort)
	if self.config.RNetQUICKeyHeight != nil && self.config.RNetQUICActive(self.chain.CurrentBlockN()) {
		port += params.RNetQUICPortOffset
	}
	if err := netutil.VerifyConnectivity("udp", net.ParseIP("127.0.0.1"), port); err != nil {
		log.Error("Cannot start PoW work on the consensus port", "port", port, "err", err)
		return false
	}
	return true
}

func (self *worker) start() {
	self.lifecycle.Lock()
	defer self.lifecycle.Unlock()
	self.mu.Lock()
	defer self.mu.Unlock()
	if self.isRunning() || !self.checkPort() {
		return
	}
	heads := make(chan core.KeyChainHeadEvent, chainHeadChanSize)
	self.keyHeadSub = self.chain.SubscribeChainEvent(heads)
	self.commitDone = make(chan struct{})
	atomic.StoreInt32(&self.running, 1)
	for agent := range self.agents {
		agent.Start()
	}
	go self.autoCommit(heads)
}

func (self *worker) stop() {
	self.lifecycle.Lock()
	defer self.lifecycle.Unlock()
	if !self.isRunning() {
		return
	}
	atomic.StoreInt32(&self.running, 0)
	self.keyHeadSub.Unsubscribe()
	// An in-flight membership check may need mu to finish commitNewWork.
	// Drain this run before another account can subscribe to head events.
	<-self.commitDone

	self.mu.Lock()
	defer self.mu.Unlock()
	self.cancelWork()
	for agent := range self.agents {
		agent.Stop()
	}
}

func (self *worker) isRunning() bool {
	return atomic.LoadInt32(&self.running) == 1
}

func (self *worker) register(agent Agent) {
	self.mu.Lock()
	defer self.mu.Unlock()
	self.agents[agent] = struct{}{}
	agent.SetReturnCh(self.recv)
	if self.isRunning() {
		agent.Start()
	}
}

func (self *worker) unregister(agent Agent) {
	self.mu.Lock()
	defer self.mu.Unlock()
	delete(self.agents, agent)
	agent.Stop()
}

func (self *worker) autoCommit(heads <-chan core.KeyChainHeadEvent) {
	defer close(self.commitDone)
	self.commitNewWork()
	for {
		select {
		case <-self.keyHeadSub.Err():
			return
		case <-heads:
			if !self.isRunning() {
				return
			}
			self.commitNewWork()
		}
	}
}

// cancelWork invalidates every result for this job, including a seal that
// raced with cancellation. The caller holds mu.
func (self *worker) cancelWork() {
	if self.current != nil {
		close(self.current.cancel)
		self.current = nil
	}
}

func (self *worker) active(work *Work) bool {
	return self.isRunning() && work != nil && self.current == work && work.probedAt.IsZero() &&
		work.keyBlock.Hash() == self.chain.CurrentBlock().Hash() && bftview.IamMember() < 0
}

func (self *worker) wait() {
	for result := range self.recv {
		if result == nil {
			continue
		}
		work, candidate := result.Work, result.Candidate
		self.mu.Lock()
		if !self.active(work) {
			self.mu.Unlock()
			continue
		}
		if candidate == nil {
			self.cancelWork()
			self.mu.Unlock()
			continue
		}
		self.mu.Unlock()

		// Verification can take longer than a key change or a miner restart.
		err := self.engine.VerifyCandidate(self.chain, candidate)
		self.mu.Lock()
		if !self.active(work) {
			self.mu.Unlock()
			continue
		}
		if err != nil {
			self.cancelWork()
			self.mu.Unlock()
			log.Error("Fail to verify sealed candidate", "err", err)
			self.commitNewWork()
			continue
		}
		mock := ethash.Mode(self.engine.PowMode()) == ethash.ModeLocalMock
		if !mock && self.candidatePool.FoundCandidate(candidate.KeyCandidate.Number, candidate.PubKey) {
			self.cancelWork()
			self.mu.Unlock()
			continue
		}
		err = self.candidatePool.AddLocal(candidate)
		if mock || err != nil {
			self.cancelWork()
		} else {
			work.probedAt = time.Now()
		}
		self.mu.Unlock()
		if err != nil {
			log.Error("Fail to add local candidate", "err", err)
			if err != core.ErrCandidateExisted && err != core.ErrCandidateIsMember {
				self.commitNewWork()
			}
		}
		if mock {
			self.LocalMockAutoTrigNextTermPow(candidate)
		}
	}
}

// push sends a new work task to currently live miner agents.
func (self *worker) push(work *Work) {
	for agent := range self.agents {
		if ch := agent.Work(); ch != nil {
			ch <- work
		}
	}
}

// makeCurrent creates a new environment for the current cycle.
func (self *worker) makeCurrent(keyBlock *types.KeyBlock, candidate *types.Candidate) error {
	work := &Work{
		config:    self.config,
		signer:    types.NewEIP155Signer(self.config.ChainID),
		keyBlock:  keyBlock,
		candidate: candidate,
		createdAt: time.Now(),
		cancel:    make(chan struct{}),
	}

	self.current = work
	return nil
}

func (self *worker) commitNewWork() {
	self.mu.Lock()
	defer self.mu.Unlock()
	if !self.isRunning() {
		return
	}
	keyBlock := self.chain.CurrentBlock()
	if bftview.IamMember() >= 0 || len(self.pubKey) == 0 {
		self.cancelWork()
		return
	}
	// PostBlock also fires for ordinary transactions. Only a new key
	// parent or signer invalidates an in-flight nonce search.
	if work := self.current; work != nil {
		if work.keyBlock.Hash() != keyBlock.Hash() {
			self.cancelWork()
		} else {
			if !work.probedAt.IsZero() && time.Since(work.probedAt) >= 2*network.DefaultSendTimeout {
				c := work.candidate
				if !self.candidatePool.FoundCandidate(c.KeyCandidate.Number, c.PubKey) {
					// A lost port reply requires a fresh probe, not another seal.
					addr := net.JoinHostPort(net.IP(c.IP).String(), strconv.Itoa(c.Port))
					self.candidatePool.CheckMinerPort(addr, self.eth.BlockChain().CurrentBlockN(), keyBlock.NumberU64())
					work.probedAt = time.Now()
				}
			}
			return
		}
	}
	tstart := time.Now()
	txBlock := self.eth.BlockChain().CurrentBlock()
	if txBlock.NumberU64() < keyBlock.T_Number() {
		log.Error("worker.commitNewWork is too low", "number", txBlock.NumberU64())
		return
	}
	target := new(big.Int).Add(keyBlock.Number(), big.NewInt(1))
	public := common.HexString(self.pubKey)
	if self.reservedPub == public && self.reservedAt == keyBlock.Hash() {
		return
	}
	if ethash.Mode(self.engine.PowMode()) != ethash.ModeLocalMock && self.candidatePool.FoundCandidate(target, public) {
		return
	}
	if !self.checkPort() {
		return
	}
	tstamp := tstart.Unix()
	kstamp := int64(keyBlock.Time())
	if kstamp >= tstamp {
		tstamp = kstamp + 1
	}
	// this will ensure we're not going off too far in the future
	if now := time.Now().Unix(); tstamp > now+1 {
		wait := time.Duration(tstamp-now) * time.Second
		log.Info("Mining too far in the future", "wait", common.PrettyDuration(wait))
		time.Sleep(wait)
	}

	port, _ := strconv.Atoi(self.config.RnetPort)
	candidate := types.NewCandidate(keyBlock.Hash(), nil, target.Uint64(), txBlock.NumberU64(), nil, self.IP, public, self.coinBase.String(), port)
	if err := self.chain.ValidateMiningCandidate(keyBlock, candidate); err != nil {
		if err == core.ErrStandbyReserved {
			self.reservedAt, self.reservedPub = keyBlock.Hash(), public
			log.Info("Ex-Committee standby, PoW admission deferred", "key", keyBlock.NumberU64())
			return
		}
		log.Warn("Cannot mine with this candidate key", "err", err)
		return
	}
	committeeSize := len(self.eth.KeyBlockChain().CurrentCommittee())

	if err := self.engine.PrepareCandidate(self.chain, candidate, committeeSize); err != nil {
		log.Error("Failed to prepare candidate for mining", "err", err)
		return
	}

	self.makeCurrent(keyBlock, candidate)
	work := self.current

	if self.isRunning() {
		//log.Info(fmt.Sprintf("Commit %d mining work", work.keyBlock.Number()), "elapsed", common.PrettyDuration(time.Since(tstart)))
		self.push(work)
	}
}

func (self *worker) SetPubKey(pubKey []byte) {
	self.mu.Lock()
	defer self.mu.Unlock()
	if !bytes.Equal(self.pubKey, pubKey) {
		self.cancelWork()
	}
	self.pubKey = pubKey
}

func (self *worker) SetCoinbase(eb common.Address) {
	self.mu.Lock()
	defer self.mu.Unlock()
	self.coinBase = eb
}
func (self *worker) LocalMockAutoTrigNextTermPow(cand *types.Candidate) { //for debug

	block := self.chain.CurrentBlock()
	number := cand.KeyCandidate.Number
	block.SetNumber(number.Add(number, big.NewInt(1)))
	block.SetDifficulty(cand.KeyCandidate.Difficulty)
	block.Hash()
	block.SetTime(uint64(time.Now().Unix()))
	self.chain.CurrentBlockStore(block)
	//log.Info("LocalMockAutoTrigNextTermPow", "Next KeyBlcokNumber", block.Header().Number)
	self.commitNewWork()

}
