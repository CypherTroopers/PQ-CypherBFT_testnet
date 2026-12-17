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
	"bytes"
	"crypto/mldsa"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/crypto/bls"
	"github.com/cypherium/cypher/event"
	"github.com/cypherium/cypher/log"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/reconfig/hotstuff"
	"github.com/cypherium/cypher/rnet/network"
)

type committeeInfo struct {
	Committee *bftview.Committee
	KeyHash   common.Hash
	KeyNumber uint64
}
type bestCandidateInfo struct {
	Node      *common.Cnode
	KeyHash   common.Hash
	KeyNumber uint64
}
type cachedCommitteeInfo struct {
	keyHash   common.Hash
	keyNumber uint64
	committee *bftview.Committee
	node      *common.Cnode
}
type committeeMsg struct {
	sid   *network.ServerIdentity
	cinfo *committeeInfo
	best  *bestCandidateInfo
}
type hotstuffMsg struct {
	sid   *network.ServerIdentity
	lastN uint64
	hMsg  *hotstuff.HotstuffMessage
}

type networkMsg struct {
	MsgFlag uint32
	Hmsg    *hotstuff.HotstuffMessage
	Cmsg    *committeeInfo
	Bmsg    *bestCandidateInfo
}

func (msg *networkMsg) GetCommittee() *bftview.Committee {
	var mb *bftview.Committee
	if msg.Cmsg != nil {
		mb = bftview.LoadMember(msg.Cmsg.KeyNumber, msg.Cmsg.KeyHash, true)
	} else if msg.Bmsg != nil {
		mb = bftview.LoadMember(msg.Bmsg.KeyNumber, msg.Bmsg.KeyHash, true)
	} else if msg.Hmsg != nil {
		mb = bftview.GetCurrentMember()
	}
	return mb
}

//Service work for protcol
type Service struct {
	netService *netService
	bc         *core.BlockChain
	txService  *txService
	kbc        *core.KeyBlockChain
	keyService *keyService
	txPool     *core.TxPool

	protocolMng  *hotstuff.HotstuffProtocolManager
	muSigner     sync.Mutex
	pqKey        *mldsa.PrivateKey
	miningAddr   common.Address // Guarded by muSigner, independent of the reward recipient.
	setMiningKey func([]byte)

	lastCmInfoMap   map[common.Hash]*cachedCommitteeInfo
	muCommitteeInfo sync.Mutex
	currentView     bftview.View
	waittingView    bftview.View
	lastReqCmNumber uint64
	muCurrentView   sync.Mutex

	replicaView     *bftview.View
	runningState    int32
	startingState   int32
	pendingRetryN   uint64
	lastProposeTime time.Time
	pacetMakerTimer *paceMakerTimer
	requestSync     func()
	muLifecycle     sync.Mutex
	muProtocol      sync.Mutex

	hotstuffMsgQ *common.Queue
	hotstuffWake chan struct{}
	feed1        event.Feed
	msgCh1       chan committeeMsg
	msgSub1      event.Subscription // Subscription for msg event
}

func newService(sName, sIp string, chainConfig *params.ChainConfig, backend *ReconfigBackend) (*Service, error) {
	s := new(Service)
	var err error
	s.netService, err = newNetService(sName, sIp, chainConfig, backend, s)
	if err != nil {
		return nil, err
	}
	s.keyService = newKeyService(s, backend, chainConfig)

	s.bc = backend.BlockChain()
	s.kbc = backend.KeyBlockChain()
	s.txPool = backend.TxPool()
	s.requestSync = backend.RequestSync
	s.setMiningKey = backend.setMiningKey

	s.lastCmInfoMap = make(map[common.Hash]*cachedCommitteeInfo)

	s.msgCh1 = make(chan committeeMsg, 10)
	s.msgSub1 = s.feed1.Subscribe(s.msgCh1)
	s.hotstuffMsgQ = common.QueueNew()
	s.hotstuffWake = make(chan struct{}, 1)

	s.protocolMng = hotstuff.NewHotstuffProtocolManager(s, nil, nil)
	bftview.SetCommitteeConfig(backend.ChainDb(), backend.KeyBlockChain(), s)
	if chainConfig.IsPublicTestnet() && chainConfig.Testnet.ExCommittee != nil {
		s.netService.ex, err = newExService(s, backend.exJournal, backend.ChainDb())
		if err != nil {
			s.netService.closeTransport()
			s.msgSub1.Unsubscribe()
			return nil, err
		}
	}
	if chainConfig.RNetQUICKeyHeight != nil {
		if err := s.startQUIC(); err != nil {
			s.netService.closeTransport()
			s.msgSub1.Unsubscribe()
			return nil, err
		}
	}
	// Install the canonical-insert callback only once both configured
	// listeners have been successfully bound.
	s.txService = newTxService(s, backend, chainConfig)
	s.pacetMakerTimer = newPaceMakerTimer(chainConfig, s, backend)

	go s.handleHotStuffMsg(s.transactionWakeups())
	go s.handleCommitteeMsg()
	return s, nil
}

//OnNewView --------------------------------------------------------------------------
func (s *Service) OnNewView(data []byte, extraes [][]byte) error { //buf is snapshot, //verify repla' block before newview
	view := bftview.DecodeToView(data)
	log.Info("OnNewView..", "txNumber", view.TxNumber, "keyNumber", view.KeyNumber)

	s.muCurrentView.Lock()
	s.replicaView = view
	if view.EqualNoIndex(&s.currentView) {
		s.currentView.LeaderIndex = view.LeaderIndex
		if s.kbc.Config().PQConsensusActive(view.KeyNumber, view.LeaderIndex != 0) {
			// A timeout and a scheduled rotation can pick the same leader.
			// Propose the type backed by this authenticated NewView quorum.
			s.currentView.NoDone = view.NoDone
		}
	}
	s.muCurrentView.Unlock()

	// The quorum is already authenticated. Different seats may relay the
	// same PoW candidate, so process identical attachments once per view.
	var seen map[string]struct{}
	if s.kbc.Config().PQMiningActive(view.KeyNumber) {
		seen = make(map[string]struct{}, len(extraes))
	}
	var bestCandidates []*types.Candidate
	for _, extraD := range extraes {
		if extraD == nil {
			continue
		}
		if seen != nil {
			if _, ok := seen[string(extraD)]; ok {
				continue
			}
			seen[string(extraD)] = struct{}{}
		}
		cand := types.DecodeToCandidate(extraD)
		if cand == nil {
			continue
		}
		bestCandidates = append(bestCandidates, cand)
	}
	s.keyService.setBestCandidate(bestCandidates)
	return nil
}

func (s *Service) CurrentN() uint64 {
	curView := s.GetCurrentView()
	return curView.TxNumber + 1
}

//CurrentState call by hotstuff
func (s *Service) CurrentState() ([]byte, string, uint64) { //recv by onnewview
	curView := s.GetCurrentView()
	leaderID := ""
	mb := bftview.GetCurrentMember()
	if mb != nil && curView.LeaderIndex < uint(len(mb.List)) {
		leader := mb.List[curView.LeaderIndex]
		//leader := mb.List[0]
		log.Info("CurrentState.NextLeader", "index", curView.LeaderIndex, "ip", leader.Address)
		leaderID = bftview.GetNodeID(leader.Address, leader.Public)
	} else {
		log.Error("CurrentState.NextLeader: can't get current committee!, set dedault")
		s.Committee_Request(curView.KeyNumber, curView.KeyHash)
	}

	log.Info("CurrentState", "TxNumber", curView.TxNumber, "KeyNumber", curView.KeyNumber, "LeaderIndex", curView.LeaderIndex, "NoDone", curView.NoDone)

	return curView.EncodeToBytes(), leaderID, curView.TxNumber + 1
}

//GetExtra call by hotstuff
func (s *Service) GetExtra() []byte {
	best := s.keyService.getBestCandidate(true)
	if best == nil {
		return nil
	}
	return best.EncodeToBytes()
}

var _ hotstuff.PQApplication = (*Service)(nil)

// PQVoters chooses the phase from the actual parent and the kind of proposal.
// In CypherBFT only a nonzero leader index proposes a key block.
func (s *Service) PQVoters(data []byte) (*pq.Voters, error) {
	cfg := s.kbc.Config()
	if !cfg.HasPQRegistration() {
		return nil, nil
	}
	if err := cfg.CheckPQWindow(); err != nil {
		return nil, err
	}
	if err := s.CheckView(data); err != nil {
		return nil, err
	}
	view := bftview.DecodeToView(data)
	parent := s.kbc.CurrentBlock()
	if view == nil || view.KeyHash != parent.Hash() || view.KeyNumber != parent.NumberU64() {
		return nil, types.ErrUnknownAncestor
	}
	if !cfg.PQConsensusActive(parent.NumberU64(), view.LeaderIndex != 0) {
		return nil, nil
	}
	return s.kbc.PQViewVoters(parent, *view)
}

// Match both the authenticated seat and the running account. A pending
// registration, another member's wallet or a payout override grants no vote.
func (s *Service) SignPQ(v *pq.Voters, phase pq.Phase, data, extra []byte) ([]byte, []byte, error) {
	s.muSigner.Lock()
	defer s.muSigner.Unlock()
	if !s.isRunning() || s.pqKey == nil {
		return nil, nil, types.ErrNotRunning
	}
	view := v.View()
	if err := s.CheckView(view.EncodeToBytes()); err != nil {
		return nil, nil, err
	}
	i := v.Index(s.Self(), s.pqKey.PublicKey().Bytes())
	stored := bftview.LoadMember(view.KeyNumber, view.KeyHash, false)
	if stored == nil || i < 0 || i >= len(stored.List) || stored.List[i].Public != bftview.GetServerInfo(bftview.PublicKey) {
		return nil, nil, types.ErrInvalidCommittee
	}
	if v.Dual() {
		return v.SignDual(s.pqKey, s.Self(), phase, data, extra, s.protocolMng.SignHash)
	}
	if ex := s.netService.ex; ex != nil && phase != pq.NewView && s.kbc.Config().ExActive(view.KeyNumber) {
		return ex.signActive(s.pqKey, v, phase, data, extra)
	}
	return v.Sign(s.pqKey, s.Self(), phase, data, extra)
}

func (s *Service) PQPendingMember(id string, public []byte) (native, member bool) {
	parent := s.kbc.CurrentBlock()
	cfg := s.kbc.Config()
	if !cfg.PQConsensusActive(parent.NumberU64(), false) &&
		(!cfg.PQConsensusActive(parent.NumberU64(), true) || len(public) != mldsa.MLDSA44PublicKeySize) {
		return false, false
	}
	cm, err := s.kbc.PQSigningCommittee(parent)
	if err != nil || len(public) != mldsa.MLDSA44PublicKeySize {
		return true, false
	}
	m, _ := cm.Get(common.HexString(public), bftview.PublicKey)
	return true, m != nil && id != "" && bftview.GetNodeID(m.Address, m.Public) == id
}

func (s *Service) checkPQProposal(block *types.Block, data, state []byte) error {
	if err := s.CheckView(state); err != nil {
		return err
	}
	view := bftview.DecodeToView(state)
	if (view.LeaderIndex != 0) != (block.BlockType() == types.Key_Block) ||
		view.TxNumber+1 != block.NumberU64() || view.TxHash != block.ParentHash() ||
		!bytes.Equal(data, block.CopyOrg().EncodeToBytes()) {
		return types.ErrInvalidCommittee
	}
	voters, err := s.bc.PQBlockVoters(block)
	if err != nil {
		return err
	}
	if voters != nil {
		if voters.View() != *view {
			return types.ErrInvalidCommittee
		}
	} else if s.kbc.Config().PQConsensusActive(view.KeyNumber, view.LeaderIndex != 0) {
		return types.ErrInvalidCommittee
	}
	return nil
}

//GetPublicKey call by hotstuff
func (s *Service) GetPublicKey() []*bls.PublicKey {
	keyblock := s.kbc.CurrentBlock()
	if s.kbc.Config().PQMiningActive(keyblock.NumberU64()) {
		return nil
	}
	keyNumber := keyblock.NumberU64()
	c := bftview.LoadMember(keyNumber, keyblock.Hash(), false)
	if c == nil {
		return nil
	}
	return c.ToBlsPublicKeys(keyblock.Hash())
}

// ReplicaID binds a BLS committee identity to the RNet destination used by
// HotStuff. The finalized recovery cache snapshots this mapping before a
// KeyBlock can replace or reorder the committee.
func (s *Service) ReplicaID(publicKey *bls.PublicKey) string {
	if publicKey == nil || s.kbc.Config().PQMiningActive(s.kbc.CurrentBlockN()) {
		return ""
	}
	committee := bftview.GetCurrentMember()
	if committee == nil {
		return ""
	}
	for _, member := range committee.List {
		memberKey := bftview.StrToBlsPubKey(member.Public)
		if memberKey != nil && memberKey.IsEqual(publicKey) {
			return bftview.GetNodeID(member.Address, member.Public)
		}
	}
	return ""
}

// Self call by hotstuff
func (s *Service) Self() string {
	return s.netService.serverID
}

//CheckView call by hotstuff
func (s *Service) CheckView(data []byte) error {
	view := bftview.DecodeToView(data)
	if view == nil {
		return fmt.Errorf("invalid hotstuff view")
	}
	if !s.isRunning() {
		return types.ErrNotRunning
	}
	key, tx := s.kbc.CurrentBlock(), s.bc.CurrentBlock()
	knumber := key.NumberU64()
	txnumber := tx.NumberU64()
	log.Debug("CheckView..", "txNumber", view.TxNumber, "keyNumber", view.KeyNumber, "local key number", knumber, "tx number", txnumber)
	err := checkViewNumbers(view.KeyNumber, view.TxNumber, knumber, txnumber)
	if err == nil && (s.kbc.Config().PQConsensusActive(knumber, true) || s.kbc.Config().IsPublicTestnet()) {
		cm := bftview.LoadMember(knumber, key.Hash(), false)
		if cm == nil || view.LeaderIndex >= uint(len(cm.List)) || view.KeyHash != key.Hash() ||
			view.TxHash != tx.Hash() || view.CommitteeHash != s.kbc.VotingCommitteeHash(key) || !bytes.Equal(data, view.EncodeToBytes()) {
			return types.ErrInvalidCommittee
		}
	}
	if err == hotstuff.ErrFutureState && s.requestSync != nil {
		// Do not accept a future view: ask the canonical Ethereum syncer to
		// fetch its missing parent and leave the message queued in HotStuff.
		s.requestSync()
	}
	return err
}

func checkViewNumbers(viewKey, viewTx, localKey, localTx uint64) error {
	if viewKey < localKey {
		return hotstuff.ErrOldState
	}
	if viewKey > localKey {
		return hotstuff.ErrFutureState
	}
	if viewTx < localTx {
		return hotstuff.ErrOldState
	}
	if viewTx > localTx {
		return hotstuff.ErrFutureState
	}
	return nil
}

//OnPropose call by hotstuff
func (s *Service) OnPropose(state []byte, extra []byte, prepareViewState []byte) error { //verify new block
	log.Debug("OnPropose..")
	if !s.isRunning() {
		return types.ErrNotRunning
	}

	var block *types.Block
	if state != nil {
		block = types.DecodeToBlock(state)
	}
	if block != nil {
		log.Info("OnPropose", "txNumber", block.NumberU64())
		if s.kbc.Config().IsPublicTestnet() || s.kbc.Config().PQConsensusActive(s.kbc.CurrentBlockN(), true) {
			if err := s.checkPQProposal(block, state, prepareViewState); err != nil {
				return err
			}
		}
		err := s.txService.verifyTxBlock(block)
		if err == nil {
			// Validation (including an already-known body) can race an import.
			err = checkProposalHeight(block, s.bc.CurrentBlock())
		}
		if err == hotstuff.ErrOldState {
			log.Info("Rejected late proposal for committed block", "number", block.NumberU64(), "hash", block.Hash())
			return err
		}
		if err != nil {
			if isRecoverableBlockValidationError(err) && s.requestSync != nil {
				s.requestSync()
			}
			log.Error("verify txblock", "number", block.NumberU64(), "err", err)
			return err
		}
		if block.BlockType() == types.Key_Block {
			kblock := types.DecodeToKeyBlock(block.KeyInfo())
			if kblock == nil {
				return fmt.Errorf("Block's extra (keyblock) is error format!")
			}
			prepareView := bftview.DecodeToView(prepareViewState)
			if prepareView == nil {
				return fmt.Errorf("invalid authenticated Prepare view")
			}
			err := s.keyService.verifyKeyBlock(kblock, types.DecodeToCandidate(extra), prepareView)
			if err != nil {
				log.Error("verify keyblock", "number", kblock.NumberU64(), "err", err)
				return err
			}
		}
	} else {
		err := fmt.Errorf("DecodeToBlock(state) error")
		log.Error("Propose", "error", err)
		return err
	}
	if s.consensusReady() {
		s.pacetMakerTimer.start()
	}
	return nil
}

//Propose call by hotstuff
func (s *Service) Propose() (e error, kState []byte, tState []byte, extra []byte) { //buf recv by onpropose, onviewdown
	log.Debug("Propose..", "number", s.GetCurrentView().TxNumber)

	proposeOK := false
	defer func() {
		if e == hotstuff.ErrNoPendingTransactions {
			return // The protocol resumes this specific view on a pool notification.
		}
		if !proposeOK {
			go func() {
				time.Sleep(2 * time.Second)
				curView := s.GetCurrentView()
				if bftview.IamLeader(curView.LeaderIndex) {
					s.enqueueHotStuff(&hotstuffMsg{sid: nil, lastN: s.bc.CurrentBlockN(), hMsg: &hotstuff.HotstuffMessage{Code: hotstuff.MsgTryPropose}})
				}
			}()
		} else {
			s.lastProposeTime = time.Now()
		}
	}()

	if !s.isRunning() {
		err := fmt.Errorf("not running for propose")
		return err, nil, nil, nil
	}

	s.muCurrentView.Lock()
	view := s.currentView
	leaderIndex, noDone := view.LeaderIndex, view.NoDone
	if s.replicaView == nil {
		s.muCurrentView.Unlock()
		return hotstuff.ErrInvalidLeaderView, nil, nil, nil
	}
	if !s.replicaView.EqualAll(&s.currentView) {
		log.Error("Propose", "replica view not equal to local current view txNumber", s.currentView.TxNumber, "keyNumber", s.currentView.KeyNumber, "LeaderIndex", leaderIndex, "NoDone",
			s.currentView.NoDone, "replica txNumber", s.replicaView.TxNumber, "keyNumber", s.replicaView.KeyNumber, "LeaderIndex", s.replicaView.LeaderIndex, "NoDone", s.replicaView.NoDone)
		s.muCurrentView.Unlock()
		return fmt.Errorf("replica view not equal to local current view"), nil, nil, nil
	}
	if !bftview.IamLeader(leaderIndex) {
		//proposeOK = true
		err := fmt.Errorf("not leader for propose")
		log.Error("Propose", "leaderIndex", leaderIndex, "error", err)
		s.muCurrentView.Unlock()
		return err, nil, nil, nil
	}
	s.muCurrentView.Unlock()

	if ex := s.netService.ex; ex != nil && s.kbc.Config().ExActive(view.KeyNumber) {
		proposal, err := ex.resumeProposal(&view)
		if err != nil {
			return err, nil, nil, nil
		}
		if proposal != nil {
			proposeOK = true
			return nil, nil, proposal.Data, proposal.Extra
		}
	}
	if leaderIndex > 0 {
		keyblock, mb, bestCandi, err := s.keyService.tryProposalChangeCommittee(leaderIndex, !noDone)
		if err == nil && keyblock != nil && mb != nil {
			if bestCandi != nil {
				extra = bestCandi.EncodeToBytes()
			}
			data, err := s.txService.tryProposalNewKeyBlock(keyblock)
			if err != nil {
				log.Warn("tryProposalNewBlock", "error", err)
				return err, nil, nil, nil
			}
			proposeOK = true
			return nil, nil, data, extra
		} else {
			log.Error("tryProposalChangeCommittee failed", "error", err)
			return fmt.Errorf("tryProposalChangeCommittee failed"), nil, nil, nil
		}
	}
	data, err := s.txService.tryProposalNewBlock(types.Normal_Block)
	if err != nil {
		if err != hotstuff.ErrNoPendingTransactions {
			log.Warn("tryProposalNewBlock", "error", err)
		}
		return err, nil, nil, nil
	}
	proposeOK = true
	return nil, nil, data, nil
}

//OnViewDone call by hotstuff
func (s *Service) OnViewDone(tSign *hotstuff.SignedState) error {
	if tSign == nil {
		log.Warn("OnViewDone nil!")
		return nil
	}
	block := types.DecodeToBlock(tSign.State)
	sig := tSign.Sign
	if ex := s.netService.ex; ex != nil && s.kbc.Config().ExActive(s.kbc.CurrentBlockN()) {
		var err error
		sig, err = ex.withCustody(block, tSign)
		if err != nil {
			return err
		}
	}
	err := s.txService.decideNewBlock(block, sig, tSign.Mask)
	if err != nil {
		return err
	}

	return nil
}

// transitionRecipient resolves a late reply to the outgoing validator.
// Only the leader's Prepare and Decide for the transition itself belong
// to the previous committee. Never use a peer-supplied address directly.
func transitionRecipient(id string, msg *hotstuff.HotstuffMessage, key *types.KeyBlock) *common.Cnode {
	if msg.Code != hotstuff.MsgPrepare && msg.Code != hotstuff.MsgDecide {
		return nil
	}
	if !key.HasNewNode() || key.NumberU64() == 0 || msg.Number == 0 || msg.Number-1 != key.T_Number() {
		return nil
	}
	previous := bftview.LoadMember(key.NumberU64()-1, key.ParentHash(), true)
	if previous == nil {
		return nil
	}
	node, _ := previous.Get(id, bftview.ID)
	if node == nil || node.Public != key.OutPubKey() {
		return nil
	}
	return node
}

//Write call by hotstuff------------------------------------------------------------------------------------------------
func (s *Service) Write(id string, data *hotstuff.HotstuffMessage) error {
	log.Info("Write", "to id", id, "code", hotstuff.ReadableMsgType(data.Code), "ViewId", data.ViewId)

	if id == s.Self() {
		s.enqueueHotStuff(&hotstuffMsg{sid: nil, hMsg: data})
		return nil
	}

	mb := bftview.GetCurrentMember()
	if mb == nil {
		return fmt.Errorf("can't find current committee,id %s", id)
	}
	node, _ := mb.Get(id, bftview.ID)
	if node == nil {
		node = transitionRecipient(id, data, s.kbc.CurrentBlock())
	}
	if node == nil || len(node.Address) < 7 { //1.1.1.1
		err := fmt.Errorf("can't find id %s in current committee", id)
		log.Error("Couldn't send", "err", err)
		return err
	}

	return s.netService.SendRawData(node.Address, &networkMsg{Hmsg: data})
}

//Broadcast call by hotstuff
func (s *Service) Broadcast(data *hotstuff.HotstuffMessage) []error {
	log.Debug("Broadcast", "code", hotstuff.ReadableMsgType(data.Code), "ViewId", data.ViewId)
	s.enqueueHotStuff(&hotstuffMsg{sid: nil, hMsg: data})
	/*
		mb := bftview.GetCurrentMember()
		if mb == nil {
			return []error{fmt.Errorf("can't find current committee")}
		}
		for _, node := range mb.List {
			if IsSelf(node.Address) {
				continue
			}
			s.netService.SendRawData(node.Address, &networkMsg{Hmsg: data})
		}
	*/
	return s.netService.broadcast("", &networkMsg{Hmsg: data})
}

func (s *Service) networkMsgAck(si *network.ServerIdentity, msg *networkMsg) {
	if msg.Hmsg != nil && msg.Hmsg.Code == msgEnrollment {
		if s.consensusReady() {
			s.keyService.receiveEnrollment(msg.Hmsg.DataA)
		}
		return
	}
	if msg.Hmsg != nil {
		s.enqueueHotStuff(&hotstuffMsg{sid: si, hMsg: msg.Hmsg})
		return
	}
	s.feed1.Send(committeeMsg{sid: si, cinfo: msg.Cmsg, best: msg.Bmsg})
}

func (s *Service) wakeHotStuff() {
	select {
	case s.hotstuffWake <- struct{}{}:
	default:
	}
}

func (s *Service) enqueueHotStuff(msg *hotstuffMsg) {
	s.hotstuffMsgQ.PushBack(msg)
	s.wakeHotStuff()
}

// Drain pool events independently of network writes and proposal execution.
// A single hint suffices because the leader reads the current executable pool.
func (s *Service) transactionWakeups() <-chan struct{} {
	txs := make(chan core.NewTxsEvent, 16)
	sub := s.txPool.SubscribeNewTxsEvent(txs)
	ready := make(chan struct{}, 1)
	go func() {
		defer close(ready)
		defer sub.Unsubscribe()
		for {
			select {
			case <-sub.Err():
				return
			case <-txs:
				select {
				case ready <- struct{}{}:
				default:
				}
			}
		}
	}()
	return ready
}

func (s *Service) retryIdleProposal(txReady bool) {
	s.muProtocol.Lock()
	defer s.muProtocol.Unlock()
	if !s.consensusReady() || s.CurrentN() != pendingTarget(s.bc.CurrentBlockN()) {
		return
	}
	if err := s.protocolMng.RetryIdleProposal(txReady); err != nil {
		log.Debug("retry idle proposal", "error", err)
	}
}

func (s *Service) handleHotStuffMsg(txReady <-chan struct{}) {
	timer := time.NewTicker(100 * time.Millisecond)
	defer timer.Stop()
	for {
		if atomic.LoadInt32(&s.startingState) == 1 {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		// Notifications coalesce. Keep draining the FIFO even when several
		// messages arrived before the first wakeup was consumed.
		if s.hotstuffMsgQ.Len() > 0 {
			s.wakeHotStuff()
		}
		select {
		case <-s.hotstuffWake:
		case _, ok := <-txReady:
			if !ok {
				return // transaction pool shut down
			}
			s.retryIdleProposal(true)
		case <-timer.C:
			if s.consensusReady() {
				s.handleProtocolMessage(&hotstuff.HotstuffMessage{Code: hotstuff.MsgTimer, Number: s.bc.CurrentBlockN()})
				s.retryIdleProposal(false)
			}
		}
		s.retryPendingMessages()
		data := s.hotstuffMsgQ.PopFront()
		if data == nil {
			continue
		}
		msg := data.(*hotstuffMsg)
		if atomic.LoadInt32(&s.startingState) == 1 {
			// start replays the protocol manager's retained messages under its
			// own lock. Keep newly arrived messages queued until that replay has
			// completed or startup has rolled back.
			s.enqueueHotStuff(msg)
			time.Sleep(10 * time.Millisecond)
			continue
		}
		msgCode := msg.hMsg.Code
		if atomic.LoadInt32(&s.runningState) != 1 && (msgCode == hotstuff.MsgStartNewView || msgCode == hotstuff.MsgTryPropose) {
			continue
		}
		log.Debug("handleHotStuffMsg", "id", msg.hMsg.Id, "code", hotstuff.ReadableMsgType(msgCode), "ViewId", msg.hMsg.ViewId)

		var curN uint64
		if msgCode == hotstuff.MsgTryPropose || msgCode == hotstuff.MsgStartNewView {
			curN = s.bc.CurrentBlockN()
			if msg.lastN < curN {
				log.Debug("handleHotStuffMsg", "code", hotstuff.ReadableMsgType(msgCode), "lastN", msg.lastN, "curN", curN)
				continue
			}
		} else if msgCode == hotstuff.MsgPrepare && msg.sid != nil {
			curBlock := s.kbc.CurrentBlock()
			keyNumber := curBlock.NumberU64()
			keyHash := curBlock.Hash()
			msgAddress := msg.sid.Address.String()
			if bftview.LoadMember(keyNumber, keyHash, true) == nil && msgAddress != s.netService.serverAddress {
				log.Debug("request committee", "keynumber", keyNumber, "send to address", msgAddress)
				s.netService.SendRawData(msgAddress, &networkMsg{Cmsg: &committeeInfo{Committee: nil, KeyHash: keyHash, KeyNumber: keyNumber}})
			}
		}

		err := s.handleProtocolMessage(msg.hMsg)
		if err != nil && msgCode == hotstuff.MsgStartNewView {
			go func(curN uint64) {
				time.Sleep(2 * time.Second)
				s.sendNewViewMsg(curN)
			}(curN)
		}
	}
}

func (s *Service) handleProtocolMessage(msg *hotstuff.HotstuffMessage) error {
	s.muProtocol.Lock()
	defer s.muProtocol.Unlock()
	if s.isPQCandidate() {
		return types.ErrNotRunning
	}
	return s.protocolMng.HandleMessage(msg)
}

func pendingTarget(head uint64) uint64 {
	if head == ^uint64(0) {
		return head
	}
	return head + 1
}

func (s *Service) schedulePendingRetry(targetN uint64) {
	for {
		pending := atomic.LoadUint64(&s.pendingRetryN)
		if targetN <= pending {
			return
		}
		if atomic.CompareAndSwapUint64(&s.pendingRetryN, pending, targetN) {
			s.wakeHotStuff()
			return
		}
	}
}

// retryPendingMessages runs on the HotStuff message goroutine so canonical
// imports cannot race the protocol manager's view maps.
func (s *Service) retryPendingMessages() {
	if atomic.LoadInt32(&s.runningState) != 1 {
		return
	}
	targetN := atomic.SwapUint64(&s.pendingRetryN, 0)
	if targetN == 0 {
		return
	}
	if current := pendingTarget(s.bc.CurrentBlockN()); current > targetN {
		targetN = current
	}
	if err := s.retryProtocolPending(targetN); err != nil {
		log.Debug("retry pending HotStuff messages", "target", targetN, "error", err)
	}
}

func (s *Service) retryProtocolPending(targetN uint64) error {
	s.muProtocol.Lock()
	defer s.muProtocol.Unlock()
	if s.isPQCandidate() {
		return types.ErrNotRunning
	}
	return s.protocolMng.RetryPending(targetN)
}

//-------------------------------------------------------------------------------------------------------------------------
func (s *Service) syncCommittee(mb *bftview.Committee, keyblock *types.KeyBlock) {
	if !keyblock.HasNewNode() {
		return
	}

	in := mb.In()
	s.netService.SendRawData(in.Address, &networkMsg{Cmsg: &committeeInfo{Committee: mb, KeyHash: keyblock.Hash(), KeyNumber: keyblock.NumberU64()}})

	msg := &bestCandidateInfo{Node: in, KeyHash: keyblock.Hash(), KeyNumber: keyblock.NumberU64()}
	//s.netService.broadcast("", &networkMsg{Bmsg: msg})
	for i, r := range mb.List {
		if i == 0 || IsSelf(r.Address) {
			continue
		}
		log.Debug("syncBestCandidate", "send to", r.Address)
		s.netService.SendRawData(r.Address, &networkMsg{Bmsg: msg})
	}
}

func (s *Service) storeCommitteeInCache(cmInfo *committeeInfo, best *bestCandidateInfo) {
	s.muCommitteeInfo.Lock()
	defer s.muCommitteeInfo.Unlock()
	var (
		keyHash   common.Hash
		keyNumber uint64
		committee *bftview.Committee
		node      *common.Cnode
	)
	if cmInfo != nil {
		keyHash = cmInfo.KeyHash
		keyNumber = cmInfo.KeyNumber
		committee = cmInfo.Committee
	} else if best != nil {
		keyHash = best.KeyHash
		keyNumber = best.KeyNumber
		node = best.Node
	}

	ac, ok := s.lastCmInfoMap[keyHash]
	if ok {
		if cmInfo != nil {
			ac.committee = cmInfo.Committee
		}
		if best != nil {
			ac.node = best.Node
		}
		return
	}
	//clear prev map
	maxNumber := s.kbc.CurrentBlockN()
	for hash, ac := range s.lastCmInfoMap {
		if ac.keyNumber < maxNumber-9 {
			delete(s.lastCmInfoMap, hash)
		}
	}
	log.Info("@@storeCommitteeInCache", "key number", keyNumber)

	s.lastCmInfoMap[keyHash] = &cachedCommitteeInfo{keyHash: keyHash, keyNumber: keyNumber, committee: committee, node: node}
}

// handle committee sync message
func (s *Service) handleCommitteeMsg() {
	for {
		select {
		case msg := <-s.msgCh1:
			if msg.best != nil {
				if bftview.LoadMember(msg.best.KeyNumber, msg.best.KeyHash, true) != nil {
					continue
				}
				log.Info("bestCandidate", "best KeyNumber", msg.best.KeyNumber)
				s.storeCommitteeInCache(nil, msg.best)
				continue
			}
			cInfo := msg.cinfo
			if cInfo == nil {
				continue
			}
			if cInfo.Committee == nil {
				mb := bftview.LoadMember(cInfo.KeyNumber, cInfo.KeyHash, true)
				if mb == nil {
					continue
				}
				msgAddress := msg.sid.Address.String()
				log.Debug("committeeInfo answer", "number", cInfo.KeyNumber, "adddress", msgAddress)
				r, _ := mb.Get(msgAddress, bftview.Address)
				if r != nil {
					log.Debug("committeeInfo answer..ok", "number", cInfo.KeyNumber)
					s.netService.SendRawData(msgAddress, &networkMsg{Cmsg: &committeeInfo{Committee: mb, KeyHash: cInfo.KeyHash, KeyNumber: cInfo.KeyNumber}})
				}
				continue
			}

			if bftview.LoadMember(cInfo.KeyNumber, cInfo.KeyHash, true) != nil {
				continue
			}
			log.Debug("committeeInfo", "number", cInfo.KeyNumber, "adddress", msg.sid.Address)
			keyblock := s.kbc.GetBlock(cInfo.KeyHash, cInfo.KeyNumber)
			if keyblock != nil {
				cInfo.Committee.Store(keyblock)
			} else {
				s.storeCommitteeInCache(cInfo, nil)
			}

		case <-s.msgSub1.Err():
			log.Error("handleHotStuffMsg Feed error")
			return
		}
	}
}

// Restore routing with the same membership rules used by Prepare and import.
// An Ex-Committee recovery can replace several seats in a single key.
func (s *Service) restoreCommittee(k *types.KeyBlock, in *common.Cnode, needIP bool) *bftview.Committee {
	if n := k.NumberU64(); n == 0 || !s.kbc.Config().PQIdentityActive(n-1) {
		cm, _ := bftview.GetCommittee(in, k, needIP)
		return cm
	}
	var address string
	if in != nil {
		if !k.HasNewNode() || in.Public != k.InPubKey() || in.CoinBase != k.InAddress() {
			return nil
		}
		address = in.Address
	}
	// A historical roster can still lack the nominees' endpoints. Use
	// the same recovery validation on the authenticated parent snapshot
	// before starting the first NewView with the new committee.
	if needIP && k.BlockType() == types.ExReconfig && s.netService.ex != nil {
		if x := s.netService.ex.snapshot.Load(); x != nil && x.Key.Hash() == k.ParentHash() {
			if cm, err := x.RecoveryMembers(k); err == nil && cm.HasIP() {
				return cm
			}
		}
	}
	cm, err := s.kbc.DerivePQCommittee(k, address)
	if err != nil || (needIP && !cm.HasIP()) {
		return nil
	}
	return cm
}

// Save committee by keyblock
func (s *Service) saveCommittee(curKeyBlock *types.KeyBlock) {
	mb := bftview.LoadMember(curKeyBlock.NumberU64(), curKeyBlock.Hash(), false)
	if mb != nil {
		return
	}

	var newNode *common.Cnode
	if curKeyBlock.BlockType() == types.PowReconfig || curKeyBlock.BlockType() == types.PacePowReconfig {
		newNode = &common.Cnode{
			CoinBase: curKeyBlock.InAddress(),
			Public:   curKeyBlock.InPubKey(),
		}
	}

	mb = s.restoreCommittee(curKeyBlock, newNode, false)
	if mb != nil {
		mb.StoreWithoutCallback(curKeyBlock)
	}
}

// Update committee by keyblock
func (s *Service) updateCommittee(keyBlock *types.KeyBlock) bool {
	bStore := false
	curKeyBlock := keyBlock
	if bftview.IamMember() < 0 {
		return false
	}
	if curKeyBlock == nil {
		curKeyBlock = s.kbc.CurrentBlock()
	}
	mb := bftview.LoadMember(curKeyBlock.NumberU64(), curKeyBlock.Hash(), true)
	if mb != nil {
		return bStore
	}

	s.muCommitteeInfo.Lock()
	ac, ok := s.lastCmInfoMap[curKeyBlock.Hash()]
	if ok {
		if ac.committee != nil {
			mb = ac.committee
		} else if ac.node != nil {
			mb = s.restoreCommittee(curKeyBlock, ac.node, true)
		}
	}
	s.muCommitteeInfo.Unlock()

	if mb == nil && !curKeyBlock.HasNewNode() {
		mb = s.restoreCommittee(curKeyBlock, nil, true)
	}
	// A PoW winner can learn the certified rotation before a peer sends
	// the endpoint roster, especially when replaying a QC after a crash.
	if n := curKeyBlock.NumberU64(); mb == nil && n > 0 && s.kbc.Config().PQIdentityActive(n-1) && curKeyBlock.HasNewNode() &&
		curKeyBlock.InPubKey() == bftview.GetServerInfo(bftview.PublicKey) {
		mb = exRoute(s.kbc.Config().Testnet.ExCommittee, bftview.LoadMember(n, curKeyBlock.Hash(), false), nil, network.QUICIdentity{
			Public: curKeyBlock.InPubKey(), Address: s.netService.serverAddress,
		})
	}

	if mb != nil {
		bStore = mb.Store(curKeyBlock)
	} else {
		log.Info("updateCommittee can't found committee", "txNumber", s.bc.CurrentBlockN(), "keyNumber", curKeyBlock.NumberU64())
	}
	return bStore
}

func (s *Service) Committee_OnStored(keyblock *types.KeyBlock, mb *bftview.Committee) {
	log.Debug("store committee", "keyNumber", keyblock.NumberU64(), "ip0", mb.List[0].Address, "ipn", mb.List[len(mb.List)-1].Address)
	n := keyblock.NumberU64()
	if !keyblock.HasNewNode() || n != s.kbc.CurrentBlockN() {
		return
	}
	if n == 0 || !s.kbc.Config().PQIdentityActive(n-1) {
		s.netService.AdjustConnect(keyblock.OutAddress(1))
		return
	}
	if keyblock.Hash() != s.kbc.CurrentBlock().Hash() {
		return
	}
	// The key-only roster may have reached the auditor before the PoW
	// winner's route. Refresh a partial cache before waking the same worker.
	if s.netService.audit != nil && mb.HasIP() && bftview.LoadMember(n, keyblock.Hash(), true) != nil {
		s.netService.audit.notify()
	}
	// A normally retired Ex-Committee peer still exchanges custody messages.
	if s.kbc.Config().ExActive(n-1) {
		return
	}
	if prev := bftview.LoadMember(n-1, keyblock.ParentHash(), false); prev != nil {
		out, _ := prev.Get(keyblock.OutPubKey(), bftview.PublicKey)
		if out != nil && out.Address != "" {
			if active, _ := mb.Get(out.Address, bftview.Address); active == nil {
				s.netService.AdjustConnect(out.Address)
			}
		}
	}
}

// Request committee for keyblock
func (s *Service) Committee_Request(kNumber uint64, hash common.Hash) {
	if kNumber <= s.lastReqCmNumber || !bftview.IamMemberByNumber(kNumber, hash) {
		return
	}

	log.Debug("Committee_Request", "keynumber", kNumber)

	var parentMb *bftview.Committee
	for i := 1; i < 10; i++ {
		if s.kbc.Config().IsPublicTestnet() && kNumber < params.TestnetParentKey+uint64(i) {
			return
		}
		keyblock := s.kbc.GetBlockByNumber(kNumber - uint64(i))
		if keyblock == nil {
			return
		}
		mb := bftview.LoadMember(keyblock.NumberU64(), keyblock.Hash(), true)
		if mb != nil {
			parentMb = mb
			break
		}
	}
	if parentMb == nil {
		return
	}

	for _, node := range parentMb.List {
		if IsSelf(node.Address) {
			continue
		}
		s.netService.SendRawData(node.Address, &networkMsg{Cmsg: &committeeInfo{Committee: nil, KeyHash: hash, KeyNumber: kNumber}})
	}
	s.lastReqCmNumber = kNumber
}

// Update current view data
func (s *Service) updateCurrentView(curBlock *types.Block, curKeyBlock *types.KeyBlock, fromKeyBlock bool) { //call by keyblock done
	s.muCurrentView.Lock()
	defer s.muCurrentView.Unlock()

	if curBlock == nil {
		curBlock = s.bc.CurrentBlock()
	}
	if curKeyBlock == nil {
		curKeyBlock = s.kbc.CurrentBlock()
	}

	s.currentView.TxNumber = curBlock.NumberU64()
	s.currentView.TxHash = curBlock.Hash()
	s.currentView.KeyNumber = curKeyBlock.NumberU64()
	s.currentView.KeyHash = curKeyBlock.Hash()
	s.currentView.CommitteeHash = s.kbc.VotingCommitteeHash(curKeyBlock)

	if fromKeyBlock || curBlock.NumberU64() > curKeyBlock.T_Number() {
		s.currentView.LeaderIndex = 0
		s.currentView.NoDone = true
	}
	log.Debug("updateCurrentView", "TxNumber", s.currentView.TxNumber, "KeyNumber", s.currentView.KeyNumber, "LeaderIndex", s.currentView.LeaderIndex, "NoDone", s.currentView.NoDone)
	if fromKeyBlock || (s.currentView.TxNumber >= s.waittingView.TxNumber && s.currentView.KeyNumber >= s.waittingView.KeyNumber) || curBlock.BlockType() == types.Key_Block {
		// Canonical imports continue while mining is stopped, but they must not
		// restart the pacemaker or enter a new view until start has completed.
		// On a scheduled rotation the pacemaker queues NewView after it
		// has selected the next leader. Do not race it with a normal view.
		n := curBlock.NumberU64() - curKeyBlock.T_Number()
		if s.consensusReady() && (n == 0 || n%params.KeyblockPerTxBlocks != 0) {
			s.sendNewViewMsg(s.currentView.TxNumber)
		}
		s.waittingView.KeyNumber = s.currentView.KeyNumber
		s.waittingView.TxNumber = s.currentView.TxNumber
	}
}

func (s *Service) GetCurrentView() *bftview.View {
	s.muCurrentView.Lock()
	defer s.muCurrentView.Unlock()
	v := s.currentView
	return &v
}

func (s *Service) getBestCandidate(refresh bool) *types.Candidate {
	return s.keyService.getBestCandidate(refresh)
}

// Send new view when new block done
func (s *Service) sendNewViewMsg(curN uint64) {
	if s.consensusReady() {
		s.enqueueNewViewMsg(curN)
	}
}

func (s *Service) enqueueNewViewMsg(curN uint64) {
	if bftview.IamMember() >= 0 && curN >= s.bc.CurrentBlockN() {
		s.enqueueHotStuff(&hotstuffMsg{sid: nil, lastN: curN, hMsg: &hotstuff.HotstuffMessage{Code: hotstuff.MsgStartNewView, Number: curN}})
	}
}

// Set next leader by prescribed rules
func (s *Service) setNextLeader(isDone bool) {
	s.muCurrentView.Lock()
	defer s.muCurrentView.Unlock()

	if isDone {
		s.currentView.LeaderIndex = s.keyService.getNextLeaderIndex(0)
	} else {
		s.currentView.LeaderIndex = s.keyService.getNextLeaderIndex(s.currentView.LeaderIndex)
	}
	s.currentView.NoDone = !isDone
	log.Info("setNextLeader", "isDone", isDone, "index", s.currentView.LeaderIndex)

	s.waittingView.TxNumber = s.currentView.TxNumber + 1
	s.waittingView.KeyNumber = s.currentView.KeyNumber + 1
	// A timeout is tentative. In an Ex-Committee epoch a returning
	// leader can still finalize this slot with the original quorum.
	// An authenticated normal block then also releases the local wait.
	if !isDone && s.keyService.config.ExActive(s.currentView.KeyNumber) {
		s.waittingView.KeyNumber = s.currentView.KeyNumber
	}
}

func (s *Service) procBlockDone(block *types.Block) {
	var keyblock *types.KeyBlock
	beKeyBlock := false
	if block.BlockType() == types.Key_Block {
		keyblock = types.DecodeToKeyBlock(block.KeyInfo())
	}

	if keyblock != nil {
		beKeyBlock = true
		if ex := s.netService.ex; ex != nil && keyblock.BlockType() == types.ExReconfig {
			ex.cancelOldView(block.NumberU64())
		}
		log.Info("@KeyBlockDone", "number", keyblock.NumberU64(), "T_number", keyblock.T_Number())
		// A new member needs the public roster before updateCommittee
		// checks membership and fills in the addresses received over RNet.
		s.saveCommittee(keyblock)
		s.applyPQHead(keyblock)
		s.updateCommittee(keyblock)
		s.updateCurrentView(block, keyblock, true)
		s.keyService.clearCandidate(keyblock)
	} else {
		log.Info("@TxBlockDone", "number", block.NumberU64(), "keyhash", block.KeyHash())
		s.updateCommittee(nil)
		s.updateCurrentView(block, keyblock, false)
		keyblock = s.kbc.CurrentBlock()
		//s.txPool.RemoveBatch(block.Transactions())
	}

	s.netService.procBlockDone(block.NumberU64(), keyblock.NumberU64())
	if beKeyBlock && s.netService.audit != nil {
		s.netService.audit.notify()
	}
	if keyblock != nil {
		s.kbc.PostBlock(keyblock)
	}
	s.schedulePendingRetry(pendingTarget(block.NumberU64()))
	if s.consensusReady() {
		s.pacetMakerTimer.procBlockDone(block, keyblock, beKeyBlock)
	}
}

type consensusStartHooks struct {
	startTransport func()
	stopTransport  func()
	setRunning     func(bool)
	replayPending  func() error
	startConsensus func()
}

func runConsensusStart(hooks consensusStartHooks) error {
	hooks.startTransport()
	hooks.setRunning(true)
	if err := hooks.replayPending(); err != nil {
		hooks.setRunning(false)
		hooks.stopTransport()
		return err
	}
	hooks.startConsensus()
	return nil
}

// replayPendingSynchronouslyLocked requires muProtocol to be held.
func (s *Service) replayPendingSynchronouslyLocked() error {
	targetN := pendingTarget(s.bc.CurrentBlockN())
	for {
		if scheduled := atomic.SwapUint64(&s.pendingRetryN, 0); scheduled > targetN {
			targetN = scheduled
		}
		if current := pendingTarget(s.bc.CurrentBlockN()); current > targetN {
			targetN = current
		}
		if err := s.protocolMng.RetryPending(targetN); err != nil {
			s.schedulePendingRetry(targetN)
			return fmt.Errorf("retry pending HotStuff messages at target %d: %w", targetN, err)
		}
		if atomic.LoadUint64(&s.pendingRetryN) == 0 {
			return nil
		}
	}
}

// A candidate needs RNet for the existing port check and committee updates.
// This state must never wake the BLS pacemaker or replay BLS votes.
const pqCandidateRunning int32 = 2

func (s *Service) isPQCandidate() bool {
	return atomic.LoadInt32(&s.runningState) == pqCandidateRunning
}

func (s *Service) armPQKey(h *types.KeyBlockHeader, key *mldsa.PrivateKey) error {
	s.muSigner.Lock()
	defer s.muSigner.Unlock()
	if !s.consensusReady() || s.kbc.CurrentBlock().Hash() != h.Hash() || s.kbc.Config().PQMiningActive(h.NumberU64()) {
		return types.ErrUnknownAncestor
	}
	s.pqKey = key
	return nil
}

// Called only after both heads have been installed. The last BLS roster
// remains readable by hash, and setEtherbase is never overwritten here.
func (s *Service) applyPQHead(head *types.KeyBlock) {
	if !s.kbc.Config().PQMiningActive(head.NumberU64()) {
		return
	}
	s.muSigner.Lock()
	defer s.muSigner.Unlock()
	if (!s.isRunning() && !s.isPQCandidate()) || s.kbc.CurrentBlock().Hash() != head.Hash() {
		return
	}
	s.protocolMng.UpdateKeyPair(nil)
	old := bftview.GetServerInfo(bftview.PublicKey)
	if s.kbc.Config().PQTransitionParent(head.NumberU64()-1) && !pq.ValidPublicKey(old) {
		log.Info("CypherBFT PQ upgrade activated", "height", head.NumberU64())
		log.Info("Consensus signature", "scheme", "ML-DSA-44", "height", head.NumberU64())
		log.Info("BLS consensus signing disabled", "height", head.NumberU64())
		parent := s.kbc.GetBlock(head.ParentHash(), head.NumberU64()-1)
		var public []byte
		if parent != nil && s.pqKey != nil {
			if state, err := s.kbc.EnrollmentAt(parent.Header()); err == nil &&
				bytes.Equal(state.Public(old), s.pqKey.PublicKey().Bytes()) {
				public = s.pqKey.PublicKey().Bytes()
			}
		}
		if len(public) == 0 {
			s.pqKey = nil
			s.miningAddr = common.Address{}
			log.Warn("PQ activation: no matching unlocked validator wallet, voting disabled")
		} else {
			s.miningAddr = pq.Address(public)
		}
		bftview.SetServerInfo(s.netService.serverAddress, common.HexString(public))
		if s.setMiningKey != nil {
			s.setMiningKey(public)
		}
	}
	// The same unlocked wallet follows a candidate into the committee and
	// returns to mining after removal, without restarting RNet.
	if s.pqKey != nil && common.HexString(s.pqKey.PublicKey().Bytes()) == bftview.GetServerInfo(bftview.PublicKey) && bftview.IamMember() >= 0 {
		s.setRunState(1)
	} else {
		s.setRunState(pqCandidateRunning)
		s.pacetMakerTimer.stop()
	}
}

func (s *Service) startPQCandidate(addr common.Address, key *mldsa.PrivateKey) error {
	return s.startMining(&common.NodeConfig{Public: common.HexString(key.PublicKey().Bytes()), Coinbase: addr.Hex()}, key)
}

// call by miner.start
func (s *Service) start(config *common.NodeConfig) error {
	return s.startMining(config, nil)
}

func (s *Service) startMining(config *common.NodeConfig, key *mldsa.PrivateKey) error {
	s.muLifecycle.Lock()
	defer s.muLifecycle.Unlock()
	parent := s.kbc.CurrentBlock()
	if key == nil && s.kbc.Config().PQMiningActive(parent.NumberU64()) {
		return fmt.Errorf("Ed25519 mining is disabled after PQ activation")
	}
	if key == nil && s.isRunning() {
		return nil
	}
	if s.isPQCandidate() || s.isRunning() {
		return fmt.Errorf("miner already running")
	}
	var candidate bool
	if key != nil {
		cm, err := s.kbc.PQMiningCommittee(parent)
		if err != nil {
			return err
		}
		member, _ := cm.Get(config.Public, bftview.PublicKey)
		candidate = member == nil
	}
	atomic.StoreInt32(&s.startingState, 1)
	// Wait for a message that was already in HandleMessage when startup began.
	// The queue loop observes startingState and cannot enter again while this
	// lock is held, making the retained-message replay a true startup barrier.
	s.muProtocol.Lock()
	defer func() {
		atomic.StoreInt32(&s.startingState, 0)
		s.muProtocol.Unlock()
	}()

	if s.kbc.CurrentBlock().Hash() != parent.Hash() {
		return types.ErrUnknownAncestor
	}
	if key == nil {
		secret := new(bls.SecretKey)
		if secret.DeserializeHexStr(config.Private) != nil || secret.IsEqual(new(bls.SecretKey)) ||
			secret.GetPublicKey().SerializeToHexStr() != config.Public {
			return hotstuff.ErrInvalidPublicKey
		}
		s.protocolMng.UpdateKeyPair(secret)
	} else if s.protocolMng != nil {
		s.protocolMng.UpdateKeyPair(nil)
	}
	s.muSigner.Lock()
	s.pqKey = key
	s.miningAddr = common.HexToAddress(config.Coinbase)
	s.muSigner.Unlock()
	bftview.SetServerInfo(s.netService.serverAddress, config.Public)
	if config.Coinbase != "" {
		bftview.SetServerCoinBase(common.HexToAddress(config.Coinbase))
	}
	if candidate {
		s.setRunState(pqCandidateRunning)
		s.netService.StartStop(true)
		return nil
	}
	if bftview.IamMember() >= 0 {
		s.updateCommittee(nil)
	}
	// Refresh the canonical view while stopped. The transport and application
	// must then be running for retained messages to replay successfully.
	s.updateCurrentView(nil, nil, false)
	var relay *exFrame
	if ex := s.netService.ex; ex != nil && s.kbc.Config().ExActive(parent.NumberU64()) {
		var err error
		if relay, err = ex.restoreRotation(); err != nil {
			s.releaseSigners()
			return fmt.Errorf("restore Ex-Committee vote: %w", err)
		}
	}

	err := runConsensusStart(consensusStartHooks{
		startTransport: func() {
			s.netService.StartStop(true)
		},
		stopTransport: func() {
			s.pacetMakerTimer.stop()
			s.netService.StartStop(false)
		},
		setRunning: func(running bool) {
			if running {
				s.setRunState(1)
			} else {
				s.setRunState(0)
			}
		},
		replayPending: s.replayPendingSynchronouslyLocked,
		startConsensus: func() {
			head := s.bc.CurrentBlock()
			if relay != nil && relay.Parent == head.Hash() {
				log.Info("Relaying stored rotation QC", "number", head.NumberU64()+1)
				s.netService.ex.offer(exInput{local: true, frame: relay})
			} else {
				s.enqueueNewViewMsg(head.NumberU64())
			}
			if bftview.IamMember() >= 0 {
				s.pacetMakerTimer.start()
			}
		},
	})
	if err != nil {
		s.releaseSigners()
		return fmt.Errorf("cannot start reconfig service: %w", err)
	}
	return nil
}

func (s *Service) releaseSigners() {
	s.muSigner.Lock()
	defer s.muSigner.Unlock()
	s.setRunState(0)
	s.pqKey = nil
	s.miningAddr = common.Address{}
	if s.protocolMng != nil {
		s.protocolMng.UpdateKeyPair(nil)
	}
}

func (s *Service) stop() {
	// Signal blocked sends before waiting for startup replay or enrollment.
	s.netService.cancelSends()
	s.muLifecycle.Lock()
	defer s.muLifecycle.Unlock()

	s.muProtocol.Lock()
	defer s.muProtocol.Unlock()
	if s.isPQCandidate() || s.isRunning() {
		s.releaseSigners()
		if s.pacetMakerTimer != nil {
			s.pacetMakerTimer.stop()
		}
		s.netService.StartStop(false)
	}
}

func (s *Service) isRunning() bool {
	log.Info("service isRunning check")
	return atomic.LoadInt32(&s.runningState) == 1
}

func (s *Service) consensusReady() bool {
	return atomic.LoadInt32(&s.runningState) == 1 && atomic.LoadInt32(&s.startingState) == 0
}

func (s *Service) printAllStatus() {
	s.netService.netBlocks(nil)
	s.netService.muIdMap.Lock()
	acks := make(map[string]*ackInfo, len(s.netService.ackMap))
	for addr, info := range s.netService.ackMap {
		acks[addr] = info
	}
	s.netService.muIdMap.Unlock()
	for addr, a := range acks {
		si := network.NewServerIdentity(addr)
		log.Info("ackInfo", "addr", addr, "id", si.ID)
		if a != nil {
			var sending int32
			if a.isSending != nil {
				sending = atomic.LoadInt32(a.isSending)
			}
			log.Info("ackInfo", "ackTm", a.ackTime(), "sendTm", a.sendTime(), "isSending", sending)
		}
	}
}

func (s *Service) setRunState(state int32) {
	atomic.StoreInt32(&s.runningState, state)
}

// leaderHeartbeatPeer returns the remote endpoint monitored by the pacemaker.
// heartBeat_Loop never probes this node. Its own stale ACK must not cause an
// early view change, but the normal idle rotation must still run.
func (s *Service) leaderHeartbeatPeer() string {
	mb := bftview.GetCurrentMember()
	i := s.GetCurrentView().LeaderIndex
	if mb == nil || i >= uint(len(mb.List)) || mb.List[i] == nil {
		return ""
	}
	leader := mb.List[i]
	if IsSelf(leader.Address) && leader.Public == bftview.GetServerInfo(bftview.PublicKey) {
		return ""
	}
	return leader.Address
}

func (s *Service) LeaderAckTime() time.Time {
	if addr := s.leaderHeartbeatPeer(); addr != "" {
		return s.netService.GetAckTime(addr)
	}
	return time.Now()
}

func (s *Service) ResetLeaderAckTime() {
	if addr := s.leaderHeartbeatPeer(); addr != "" {
		s.netService.ResetAckTime(addr)
	}
}

func (s *Service) Exceptions(blockNumber int64) []string {
	block := s.bc.GetBlockByNumber(uint64(blockNumber))
	if block == nil {
		return nil
	}
	cm := s.kbc.GetCommitteeByHash(block.KeyHash())
	if cfg := s.kbc.Config(); cfg.IsPublicTestnet() && cfg.Testnet.ExCommittee != nil && block.BlockType() == types.Key_Block {
		// Emergency approvals use the outgoing epoch's authority. Interpreting
		// the mask as ordinary votes can name the wrong missing validator.
		if k := types.DecodeToKeyBlock(block.KeyInfo()); k != nil && k.BlockType() == types.ExReconfig {
			x, err := s.kbc.ExCommitteeAt(s.kbc.GetBlockByHash(block.KeyHash()))
			if err != nil || x == nil {
				return nil
			}
			cm = x.Authority().List
		}
	}
	if cm == nil {
		return nil
	}
	indexs := hotstuff.MaskToExceptionIndexs(block.SignInfo().Exceptions, len(cm))
	if indexs == nil {
		return nil
	}
	var exs []string
	for _, i := range indexs {
		exs = append(exs, cm[i].CoinBase)
	}
	return exs
}

func (s *Service) TakePartInBlocks(address common.Address, checkKeyNumber int64) []string {
	coinbase := strings.ToLower(address.String())
	coinbase = coinbase[2:] //del 0x
	if checkKeyNumber < 0 || uint64(checkKeyNumber) > s.kbc.CurrentBlockN() {
		return nil
	}

	keyNumber := uint64(checkKeyNumber)
	keyblock := s.kbc.GetBlockByNumber(keyNumber)
	if keyblock == nil {
		return nil
	}
	c := bftview.LoadMember(keyNumber, keyblock.Hash(), false)
	if c == nil {
		return nil
	}
	isMember := false
	memberI := 0
	for i, r := range c.List {
		ss := strings.ToLower(r.CoinBase)
		if strings.HasPrefix(ss, "0x") {
			ss = ss[2:]
		}
		if ss == coinbase {
			isMember = true
			memberI = i
			break
		}
	}
	if !isMember {
		return nil
	}
	var takePartInNumberList []string

	fromN := keyblock.T_Number() + 1
	toN := uint64(0)
	if keyNumber == s.kbc.CurrentBlockN() {
		toN = s.bc.CurrentBlockN()
	} else {
		nextkeyblock := s.kbc.GetBlockByNumber(keyNumber + 1)
		toN = nextkeyblock.T_Number()
	}
	if toN < fromN {
		return nil
	}
	n := len(c.List)
	for i := fromN; i <= toN; i++ {
		block := s.bc.GetBlockByNumber(i)
		if block == nil {
			return nil
		}
		indexs := hotstuff.MaskToExceptionIndexs(block.SignInfo().Exceptions, n)
		if indexs == nil {
			takePartInNumberList = append(takePartInNumberList, strconv.FormatInt(int64(i), 10))
			continue
		}
		isException := false
		for _, j := range indexs {
			if j == memberI {
				isException = true
				break
			}
		}
		if !isException {
			takePartInNumberList = append(takePartInNumberList, strconv.FormatInt(int64(i), 10))
		}
	}

	return takePartInNumberList
}

func (s *Service) SwitchOK() bool {
	fromN := int(s.kbc.CurrentBlockN() - uint64(bftview.GetServerCommitteeLen()/3+1))
	if fromN <= 0 {
		return true
	}
	keyblock := s.kbc.GetBlockByNumber(uint64(fromN))
	if s.bc.CurrentBlockN()-keyblock.T_Number() > 0 {
		return true
	}
	return false
}

const (
	quicBLSDomain = "Cypherium/RNet/BLS/v1"
	quicPQDomain  = "Cypherium/RNet/ML-DSA-44/v1"
)

// Authorize an ephemeral transport certificate. This signature is never a
// vote. The transport follows the confirmed roster, including at the first
// ML-DSA-signed key block, which is still delivered to the BLS roster.
func (s *Service) signQUIC(id network.QUICIdentity, digest []byte) ([]byte, error) {
	s.muSigner.Lock()
	defer s.muSigner.Unlock()
	if id != s.netService.quicIdentity() {
		return nil, types.ErrInvalidSignature
	}
	if id.Public == "" {
		return nil, nil // Unlocked mining keys are not required to check a candidate port.
	}
	if s.kbc.Config().PQMiningActive(s.kbc.CurrentBlockN()) {
		if s.pqKey == nil || common.HexString(s.pqKey.PublicKey().Bytes()) != id.Public {
			return nil, types.ErrInvalidSignature
		}
		return s.pqKey.Sign(nil, digest, &mldsa.Options{Context: quicPQDomain})
	}
	if sig := s.protocolMng.SignHash(append([]byte(quicBLSDomain), digest...)); len(sig) > 0 {
		return sig, nil
	}
	return nil, types.ErrInvalidSignature
}

func verifyQUICSignature(public string, digest, sig []byte) bool {
	if public == "" {
		return len(sig) == 0
	}
	if len(public) == 2*mldsa.MLDSA44PublicKeySize {
		raw, err := hex.DecodeString(public)
		if err != nil || common.HexString(raw) != public {
			return false
		}
		key, err := mldsa.NewPublicKey(mldsa.MLDSA44(), raw)
		return err == nil && mldsa.Verify(key, digest, sig, &mldsa.Options{Context: quicPQDomain}) == nil
	}
	var key bls.PublicKey
	var proof bls.Sign
	return len(sig) > 0 && len(public) <= 256 && len(sig) <= 128 &&
		key.DeserializeHexStr(public) == nil && !key.IsEqual(new(bls.PublicKey)) && key.SerializeToHexStr() == public &&
		proof.Deserialize(sig) == nil && !proof.IsEqual(new(bls.Sign)) && bytes.Equal(proof.Serialize(), sig) &&
		proof.VerifyHash(&key, crypto.Keccak256([]byte(quicBLSDomain), digest))
}
