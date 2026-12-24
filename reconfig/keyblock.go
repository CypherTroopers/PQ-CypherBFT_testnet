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

// Package reconfig implements Cypherium reconfiguration.
package reconfig

import (
	"fmt"
	"math"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/consensus"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/log"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/reconfig/hotstuff"
)

type keyService struct {
	enrollment      enrollmentPool
	s               serviceI
	muBestCandidate sync.Mutex
	bestCandidate   *types.Candidate
	candidatepool   *core.CandidatePool
	bc              *core.BlockChain
	kbc             *core.KeyBlockChain
	engine          consensus.Engine
	config          *params.ChainConfig
}

func newKeyService(s serviceI, backend *ReconfigBackend, config *params.ChainConfig) *keyService {
	keyS := new(keyService)
	keyS.s = s
	keyS.candidatepool = backend.CandidatePool()
	keyS.bc = backend.BlockChain()
	keyS.kbc = backend.KeyBlockChain()
	keyS.engine = backend.Engine()
	keyS.config = config
	return keyS
}

// Verify keyblock. prepareView is the view authenticated by the Prepare high
// QC; it must not be replaced by the replica's mutable local pacemaker view.
func (keyS *keyService) verifyKeyBlock(keyblock *types.KeyBlock, bestCandi *types.Candidate, prepareView *bftview.View) error { //
	log.Info("@verifyKeyBlock", "number", keyblock.NumberU64())
	kbc := keyS.kbc
	h := keyblock.Header()
	if len(h.PQRegistrations) != 0 {
		if prepareView == nil || h.ParentHash != prepareView.KeyHash || h.ParentHash != kbc.CurrentBlock().Hash() {
			return types.ErrInvalidCommittee
		}
		if err := kbc.ValidateRegistrations(h); err != nil {
			return err
		}
	}
	parent := kbc.CurrentBlock()
	native := keyS.config.PQConsensusActive(parent.NumberU64(), true)
	var prepareCommittee *bftview.Committee
	if native {
		if prepareView == nil || prepareView.KeyHash != parent.Hash() || prepareView.KeyNumber != parent.NumberU64() ||
			!keyblock.Number().IsUint64() || keyblock.NumberU64() == 0 || keyblock.NumberU64()-1 != parent.NumberU64() ||
			keyblock.ParentHash() != parent.Hash() || keyblock.T_Number() != keyS.bc.CurrentBlockN() {
			return types.ErrInvalidCommittee
		}
		if keyS.config.PQFromGenesis() {
			tip := keyS.bc.CurrentBlock()
			if prepareView.TxHash != tip.Hash() || prepareView.TxNumber != tip.NumberU64() {
				return types.ErrInvalidCommittee
			}
			p, err := keyS.pqRotation(parent, tip, prepareView.LeaderIndex)
			if err != nil {
				return err
			}
			prepareCommittee = p.committee
			// A proposer cannot opt out of the selected replacement by
			// dropping the marker and recomputing a default committee.
			if keyblock.HasNewNode() {
				marked := keyblock.OutAddress(0) != keyblock.OutAddress(1)
				if marked != (p.target != "") || (marked && keyblock.OutPubKey() != p.target) {
					return types.ErrInvalidCommittee
				}
			}
		} else {
			var err error
			prepareCommittee, err = kbc.PQRotationCommittee(parent)
			if err != nil {
				return err
			}
		}
	} else if prepareView != nil {
		prepareCommittee = bftview.LoadMember(prepareView.KeyNumber, prepareView.KeyHash, false)
	}
	if err := verifyKeyBlockLeaderForCommittee(prepareView, prepareCommittee, keyblock.LeaderPubKey()); err != nil {
		return err
	}
	if keyblock.HasPoWWinner() {
		if !keyblock.HasNewNode() && !keyS.config.PQFromGenesis() {
			return types.ErrInvalidCommittee
		}
		if err := kbc.ValidateMiningCandidate(parent, bestCandi); err != nil {
			return err
		}
	}
	// A native candidate must also pass the full PoW and identity checks
	// when replaying the local leader's Prepare.
	if keyblock.LeaderPubKey() == bftview.GetServerInfo(bftview.PublicKey) && !native {
		curKeyblock := kbc.CurrentBlock()
		if keyblock.NumberU64() != curKeyblock.NumberU64()+1 {
			return fmt.Errorf("verifyKeyBlock,number is not %d", curKeyblock.NumberU64()+1)
		}
		if keyblock.ParentHash() != curKeyblock.Hash() {
			//log.Error("verifyKeyBlock", "Non contiguous consensus prevhash", keyblock.ParentHash(), "currenthash", curKeyblock.Hash())
			return fmt.Errorf("verifyKeyBlock,Non contiguous key block's hash")
		}
		return nil
	}

	var newNode *common.Cnode
	if keyblock.HasNewNode() {
		newNode = &common.Cnode{
			Address:  net.IP(bestCandi.IP).String() + ":" + strconv.Itoa(bestCandi.Port),
			CoinBase: keyblock.InAddress(),
			Public:   keyblock.InPubKey(),
		}
	}

	if !native && kbc.HasBlock(keyblock.Hash(), keyblock.NumberU64()) { //First come from p2p
		log.Info("verifyKeyBlock exist!", "number", keyblock.NumberU64())
		mb := bftview.LoadMember(keyblock.NumberU64(), keyblock.Hash(), true)
		if mb == nil {
			mb, _ = bftview.GetCommittee(newNode, keyblock, true)
			if mb != nil {
				mb.Store(keyblock)
			}
		}

		if mb != nil {
			keyS.s.syncCommittee(mb, keyblock)
		}

		return nil
	}
	curKeyblock := keyS.kbc.CurrentBlock()
	if keyblock.NumberU64() != curKeyblock.NumberU64()+1 {
		return fmt.Errorf("verifyKeyBlock,number is not %d", curKeyblock.NumberU64()+1)
	}
	if keyblock.ParentHash() != curKeyblock.Hash() {
		//log.Error("verifyKeyBlock", "Non contiguous consensus prevhash", keyblock.ParentHash(), "currenthash", curKeyblock.Hash())
		return fmt.Errorf("verifyKeyBlock,Non contiguous key block's hash")
	}
	if keyblock.T_Number() != keyS.bc.CurrentBlockN() {
		return fmt.Errorf("verifyKeyBlock, T_Number is not current, cur tx number:%d, k_t_number:%d", keyS.bc.CurrentBlockN(), keyblock.T_Number())
	}
	if keyblock.InAddress() == "" || keyblock.InPubKey() == "" || keyblock.LeaderPubKey() == "" || keyblock.LeaderAddress() == "" {
		return fmt.Errorf("verifyKeyBlock,in or leader public key is empty")
	}

	if !keyblock.TypeCheck(kbc.CurrentBlock().T_Number()) {
		return fmt.Errorf("verifyKeyBlock, check failed, current keynumber:%d,keyblock T_Number:%d", kbc.CurrentBlockN(), keyblock.T_Number())
	}

	keyType := keyblock.BlockType()
	if keyblock.HasPoWWinner() {
		if bestCandi == nil {
			return fmt.Errorf("keyblock verify failed, pow reconfig need the best candidate")
		}
		bestCandi.KeyCandidate.BlockType = keyType
		//log.Info("keyblock verify", "keyblock.Header", keyblock.Header(), "bestCandi.Header", bestCandi.KeyCandidate)
		if keyblock.Header().HashWithCandi() != bestCandi.KeyCandidate.HashWithCandi() {
			return fmt.Errorf("keyblock verify failed,best candidate's hash is not equal me")
		}
		if keyblock.InPubKey() != bestCandi.PubKey || keyblock.InAddress() != bestCandi.Coinbase {
			return fmt.Errorf("keyblock verify failed, best candidate in info is not correct")
		}

		best := keyS.getBestCandidate(false)
		if best != nil && best.KeyCandidate.Nonce.Uint64() < bestCandi.KeyCandidate.Nonce.Uint64() { //compare best with local
			return fmt.Errorf("keyblock verify failed, not the best, my nonce is less than leader")
		}
		//verify bestCandi's MixDigest,Nonce with ip
		err := keyS.engine.VerifyCandidate(keyS.kbc, bestCandi)
		if err != nil {
			return err //fmt.Errorf("keyblock verify failed,candidate pow verification failed!")
		}
	} else if keyType == types.TimeReconfig {
		//
	} else if keyType == types.PaceReconfig {
		//
	} else {
		return fmt.Errorf("verifyKeyBlock,error BlockType:%d", keyblock.BlockType())
	}

	var mb *bftview.Committee
	var outer *common.Cnode
	if native {
		var address string
		if newNode != nil {
			address = newNode.Address
		}
		var err error
		mb, err = kbc.DerivePQCommittee(keyblock, address)
		if err != nil {
			return err
		}
		if keyblock.HasNewNode() {
			outer, _ = prepareCommittee.Get(keyblock.OutPubKey(), bftview.PublicKey)
		}
	} else {
		mb, outer = bftview.GetCommittee(newNode, keyblock, true)
	}
	if mb == nil {
		return fmt.Errorf("keyblock verify failed, can't get new committee")
	}
	if keyblock.CommitteeHash() != mb.RlpHash() {
		return fmt.Errorf("keyblock verify failed, chash:%x, block hash:%x", mb.RlpHash(), keyblock.CommitteeHash())
	}

	if keyblock.HasNewNode() {
		if outer == nil {
			return fmt.Errorf("keyblock verify failed, PowReconfig or PacePowReconfig should has outer")
		}
		outAddress := keyblock.OutAddress(0)
		isBadAddress := false
		if outAddress == "" {
			return types.ErrInvalidCommittee
		}
		if outAddress[0] == '*' {
			outAddress = outAddress[1:]
			isBadAddress = true
		}
		if outer.CoinBase != outAddress || outer.Public != keyblock.OutPubKey() {
			return fmt.Errorf("keyblock verify failed, outer is not correct,outer=%s,my outer=%s", outAddress, outer.CoinBase)
		}
		if isBadAddress && !keyS.config.PQFromGenesis() {
			badAddress := keyS.getBadAddress()
			if outer.CoinBase != badAddress {
				return fmt.Errorf("keyblock verify failed, outer is not correct,outer =%s, badAddress=%s", outAddress, badAddress)
			}
		}
	}

	if mb.Leader().CoinBase != keyblock.LeaderAddress() || mb.Leader().Public != keyblock.LeaderPubKey() {
		return fmt.Errorf("keyblock verify failed, leader is not correct")
	}
	// A winner without a seat was checked against the sealed candidate
	// above. DerivePQCommittee also checked the complete rotated roster.
	rewardOnly := keyblock.HasPoWWinner() && !keyblock.HasNewNode()
	if !rewardOnly && (mb.In().CoinBase != keyblock.InAddress() || mb.In().Public != keyblock.InPubKey()) {
		return fmt.Errorf("keyblock verify failed, in is not correct")
	}
	if bftview.InRescueMode(keyblock.NumberU64(), keyblock.Hash()) {
		bftview.ClearRescueMode()
		log.Info("Rescue mode cleared after processing block",
			"number", keyblock.NumberU64())
	}
	if bftview.LoadMember(keyblock.NumberU64(), keyblock.Hash(), true) == nil {
		mb.Store(keyblock)
	}
	keyS.s.syncCommittee(mb, keyblock)

	return nil
}

func verifyKeyBlockLeaderForCommittee(prepareView *bftview.View, committee *bftview.Committee, leaderPublicKey string) error {
	if prepareView == nil {
		return fmt.Errorf("verifyKeyBlock, Prepare view is nil")
	}
	if committee == nil {
		return fmt.Errorf("verifyKeyBlock, committee for authenticated Prepare view is missing")
	}
	_, index := committee.Get(leaderPublicKey, bftview.PublicKey)
	if index < 0 {
		return fmt.Errorf("verifyKeyBlock, leader is not in authenticated Prepare committee")
	}
	return verifyKeyBlockLeaderIndex(prepareView, index)
}

func verifyKeyBlockLeaderIndex(prepareView *bftview.View, keyBlockLeaderIndex int) error {
	if prepareView == nil {
		return fmt.Errorf("verifyKeyBlock, Prepare view is nil")
	}
	if keyBlockLeaderIndex != int(prepareView.LeaderIndex) {
		return fmt.Errorf("verifyKeyBlock,leaderindex(%d) error, nowIndex:%d", prepareView.LeaderIndex, keyBlockLeaderIndex)
	}
	return nil
}

// Try to change committee and proposal a new keyblock
func (keyS *keyService) tryProposalChangeCommittee(leaderIndex uint, isDone bool) (*types.KeyBlock, *bftview.Committee, *types.Candidate, error) {
	log.Info("tryProposalChangeCommittee", "tx number", keyS.bc.CurrentBlockN(), "isDone", isDone, "leaderIndex", leaderIndex)
	curKeyBlock := keyS.kbc.CurrentBlock()
	curKNumber := curKeyBlock.Number()
	curKHash := curKeyBlock.Hash()
	var mb *bftview.Committee
	var badAddress string
	tip := keyS.bc.CurrentBlock()
	if keyS.config.PQFromGenesis() {
		p, err := keyS.pqRotation(curKeyBlock, tip, leaderIndex)
		if err != nil {
			return nil, nil, nil, err
		}
		mb, badAddress = p.committee, p.target
	} else {
		mb = bftview.GetCurrentMember()
		if mb == nil {
			return nil, nil, nil, fmt.Errorf("not found committee in keyblock number=%d", curKNumber)
		}
	}
	if !keyS.config.PQFromGenesis() && keyS.config.PQConsensusActive(curKeyBlock.NumberU64(), true) {
		eligible, err := keyS.kbc.PQSigningCommittee(curKeyBlock)
		if err != nil {
			return nil, nil, nil, err
		}
		if leaderIndex == 0 || leaderIndex >= uint(len(eligible.List)) || pq.Inactive(eligible.List[leaderIndex].Public) {
			return nil, nil, nil, types.ErrInvalidCommittee
		}
		mb, err = keyS.kbc.PQRotationCommittee(curKeyBlock)
		if err != nil {
			return nil, nil, nil, err
		}
	}
	mb = mb.Copy()
	header := &types.KeyBlockHeader{
		Number:     curKNumber.Add(curKNumber, common.Big1),
		ParentHash: curKHash,
		Difficulty: curKeyBlock.Difficulty(),
		Time:       uint64(time.Now().Unix()),
	}

	if keyS.config.PQRegistrationOpen(header.NumberU64()) {
		header.PQRegistrations = keyS.pendingRegistrations(curKeyBlock.Header(), mb.List)
	}

	var outerPublic, outerCoinBase string
	best := keyS.getBestCandidate(false)
	if best != nil && keyS.kbc.ValidateMiningCandidate(curKeyBlock, best) != nil {
		return nil, nil, nil, types.ErrInvalidCommittee
	}

	var reconfigType uint8
	if isDone {
		if best != nil {
			reconfigType = types.PowReconfig
		} else {
			reconfigType = types.TimeReconfig
		}
	} else {
		if best != nil {
			reconfigType = types.PacePowReconfig
		} else {
			reconfigType = types.PaceReconfig
		}
	}
	header.BlockType = reconfigType

	var winner *common.Cnode
	if best != nil {
		ck := best.KeyCandidate
		header.Time, header.Difficulty, header.MixDigest, header.Nonce = ck.Time, ck.Difficulty, ck.MixDigest, ck.Nonce
		winner = &common.Cnode{
			Address:  net.IP(best.IP).String() + ":" + strconv.Itoa(best.Port),
			CoinBase: best.Coinbase,
			Public:   best.PubKey,
		}
	}
	if winner != nil && (!keyS.config.PQFromGenesis() || keyS.kbc.CanJoinPQCommittee(mb, winner)) {
		var outer *common.Cnode
		if keyS.config.PQFromGenesis() {
			outer = mb.AddByPublicKey(winner, int(leaderIndex), badAddress)
		} else {
			badAddress = keyS.getBadAddress()
			outer = mb.Add(winner, int(leaderIndex), badAddress)
		}
		if outer == nil { //not new add
			return nil, nil, nil, fmt.Errorf("not new best candidate")
		}
		outerPublic, outerCoinBase = outer.Public, outer.CoinBase
		if badAddress != "" && keyS.seatID(outer) == badAddress {
			outerCoinBase = "*" + outerCoinBase
		}
	} else {
		mb.Add(nil, int(leaderIndex), "")
	}

	header.CommitteeHash = mb.RlpHash()
	header.T_Number = keyS.bc.CurrentBlockN()
	if keyS.config.PQFromGenesis() {
		if keyS.kbc.CurrentBlock().Hash() != curKHash || keyS.bc.CurrentBlock().Hash() != tip.Hash() {
			return nil, nil, nil, types.ErrUnknownAncestor
		}
		header.T_Number = tip.NumberU64()
	}
	in := mb.In()
	if winner != nil {
		in = winner
	}
	keyblock := types.NewKeyBlock(header)
	keyblock = keyblock.WithBody(in.Public, in.CoinBase, outerPublic, outerCoinBase, mb.Leader().Public, mb.Leader().CoinBase)
	log.Info("tryProposalChangeCommittee", "committeeHash", header.CommitteeHash, "leader", keyblock.LeaderPubKey(), "outerCoinBase", outerCoinBase)
	if !mb.Store(keyblock) && keyS.config.PQConsensusActive(header.NumberU64(), false) {
		return nil, nil, nil, types.ErrInvalidCommittee
	}
	return keyblock, mb, best, nil
}

const pqMissLimit = 3

// The last three certificates govern liveness, even across a rotation.
// The replacement score covers only the current key's original window.
type pqParticipation struct {
	committee      *bftview.Committee
	recent         map[string]int
	target         string
	previousLeader string
}

func (p *pqParticipation) canLead(index uint) bool {
	if index >= uint(len(p.committee.List)) {
		return false
	}
	pub := p.committee.List[index].Public
	if pq.Inactive(pub) || p.recent[pub] >= pqMissLimit {
		return false
	}
	// Seat zero proposes ordinary transactions. Only a new key leader
	// competes with the member reserved for replacement.
	return index == 0 || (pub != p.target && pub != p.previousLeader)
}

func (p *pqParticipation) nextLeader(after uint) uint {
	n := uint(len(p.committee.List))
	for offset := uint(1); offset <= n; offset++ {
		i := (after + offset) % n
		if i != 0 && p.canLead(i) {
			return i
		}
	}
	return 0
}

func (ks *keyService) pqRotation(key *types.KeyBlock, tip *types.Block, leader uint) (*pqParticipation, error) {
	p, err := ks.pqParticipation(key, tip, true)
	if err != nil {
		return nil, err
	}
	if leader == 0 || !p.canLead(leader) {
		return nil, types.ErrInvalidCommittee
	}
	return p, nil
}

// Start from an ordinary view unless it is time to rotate or the current
// leader has missed all three certificates. This also applies at restart.
func (ks *keyService) initialPQLeader(key *types.KeyBlock, tip *types.Block, scheduled bool) (uint, error) {
	p, err := ks.pqParticipation(key, tip, scheduled)
	if err != nil {
		return 0, err
	}
	if !scheduled {
		if p.canLead(0) {
			return 0, nil
		}
		p, err = ks.pqParticipation(key, tip, true)
		if err != nil {
			return 0, err
		}
	}
	next := p.nextLeader(0)
	if next == 0 {
		return 0, types.ErrInvalidCommittee
	}
	return next, nil
}

// Follow the committed transaction ancestry, using each header's signing
// roster. In particular the block carrying a key is signed by its parent.
// Ordinary views only need three headers. A key view also needs the term.
func (ks *keyService) pqParticipation(key *types.KeyBlock, tip *types.Block, rotation bool) (*pqParticipation, error) {
	cm, err := ks.kbc.PQMiningCommittee(key)
	if err != nil {
		return nil, err
	}
	if tip == nil || tip.NumberU64() < key.T_Number() {
		return nil, types.ErrUnknownAncestor
	}
	p := &pqParticipation{committee: cm, recent: make(map[string]int)}
	term := tip.NumberU64() - key.T_Number()
	window := min(tip.NumberU64(), uint64(pqMissLimit))
	if rotation {
		window = max(window, term)
	}
	misses := make(map[string]int)
	rosters := map[common.Hash]*bftview.Committee{key.Hash(): cm}
	h := tip.Header()
	for offset := uint64(0); offset < window; offset++ {
		if offset > 0 {
			h = ks.bc.GetHeader(h.ParentHash, tip.NumberU64()-offset)
			if h == nil {
				return nil, types.ErrUnknownAncestor
			}
		}
		voters := rosters[h.KeyHash]
		if voters == nil {
			signingKey := ks.kbc.GetBlockByHash(h.KeyHash)
			if signingKey == nil || signingKey.Hash() != h.KeyHash {
				return nil, types.ErrUnknownAncestor
			}
			voters, err = ks.kbc.PQMiningCommittee(signingKey)
			if err != nil {
				return nil, err
			}
			rosters[h.KeyHash] = voters
		}
		mask := h.SignInfo.Exceptions
		if len(mask) != (len(voters.List)+7)/8 {
			return nil, types.ErrInvalidSignature
		}
		for _, i := range hotstuff.MaskToExceptionIndexs(mask, len(voters.List)) {
			pub := voters.List[i].Public
			if offset < pqMissLimit {
				p.recent[pub]++
			}
			if rotation && offset < term {
				misses[pub]++
			}
		}
	}
	if !rotation {
		return p, nil
	}
	if term <= 10 {
		for _, member := range ks.config.GenCommittee {
			if misses[member.Public] > 0 {
				misses[member.Public]--
			}
		}
	}
	// Reserve the outgoing seat before choosing a leader. Only a
	// winning miner eligible for a seat can replace this signer.
	eligible, highest := cm.List, 0
	if outside := ks.kbc.NonTrustedAtLimit(cm); len(outside) != 0 {
		eligible, highest = outside, -1
	}
	// A strict comparison breaks ties in current roster order.
	for _, member := range eligible {
		if score := misses[member.Public]; score > highest {
			highest = score
			p.target = member.Public
		}
	}
	// Preserve the pacemaker's exclusion of the preceding timed-out leader.
	if key.BlockType() == types.PaceReconfig || key.BlockType() == types.PacePowReconfig {
		parent := ks.kbc.GetBlockByHash(key.ParentHash())
		if parent == nil {
			return nil, types.ErrUnknownAncestor
		}
		p.previousLeader = parent.LeaderPubKey()
	}
	return p, nil
}

func (keyS *keyService) getNextLeaderIndex(leaderIndex uint) uint {
	if keyS.config.PQFromGenesis() {
		p, err := keyS.pqParticipation(keyS.kbc.CurrentBlock(), keyS.bc.CurrentBlock(), true)
		if err != nil {
			log.Warn("Cannot select PQ leader", "err", err)
			return 0
		}
		return p.nextLeader(leaderIndex)
	}
	mb := bftview.GetCurrentMember()
	if mb == nil {
		return 1
	}

	committeeSize := len(mb.List)
	leaderIndex++
	if leaderIndex >= uint(committeeSize) {
		leaderIndex = 0
	}
	kbc := keyS.kbc
	curblock := kbc.CurrentBlock()
	curNumber := curblock.NumberU64()
	if curNumber == 0 {
		return leaderIndex
	}

	badNodes := make(map[string]bool)
	badAddr := keyS.getBadAddress()
	if badAddr != "" {
		badNodes[badAddr] = true
	}

	for loopi := 0; loopi < 3; loopi++ {
		if curblock.BlockType() == types.PaceReconfig || curblock.BlockType() == types.PacePowReconfig {
			curblock := kbc.GetBlockByHash(curblock.ParentHash())
			if curblock != nil {
				badNodes[curblock.LeaderAddress()] = true
			}
		}
	}

	if len(badNodes) > 0 {
		curNodes := kbc.GetCommitteeByNumber(curNumber)
		for i, r := range curNodes {
			if leaderIndex == uint(i) {
				if badNodes[keyS.seatID(r)] {
					leaderIndex = uint(i) + 1
					if leaderIndex == uint(committeeSize) {
						leaderIndex = 0
					}

				}
			}
		}
	}
	// A missing binding cannot lead the transition or a later PQ view.
	// Keep every seat in the denominator, even when skipping that leader.
	if keyS.config.PQConsensusActive(curNumber, true) {
		if voters, err := kbc.PQSigningCommittee(curblock); err == nil {
			// Index zero is the ordinary transaction leader. A timeout must
			// not turn a pending key proposal back into an ordinary BLS view.
			for i := 0; i < len(voters.List); i++ {
				if leaderIndex != 0 && !pq.Inactive(voters.List[leaderIndex].Public) {
					break
				}
				leaderIndex = (leaderIndex + 1) % uint(len(voters.List))
			}
		}
	}
	return leaderIndex
}

func (keyS *keyService) seatID(m *common.Cnode) string {
	if keyS.config.PQFromGenesis() {
		return m.Public
	}
	return m.CoinBase
}

// Newchain identifies a seat by PQ key. Proposal and Prepare use the same
// calculation with an explicit tip, propagating missing-history errors.
func (keyS *keyService) getBadAddress() string {
	if keyS.config.PQFromGenesis() {
		p, err := keyS.pqParticipation(keyS.kbc.CurrentBlock(), keyS.bc.CurrentBlock(), true)
		if err != nil {
			return ""
		}
		return p.target
	}
	mb := bftview.GetCurrentMember()
	if mb == nil {
		return ""
	}
	cmLen := len(mb.List)
	exps := make(map[int]int)

	fromN := keyS.kbc.CurrentBlock().T_Number() + 1
	ToN := keyS.bc.CurrentBlockN()
	if fromN > ToN {
		return ""
	}

	for i := fromN; i <= ToN; i++ {
		block := keyS.bc.GetBlockByNumber(uint64(i))
		if block == nil {
			return ""
		}
		si := block.SignInfo()
		indexs := hotstuff.MaskToExceptionIndexs(si.Exceptions, cmLen)
		if len(indexs) > 0 {
			for j := 0; j < len(indexs); j++ {
				exps[indexs[j]]++
			}
		}
	}

	genesisCm := keyS.config.GenCommittee
	isGenesis := func(addr string) bool {
		for _, r := range genesisCm {
			if keyS.seatID(&r) == addr {
				return true
			}
		}
		return false
	}

	ii := 0
	maxV := 0
	for i := 0; i < cmLen; i++ {
		v, ok := exps[i]
		if !ok {
			continue
		}

		if ToN-fromN < 10 && isGenesis(keyS.seatID(mb.List[i])) {
			v = v - 1
		}

		if v > maxV {
			maxV = v
			ii = i
		}
	}
	return keyS.seatID(mb.List[ii])
}

// Clear candidate in cache
func (keyS *keyService) clearCandidate(keyblock *types.KeyBlock) {
	keyS.muBestCandidate.Lock()
	defer keyS.muBestCandidate.Unlock()
	keyS.candidatepool.ClearObsolete(keyblock.Number())
	keyS.bestCandidate = nil
}

// Get the best candidate by lowest nonce
func (keyS *keyService) getBestCandidate(refresh bool) *types.Candidate {
	keyS.muBestCandidate.Lock()
	defer keyS.muBestCandidate.Unlock()

	if refresh {
		kNumber := keyS.kbc.CurrentBlockN() + 1
		if keyS.bestCandidate != nil && keyS.bestCandidate.KeyCandidate.Number.Uint64() != kNumber {
			keyS.bestCandidate = nil
		}
		contents := keyS.candidatepool.Content()
		if len(contents) > 0 {
			best := contents[0]
			if best.KeyCandidate.Number.Uint64() == kNumber {
				if keyS.bestCandidate == nil {
					keyS.bestCandidate = best
				} else if best.KeyCandidate.Nonce.Uint64() < keyS.bestCandidate.KeyCandidate.Nonce.Uint64() {
					keyS.bestCandidate = best
				}
			} else {
				log.Warn("getBestCandidate", "have not get the candidate keyNumber", keyS.kbc.CurrentBlockN(), "KeyCandidate number", best.KeyCandidate.Number.Uint64())
			}
		}
	} //end if refresh
	if keyS.bestCandidate != nil {
		if err := keyS.kbc.ValidateMiningCandidate(keyS.kbc.CurrentBlock(), keyS.bestCandidate); err != nil {
			keyS.bestCandidate = nil
			return nil
		}
		if bftview.GetMemberIndex(keyS.bestCandidate.PubKey) >= 0 {
			return nil
		}
	}
	return keyS.bestCandidate
}

// Set the best candidate by pow
func (keyS *keyService) setBestCandidate(bestCandidates []*types.Candidate) {
	bestNonce := uint64(math.MaxUint64)
	best := keyS.getBestCandidate(true)
	if best != nil {
		bestNonce = best.KeyCandidate.Nonce.Uint64()
	}
	parent := keyS.kbc.CurrentBlock()
	keyNumber := parent.NumberU64() + 1
	for _, cand := range bestCandidates {
		if keyS.kbc.ValidateMiningCandidate(parent, cand) != nil {
			continue
		}
		if keyS.config.PQConsensusActive(parent.NumberU64(), true) && keyS.engine.VerifyCandidate(keyS.kbc, cand) != nil {
			continue
		}
		ck := cand.KeyCandidate
		if ck.Number.Uint64() == keyNumber && ck.Nonce.Uint64() < bestNonce && bftview.GetMemberIndex(cand.PubKey) < 0 {
			bestNonce = ck.Nonce.Uint64()
			keyS.muBestCandidate.Lock()
			keyS.bestCandidate = cand
			keyS.muBestCandidate.Unlock()
		}
	}
}
