package core

import (
	"errors"
	"sync"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
)

type KeyBlockValidator struct {
	config *params.ChainConfig // Chain configuration options
	kbc    *KeyBlockChain      // Canonical block chain
}

// Rebuild the snapshot on restart or a different branch using the exact
// key ancestry, never a mutable list indexed by height or payout address.
type enrollmentCache struct {
	sync.Mutex
	hash  common.Hash
	state *pq.Enrollment
}

func (kbc *KeyBlockChain) enrollmentParent(child *types.KeyBlockHeader) (*types.KeyBlockHeader, error) {
	n := child.NumberU64() - 1
	parent := rawdb.ReadKeyHeader(kbc.db, child.ParentHash, n)
	if parent == nil || parent.Number == nil || !parent.Number.IsUint64() || parent.NumberU64() != n || parent.Hash() != child.ParentHash {
		return nil, types.ErrUnknownAncestor
	}
	return parent, nil
}

func applyRegistrations(cfg *params.ChainConfig, state *pq.Enrollment, parent, child *types.KeyBlockHeader) (*pq.Enrollment, error) {
	cm := bftview.LoadMember(parent.NumberU64(), child.ParentHash, false)
	if cm == nil {
		return nil, types.ErrInvalidCommittee
	}
	return state.Apply(cfg, parent, cm.List, child.PQRegistrations)
}

func (kbc *KeyBlockChain) EnrollmentAt(head *types.KeyBlockHeader) (*pq.Enrollment, error) {
	cfg := kbc.chainConfig
	if !cfg.HasPQRegistration() || cfg.CheckPQWindow() != nil || head == nil || head.Number == nil || !head.Number.IsUint64() || head.NumberU64() < cfg.PQRegistrationStartKeyHeight.Uint64()-1 {
		return nil, errors.New("PQ registration not configured or not yet available")
	}
	cache := &kbc.pqCache
	cache.Lock()
	defer cache.Unlock()
	var state *pq.Enrollment
	type step struct{ parent, child *types.KeyBlockHeader }
	var batch []step
	for cur := head; ; {
		hash := cur.Hash()
		if cache.state != nil && cache.hash == hash {
			state = cache.state
			break
		}
		if cur.NumberU64() == cfg.PQRegistrationStartKeyHeight.Uint64()-1 {
			state = pq.NewEnrollment(hash)
			break
		}
		parent, err := kbc.enrollmentParent(cur)
		if err != nil {
			return nil, err
		}
		if len(cur.PQRegistrations) > 0 {
			batch = append(batch, step{parent, cur})
		}
		cur = parent
	}
	for i := len(batch) - 1; i >= 0; i-- {
		var err error
		state, err = applyRegistrations(cfg, state, batch[i].parent, batch[i].child)
		if err != nil {
			return nil, err
		}
	}
	cache.hash, cache.state = head.Hash(), state
	return state, nil
}

// ValidateRegistrations is shared by Prepare, signed peer imports and canonical key insertion.
func (kbc *KeyBlockChain) ValidateRegistrations(h *types.KeyBlockHeader) error {
	if len(h.PQRegistrations) == 0 {
		return nil
	}
	if kbc == nil || h.Number == nil || !h.Number.IsUint64() || !kbc.chainConfig.PQRegistrationOpen(h.NumberU64()) {
		return errors.New("PQ registration outside key block window")
	}
	parent, err := kbc.enrollmentParent(h)
	if err != nil {
		return err
	}
	state, err := kbc.EnrollmentAt(parent)
	if err != nil {
		return err
	}
	_, err = applyRegistrations(kbc.chainConfig, state, parent, h)
	return err
}

// PQSigningCommittee translates the authenticated BLS roster for voting.
// During dual signing the key block itself still records the BLS identities.
func (kbc *KeyBlockChain) PQSigningCommittee(parent *types.KeyBlock) (*bftview.Committee, error) {
	if parent == nil {
		return nil, types.ErrUnknownAncestor
	}
	if kbc.Config().PQMiningActive(parent.NumberU64()) {
		return kbc.PQMiningCommittee(parent)
	}
	if !kbc.Config().PQConsensusActive(parent.NumberU64(), true) {
		return nil, types.ErrInvalidCommittee
	}
	stored, err := legacyVotingCommittee(parent)
	if err != nil {
		return nil, err
	}
	state, err := kbc.EnrollmentAt(parent.Header())
	if err != nil {
		return nil, err
	}
	return state.Translate(stored)
}

func legacyVotingCommittee(parent *types.KeyBlock) (*bftview.Committee, error) {
	stored := bftview.LoadMember(parent.NumberU64(), parent.Hash(), false)
	if stored == nil || len(stored.List) < 2 {
		return nil, types.ErrInvalidCommittee
	}
	for _, m := range stored.List {
		if m == nil {
			return nil, types.ErrInvalidCommittee
		}
	}
	if stored.RlpHash() != parent.CommitteeHash() {
		return nil, types.ErrInvalidCommittee
	}
	return stored, nil
}

// PQRotationCommittee keeps the BLS order and keys on chain through the
// last dual-signed key. The activation key rotates the translated seats.
func (kbc *KeyBlockChain) PQRotationCommittee(parent *types.KeyBlock) (*bftview.Committee, error) {
	if parent != nil && kbc.Config().PQDualActive(parent.NumberU64(), true) {
		return legacyVotingCommittee(parent)
	}
	return kbc.PQSigningCommittee(parent)
}

// PQViewVoters is shared by live HotStuff, block import and audit replay.
func (kbc *KeyBlockChain) PQViewVoters(parent *types.KeyBlock, view bftview.View) (*pq.Voters, error) {
	if parent == nil || view.KeyHash != parent.Hash() || view.KeyNumber != parent.NumberU64() || view.CommitteeHash != parent.CommitteeHash() {
		return nil, types.ErrInvalidCommittee
	}
	cm, err := kbc.PQSigningCommittee(parent)
	if err != nil {
		return nil, err
	}
	if kbc.Config().PQDualActive(view.KeyNumber, view.LeaderIndex != 0) {
		legacy := bftview.LoadMember(view.KeyNumber, view.KeyHash, false)
		return pq.NewDualVoters(kbc.Config(), view, cm, legacy)
	}
	return pq.NewVoters(kbc.Config(), view, cm)
}

// DerivePQCommittee verifies key-block membership during Prepare and sync.
// Only the live candidate supplies a routing address. It has no vote.
func (kbc *KeyBlockChain) DerivePQCommittee(block *types.KeyBlock, address string) (*bftview.Committee, error) {
	n := block.NumberU64()
	if n == 0 || !kbc.Config().PQConsensusActive(n-1, true) || len(block.Header().PQRegistrations) != 0 {
		return nil, types.ErrInvalidCommittee
	}
	parent := kbc.GetBlock(block.ParentHash(), n-1)
	if parent == nil || parent.NumberU64() != n-1 || parent.Hash() != block.ParentHash() {
		return nil, types.ErrUnknownAncestor
	}
	cm, err := kbc.PQRotationCommittee(parent)
	if err != nil {
		return nil, err
	}
	leader, index := cm.Get(block.LeaderPubKey(), bftview.PublicKey)
	if leader == nil || index <= 0 || pq.Inactive(leader.Public) || leader.CoinBase != block.LeaderAddress() {
		return nil, types.ErrInvalidCommittee
	}
	dual := kbc.Config().PQDualActive(n-1, true)
	if dual {
		signers, err := kbc.PQSigningCommittee(parent)
		if err != nil || pq.Inactive(signers.List[index].Public) {
			return nil, types.ErrInvalidCommittee
		}
	}
	next := cm.Copy()
	switch block.BlockType() {
	case types.TimeReconfig, types.PaceReconfig:
		if block.OutAddress(0) != "" || block.OutPubKey() != "" ||
			block.Nonce() != 0 || block.MixDigest() != (common.Hash{}) || block.Difficulty().Cmp(parent.Difficulty()) != 0 {
			return nil, types.ErrInvalidCommittee
		}
		next.Add(nil, index, "")
	case types.PowReconfig, types.PacePowReconfig:
		if kbc.Config().PQTransitionParent(n-1) || (dual && !pq.ValidBLSKey(block.InPubKey())) ||
			(!dual && !pq.ValidPublicKey(block.InPubKey())) ||
			!common.IsHexAddress(block.InAddress()) {
			return nil, types.ErrInvalidCommittee
		}
		in := &common.Cnode{Public: block.InPubKey(), CoinBase: block.InAddress(), Address: address}
		var out *common.Cnode
		if kbc.Config().PQFromGenesis() {
			if !pq.ValidRewardAddress(in.Public, in.CoinBase) {
				return nil, types.ErrInvalidCommittee
			}
			// A PoW winner without a seat is still the reward recipient in
			// the signed body. Only the leader may change in this case.
			if !kbc.CanJoinPQCommittee(cm, in) {
				if member, _ := cm.Get(in.Public, bftview.PublicKey); member != nil ||
					block.OutPubKey() != "" || block.OutAddress(0) != "" {
					return nil, types.ErrInvalidCommittee
				}
				next.Add(nil, index, "")
				if next.RlpHash() != block.CommitteeHash() {
					return nil, types.ErrInvalidCommittee
				}
				return next, nil
			}
			target := ""
			if block.OutAddress(0) != block.OutAddress(1) {
				target = block.OutPubKey()
			}
			out = next.AddByPublicKey(in, index, target)
			// Sync has no live candidate. Enforce the same direction of
			// exchange using the authenticated parent and actual outgoing key.
			if len(kbc.NonTrustedAtLimit(cm)) != 0 &&
				(target == "" || !kbc.IsTrustedMember(in) || kbc.IsTrustedMember(out)) {
				return nil, types.ErrInvalidCommittee
			}
		} else {
			out = next.Add(in, index, block.OutAddress(1))
		}
		if block.OutAddress(0) == "" || out == nil || out.Public != block.OutPubKey() || out.CoinBase != block.OutAddress(1) {
			return nil, types.ErrInvalidCommittee
		}
	default:
		return nil, types.ErrInvalidCommittee
	}
	if next.In().Public != block.InPubKey() || next.In().CoinBase != block.InAddress() ||
		next.RlpHash() != block.CommitteeHash() {
		return nil, types.ErrInvalidCommittee
	}
	return next, nil
}

func (kbc *KeyBlockChain) validateKeyMembership(block *types.KeyBlock) error {
	h := block.Header()
	if h.Number == nil || !h.Number.IsUint64() {
		return types.ErrInvalidCommittee
	}
	if err := kbc.ValidateRegistrations(h); err != nil {
		return err
	}
	if kbc.Config().PQConsensusActive(h.NumberU64(), false) {
		_, err := kbc.DerivePQCommittee(block, "")
		return err
	}
	return nil
}

// NewBlockValidator returns a new block validator which is safe for re-use
func NewKeyBlockValidator(config *params.ChainConfig, blockchain *KeyBlockChain) *KeyBlockValidator {
	validator := &KeyBlockValidator{
		config: config,
		kbc:    blockchain,
	}
	return validator
}

//ValidateKeyBlock,verify new keyblock
//All node rotations:1.Normal reconfig,witness=prvCommittee+new leader(input[0]);2.viewchange ,witness=prvCommittee
//2f+1 fixed，f node rotations:1.Normal reconfig,witness=prvCommittee;2.viewchange ,witness=prvCommittee
//Manual reconfig:witness= input
func (kbv *KeyBlockValidator) ValidateKeyBlock(block *types.KeyBlock) error {
	if err := kbv.kbc.validateKeyMembership(block); err != nil {
		return err
	}
	blockNumber := block.NumberU64()
	if kbv.kbc.HasBlock(block.Hash(), blockNumber) {
		return types.ErrKnownBlock
	}

	if !kbv.kbc.HasBlock(block.ParentHash(), blockNumber-1) {
		return types.ErrUnknownAncestor
	}
	/*
		//TxHash  verify
		mycommittee := &bftview.Committee{List: kbv.kbc.GetCommitteeByNumber(blockNumber - 1)}
		if mycommittee == nil || len(mycommittee.List) < 2 {
			return types.ErrInvalidCommittee
		}
		pubs := mycommittee.ToBlsPublicKeys(block.ParentHash())

		tmpBlock := block.CopyMe(nil, nil)
		m := make([]byte, 0)
		buff := bytes.NewBuffer(m)
		err := tmpBlock.EncodeRLP(buff)
		if err != nil {
			return err
		}
		//log.Info("key block", "Signatrue", block.Signatrue(), "exceptions", block.Exceptions(), "Bytes", buff.Bytes(), "pub", pubs)
		if !hotstuff.VerifySignature(block.Signatrue(), block.Exceptions(), buff.Bytes(), pubs, (len(pubs)+1)*2/3) {
			return types.ErrInvalidSignature
		}
	*/
	return nil
}
