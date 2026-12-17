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
	stored, err := kbc.legacyVotingCommittee(parent)
	if err != nil {
		return nil, err
	}
	state, err := kbc.EnrollmentAt(parent.Header())
	if err != nil {
		return nil, err
	}
	return state.Translate(stored)
}

// VotingCommitteeHash is the commitment for the next view. The hash inside
// the inherited parent header is historical and must never be changed.
func (kbc *KeyBlockChain) VotingCommitteeHash(parent *types.KeyBlock) common.Hash {
	if kbc.Config().IsPublicTestnet() && parent.NumberU64() == params.TestnetParentKey && parent.Hash() == params.TestnetParentKeyHash {
		return kbc.Config().Testnet.CommitteeHash
	}
	return parent.CommitteeHash()
}

func (kbc *KeyBlockChain) legacyVotingCommittee(parent *types.KeyBlock) (*bftview.Committee, error) {
	stored := bftview.LoadMember(parent.NumberU64(), parent.Hash(), false)
	if stored == nil || len(stored.List) < 2 {
		return nil, types.ErrInvalidCommittee
	}
	for _, m := range stored.List {
		if m == nil {
			return nil, types.ErrInvalidCommittee
		}
	}
	if stored.RlpHash() != kbc.VotingCommitteeHash(parent) {
		return nil, types.ErrInvalidCommittee
	}
	return stored, nil
}

// PQRotationCommittee keeps the BLS order and keys on chain through the
// last dual-signed key. The activation key rotates the translated seats.
func (kbc *KeyBlockChain) PQRotationCommittee(parent *types.KeyBlock) (*bftview.Committee, error) {
	if parent != nil && kbc.Config().PQDualActive(parent.NumberU64(), true) {
		return kbc.legacyVotingCommittee(parent)
	}
	return kbc.PQSigningCommittee(parent)
}

// PQViewVoters is shared by live HotStuff, block import and audit replay.
func (kbc *KeyBlockChain) PQViewVoters(parent *types.KeyBlock, view bftview.View) (*pq.Voters, error) {
	if parent == nil || view.KeyHash != parent.Hash() || view.KeyNumber != parent.NumberU64() || view.CommitteeHash != kbc.VotingCommitteeHash(parent) {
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
	if block.NumberU64() == 0 || !kbc.Config().PQConsensusActive(block.NumberU64()-1, true) {
		return nil, types.ErrInvalidCommittee
	}
	return kbc.deriveCommittee(block, address)
}

func (kbc *KeyBlockChain) requiresDerivedCommittee(height uint64) bool {
	return kbc.Config().PQConsensusActive(height, false) || (kbc.Config().IsPublicTestnet() && height > params.TestnetParentKey)
}

// RotatePoW is shared by the proposer, replicas and history replay.
// The caller supplies a private roster copy. Old rules can use a payout
// hint to remove a different seat. An Ex-Committee rotation always retires
// the previous leader, including when a timeout selected a later proposer.
func (kbc *KeyBlockChain) RotatePoW(parent uint64, cm *bftview.Committee, in *common.Cnode, index int, hint string) *common.Cnode {
	if !kbc.Config().PQIdentityActive(parent) {
		return cm.Add(in, index, hint)
	}
	if in == nil || index <= 0 || index >= len(cm.List) {
		return nil
	}
	if !kbc.Config().ExActive(parent) {
		return cm.AddByPublicKey(in, index, hint)
	}
	// Put the elected member first among the survivors. Add at index
	// one then replaces the old leader and checks for duplicate keys.
	leader := cm.List[index]
	copy(cm.List[2:index+1], cm.List[1:index])
	cm.List[1] = leader
	return cm.AddByPublicKey(in, 1, "")
}

func (kbc *KeyBlockChain) deriveCommittee(block *types.KeyBlock, address string) (*bftview.Committee, error) {
	n := block.NumberU64()
	active := kbc.Config().PQConsensusActive(n, false)
	if n == 0 || !kbc.requiresDerivedCommittee(n) || (active && len(block.Header().PQRegistrations) != 0) {
		return nil, types.ErrInvalidCommittee
	}
	parent := kbc.GetBlock(block.ParentHash(), n-1)
	if parent == nil || parent.NumberU64() != n-1 || parent.Hash() != block.ParentHash() {
		return nil, types.ErrUnknownAncestor
	}
	var cm *bftview.Committee
	var err error
	if active {
		cm, err = kbc.PQRotationCommittee(parent)
	} else {
		cm, err = kbc.legacyVotingCommittee(parent)
	}
	if err != nil {
		return nil, err
	}
	if block.BlockType() == types.ExReconfig {
		x, err := kbc.ExCommitteeAt(parent)
		if err != nil {
			return nil, err
		}
		return x.RecoveryMembers(block)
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
		if kbc.Config().PQTransitionParent(n-1) || ((dual || !active) && !pq.ValidBLSKey(block.InPubKey())) ||
			(active && !dual && !pq.ValidPublicKey(block.InPubKey())) ||
			!common.IsHexAddress(block.InAddress()) || block.OutAddress(0) == "" {
			return nil, types.ErrInvalidCommittee
		}
		// Historically even an ordinary retirement used the payout as a
		// search hint. Under the new rule only a marked removal can override
		// the default seat, and the hint is the signed outgoing public key.
		hint := block.OutAddress(1)
		if kbc.Config().PQIdentityActive(n - 1) {
			hint = ""
			if block.OutAddress(0) != block.OutAddress(1) {
				if kbc.Config().ExActive(n - 1) {
					return nil, types.ErrInvalidCommittee
				}
				hint = block.OutPubKey()
			}
		}
		if err := kbc.checkExAdmission(parent, block.InPubKey()); err != nil {
			return nil, err
		}
		in := &common.Cnode{Public: block.InPubKey(), CoinBase: block.InAddress(), Address: address}
		out := kbc.RotatePoW(n-1, next, in, index, hint)
		if out == nil || out.Public != block.OutPubKey() || out.CoinBase != block.OutAddress(1) {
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
	if h.BlockType == types.ExReconfig && (h.NumberU64() == 0 || !kbc.Config().ExActive(h.NumberU64()-1)) {
		return types.ErrInvalidCommittee
	}
	if kbc.requiresDerivedCommittee(h.NumberU64()) {
		_, err := kbc.deriveCommittee(block, "")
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
