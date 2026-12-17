// Ex-Committee is an opt-in consensus experiment on the snapshot fork.
// A confirmed key hash is the epoch. No wall clock, IP, peer count or
// operator-supplied list enters the historical membership decision.
package core

import (
	"bytes"
	"errors"
	"math/big"
	"slices"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/reconfig/hotstuff"
	"github.com/cypherium/cypher/rlp"
)

// ExCommittee is ordered by priority. A standby can never also have an
// ordinary vote. A recovery and a normal block compete for the same slot.
type ExCommittee struct {
	Key             *types.KeyBlock
	Active, Standby *bftview.Committee
	Retired         []uint64
	// A certified standby loss switches both policies to oldest first
	// during the remaining recovery window. Never infer it from peer counts.
	Vacancy bool
}

func (x *ExCommittee) Protected() bool {
	return x != nil && x.Active != nil && x.Standby != nil && len(x.Active.List) >= 2 &&
		(len(x.Standby.List) >= len(x.Active.List) || (x.Vacancy && len(x.Standby.List) >= x.custodyQuorum()))
}

// Keep the incumbent Prepare threshold for an unprotected epoch.
// Custodians use a strict supermajority with a floor based on the active
// roster. One lost heartbeat can never lower the signing threshold.
func (x *ExCommittee) custodyQuorum() int {
	return max(len(x.Active.List), len(x.Standby.List))*2/3 + 1
}

func (x *ExCommittee) Quorum() int {
	if !x.Protected() {
		return hotstuff.CalcThreshold(len(x.Active.List))
	}
	return x.custodyQuorum()
}

// Authority is fixed for the entire epoch. A partial standby roster cannot
// revoke a seat on its own. Once protected, even a unanimous active roster
// cannot switch back by declaring its custodians unreachable.
func (x *ExCommittee) Authority() *bftview.Committee {
	if x.Protected() {
		return x.Standby
	}
	return x.Active
}

func (x *ExCommittee) Voters(cfg *params.ChainConfig, number uint64, parent common.Hash, recovery bool) (*pq.Voters, error) {
	if x == nil || x.Active == nil || x.Standby == nil || len(x.Standby.List) == 0 || (!recovery && !x.Protected()) {
		return nil, types.ErrInvalidCommittee
	}
	view := bftview.View{KeyNumber: x.Key.NumberU64(), KeyHash: x.Key.Hash(), CommitteeHash: x.Key.CommitteeHash(),
		TxNumber: number, TxHash: parent, NoDone: true}
	return pq.NewExVoters(cfg, view, x.Authority(), recovery)
}

// A proxy in the reserved policy returns to ordinary mining after its term.
// Walk only to the last admission, even if a term lasted longer than N+1.
func (kbc *KeyBlockChain) proxyAt(k *types.KeyBlock, pub string) (bool, error) {
	for k.NumberU64() > kbc.Config().Testnet.ExCommittee.StartKey {
		if k.HasNewNode() && k.InPubKey() == pub {
			return false, nil
		}
		if k.BlockType() == types.ExReconfig {
			cm, err := kbc.PQMiningCommittee(k)
			if err != nil {
				return false, err
			}
			for _, i := range k.FailedSeats() {
				if i < uint64(len(cm.List)) && cm.List[i].Public == pub {
					return true, nil
				}
			}
		}
		k = kbc.GetBlock(k.ParentHash(), k.NumberU64()-1)
		if k == nil {
			return false, types.ErrUnknownAncestor
		}
	}
	return false, nil
}

// ExCommitteeAt follows the actual branch. A time rotation without an exit
// consumes a key height but creates no standby. Loss of local routing data
// may prevent communication, never reduce a quorum.
func (kbc *KeyBlockChain) ExCommitteeAt(head *types.KeyBlock) (*ExCommittee, error) {
	if head == nil {
		return nil, types.ErrUnknownAncestor
	}
	cfg := kbc.Config()
	if !cfg.ExActive(head.NumberU64()) {
		return nil, nil
	}
	active, err := kbc.PQMiningCommittee(head)
	if err != nil {
		return nil, err
	}
	x := &ExCommittee{Key: head, Active: active, Standby: &bftview.Committee{}}
	dropped := make(map[uint64]bool)
	seen := map[string]bool{}
	for _, m := range active.List {
		seen[m.Public] = true
	}
	latest := cfg.Testnet.ExCommittee.Policy == params.ExNewest
	for k := head; head.NumberU64()-k.NumberU64() <= uint64(len(active.List)) && k.NumberU64() > cfg.Testnet.ExCommittee.StartKey; {
		prev := kbc.GetBlock(k.ParentHash(), k.NumberU64()-1)
		if prev == nil || prev.Hash() != k.ParentHash() || prev.NumberU64()+1 != k.NumberU64() {
			return nil, types.ErrUnknownAncestor
		}
		// A later admission consumes the previous standby term, including
		// one followed by a fault removal instead of a normal retirement.
		if k.HasNewNode() {
			seen[k.InPubKey()] = true
		}
		if k.BlockType() == types.ExReconfig {
			old, err := kbc.PQMiningCommittee(prev)
			if err != nil {
				return nil, err
			}
			replaced, err := kbc.PQMiningCommittee(k)
			if err != nil {
				return nil, err
			}
			n := uint64(len(old.List))
			for _, i := range k.FailedSeats() {
				if i >= n {
					if i-n > n || i-n > prev.NumberU64() {
						return nil, types.ErrInvalidCommittee
					}
					dropped[prev.NumberU64()-(i-n)] = true
					x.Vacancy = true
					continue
				}
				if i >= uint64(len(replaced.List)) {
					return nil, types.ErrInvalidCommittee
				}
				seen[old.List[i].Public] = true
				seen[replaced.List[i].Public] = true
			}
		}
		if k.HasNewNode() && !dropped[k.NumberU64()] && !seen[k.OutPubKey()] {
			pub := k.OutPubKey()
			seen[pub] = true
			if pub == prev.LeaderPubKey() && k.OutAddress(0) == k.OutAddress(1) && pq.ValidPublicKey(pub) {
				old, err := kbc.PQMiningCommittee(prev)
				if err != nil {
					return nil, err
				}
				if old.Leader().Public != pub || old.Leader().CoinBase != k.OutAddress(0) {
					return nil, types.ErrInvalidCommittee
				}
				var proxy bool
				if latest {
					proxy, err = kbc.proxyAt(prev, pub)
					if err != nil {
						return nil, err
					}
				}
				if !proxy {
					x.Standby.List = append(x.Standby.List, old.Leader())
					x.Retired = append(x.Retired, k.NumberU64())
				}
			}
		}
		k = prev
	}
	if !latest || x.Vacancy {
		slices.Reverse(x.Standby.List)
		slices.Reverse(x.Retired)
	}
	return x, nil
}

func (kbc *KeyBlockChain) checkExAdmission(head *types.KeyBlock, public string) error {
	cfg := kbc.Config()
	if cfg.ExActive(head.NumberU64()) && cfg.Testnet.ExCommittee.Policy == params.ExNewest {
		x, err := kbc.ExCommitteeAt(head)
		if err != nil {
			return err
		}
		if m, _ := x.Standby.Get(public, bftview.PublicKey); m != nil {
			return ErrStandbyReserved
		}
	}
	return nil
}

var ErrStandbyReserved = errors.New("reserved Ex-Committee seat cannot enter through PoW during standby")

// Active seats use [0,N). A standby uses N + its age at the signed
// parent. At most one leader retires per key, so that name survives
// reordering and lets an importer replay revocations without recursion.
func (x *ExCommittee) StandbySeat(i int) uint64 {
	return uint64(len(x.Active.List)) + (x.Key.NumberU64() - x.Retired[i])
}

// ExPlan binds one ordered fault set to its parent epoch. Proposals, signer
// checks and historical replay must all derive the same successor from it.
type ExPlan struct {
	epoch              *ExCommittee
	failed             []uint64
	Next               *bftview.Committee
	Coordinator        int
	Excluded, Required []bool
}

func (x *ExCommittee) Plan(failed []uint64) (*ExPlan, error) {
	if x == nil || x.Active == nil || len(x.Active.List) < 2 || x.Standby == nil || len(failed) == 0 || len(x.Retired) != len(x.Standby.List) || len(failed) > len(x.Standby.List) {
		return nil, types.ErrInvalidCommittee
	}
	n, m := len(x.Active.List), len(x.Standby.List)
	authority := len(x.Authority().List)
	p := &ExPlan{epoch: x, failed: slices.Clone(failed), Next: x.Active.Copy(),
		Excluded: make([]bool, authority), Required: make([]bool, authority)}
	unavailable := make([]bool, m)
	replace := 0
	for j, seat := range failed {
		if j > 0 && failed[j-1] >= seat {
			return nil, types.ErrInvalidCommittee
		}
		if seat < uint64(n) {
			replace++
			continue
		}
		if seat-uint64(n) > uint64(n) {
			return nil, types.ErrInvalidCommittee
		}
		i := slices.IndexFunc(x.Retired, func(height uint64) bool {
			return height <= x.Key.NumberU64() && x.Key.NumberU64()-height == seat-uint64(n)
		})
		if i < 0 {
			return nil, types.ErrInvalidCommittee
		}
		unavailable[i] = true
	}
	var available []int
	for i, excluded := range unavailable {
		if !excluded {
			available = append(available, i)
		}
	}
	if len(available) < replace {
		return nil, types.ErrInvalidCommittee
	}
	if len(available) > 1 && len(available) < m && x.Retired[available[0]] > x.Retired[available[len(available)-1]] {
		slices.Reverse(available)
	}
	if x.Protected() {
		if len(available) < x.Quorum() {
			return nil, types.ErrInvalidCommittee
		}
		p.Excluded = unavailable
		p.Coordinator = available[0]
		for _, i := range available[:replace] {
			p.Required[i] = true
		}
	} else {
		// During warm-up the active quorum is the only authority. Never
		// count a failed incumbent or a nominee towards its own transfer.
		if n-replace < x.Quorum() {
			return nil, types.ErrInvalidCommittee
		}
		for _, i := range failed[:replace] {
			p.Excluded[i] = true
		}
		p.Coordinator = slices.Index(p.Excluded, false)
	}
	p.Required[p.Coordinator] = true
	for j, seat := range failed[:replace] {
		p.Next.List[seat] = x.Standby.List[available[j]]
	}
	return p, nil
}

func (p *ExPlan) Allows(mask []byte, final bool) bool {
	if len(mask) != (len(p.Excluded)+7)/8 {
		return false
	}
	for i, excluded := range p.Excluded {
		signed := mask[i/8]&(1<<uint(i%8)) != 0
		if (excluded && signed) || (final && p.Required[i] && !signed) {
			return false
		}
	}
	return true
}

func (p *ExPlan) RecoveryKey(boundary, timestamp uint64) (*types.KeyBlock, error) {
	x, next := p.epoch, p.Next
	if boundary <= x.Key.T_Number() || timestamp < x.Key.Time() {
		return nil, types.ErrInvalidCommittee
	}
	// The commitment distinguishes the emergency from a PoW transition.
	commitment := types.GetCommitteeHash([]any{"Ex-Committee/v1", x.Standby.RlpHash(), p.failed})
	k := types.NewKeyBlock(&types.KeyBlockHeader{Number: new(big.Int).Add(x.Key.Number(), common.Big1),
		ParentHash: x.Key.Hash(), Difficulty: x.Key.Difficulty(), Time: timestamp, BlockType: types.ExReconfig,
		MixDigest: commitment, CommitteeHash: next.RlpHash(), T_Number: boundary})
	return k.WithBody(next.In().Public, next.In().CoinBase, "", "", next.Leader().Public, next.Leader().CoinBase).WithFailedSeats(p.failed), nil
}

// RecoveryMembers applies the same checks to the historical roster and
// to the live copy with authenticated endpoints. The exact key encoding
// binds the failed seats, the parent and the resulting committee hash.
func (x *ExCommittee) RecoveryMembers(key *types.KeyBlock) (*bftview.Committee, error) {
	if key == nil || key.BlockType() != types.ExReconfig {
		return nil, types.ErrInvalidCommittee
	}
	plan, err := x.Plan(key.FailedSeats())
	if err != nil {
		return nil, err
	}
	expected, err := plan.RecoveryKey(key.T_Number(), key.Time())
	if err != nil || !bytes.Equal(expected.EncodeToBytes(), key.EncodeToBytes()) {
		return nil, types.ErrInvalidCommittee
	}
	return plan.Next, nil
}

// ExCertificate wraps the original Prepare QC. The companion certificate is
// either custody of the same block or the signed fault set for a recovery.
// Exceptions always remains the Prepare signer mask. Historical signatures
// and pre-activation bytes use the unwrapped representation.
type ExCertificate struct {
	Prepare  []byte
	Evidence []byte
	Mask     []byte
}

func (p ExCertificate) Encode() ([]byte, error) { return rlp.EncodeToBytes(&p) }

func (p *ExPlan) CheckFaults(v *pq.Voters, evidence, mask []byte) bool {
	if v == nil || !v.Recovery() || v.View().KeyHash != p.epoch.Key.Hash() || !p.Allows(mask, false) {
		return false
	}
	raw, err := rlp.EncodeToBytes(p.failed)
	return err == nil && v.VerifyQC(pq.NewView, raw, evidence, mask, p.epoch.Quorum())
}

// Reuse only the roster reconstructed from authenticated local history.
// The epoch hash commits to its ancestors. Each block still requires new
// signatures in its own transaction slot. No routing decision uses this cache.
func (kbc *KeyBlockChain) verificationRoster(key common.Hash, height uint64) (*ExCommittee, error) {
	if x := kbc.exRoster.Load(); x != nil && x.Key.Hash() == key && x.Key.NumberU64() == height {
		return x, nil
	}
	head := kbc.GetBlock(key, height)
	if head == nil || head.Hash() != key || head.NumberU64() != height {
		return nil, types.ErrUnknownAncestor
	}
	x, err := kbc.ExCommitteeAt(head)
	if err == nil && x != nil {
		kbc.exRoster.Store(x)
	}
	return x, err
}

// VerifyPQCertificate also supplies the exact, unwrapped Prepare QC for the
// asynchronous audit. Always require the signatures for this block, including
// after a restart or a cache hit on the voting roster.
func (bc *BlockChain) VerifyPQCertificate(block *types.Block, voters *pq.Voters) ([]byte, int, error) {
	if block == nil {
		return nil, 0, types.ErrInvalidSignature
	}
	si := block.SignInfo()
	data := block.CopyOrg().EncodeToBytes()
	if len(data) == 0 || si == nil || voters == nil {
		return nil, 0, types.ErrInvalidSignature
	}
	q := hotstuff.CalcThreshold(voters.Size())
	prepare := si.Signature
	view := voters.View()
	if bc.chainConfig.ExActive(view.KeyNumber) {
		x, err := bc.keyBlockChain.verificationRoster(view.KeyHash, view.KeyNumber)
		if err != nil {
			return nil, 0, err
		}
		var key *types.KeyBlock
		if block.BlockType() == types.Key_Block {
			key = types.DecodeToKeyBlock(block.KeyInfo())
			if key == nil {
				return nil, 0, types.ErrInvalidCommittee
			}
		}
		emergency := key != nil && key.BlockType() == types.ExReconfig
		if emergency != voters.Recovery() || view.TxNumber+1 != block.NumberU64() || view.TxHash != block.ParentHash() || view.KeyHash != block.KeyHash() {
			return nil, 0, types.ErrInvalidSignature
		}
		if x.Protected() || emergency {
			var cert ExCertificate
			if err := rlp.DecodeBytes(si.Signature, &cert); err != nil {
				return nil, 0, types.ErrInvalidSignature
			}
			prepare = cert.Prepare
			if emergency {
				q = x.Quorum()
				plan, err := x.Plan(key.FailedSeats())
				if err != nil || !plan.CheckFaults(voters, cert.Evidence, cert.Mask) || !plan.Allows(si.Exceptions, true) {
					return nil, 0, types.ErrInvalidSignature
				}
			} else {
				custody, err := x.Voters(bc.chainConfig, view.TxNumber, view.TxHash, false)
				if err != nil || !custody.VerifyQC(pq.Prepare, crypto.Keccak256(data), cert.Evidence, cert.Mask, x.Quorum()) {
					return nil, 0, types.ErrInvalidSignature
				}
			}
		}
	}
	if !voters.VerifyQC(pq.Prepare, data, prepare, si.Exceptions, q) {
		return nil, 0, types.ErrInvalidSignature
	}
	return prepare, q, nil
}
