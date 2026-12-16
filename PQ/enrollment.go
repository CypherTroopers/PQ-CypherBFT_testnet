// Package pq implements CypherBFT validator wallets, enrollment and voting.
package pq

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha3"
	"errors"
	"maps"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/crypto/bls"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/rlp"
)

const domain = "Cypherium/CypherBFT/ML-DSA-44/enrollment/v1"

// An Enrollment describes one key chain ancestry. It is immutable after publication.
// The anchor is the last key hash before the registration window.
type Enrollment struct {
	anchor common.Hash
	keys   map[string]string
	owners map[common.Address]string
}

func NewEnrollment(anchor common.Hash) *Enrollment {
	return &Enrollment{anchor, make(map[string]string), make(map[common.Address]string)}
}

// Public returns a copy. The incumbent BLS public key remains stable across
// changes to the mining reward address and committee order.
func (e *Enrollment) Public(validator string) []byte {
	if e == nil {
		return nil
	}
	return []byte(e.keys[validator])
}

func (e *Enrollment) challenge(c *params.ChainConfig, r types.PQRegistration) ([]byte, error) {
	if e == nil || e.anchor == (common.Hash{}) || !c.HasPQRegistration() || c.CheckPQWindow() != nil ||
		len(r.Public) != mldsa.MLDSA44PublicKeySize || r.Validator == "" {
		return nil, errors.New("invalid PQ enrollment parameters")
	}
	raw, err := rlp.EncodeToBytes([]interface{}{domain, c.ChainID, e.anchor, c.PQRegistrationStartKeyHeight, c.PQRegistrationEndKeyHeight, r.Validator, r.Public})
	if err != nil {
		return nil, err
	}
	digest := sha3.Sum512(raw)
	return digest[:], nil
}

func (e *Enrollment) Register(c *params.ChainConfig, incumbent *bls.SecretKey, next *mldsa.PrivateKey) (types.PQRegistration, error) {
	r := types.PQRegistration{Validator: incumbent.GetPublicKey().SerializeToHexStr(), Public: next.PublicKey().Bytes()}
	msg, err := e.challenge(c, r)
	if err != nil {
		return types.PQRegistration{}, err
	}
	// A possession proof only. The block QC stays entirely BLS.
	r.Approval = incumbent.Sign(domain + string(msg)).Serialize()
	r.Proof, err = next.Sign(nil, msg, &mldsa.Options{Context: domain})
	return r, err
}

func (e *Enrollment) verify(c *params.ChainConfig, r types.PQRegistration) error {
	if len(r.Proof) != mldsa.MLDSA44SignatureSize || len(r.Approval) == 0 || len(r.Approval) > 128 {
		return types.ErrInvalidSignature
	}
	msg, err := e.challenge(c, r)
	if err != nil {
		return err
	}
	var old bls.PublicKey
	var approval bls.Sign
	if old.DeserializeHexStr(r.Validator) != nil || old.IsEqual(new(bls.PublicKey)) || old.SerializeToHexStr() != r.Validator ||
		approval.Deserialize(r.Approval) != nil || approval.IsEqual(new(bls.Sign)) || !bytes.Equal(approval.Serialize(), r.Approval) ||
		!approval.Verify(&old, domain+string(msg)) {
		return types.ErrInvalidSignature
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA44(), r.Public)
	if err != nil || mldsa.Verify(pk, msg, r.Proof, &mldsa.Options{Context: domain}) != nil {
		return types.ErrInvalidSignature
	}
	return nil
}

// Apply requires a subset of the authenticated parent committee in seat order.
// A proposal cannot enroll an incoming candidate or replay a confirmed binding.
func (e *Enrollment) Apply(c *params.ChainConfig, parent *types.KeyBlockHeader, members []*common.Cnode, entries []types.PQRegistration) (*Enrollment, error) {
	if e == nil || parent == nil || parent.Number == nil || !parent.Number.IsUint64() || !c.PQRegistrationOpen(parent.NumberU64()+1) ||
		len(members) < 2 || len(entries) > len(members) {
		return nil, types.ErrInvalidCommittee
	}
	var roster struct{ CoinBase, Public []string }
	seen := make(map[string]bool, len(members))
	for _, m := range members {
		if m == nil || m.Public == "" || seen[m.Public] {
			return nil, types.ErrInvalidCommittee
		}
		seen[m.Public] = true
		roster.CoinBase = append(roster.CoinBase, m.CoinBase)
		roster.Public = append(roster.Public, m.Public)
	}
	if types.GetCommitteeHash(&roster) != parent.CommitteeHash {
		return nil, types.ErrInvalidCommittee
	}
	next := &Enrollment{e.anchor, maps.Clone(e.keys), maps.Clone(e.owners)}
	i := 0
	for _, r := range entries {
		for i < len(members) && members[i].Public != r.Validator {
			i++
		}
		if i == len(members) {
			return nil, types.ErrInvalidCommittee
		}
		i++
		if _, ok := next.keys[r.Validator]; ok {
			return nil, errors.New("validator already enrolled")
		}
		if err := e.verify(c, r); err != nil {
			return nil, err
		}
		addr := Address(r.Public)
		if _, ok := next.owners[addr]; ok {
			return nil, errors.New("PQ wallet already enrolled")
		}
		next.keys[r.Validator] = string(r.Public)
		next.owners[addr] = r.Validator
	}
	return next, nil
}
