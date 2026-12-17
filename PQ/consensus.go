package pq

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha3"
	"encoding/hex"
	"math/bits"
	"strings"

	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/crypto/bls"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/rlp"
)

// An unenrolled seat still counts towards the quorum denominator. Its marker
// is never a public key and cannot be submitted as a mining candidate.
const inactivePrefix = "inactive:"

func Inactive(public string) bool {
	if !strings.HasPrefix(public, inactivePrefix) || len(public) != len(inactivePrefix)+64 {
		return false
	}
	raw, err := hex.DecodeString(public[len(inactivePrefix):])
	return err == nil && inactivePrefix+hex.EncodeToString(raw) == public
}

// Translate only the authenticated last BLS roster. Copy each member so the
// historical roster, payout addresses and routing data survive the transition.
func (e *Enrollment) Translate(stored *bftview.Committee) (*bftview.Committee, error) {
	if e == nil || stored == nil || len(stored.List) < 2 {
		return nil, types.ErrInvalidCommittee
	}
	next := stored.Copy()
	seen := make(map[string]bool, len(next.List))
	for i, m := range stored.List {
		if m == nil || m.Public == "" || seen[m.Public] {
			return nil, types.ErrInvalidCommittee
		}
		seen[m.Public] = true
		member := *m
		if key := e.Public(m.Public); len(key) > 0 {
			member.Public = hex.EncodeToString(key)
			if !ValidPublicKey(member.Public) {
				return nil, types.ErrInvalidCommittee
			}
		} else {
			id := sha3.Sum256([]byte(m.Public))
			member.Public = inactivePrefix + hex.EncodeToString(id[:])
		}
		next.List[i] = &member
	}
	return next, nil
}

// Each phase signs a different message with standard ML-DSA-44. The signer
// never receives the enrollment domain as a voting context.
type Phase uint8

const (
	NewView Phase = iota + 1
	Proposal
	Prepare
	voteDomain = "Cypherium/CypherBFT/ML-DSA-44/vote/v1"
)

// Voters is an immutable snapshot for one view, including late-replica replay.
// The transport handles are used only for routing, never for a stored QC.
type Voters struct {
	view     bftview.View
	prefix   [64]byte
	keys     []*mldsa.PublicKey
	ids      []string
	blsKeys  []*bls.PublicKey
	sigSize  int
	recovery bool
}

func NewVoters(cfg *params.ChainConfig, view bftview.View, cm *bftview.Committee) (*Voters, error) {
	return newVoters(cfg, view, cm, nil)
}

// NewExVoters separates custody and recovery from ordinary votes. The
// active hash is in view, the ordered authority in the voter prefix.
func NewExVoters(cfg *params.ChainConfig, view bftview.View, ex *bftview.Committee, recovery bool) (*Voters, error) {
	if !cfg.ExActive(view.KeyNumber) || view.LeaderIndex != 0 || !view.NoDone {
		return nil, types.ErrInvalidCommittee
	}
	v, err := NewVoters(cfg, view, ex)
	if err != nil {
		return nil, err
	}
	tag := "CypherBFT/Ex-Committee/custody/v1"
	if recovery {
		tag = "CypherBFT/Ex-Committee/recovery/v1"
	}
	v.prefix = sha3.Sum512(append([]byte(tag), v.prefix[:]...))
	v.recovery = recovery
	return v, nil
}

func parseBLSKey(public string) *bls.PublicKey {
	var key bls.PublicKey
	if len(public) != 2*len(key.Serialize()) || key.DeserializeHexStr(public) != nil ||
		key.IsEqual(new(bls.PublicKey)) || key.SerializeToHexStr() != public {
		return nil
	}
	return &key
}

func ValidBLSKey(public string) bool { return parseBLSKey(public) != nil }

// NewDualVoters pairs each enrolled key with its authenticated BLS seat.
// Neither the mask nor the sender may choose which signature scheme to use.
func NewDualVoters(cfg *params.ChainConfig, view bftview.View, cm, legacy *bftview.Committee) (*Voters, error) {
	if legacy == nil {
		return nil, types.ErrInvalidCommittee
	}
	return newVoters(cfg, view, cm, legacy)
}

func newVoters(cfg *params.ChainConfig, view bftview.View, cm, legacy *bftview.Committee) (*Voters, error) {
	dual := cfg.PQDualActive(view.KeyNumber, view.LeaderIndex != 0)
	if !cfg.PQConsensusActive(view.KeyNumber, view.LeaderIndex != 0) || dual != (legacy != nil) || cm == nil || len(cm.List) < 2 ||
		view.LeaderIndex >= uint(len(cm.List)) || view.TxNumber == ^uint64(0) || (view.LeaderIndex == 0 && !view.NoDone) {
		return nil, types.ErrInvalidCommittee
	}
	v := &Voters{view: view, keys: make([]*mldsa.PublicKey, len(cm.List)), ids: make([]string, len(cm.List)), sigSize: mldsa.MLDSA44SignatureSize}
	if dual {
		if len(legacy.List) != len(cm.List) {
			return nil, types.ErrInvalidCommittee
		}
		v.blsKeys = make([]*bls.PublicKey, len(cm.List))
		v.sigSize += len(new(bls.Sign).Serialize())
		old := make(map[string]bool, len(cm.List))
		for i, m := range legacy.List {
			if m == nil || cm.List[i] == nil || m.CoinBase != cm.List[i].CoinBase || m.Address != cm.List[i].Address || old[m.Public] {
				return nil, types.ErrInvalidCommittee
			}
			old[m.Public], v.blsKeys[i] = true, parseBLSKey(m.Public)
			if v.blsKeys[i] == nil {
				return nil, types.ErrInvalidCommittee
			}
		}
		if legacy.RlpHash() != view.CommitteeHash {
			return nil, types.ErrInvalidCommittee
		}
	}
	seen := make(map[string]bool, len(cm.List))
	for i, m := range cm.List {
		if m == nil || seen[m.Public] {
			return nil, types.ErrInvalidCommittee
		}
		seen[m.Public] = true
		if Inactive(m.Public) {
			continue
		}
		v.keys[i] = parsePublicKey(m.Public)
		if v.keys[i] == nil {
			return nil, types.ErrInvalidCommittee
		}
		v.ids[i] = bftview.GetNodeID(m.Address, m.Public)
	}
	if v.keys[view.LeaderIndex] == nil {
		return nil, types.ErrInvalidCommittee
	}
	domain := []any{voteDomain, cfg.ChainID, cfg.PQActivationKeyHeight, &view, cm.RlpHash()}
	if dual {
		// The future activation may not be scheduled yet. Bind the closed
		// enrollment window, the BLS roster in view and the translated roster.
		domain = []any{voteDomain + "/dual", cfg.ChainID, cfg.PQRegistrationStartKeyHeight, cfg.PQRegistrationEndKeyHeight, &view, cm.RlpHash()}
	}
	if cfg.ExActive(view.KeyNumber) {
		x := cfg.Testnet.ExCommittee
		domain = append(domain, "Ex-Committee/v1", cfg.Testnet.CommitteeHash, x.StartKey, x.Policy)
	} else if cfg.PQIdentityActive(view.KeyNumber) {
		domain = append(domain, "PQ-identity/v1", cfg.Testnet.CommitteeHash, *cfg.Testnet.PQIdentityStartKey)
	}
	raw, err := rlp.EncodeToBytes(domain)
	if err != nil {
		return nil, err
	}
	v.prefix = sha3.Sum512(raw)
	return v, nil
}

func (v *Voters) Recovery() bool     { return v.recovery }
func (v *Voters) Dual() bool         { return v.blsKeys != nil }
func (v *Voters) Size() int          { return len(v.keys) }
func (v *Voters) View() bftview.View { return v.view }
func (v *Voters) Leader() string     { return v.ids[v.view.LeaderIndex] }
func (v *Voters) LeaderKey() []byte  { return v.keys[v.view.LeaderIndex].Bytes() }

func (v *Voters) Index(id string, public []byte) int {
	if id != "" && len(public) == mldsa.MLDSA44PublicKeySize {
		for i, peer := range v.ids {
			if peer == id && v.keys[i] != nil && bytes.Equal(public, v.keys[i].Bytes()) {
				return i
			}
		}
	}
	return -1
}

func (v *Voters) digest(phase Phase, data, extra []byte) []byte {
	// Fixed-size fields keep the proposal, candidate and view unambiguous.
	payload, candidate := sha3.Sum512(data), sha3.Sum512(extra)
	h := sha3.New512()
	h.Write(v.prefix[:])
	h.Write([]byte{byte(phase)})
	h.Write(payload[:])
	h.Write(candidate[:])
	return h.Sum(nil)
}

func (v *Voters) Sign(key *mldsa.PrivateKey, id string, phase Phase, data, extra []byte) ([]byte, []byte, error) {
	return v.sign(key, id, phase, data, extra, nil)
}

// SignDual uses the running HotStuff signer for exactly the digest supplied
// to ML-DSA. Neither component is returned if the pair does not match.
func (v *Voters) SignDual(key *mldsa.PrivateKey, id string, phase Phase, data, extra []byte, signBLS func([]byte) []byte) ([]byte, []byte, error) {
	if signBLS == nil {
		return nil, nil, types.ErrInvalidSignature
	}
	return v.sign(key, id, phase, data, extra, signBLS)
}

func (v *Voters) sign(key *mldsa.PrivateKey, id string, phase Phase, data, extra []byte, signBLS func([]byte) []byte) ([]byte, []byte, error) {
	if key == nil || phase < NewView || phase > Prepare || v.Dual() != (signBLS != nil) {
		return nil, nil, types.ErrInvalidSignature
	}
	pub := key.PublicKey().Bytes()
	i := v.Index(id, pub)
	if i < 0 || (phase == Proposal && i != int(v.view.LeaderIndex)) {
		return nil, nil, types.ErrInvalidCommittee
	}
	msg := v.digest(phase, data, extra)
	sig, err := key.Sign(nil, msg, &mldsa.Options{Context: voteDomain})
	if err != nil {
		return nil, nil, err
	}
	if v.Dual() {
		legacy := signBLS(msg)
		if !v.verifyBLS(i, msg, legacy) {
			return nil, nil, types.ErrInvalidSignature
		}
		sig = append(sig, legacy...)
	}
	return pub, sig, nil
}

func (v *Voters) Verify(i int, phase Phase, data, extra, sig []byte) bool {
	return phase >= NewView && phase <= Prepare && v.verify(i, v.digest(phase, data, extra), sig)
}

func (v *Voters) verifyBLS(i int, msg, encoded []byte) bool {
	var sig bls.Sign
	return len(encoded) == v.sigSize-mldsa.MLDSA44SignatureSize && len(encoded) > 0 &&
		sig.Deserialize(encoded) == nil && !sig.IsEqual(new(bls.Sign)) && bytes.Equal(sig.Serialize(), encoded) &&
		sig.VerifyHash(v.blsKeys[i], crypto.Keccak256(msg))
}

func (v *Voters) verify(i int, msg, sig []byte) bool {
	const size = mldsa.MLDSA44SignatureSize
	return i >= 0 && i < len(v.keys) && v.keys[i] != nil && len(sig) == v.sigSize &&
		mldsa.Verify(v.keys[i], msg, sig[:size], &mldsa.Options{Context: voteDomain}) == nil &&
		(!v.Dual() || v.verifyBLS(i, msg, sig[size:]))
}

// Each set bit selects one fixed-size entry (ML-DSA followed by BLS in
// dual mode) in ascending seat order. One mask precludes disjoint quorums.
func (v *Voters) Pack(signatures [][]byte) (cert, mask []byte, err error) {
	if len(signatures) != v.Size() {
		return nil, nil, types.ErrInvalidCommittee
	}
	cert = make([]byte, 0, v.Size()*v.sigSize)
	mask = make([]byte, (v.Size()+7)/8)
	for i, sig := range signatures {
		if sig == nil {
			continue
		}
		if v.keys[i] == nil || len(sig) != v.sigSize {
			return nil, nil, types.ErrInvalidSignature
		}
		mask[i/8] |= 1 << (i % 8)
		cert = append(cert, sig...)
	}
	return cert, mask, nil
}

func (v *Voters) VerifyQC(phase Phase, data, cert, mask []byte, threshold int) bool {
	if (phase != NewView && phase != Prepare) || threshold < 1 || len(mask) != (v.Size()+7)/8 ||
		(v.Size()%8 != 0 && mask[len(mask)-1]>>(v.Size()%8) != 0) {
		return false
	}
	count := 0
	for _, b := range mask {
		count += bits.OnesCount8(b)
	}
	if count < threshold || len(cert) != count*v.sigSize {
		return false
	}
	msg := v.digest(phase, data, nil)
	for i := range v.keys {
		if mask[i/8]&(1<<(i%8)) == 0 {
			continue
		}
		if !v.verify(i, msg, cert[:v.sigSize]) {
			return false
		}
		cert = cert[v.sigSize:]
	}
	return true
}
