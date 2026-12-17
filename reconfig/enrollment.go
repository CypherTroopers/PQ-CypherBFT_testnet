package reconfig

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/accounts"
	"github.com/cypherium/cypher/accounts/keystore"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/crypto/bls"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/reconfig/hotstuff"
	"github.com/cypherium/cypher/rlp"
	"github.com/cypherium/cypher/rpc"
)

// Use the existing RNet envelope without changing any BLS vote or its encoding.
const msgEnrollment uint32 = 0x43505144
const maxEnrollmentFrame = 4096

var errRegistrationClosed = errors.New("PQ registration is closed for the next key block")

type enrollmentPool struct {
	sync.Mutex
	pending map[string]types.PQRegistration
}

func (ks *keyService) registrationHead() (*types.KeyBlockHeader, *bftview.Committee, error) {
	head := ks.kbc.CurrentBlock()
	if !ks.config.PQRegistrationOpen(head.NumberU64() + 1) {
		return nil, nil, errRegistrationClosed
	}
	cm := bftview.LoadMember(head.NumberU64(), head.Hash(), false)
	if cm == nil {
		return nil, nil, types.ErrInvalidCommittee
	}
	return head.Header(), cm, nil
}

func (ks *keyService) receiveEnrollment(raw []byte) {
	if len(raw) == 0 || len(raw) > maxEnrollmentFrame || !ks.config.HasPQRegistration() {
		return
	}
	var r types.PQRegistration
	if rlp.DecodeBytes(raw, &r) != nil {
		return
	}
	h, cm, err := ks.registrationHead()
	if err == nil {
		_ = ks.acceptEnrollment(h, cm, r)
	}
}

// Only validated registrations enter the bounded pool. Pending entries have
// no consensus weight and operators can resubmit after a restart.
func (ks *keyService) acceptEnrollment(h *types.KeyBlockHeader, cm *bftview.Committee, r types.PQRegistration) error {
	state, err := ks.kbc.EnrollmentAt(h)
	if err != nil {
		return err
	}
	if _, err = state.Apply(ks.config, h, cm.List, []types.PQRegistration{r}); err != nil {
		return err
	}
	pool := &ks.enrollment
	pool.Lock()
	defer pool.Unlock()
	if ks.kbc.CurrentBlock().Hash() != h.Hash() {
		return types.ErrUnknownAncestor
	}
	if pool.pending == nil {
		pool.pending = make(map[string]types.PQRegistration)
	}
	active := make(map[string]bool, len(cm.List))
	for _, member := range cm.List {
		active[member.Public] = true
	}
	for key := range pool.pending {
		if !active[key] || len(state.Public(key)) != 0 {
			delete(pool.pending, key)
		}
	}
	if old, ok := pool.pending[r.Validator]; ok && !bytes.Equal(old.Public, r.Public) {
		return errors.New("different PQ wallet already pending for this validator")
	}
	pool.pending[r.Validator] = r
	return nil
}

// The leader revalidates against the exact parent. A stale request never
// prevents a normal BLS key block and never changes the proposed committee.
func (ks *keyService) pendingRegistrations(h *types.KeyBlockHeader, members []*common.Cnode) []types.PQRegistration {
	pool := &ks.enrollment
	pool.Lock()
	defer pool.Unlock()
	if len(pool.pending) == 0 {
		return nil
	}
	state, err := ks.kbc.EnrollmentAt(h)
	if err != nil {
		return nil
	}
	var result []types.PQRegistration
	for _, m := range members {
		r, ok := pool.pending[m.Public]
		if !ok {
			continue
		}
		next, err := state.Apply(ks.config, h, members, []types.PQRegistration{r})
		if err != nil {
			delete(pool.pending, m.Public)
			continue
		}
		state = next
		result = append(result, r)
	}
	return result
}

type pqWalletAPI struct{ backend *ReconfigBackend }
type pqEnrollmentAPI struct{ backend *ReconfigBackend }

func (b *ReconfigBackend) pqStore(ctx context.Context) (*keystore.KeyStore, error) {
	if !rpc.IsLocalIPC(ctx) {
		return nil, errors.New("PQ wallet operations require local IPC")
	}
	stores := b.accountManager.Backends(keystore.KeyStoreType)
	if len(stores) != 1 {
		return nil, errors.New("one local keystore required")
	}
	return stores[0].(*keystore.KeyStore), nil
}

func (api *pqWalletAPI) NewPQAccount(ctx context.Context, password string) (common.Address, error) {
	ks, err := api.backend.pqStore(ctx)
	if err != nil {
		return common.Address{}, err
	}
	return pq.NewAccount(ks.PQDirectory(), password)
}

func (api *pqWalletAPI) ListPQAccounts(ctx context.Context) ([]common.Address, error) {
	ks, err := api.backend.pqStore(ctx)
	if err != nil {
		return nil, err
	}
	return pq.ListAccounts(ks.PQDirectory())
}

// PqAccounts shares the local IPC check and wallet list with personal_listPQAccounts.
func (api *pqEnrollmentAPI) PqAccounts(ctx context.Context) ([]common.Address, error) {
	return (&pqWalletAPI{api.backend}).ListPQAccounts(ctx)
}

// MiningAddress reports the active mining account independently of setEtherbase.
func (api *pqEnrollmentAPI) MiningAddress(ctx context.Context) (*common.Address, error) {
	if !rpc.IsLocalIPC(ctx) {
		return nil, errors.New("mining address requires local IPC")
	}
	s := api.backend.service
	if s == nil {
		return nil, nil
	}
	s.muSigner.Lock()
	defer s.muSigner.Unlock()
	addr := s.miningAddr
	if addr == (common.Address{}) || atomic.LoadInt32(&s.startingState) != 0 || atomic.LoadInt32(&s.runningState) == 0 {
		return nil, nil
	}
	return &addr, nil
}

// The same miner.start path resumes an incumbent or starts a PoW candidate.
// Only the public key leaves the consensus service.
func (b *ReconfigBackend) StartPQCandidate(ctx context.Context, addr common.Address, password string) ([]byte, error) {
	store, err := b.pqStore(ctx)
	if err != nil {
		return nil, err
	}
	if addr == (common.Address{}) {
		return nil, keystore.ErrNoMatch
	}
	key, err := pq.OpenAccount(store.PQDirectory(), addr, password)
	if err != nil {
		return nil, err
	}
	public := key.PublicKey().Bytes()
	if err := b.service.startPQCandidate(addr, key); err != nil {
		return nil, err
	}
	return public, nil
}

type PQSubmission struct {
	PQAddress common.Address `json:"pqAddress"`
	Validator string         `json:"validator"`
	Pending   bool           `json:"pending"`
	Sent      int            `json:"sent"`
	Failed    int            `json:"failed"`
}

// Require explicit control of both local wallets. The payout address from
// miner.setEtherbase is never used to authorize an enrollment.
func (api *pqEnrollmentAPI) RegisterPQKey(ctx context.Context, miner, pqAddress common.Address, minerPassword, pqPassword string) (*PQSubmission, error) {
	b := api.backend
	store, err := b.pqStore(ctx)
	if err != nil {
		return nil, err
	}
	s := b.service
	if !s.consensusReady() {
		return nil, errors.New("start BLS mining before PQ registration")
	}
	h, cm, err := s.keyService.registrationHead()
	// A restart loses the unlocked key. Allow an exact, already confirmed
	// binding to be reopened before activation, without reopening enrollment.
	cfg := s.kbc.Config()
	if err == errRegistrationClosed && cfg.HasPQRegistration() {
		head := s.kbc.CurrentBlock()
		if cfg.CheckPQWindow() != nil || cfg.PQMiningActive(head.NumberU64()) ||
			head.NumberU64() < cfg.PQRegistrationStartKeyHeight.Uint64() {
			return nil, err
		}
		h = head.Header()
		cm = bftview.LoadMember(h.NumberU64(), head.Hash(), false)
		if cm == nil {
			return nil, types.ErrInvalidCommittee
		}
	} else if err != nil {
		return nil, err
	}
	if !cm.HasIP() {
		return nil, errors.New("waiting for committee network addresses")
	}
	// An empty address is a wildcard in the keystore lookup.
	if miner == (common.Address{}) {
		return nil, keystore.ErrNoMatch
	}
	key, err := pq.OpenAccount(store.PQDirectory(), pqAddress, pqPassword)
	if err != nil {
		return nil, err
	}
	// Match the supplied Ed25519 account to the running BLS signer, even when
	// the committee's recorded CoinBase differs from the original account.
	s.muLifecycle.Lock()
	defer s.muLifecycle.Unlock()
	if !s.consensusReady() || s.kbc.CurrentBlock().Hash() != h.Hash() {
		return nil, errors.New("mining or key head changed during enrollment, retry")
	}
	pub, raw, err := store.GetKeyPair(accounts.Account{Address: miner}, minerPassword)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	var incumbent bls.SecretKey
	defer func() { incumbent = bls.SecretKey{} }()
	if len(raw) == 0 || incumbent.Deserialize(raw) != nil {
		return nil, errors.New("invalid mining key")
	}
	if common.HexString(pub) != bftview.GetServerInfo(bftview.PublicKey) {
		return nil, errors.New("account does not match the running BLS signer")
	}
	state, err := s.kbc.EnrollmentAt(h)
	if err != nil {
		return nil, err
	}
	validator := common.HexString(pub)
	if member, _ := cm.Get(validator, bftview.PublicKey); member == nil || cm.RlpHash() != h.CommitteeHash {
		return nil, types.ErrInvalidCommittee
	}
	if confirmed := state.Public(validator); len(confirmed) > 0 {
		if !bytes.Equal(confirmed, key.PublicKey().Bytes()) {
			return nil, errors.New("PQ wallet does not match the confirmed registration")
		}
		if err := s.armPQKey(h, key); err != nil {
			return nil, err
		}
		return &PQSubmission{PQAddress: pqAddress, Validator: validator}, nil
	}
	if !cfg.PQRegistrationOpen(h.NumberU64() + 1) {
		return nil, errRegistrationClosed
	}
	r, err := state.Register(s.bc.Config(), &incumbent, key)
	if err != nil {
		return nil, err
	}
	if err = s.keyService.acceptEnrollment(h, cm, r); err != nil {
		return nil, err
	}
	if err := s.armPQKey(h, key); err != nil {
		return nil, err
	}
	payload, err := rlp.EncodeToBytes(r)
	if err != nil {
		return nil, err
	}
	var recipients []string
	for _, member := range cm.List {
		if member.Public != r.Validator {
			recipients = append(recipients, member.Address)
		}
	}
	msg := &networkMsg{Hmsg: &hotstuff.HotstuffMessage{Code: msgEnrollment, DataA: payload}}
	result := &PQSubmission{PQAddress: pqAddress, Validator: r.Validator, Pending: true}
	for _, sendErr := range s.netService.sendRawDataParallel(recipients, msg) {
		if sendErr != nil {
			result.Failed++
		} else {
			result.Sent++
		}
	}
	return result, nil
}

type PQMember struct {
	Validator        string          `json:"validator"`
	CommitteeAddress common.Address  `json:"committeeAddress"`
	PQAddress        *common.Address `json:"pqAddress,omitempty"`
	PublicKey        string          `json:"publicKey,omitempty"`
}

// RNetStatus is local connectivity, never a quorum or a vote.
type RNetStatus struct {
	Active                 string   `json:"active"`
	ActivationKeyHeight    *big.Int `json:"activationKeyHeight"`
	QUICConnectedPeers     int      `json:"quicConnectedPeers"`
	QUICAuthenticatedPeers int      `json:"quicAuthenticatedPeers"`
	QUICReady              bool     `json:"quicReady"`
}

type PQStatus struct {
	ExCommittee           *exStatus      `json:"exCommittee,omitempty"`
	Transport             *RNetStatus    `json:"transport,omitempty"`
	Audit                 *QCAuditStatus `json:"audit,omitempty"`
	KeyHeight             uint64         `json:"keyHeight"`
	Activation            *big.Int       `json:"activationKeyHeight"`
	Active                bool           `json:"active"`
	DualSigning           bool           `json:"dualSigning"`
	NextKeyDualSigning    bool           `json:"nextKeyDualSigning"`
	LocalSignerReady      bool           `json:"localSignerReady"`
	Start                 *big.Int       `json:"startKeyHeight"`
	End                   *big.Int       `json:"endKeyHeight"`
	Open                  bool           `json:"openForNextKeyBlock"`
	CommitteeSize         int            `json:"committeeSize"`
	Registered            int            `json:"registered"`
	Unregistered          int            `json:"unregistered"`
	RegistrationsComplete bool           `json:"registrationsComplete"`
	Members               []PQMember     `json:"members"`
}

// Report only bindings committed on the current ancestry, never mempool entries.
func (api *pqEnrollmentAPI) PqCommitteeStatus() (*PQStatus, error) {
	return stablePQStatus(api.backend.keyBlockchain.CurrentBlock, api.pqStatusAt)
}

// A rotation may change the roster, signer and transport while an IPC read
// is in flight. Rebuild the entire snapshot on that race only. A validation
// failure on an unchanged head is a real error and must reach the caller.
func stablePQStatus(current func() *types.KeyBlock, read func(*types.KeyBlock) (*PQStatus, error)) (*PQStatus, error) {
	for range 3 {
		head := current()
		status, err := read(head)
		if current().Hash() == head.Hash() {
			return status, err
		}
	}
	return nil, errors.New("key head changed repeatedly while reading PQ committee status")
}

func (api *pqEnrollmentAPI) pqStatusAt(head *types.KeyBlock) (*PQStatus, error) {
	chain := api.backend.keyBlockchain
	cfg := chain.Config()
	cm := bftview.LoadMember(head.NumberU64(), head.Hash(), false)
	if cm == nil || len(cm.List) < 2 {
		return nil, types.ErrInvalidCommittee
	}
	if err := cfg.CheckPQWindow(); err != nil {
		return nil, err
	}
	status := &PQStatus{KeyHeight: head.NumberU64(), Start: cfg.PQRegistrationStartKeyHeight, End: cfg.PQRegistrationEndKeyHeight, Open: cfg.PQRegistrationOpen(head.NumberU64() + 1), CommitteeSize: len(cm.List)}
	status.Activation, status.Active = cfg.PQActivationKeyHeight, cfg.PQMiningActive(head.NumberU64())
	status.DualSigning = cfg.PQDualActive(status.KeyHeight, false)
	status.NextKeyDualSigning = cfg.PQDualActive(status.KeyHeight, true)
	var state *pq.Enrollment
	if status.Active {
		var err error
		cm, err = chain.PQMiningCommittee(head)
		if err != nil {
			return nil, err
		}
	} else if cfg.HasPQRegistration() && head.NumberU64() >= status.Start.Uint64() {
		var err error
		state, err = chain.EnrollmentAt(head.Header())
		if err != nil {
			return nil, err
		}
	}
	for _, member := range cm.List {
		if member == nil {
			return nil, types.ErrInvalidCommittee
		}
		item := PQMember{Validator: member.Public, CommitteeAddress: common.HexToAddress(member.CoinBase)}
		public := state.Public(member.Public)
		if status.Active && !pq.Inactive(member.Public) {
			public, _ = hex.DecodeString(member.Public)
		}
		if len(public) > 0 {
			address := pq.Address(public)
			item.PQAddress = &address
			item.PublicKey = "0x" + hex.EncodeToString(public)
			status.Registered++
			if s := api.backend.service; s != nil && member.Public == bftview.GetServerInfo(bftview.PublicKey) {
				s.muSigner.Lock()
				status.LocalSignerReady = s.consensusReady() && s.pqKey != nil && bytes.Equal(s.pqKey.PublicKey().Bytes(), public) &&
					s.Self() != "" && s.Self() == bftview.GetNodeID(member.Address, member.Public)
				s.muSigner.Unlock()
			}
		}
		status.Members = append(status.Members, item)
	}
	if cfg.RNetQUICKeyHeight != nil {
		status.Transport = &RNetStatus{Active: "KCP", ActivationKeyHeight: cfg.RNetQUICKeyHeight}
		if cfg.RNetQUICActive(status.KeyHeight) {
			status.Transport.Active = "QUIC"
		}
		if service := api.backend.service; service != nil && service.netService != nil {
			service.netService.readQUICStatus(cm, status.Transport)
		}
	}
	if s := api.backend.service; s != nil && s.netService != nil && s.netService.audit != nil {
		status.Audit = s.netService.audit.snapshot()
	}
	if cfg.ExActive(status.KeyHeight) {
		x, err := chain.ExCommitteeAt(head)
		if err != nil {
			return nil, err
		}
		status.ExCommittee = exStatusAt(x, cfg.Testnet.ExCommittee.Policy, api.backend.service)
	}
	status.Unregistered = status.CommitteeSize - status.Registered
	status.RegistrationsComplete = status.Unregistered == 0
	return status, nil
}

// Use the current voting key for an unambiguous lookup when members share a coinbase.
func (api *pqEnrollmentAPI) GetPQKey(member string) (*string, error) {
	status, err := api.PqCommitteeStatus()
	if err != nil {
		return nil, err
	}
	var match *PQMember
	for i := range status.Members {
		m := &status.Members[i]
		if strings.EqualFold(m.Validator, strings.TrimPrefix(member, "0x")) ||
			common.IsHexAddress(member) && (common.HexToAddress(member) == m.CommitteeAddress ||
				m.PQAddress != nil && common.HexToAddress(member) == *m.PQAddress) {
			if match != nil {
				return nil, errors.New("ambiguous address, use the validator public key")
			}
			match = m
		}
	}
	if match == nil || match.PublicKey == "" {
		return nil, nil
	}
	return &match.PublicKey, nil
}
