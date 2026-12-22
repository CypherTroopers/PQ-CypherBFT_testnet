package reconfig

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha3"
	"encoding/hex"
	"errors"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/accounts"
	"github.com/cypherium/cypher/accounts/keystore"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/crypto/bls"
	"github.com/cypherium/cypher/ethdb"
	"github.com/cypherium/cypher/p2p/netutil"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/reconfig/hotstuff"
	"github.com/cypherium/cypher/rlp"
	"github.com/cypherium/cypher/rnet/network"
	"github.com/cypherium/cypher/rpc"
	lru "github.com/hashicorp/golang-lru"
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
func (b *ReconfigBackend) StartPQCandidate(ctx context.Context, addr common.Address, password string, payout common.Address) ([]byte, error) {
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
	if err := b.service.startPQCandidate(payout, key); err != nil {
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
	FromGenesis           bool           `json:"fromGenesis,omitempty"`
	Audited               *int           `json:"audited,omitempty"`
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
	if api.backend.keyBlockchain == nil {
		return nil, types.ErrInvalidCommittee
	}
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
	status := &PQStatus{FromGenesis: cfg.PQFromGenesis(), KeyHeight: head.NumberU64(), Start: cfg.PQRegistrationStartKeyHeight, End: cfg.PQRegistrationEndKeyHeight, Open: cfg.PQRegistrationOpen(head.NumberU64() + 1), CommitteeSize: len(cm.List)}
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
					s.Self() != "" && s.Self() == pq.NodeID(cfg, member.Address, member.Public) &&
					(!cfg.PQFromGenesis() || member.Address == s.netService.serverAddress)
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
		status.Audit, status.Audited = s.netService.audit.statusAt(head)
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

// Signed validator endpoints and explicit moves on native PQ chains.
const endpointDomain = "Cypherium/RNet/validator-endpoint/v1"

// Revision zero is an initial binding. Only an explicit local move signs a
// higher revision. An ordinary restart reuses the saved, signed record.
type signedEndpoint struct {
	Public    string
	Address   string
	Revision  uint64
	Signature []byte
}

type validatorRoutes struct {
	db       ethdb.KeyValueStore
	domain   common.Hash
	local    string
	localIP  net.IP
	seeds    []string
	nextPeer uint64 // accessed by quicLoop only
	mu       sync.Mutex
	cache    *lru.Cache
	inbox    chan routeInput

	discovery *routeDiscovery
}

func newValidatorRoutes(db ethdb.KeyValueStore, cfg *params.ChainConfig, genesis common.Hash, local string, seeds []string) (*validatorRoutes, error) {
	addr, err := network.QUICAddress(local)
	if err != nil {
		return nil, err
	}
	cache, _ := lru.New(512)
	r := &validatorRoutes{db: db, domain: types.GetCommitteeHash([]any{endpointDomain, cfg.ChainID, genesis}), local: local, localIP: addr.IP, cache: cache, inbox: make(chan routeInput, 64)}
	if !r.validAddress(local) {
		return nil, errors.New("invalid local RNet endpoint")
	}
	seen := map[string]bool{local: true}
	for _, s := range seeds {
		if !r.validAddress(s) {
			return nil, errors.New("invalid --rnetpeers endpoint")
		}
		if !seen[s] {
			r.seeds = append(r.seeds, s)
			seen[s] = true
		}
	}
	return r, nil
}

// Never let a public peer cause a connection to a loopback or LAN service.
// Keep isolated, loopback-only configurations confined to the same scope.
func (r *validatorRoutes) validAddress(address string) bool {
	addr, err := network.QUICAddress(address)
	return err == nil && addr.IP.To4() != nil && r.localIP.IsLoopback() == addr.IP.IsLoopback() && netutil.CheckRelayIP(r.localIP, addr.IP) == nil
}

func (r *validatorRoutes) digest(e *signedEndpoint) []byte {
	data, err := rlp.EncodeToBytes([]any{r.domain, e.Public, e.Address, e.Revision})
	if err != nil {
		return nil
	}
	sum := sha3.Sum512(data)
	return sum[:]
}

func (r *validatorRoutes) valid(e *signedEndpoint) bool {
	if e == nil || !pq.ValidPublicKey(e.Public) ||
		e.Revision > uint64(time.Now().Add(5*time.Minute).UnixMilli()) || len(e.Signature) != mldsa.MLDSA44SignatureSize {
		return false
	}
	// A server move can change network scope. Validate stored signatures
	// independently of which destinations the new node may dial.
	if addr, err := network.QUICAddress(e.Address); err != nil || addr.IP.To4() == nil {
		return false
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA44(), common.Hex2Bytes(e.Public))
	return err == nil && mldsa.Verify(pub, r.digest(e), e.Signature, &mldsa.Options{Context: endpointDomain}) == nil
}

func (r *validatorRoutes) dbKey(public string) []byte {
	h := types.GetCommitteeHash([]any{r.domain, public})
	return append([]byte("cypher-rnet-route-v1/"), h[:]...)
}

// Callers hold mu. A malformed record must never look like a fresh wallet.
func (r *validatorRoutes) read(public string) (*signedEndpoint, error) {
	if value, ok := r.cache.Get(public); ok {
		return value.(*signedEndpoint), nil
	}
	key := r.dbKey(public)
	exists, err := r.db.Has(key)
	if err != nil {
		return nil, err
	}
	var e *signedEndpoint
	if exists {
		raw, err := r.db.Get(key)
		if err != nil {
			return nil, err
		}
		e = new(signedEndpoint)
		if rlp.DecodeBytes(raw, e) != nil || e.Public != public || !r.valid(e) {
			return nil, errors.New("invalid stored PQ endpoint")
		}
	}
	r.cache.Add(public, e)
	return e, nil
}

func (r *validatorRoutes) lookup(public string) *signedEndpoint {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, _ := r.read(public)
	return e
}

// Recheck the revision and endpoint ownership under the same lock as the
// write. A message received during a concurrent move cannot undo it.
func (r *validatorRoutes) store(cm *bftview.Committee, e *signedEndpoint) error {
	if cm == nil || !r.valid(e) || !r.member(cm, network.QUICIdentity{Public: e.Public, Address: e.Address}) {
		return types.ErrInvalidSignature
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	prev, err := r.read(e.Public)
	if err != nil {
		return err
	}
	if prev != nil && prev.Revision >= e.Revision {
		if prev.Address == e.Address && prev.Revision == e.Revision {
			return nil
		}
		return errors.New("stale or conflicting PQ endpoint")
	}
	for _, m := range cm.List {
		if m == nil {
			return types.ErrInvalidCommittee
		}
		if m.Public == e.Public {
			continue
		}
		other, err := r.read(m.Public)
		if err != nil {
			return err
		}
		if other != nil && other.Address == e.Address {
			return errors.New("RNet endpoint already used by another committee member")
		}
	}
	raw, err := rlp.EncodeToBytes(e)
	if err != nil {
		return err
	}
	if err = r.db.Put(r.dbKey(e.Public), raw); err != nil {
		return err
	}
	r.cache.Add(e.Public, e)
	return nil
}

// Addresses sent in committee snapshots are uncommitted hints. Only locally
// verified bindings can direct RNet, including after a sync or restart.
func (r *validatorRoutes) resolve(cm *bftview.Committee) *bftview.Committee {
	out := cm.WithoutAddresses()
	for _, m := range out.List {
		if m == nil {
			continue
		}
		if e := r.lookup(m.Public); e != nil && r.validAddress(e.Address) {
			m.Address = e.Address
		}
	}
	return out
}

func (r *validatorRoutes) bind(cm *bftview.Committee, sk *mldsa.PrivateKey, move bool) error {
	pub := common.HexString(sk.PublicKey().Bytes())
	r.mu.Lock()
	prev, err := r.read(pub)
	r.mu.Unlock()
	if err != nil {
		return err
	}
	e := &signedEndpoint{Public: pub, Address: r.local}
	if move {
		e.Revision = uint64(time.Now().UnixMilli())
		if prev != nil {
			e.Revision = max(e.Revision, prev.Revision+1)
		}
	} else if prev != nil {
		if prev.Address != r.local {
			return errors.New("PQ wallet is bound to another endpoint: stop the old miner and use miner.movePQEndpoint()")
		}
		return nil
	}
	e.Signature, err = sk.Sign(nil, r.digest(e), &mldsa.Options{Context: endpointDomain})
	if err != nil {
		return err
	}
	return r.store(cm, e)
}

// PreviewPQMove supplies the local destination to the interactive IPC
// confirmation. It never looks up or returns another machine's endpoint.
func (api *pqEnrollmentAPI) PreviewPQMove(ctx context.Context, addr common.Address) (string, error) {
	ks, err := api.backend.pqStore(ctx)
	if err != nil {
		return "", err
	}
	s := api.backend.service
	if s == nil || s.netService == nil || s.netService.routes == nil {
		return "", errors.New("PQ endpoint moves require a native PQ chain")
	}
	accounts, err := pq.ListAccounts(ks.PQDirectory())
	if err != nil {
		return "", err
	}
	if !slices.Contains(accounts, addr) {
		return "", errors.New("select a local PQ wallet")
	}
	s.muLifecycle.Lock()
	defer s.muLifecycle.Unlock()
	if s.isRunning() || s.isPQCandidate() {
		return "", errors.New("stop mining before moving a PQ endpoint")
	}
	cm, err := s.kbc.PQMiningCommittee(s.kbc.CurrentBlock())
	if err != nil {
		return "", err
	}
	for _, m := range cm.List {
		if pq.Address(common.Hex2Bytes(m.Public)) == addr {
			return s.netService.serverAddress, nil
		}
	}
	return "", errors.New("PQ wallet is not a current committee member")
}

// MovePQEndpoint only authorizes the endpoint at which this node is already
// listening. The next miner.start advertises it to the other validators.
func (api *pqEnrollmentAPI) MovePQEndpoint(ctx context.Context, addr common.Address, password string) (string, error) {
	ks, err := api.backend.pqStore(ctx)
	if err != nil {
		return "", err
	}
	s := api.backend.service
	if s == nil || s.netService == nil || s.netService.routes == nil {
		return "", errors.New("PQ endpoint moves require a native PQ chain")
	}
	sk, err := pq.OpenAccount(ks.PQDirectory(), addr, password)
	if err != nil {
		return "", err
	}
	s.muLifecycle.Lock()
	defer s.muLifecycle.Unlock()
	if s.isRunning() || s.isPQCandidate() {
		return "", errors.New("stop mining before moving a PQ endpoint")
	}
	cm, err := s.kbc.PQMiningCommittee(s.kbc.CurrentBlock())
	if err != nil {
		return "", err
	}
	if _, i := cm.Get(common.HexString(sk.PublicKey().Bytes()), bftview.PublicKey); i < 0 {
		return "", errors.New("PQ wallet is not a current committee member")
	}
	if err = s.netService.routes.bind(cm, sk, true); err != nil {
		return "", err
	}
	return "PQ endpoint saved locally. Run miner.start() to announce it.", nil
}
