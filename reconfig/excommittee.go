// The Ex-Committee only runs on the explicitly configured snapshot fork.
// A durable single-value lock is shared by ordinary custody and emergency
// replacement. Only the matching parent epoch and transaction slot can use it.
package reconfig

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/ethdb"
	"github.com/cypherium/cypher/log"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/reconfig/hotstuff"
	"github.com/cypherium/cypher/rlp"
	"github.com/cypherium/cypher/rnet/network"
)

const (
	exPulse uint32 = iota + 1
	exVote
	exDecide
	exAck
	exReport
	exPropose
	exApprove
	exRequestView
	exIntroduce
	exMaxFrame = 10 << 20
	exMaxEager = 256 << 10
)

type exFrame struct {
	Kind                  uint32
	Epoch, Parent         common.Hash
	Data, Signature, Mask []byte
}

func (f *exFrame) size() int { return len(f.Data) + len(f.Signature) + len(f.Mask) }

type exInput struct {
	id    network.QUICIdentity
	frame *exFrame
	local bool
}

// The DB watermark detects a missing/reverted journal. The separately
// fsynced journal also survives an older chain DB. Neither is an external
// anchor against an administrator rolling back the entire machine.
type exRecord struct {
	Height uint64
	Key    common.Hash
	Mode   uint32
	Value  common.Hash
	// Standbys retain the proposal and its QC or fault reports. Leaders
	// keep their exact proposal and any separately signed PoW. Replicas
	// keep only the hash unless a rotation also needs its view restored.
	Data, Extra, Mask []byte
	// Local metadata is omitted from RLP.
	digest         common.Hash
	anchored       bool
	width, writeAt int
}

func exWatermark(key common.Hash) []byte {
	return append([]byte("Ex-Committee/high-water/"), key[:]...)
}

type exStore struct {
	mu  sync.Mutex
	dir string
	db  ethdb.KeyValueStore
}

// Small locks alternate between two aligned pages. Reusing the same file
// avoids a directory sync per vote. Both pages must verify, even when only
// one was touched by a crash. Never fall back to a possibly stale lock.
// Large proposals use one atomic file replacement without padding.
const (
	exJournalLimit = exMaxFrame + 1024
	exPageAlign    = 4096
	exPageLimit    = 64 << 10
	exPageHeader   = common.HashLength + 4
)

func readExJournal(key common.Hash, data []byte) (*exRecord, error) {
	if len(data) < exPageHeader || len(data) > exJournalLimit {
		return nil, errors.New("invalid Ex-Committee journal size")
	}
	// A single record starts with its digest and a non-empty RLP list.
	// Paged records put a 32-bit length after the digest. Its high byte is zero.
	width := len(data)
	paged := data[common.HashLength] == 0
	if paged {
		width /= 2
		if len(data)%(2*exPageAlign) != 0 || width > exPageLimit {
			return nil, errors.New("invalid Ex-Committee page size")
		}
	}
	var latest *exRecord
	for start := 0; start < len(data); start += width {
		page := data[start : start+width]
		body := page[common.HashLength:]
		if paged {
			n := int(binary.BigEndian.Uint32(body))
			if n <= 0 || n > width-exPageHeader {
				return nil, errors.New("invalid Ex-Committee record size")
			}
			body = body[4 : 4+n]
		}
		r := exRecord{digest: crypto.Keccak256Hash(body)}
		if !bytes.Equal(r.digest[:], page[:common.HashLength]) || rlp.DecodeBytes(body, &r) != nil || r.Key != key || r.Height == 0 || r.Value == (common.Hash{}) ||
			(r.Mode != exVote && r.Mode != exDecide && r.Mode != exPropose) || ((r.Mode != exVote || len(r.Data) != 0) && crypto.Keccak256Hash(r.Data) != r.Value) {
			return nil, errors.New("invalid Ex-Committee lock")
		}
		if latest != nil && r.Height == latest.Height && r.digest != latest.digest {
			return nil, errors.New("inconsistent Ex-Committee journal")
		}
		if paged {
			r.width, r.writeAt = width, width-start
		}
		if latest == nil || r.Height > latest.Height {
			latest = &r
		}
	}
	return latest, nil
}

func (s *exStore) read(key common.Hash) (*exRecord, error) {
	name := filepath.Join(s.dir, key.Hex())
	marker := exWatermark(key)
	ok, err := s.db.Has(marker)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) && !ok {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r, err := readExJournal(key, data)
	if err != nil {
		return nil, err
	}
	if ok {
		var mark struct {
			Height uint64
			Digest common.Hash
		}
		raw, err := s.db.Get(marker)
		if err != nil || rlp.DecodeBytes(raw, &mark) != nil || r.Height < mark.Height || r.Height == mark.Height && r.digest != mark.Digest {
			return nil, errors.New("Ex-Committee lock is behind its watermark")
		}
		r.anchored = r.Height == mark.Height
	}
	return r, nil
}

func (s *exStore) load(key common.Hash) (*exRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.read(key)
}

func (s *exStore) lock(r exRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, err := s.read(r.Key)
	if err != nil {
		return err
	}
	if prev != nil && prev.Height >= r.Height {
		if prev.Height != r.Height || prev.Mode != r.Mode || prev.Value != r.Value {
			return errors.New("conflicting or stale Ex-Committee signature refused")
		}
		if r.Mode == exVote && len(r.Data) != 0 && !bytes.Equal(prev.Extra, r.Extra) {
			return errors.New("conflicting Ex-Committee proposal candidate")
		}
		if prev.anchored {
			return nil
		}
		// If a write stopped before its DB marker, reinstall the exact
		// original certificate atomically before releasing a signature.
		r = *prev
	}
	b, err := rlp.EncodeToBytes(r)
	if err != nil {
		return err
	}
	if len(b) > exJournalLimit-common.HashLength {
		return errors.New("oversize Ex-Committee lock")
	}
	r.digest = crypto.Keccak256Hash(b)
	if err = s.persist(prev, &r, b); err != nil {
		return err
	}
	mark, err := rlp.EncodeToBytes([]any{r.Height, r.digest})
	if err != nil {
		return err
	}
	return s.db.Put(exWatermark(r.Key), mark)
}

// All signatures wait for a successful file sync and close. A new
// directory entry additionally requires rename and parent directory sync.
func (s *exStore) persist(prev, r *exRecord, body []byte) error {
	path := filepath.Join(s.dir, r.Key.Hex())
	size := exPageHeader + len(body)
	reuse := prev != nil && prev.anchored && prev.width >= size
	var data []byte
	if size <= exPageLimit {
		width := (size + exPageAlign - 1) &^ (exPageAlign - 1)
		if reuse {
			width = prev.width
		}
		data = make([]byte, width)
		copy(data, r.digest[:])
		binary.BigEndian.PutUint32(data[common.HashLength:], uint32(len(body)))
		copy(data[exPageHeader:], body)
		if !reuse {
			data = append(data, data...)
		}
	} else {
		data = append(r.digest.Bytes(), body...)
	}
	var f *os.File
	var err error
	var offset int64
	if reuse {
		f, err = os.OpenFile(path, os.O_WRONLY, 0)
		offset = int64(prev.writeAt)
	} else {
		f, err = os.CreateTemp(s.dir, ".vote-")
	}
	if err != nil {
		return err
	}
	if !reuse {
		defer os.Remove(f.Name())
	}
	if _, err = f.WriteAt(data, offset); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil || reuse {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	dir, err := os.Open(s.dir)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// A pulse is advisory. QUIC authenticates both peers. A fresh per-peer
// challenge lets the next pulse acknowledge delivery in the opposite
// direction without another packet. This never contributes a signature.
const exPulseBytes = 8 + 16 + 16

type exContact struct {
	Group     string `json:"group"`
	Seat      int    `json:"seat"`
	Height    uint64 `json:"txHeight"`
	AtHead    bool   `json:"sameTxHead"`
	LastPulse int64  `json:"lastPulseUnixMs"`
	LastEcho  int64  `json:"lastEchoUnixMs,omitempty"`
}

type exPing struct {
	hint                 string // A signed dial hint, never a liveness observation.
	lastProbe            time.Time
	sent, previous, echo [16]byte
	when, confirmed      time.Time
	height               uint64
	head                 common.Hash
}

func (p *exPing) encode(height uint64) []byte {
	p.previous = p.sent
	rand.Read(p.sent[:])
	body := make([]byte, exPulseBytes)
	binary.BigEndian.PutUint64(body, height)
	copy(body[8:24], p.sent[:])
	copy(body[24:], p.echo[:])
	return body
}

func (p *exPing) accept(f *exFrame, now time.Time) {
	p.height, p.head, p.when = binary.BigEndian.Uint64(f.Data), f.Parent, now
	copy(p.echo[:], f.Data[8:24])
	response := [16]byte(f.Data[24:])
	// Two pulses may cross. A repeated reply cannot refresh the observation.
	if response != [16]byte{} && (response == p.sent || response == p.previous) {
		p.confirmed = now
		if response == p.sent {
			p.sent = [16]byte{}
		}
		p.previous = [16]byte{}
	}
}

// Only the session goroutine modifies the per-epoch ping records, under
// this lock for concurrent status reads. No heartbeat times enter a QC.
type exMonitor struct {
	mu    sync.Mutex
	epoch common.Hash
	peers map[string]*exPing
}

func (m *exMonitor) contacts(x *core.ExCommittee, head common.Hash) []exContact {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.epoch != x.Key.Hash() {
		return nil
	}
	var contacts []exContact
	for i, cm := range []*bftview.Committee{x.Active, x.Standby} {
		group := "Committee"
		if i == 1 {
			group = "Ex-Committee"
		}
		for seat, member := range cm.List {
			p := m.peers[member.Public]
			if p == nil || p.when.IsZero() {
				continue
			}
			link := exContact{Group: group, Seat: seat, Height: p.height, AtHead: p.head == head, LastPulse: p.when.UnixMilli()}
			if !p.confirmed.IsZero() {
				link.LastEcho = p.confirmed.UnixMilli()
			}
			contacts = append(contacts, link)
		}
	}
	return contacts
}

// Only present for opted-in epochs. Retirements are in promotion order;
// a counted seat is not a claim that the peer is currently reachable.
type exStatus struct {
	Contacts    []exContact `json:"contacts,omitempty"`
	Policy      string      `json:"policy"`
	LocalRole   string      `json:"localRole"`
	Retirements []uint64    `json:"retirements"`
	Capacity    int         `json:"capacity"`
	Protected   bool        `json:"protected"`
	Quorum      int         `json:"recoveryQuorum"`
	RetiredAt   uint64      `json:"localRetiredAt,omitempty"`
	ExpiresAt   uint64      `json:"localExpiresAt,omitempty"`
}

func exStatusAt(x *core.ExCommittee, policy string, s *Service) *exStatus {
	st := &exStatus{Policy: policy, LocalRole: "Stopped", Retirements: append([]uint64{}, x.Retired...),
		Capacity: len(x.Active.List) + 1, Protected: x.Protected(), Quorum: x.Quorum()}
	if s == nil || s.netService == nil {
		return st
	}
	s.muSigner.Lock()
	defer s.muSigner.Unlock()
	if s.pqKey == nil || (!s.consensusReady() && !s.isPQCandidate()) {
		return st
	}
	pub := common.HexString(s.pqKey.PublicKey().Bytes())
	if _, i := x.Active.Get(pub, bftview.PublicKey); i >= 0 {
		st.LocalRole = "Committee"
		if i == 0 {
			st.LocalRole = "Leader"
		}
	} else if _, i := x.Standby.Get(pub, bftview.PublicKey); i >= 0 {
		st.LocalRole = "Ex-Committee"
		st.RetiredAt = x.Retired[i]
		st.ExpiresAt = x.Retired[i] + uint64(st.Capacity)
	} else {
		st.LocalRole = "Common"
	}
	if e := s.netService.ex; e != nil && st.LocalRole != "Common" {
		if m := e.monitor.Load(); m != nil {
			st.Contacts = m.contacts(x, s.bc.CurrentBlock().Hash())
		}
	}
	return st
}

type exService struct {
	s        *Service
	config   *params.ExCommitteeConfig
	store    exStore
	queue    chan exInput
	queued   atomic.Int64
	monitor  atomic.Pointer[exMonitor]
	snapshot atomic.Pointer[core.ExCommittee]
	ready    atomic.Pointer[exProof]
	newView  atomic.Pointer[exNewView]
	writing  atomic.Pointer[exWrite]
}

// The protocol goroutine serializes direct NewView writes. A previous
// destination may be offline for the entire QUIC dial timeout. Only a
// locally committed replacement can cancel a write for a superseded slot.
type exWrite struct {
	number uint64
	cancel context.CancelFunc
}

func (e *exService) cancelOldView(committed uint64) {
	if w := e.writing.Load(); w != nil && w.number <= committed {
		w.cancel()
	}
}

// Retain only the signed request for the current ordinary leader. Both a
// returning leader and a newly promoted one can ask for this exact message.
// Neither a timeout nor a request can create a vote or unlock a proposal.
type exNewView struct {
	to   string
	msg  *hotstuff.HotstuffMessage
	view bftview.View
}

func (e *exService) rememberNewView(k *types.KeyBlock, to string, msg *hotstuff.HotstuffMessage) {
	if msg.Code != hotstuff.MsgNewView || msg.Number == 0 || len(msg.DataB) != mldsa.MLDSA44SignatureSize {
		return
	}
	p := &exNewView{to: to, msg: msg}
	v := &p.view
	if rlp.DecodeBytes(msg.DataA, v) != nil || v.LeaderIndex != 0 || !v.NoDone || v.TxNumber != msg.Number-1 ||
		v.KeyHash != k.Hash() || v.KeyNumber != k.NumberU64() || v.CommitteeHash != k.CommitteeHash() {
		return
	}
	e.newView.Store(p)
}

func (p *exNewView) matchesLeader(r *exRound, from network.QUICIdentity, f *exFrame) bool {
	return p != nil && r.standby < 0 && p.to == from.Address && from.Public == r.x.Active.Leader().Public &&
		p.msg.Number == r.height && common.HexString(p.msg.PubKey) == r.me.Public &&
		f.Kind == exRequestView && f.size() == 0 && f.Epoch == r.x.Key.Hash() && f.Parent == r.parent &&
		p.view.KeyHash == f.Epoch && p.view.TxHash == f.Parent
}

// A restart can lose the leader's volatile state between two healthy
// pulses. Only the incumbent may ask for the current ordinary view.
func (r *exRound) viewToRecover() *bftview.View {
	s := r.s
	if r.me.Public != r.x.Active.Leader().Public || !s.consensusReady() {
		return nil
	}
	v := s.GetCurrentView()
	if !v.NoDone || v.LeaderIndex != 0 || v.TxNumber != r.height-1 || v.TxHash != r.parent || v.KeyHash != r.x.Key.Hash() {
		return nil
	}
	return v
}

func (s *exSession) resendNewView(p *exNewView) {
	s.senders.Go(func() {
		ctx, cancel := context.WithTimeout(s.ctx, defaultSendResultTimeout)
		defer cancel()
		if err := s.s.netService.sendQUIC(ctx, p.to, &networkMsg{Hmsg: p.msg}); err != nil {
			log.Debug("Ex-Committee NewView retry", "err", err)
		}
	})
}

type exProof struct {
	id               common.Hash
	signatures, mask []byte
}

func newExService(s *Service, dir string, db ethdb.Database) (*exService, error) {
	cfg := s.kbc.Config().Testnet.ExCommittee
	if !cfg.AllowsEndpoint(s.netService.serverAddress) {
		return nil, errors.New("Ex-Committee requires a valid RNet IPv4 address and port matching the testnet manifest")
	}
	if dir == "" || db == nil {
		return nil, errors.New("Ex-Committee requires durable vote storage")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	// Persist the journal directory entry itself before the first vote.
	parent, err := os.Open(filepath.Dir(dir))
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	if err := parent.Sync(); err != nil {
		return nil, err
	}
	return &exService{s: s, config: cfg, store: exStore{dir: dir, db: db}, queue: make(chan exInput, 128)}, nil
}

func (e *exService) group(head *types.KeyBlock) (*core.ExCommittee, error) {
	if x := e.snapshot.Load(); x != nil && x.Key.Hash() == head.Hash() {
		return x, nil
	}
	x, err := e.s.kbc.ExCommitteeAt(head)
	if err != nil || x == nil {
		return x, err
	}
	// A restored database may lack our own retired endpoint. Supply it
	// only for the unlocked local public key, before the first pulse.
	if !x.Standby.HasIP() {
		if cm := exRoute(e.config, x.Standby, x.Active, e.s.netService.quicIdentity()); cm != nil {
			x.Standby = cm
		}
	}
	if x.Active.HasIP() && x.Standby.HasIP() {
		e.snapshot.Store(x)
	}
	return x, nil
}

func (e *exService) offer(in exInput) {
	// Bound memory independently of the message count. A large proposal
	// can be retried without starving the HotStuff processing loop.
	n := int64(in.frame.size())
	if e.queued.Add(n) <= 4*exMaxFrame {
		select {
		case e.queue <- in:
			return
		default:
		}
	}
	e.queued.Add(-n)
	log.Debug("Ex-Committee receive queue busy")
}

// QUIC authenticates both endpoints. These additional permissions never
// grant a former member access to HotStuff's ordinary voter messages.
func (e *exService) allowed(head *types.KeyBlock, local, peer network.QUICIdentity, f *exFrame, outbound bool) bool {
	if !e.config.AllowsEndpoint(peer.Address) || f.Epoch != head.Hash() ||
		local.Public == peer.Public || f.size() > exMaxFrame {
		return false
	}
	x, err := e.group(head)
	if err != nil || x == nil {
		return false
	}
	from, to := peer, local
	if outbound {
		from, to = local, peer
	}
	// A syncing standby can know an elected public key before its endpoint.
	// Only the key's own authenticated QUIC connection can supply that route.
	active := inRoster(x.Active, from, !outbound)
	// An entrant can be missing routes from before it joined. A standby
	// must first identify itself over QUIC before any other traffic.
	src := inRoster(x.Standby, from, !outbound && f.Kind == exPulse)
	dst := inRoster(x.Standby, to, false)
	if f.Kind == exRequestView {
		return active && from.Public == x.Active.Leader().Public && inRoster(x.Active, to, false) && f.size() == 0
	}
	if len(x.Standby.List) == 0 {
		return false
	}
	protected := x.Protected()
	mutual := src && dst
	if !protected {
		mutual = active && inRoster(x.Active, to, false)
	}
	switch f.Kind {
	case exIntroduce:
		// A relay must already have a direct authenticated route. Only
		// exPulse may bootstrap an empty endpoint on the receiving side.
		return (inRoster(x.Active, from, false) || inRoster(x.Standby, from, false)) &&
			(dst || inRoster(x.Active, to, false)) && len(f.Data) > 4 && len(f.Data) <= 64 &&
			len(f.Signature) == mldsa.MLDSA44SignatureSize && len(f.Mask) == (len(x.Active.List)+len(x.Standby.List)+7)/8
	case exPulse:
		if !(active || src) || len(f.Data) != exPulseBytes || f.size() != exPulseBytes {
			return false
		}
		if dst || inRoster(x.Active, to, false) {
			return true
		}
		m := e.monitor.Load()
		if !outbound || m == nil || m.epoch != f.Epoch || (!inRoster(x.Active, to, true) && !inRoster(x.Standby, to, true)) {
			return false
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		p := m.peers[to.Public]
		return p != nil && p.hint == to.Address && time.Since(p.lastProbe) < time.Second
	case exVote:
		return protected && dst && active && len(f.Data) > 0 && len(f.Data) <= exMaxEager && len(f.Mask) == 0 && len(f.Signature) == mldsa.MLDSA44SignatureSize
	case exDecide:
		return protected && dst && (src || active) && len(f.Mask) == (len(x.Active.List)+7)/8 && len(f.Signature) <= mldsa.MLDSA44SignatureSize*len(x.Active.List)
	case exAck:
		return protected && src && (dst || inRoster(x.Active, to, false)) && len(f.Data) == 32 && len(f.Mask) == 0 && len(f.Signature) == mldsa.MLDSA44SignatureSize
	case exReport, exApprove:
		return mutual && len(f.Mask) == 0 && len(f.Signature) == mldsa.MLDSA44SignatureSize && len(f.Data) <= max(32, 10*len(x.Active.List)+10)
	case exPropose:
		return mutual && len(f.Mask) == (len(x.Authority().List)+7)/8 && len(f.Signature) <= len(x.Authority().List)*mldsa.MLDSA44SignatureSize
	}
	return false
}

func exIdentity(pub string) common.Hash { return crypto.Keccak256Hash([]byte(pub)) }

// Called with muSigner held. The lock spans views, leadership changes and
// restarts. A new view alone never unlocks a different proposal.
func (e *exService) signActive(key *mldsa.PrivateKey, v *pq.Voters, phase pq.Phase, data, extra []byte) ([]byte, []byte, error) {
	view := v.View()
	// A proposal takes the same durable lock as a Prepare. Validate the
	// rotation before the leader signs; its own Prepare arrives too late.
	if phase == pq.Proposal && view.LeaderIndex != 0 {
		block := types.DecodeToBlock(data)
		if block == nil {
			return nil, nil, types.ErrInvalidCommittee
		}
		if err := e.s.checkPQProposal(block, data, view.EncodeToBytes()); err != nil {
			return nil, nil, err
		}
	}
	record := exRecord{Height: view.TxNumber + 1, Key: exIdentity(common.HexString(key.PublicKey().Bytes())), Mode: exVote, Value: crypto.Keccak256Hash(data)}
	// The leader's own Prepare must not replace its original PoW.
	if phase == pq.Proposal || (view.LeaderIndex != 0 && v.Leader() != e.s.Self()) {
		record.Data, record.Extra = data, extra
	}
	if err := e.store.lock(record); err != nil {
		return nil, nil, err
	}
	pub, sig, err := v.Sign(key, e.s.Self(), phase, data, extra)
	if err == nil && phase == pq.Prepare && len(data) <= exMaxEager {
		// For large proposals send the complete QC only, avoiding N full copies.
		e.offer(exInput{local: true, frame: &exFrame{Kind: exVote, Epoch: view.KeyHash, Parent: view.TxHash, Data: data, Signature: sig}})
	}
	return pub, sig, err
}

func (e *exService) nextLock(number uint64) (*exRecord, error) {
	record, err := e.store.load(exIdentity(bftview.GetServerInfo(bftview.PublicKey)))
	if err != nil || record == nil || record.Height <= number {
		return nil, err
	}
	if record.Height != number+1 {
		return nil, errors.New("Ex-Committee vote ahead of local chain")
	}
	return record, nil
}

// Only one unfinished key QC is relevant per database. Store it separately
// from the signer's lock. It is relay data, never authority to sign.
var exRotationQC = exIdentity("CypherBFT/Ex-Committee/rotation-QC/v1")

// Reconstruct the elected proposer with the historical block rules. An
// incomplete rotation still needs a fresh NewView quorum. If Prepare
// already reached quorum, relay those exact signatures instead of running
// a second PoW election over a different candidate pool after restart.
func (e *exService) restoreRotation() (*exFrame, error) {
	s := e.s
	record, err := e.nextLock(s.bc.CurrentBlockN())
	if err != nil || record == nil || record.Mode != exVote || len(record.Data) == 0 {
		return nil, err
	}
	block := types.DecodeToBlock(record.Data)
	if block == nil || block.SanityCheck() != nil {
		return nil, types.ErrInvalidCommittee
	}
	if block.BlockType() != types.Key_Block {
		return nil, nil
	}
	voters, err := s.bc.PQBlockVoters(block)
	if err != nil || voters == nil || voters.Recovery() {
		return nil, types.ErrInvalidCommittee
	}
	view := voters.View()
	s.muCurrentView.Lock()
	if !s.currentView.EqualNoIndex(&view) || s.currentView.CommitteeHash != view.CommitteeHash {
		s.muCurrentView.Unlock()
		return nil, types.ErrInvalidCommittee
	}
	s.currentView = view
	s.muCurrentView.Unlock()

	qc, err := e.store.load(exRotationQC)
	if err != nil || qc == nil || qc.Height < record.Height {
		return nil, err
	}
	if qc.Height != record.Height || qc.Mode != exDecide || !bytes.Equal(qc.Data, record.Data) ||
		!voters.VerifyQC(pq.Prepare, qc.Data, qc.Extra, qc.Mask, hotstuff.CalcThreshold(voters.Size())) {
		return nil, types.ErrInvalidSignature
	}
	return &exFrame{Kind: exDecide, Epoch: view.KeyHash, Parent: view.TxHash, Data: qc.Data, Signature: qc.Extra, Mask: qc.Mask}, nil
}

// A restart loses HotStuff's in-memory Prepare. Rebuilding the same set of
// transactions would change the timestamp and conflict with the durable vote.
// Only return the original bytes after the normal proposal checks succeed.
func (e *exService) resumeProposal(view *bftview.View) (*exRecord, error) {
	record, err := e.nextLock(view.TxNumber)
	if err != nil || record == nil {
		return nil, err
	}
	if record.Mode != exVote || len(record.Data) == 0 {
		return nil, errors.New("no matching leader proposal for locked Ex-Committee slot")
	}
	if err := e.s.OnPropose(record.Data, record.Extra, view.EncodeToBytes()); err != nil {
		return nil, err
	}
	log.Info("Resuming locked Ex-Committee proposal", "number", record.Height, "digest", record.Value)
	return record, nil
}

// Keep the existing retryable Decide. Never block the protocol lock on a
// disk write by a remote custodian, and never install an optimistic head.
func (e *exService) withCustody(b *types.Block, t *hotstuff.SignedState) ([]byte, error) {
	if b == nil {
		return nil, types.ErrInvalidCommittee
	}
	head := e.s.kbc.CurrentBlock()
	if b.KeyHash() != head.Hash() {
		return nil, types.ErrUnknownAncestor
	}
	x, err := e.group(head)
	if err != nil {
		return nil, err
	}
	if !x.Protected() {
		return t.Sign, nil
	}
	id := crypto.Keccak256Hash(t.State)
	if ready := e.ready.Load(); ready != nil && ready.id == id {
		return (core.ExCertificate{Prepare: t.Sign, Evidence: ready.signatures, Mask: ready.mask}).Encode()
	}
	// HotStuff has verified the Prepare QC. Only a rotation waiting
	// for custody can lose an already completed PoW election on restart.
	if b.BlockType() == types.Key_Block {
		if err := e.store.lock(exRecord{Height: b.NumberU64(), Key: exRotationQC, Mode: exDecide, Value: id,
			Data: t.State, Extra: t.Sign, Mask: t.Mask}); err != nil {
			return nil, err
		}
	}
	e.offer(exInput{local: true, frame: &exFrame{Kind: exDecide, Epoch: head.Hash(), Parent: b.ParentHash(), Data: t.State, Signature: t.Sign, Mask: t.Mask}})
	return nil, hotstuff.ErrAwaitCustody
}

type exSession struct {
	helper    int
	forwarded map[string]time.Time
	*exService
	ctx     context.Context
	senders sync.WaitGroup
	limit   chan struct{}
	links   map[string]chan struct{} // Per-peer limit prevents a lost peer saturating the global limit.
	x       *core.ExCommittee
	me      network.QUICIdentity
	standby int // Index in the retired roster, -1 for an incumbent.
	voter   int // Index in the recovery authority, -1 for an observer.
	last    []time.Time
	pulse   time.Time
	round   *exRound
}

type exBallot struct {
	value common.Hash
	sig   []byte
}
type exRound struct {
	*exSession
	// Ordinary votes for one slot normally carry identical proposal bytes.
	// Keep only the most recent decode, never a signature validation result.
	decoded                                       *types.Block
	raw                                           []byte
	voters                                        *pq.Voters
	plan                                          *core.ExPlan
	parent                                        common.Hash
	height                                        uint64
	custody, recovery                             *pq.Voters
	approvals, acknowledgments, reports, prepares []exBallot
	pending                                       *exFrame
	myVote, relay                                 *exFrame
	activeDecide                                  bool
	proposalAt, lastSend, lastReport              time.Time
	nextRequest, lastReplay                       time.Time
	decided                                       bool
}

func (e *exService) run(ctx context.Context) {
	sess := &exSession{exService: e, ctx: ctx, limit: make(chan struct{}, 64)}
	defer e.monitor.Store(nil)
	defer sess.senders.Wait()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for ctx.Err() == nil {
		var event exInput
		select {
		case <-ctx.Done():
			return
		case event = <-e.queue:
			e.queued.Add(-int64(event.frame.size()))
		case <-ticker.C:
		}
		r, err := sess.current()
		if err != nil {
			log.Warn("Ex-Committee waiting for local state", "err", err)
			continue
		}
		if r == nil {
			continue
		}
		if event.frame != nil {
			err = r.receive(event)
		} else {
			err = r.tick(time.Now())
		}
		if err != nil && !errors.Is(err, types.ErrUnknownAncestor) && ctx.Err() == nil {
			log.Debug("Ex-Committee message declined", "err", err)
		}
	}
}

// Carry an observation across consecutive rotations only for the same
// authenticated key in the same role. Frequent keys must not continually
// reset the timeout of a missing standby. New roles get one full grace period.
func (s *exSession) transition(x *core.ExCommittee, now time.Time) {
	last := make([]time.Time, len(x.Active.List)+len(x.Standby.List))
	m := &exMonitor{epoch: x.Key.Hash(), peers: make(map[string]*exPing, len(last))}
	s.links = make(map[string]chan struct{}, len(last))
	s.helper = 0
	s.forwarded = make(map[string]time.Time, len(last))
	for _, roster := range []*bftview.Committee{x.Active, x.Standby} {
		for _, member := range roster.List {
			s.links[member.Public] = make(chan struct{}, 4)
			m.peers[member.Public] = new(exPing)
		}
	}
	s.monitor.Store(m)
	prev := s.x
	for i := range last {
		last[i] = now
		if prev == nil || prev.Key.Hash() != x.Key.ParentHash() || s.voter < 0 {
			continue
		}
		var old int
		if i < len(x.Active.List) {
			_, old = prev.Active.Get(x.Active.List[i].Public, bftview.PublicKey)
		} else {
			_, old = prev.Standby.Get(x.Standby.List[i-len(x.Active.List)].Public, bftview.PublicKey)
			if old >= 0 {
				old += len(prev.Active.List)
			}
		}
		if old >= 0 && old < len(s.last) {
			last[i] = s.last[old]
		}
	}
	s.x = x
	s.last = last
	s.pulse = time.Time{}
}

func (s *exSession) current() (*exRound, error) {
	head := s.s.kbc.CurrentBlock()
	b := s.s.bc.CurrentBlock()
	if s.round != nil && s.x.Key.Hash() == head.Hash() && s.round.parent == b.Hash() {
		return s.round, nil
	}
	x, err := s.group(head)
	if err != nil || x == nil {
		s.round = nil
		return nil, err
	}
	if x.Key.T_Number() >= b.NumberU64() || (b.NumberU64() > x.Key.T_Number()+1 && b.KeyHash() != head.Hash()) {
		return nil, nil
	}
	if s.x == nil || s.x.Key.Hash() != head.Hash() {
		id := s.s.netService.quicIdentity()
		if !inRoster(x.Standby, id, false) && !inRoster(x.Active, id, false) {
			return nil, nil
		}
		s.transition(x, time.Now())
		s.me = id
		_, s.standby = x.Standby.Get(id.Public, bftview.PublicKey)
		s.voter = -1
		if len(x.Standby.List) != 0 {
			_, s.voter = x.Authority().Get(id.Public, bftview.PublicKey)
		}
		log.Info("Ex-Committee monitoring", "key", head.NumberU64(), "retired", x.Retired, "seat", s.standby, "quorum", x.Quorum(), "protected", x.Protected(), "vacancy", x.Vacancy)
	}
	r := &exRound{exSession: s, parent: b.Hash(), height: b.NumberU64() + 1,
		nextRequest: time.Now().Add(250 * time.Millisecond), prepares: make([]exBallot, len(x.Active.List)),
		acknowledgments: make([]exBallot, len(x.Standby.List)), approvals: make([]exBallot, len(x.Authority().List)), reports: make([]exBallot, len(x.Authority().List))}
	if x.Protected() {
		if r.custody, err = x.Voters(s.s.kbc.Config(), b.NumberU64(), b.Hash(), false); err != nil {
			return nil, err
		}
	}
	if s.voter >= 0 {
		if r.recovery, err = x.Voters(s.s.kbc.Config(), b.NumberU64(), b.Hash(), true); err != nil {
			return nil, err
		}
		record, err := s.store.load(exIdentity(s.me.Public))
		if err != nil {
			return nil, err
		}
		if record != nil && record.Height >= r.height {
			if !x.Protected() && record.Mode == exVote && record.Height == r.height {
				// An incumbent already locked a regular proposal. Replaying a
				// conflicting emergency is forbidden by the very same journal.
				s.round = r
				return r, nil
			}
			if record.Height != r.height || record.Mode == exVote || (!x.Protected() && record.Mode != exPropose) {
				return nil, errors.New("recovery signer ahead of local chain")
			}
			f := r.frame(record.Mode, record.Data, record.Extra, record.Mask)
			if err = r.accept(f, nil); err != nil {
				return nil, err
			}
			log.Info("Ex-Committee restored signed slot", "number", r.height, "kind", record.Mode)
		}
	}
	s.round = r
	return r, nil
}

func (r *exRound) frame(kind uint32, data, sig, mask []byte) *exFrame {
	return &exFrame{Kind: kind, Epoch: r.x.Key.Hash(), Parent: r.parent, Data: data, Signature: sig, Mask: mask}
}

// Match the receiver policy in allowed. Retries always use exactly the
// same destinations as the original frame.
func (r *exRound) send(f *exFrame) {
	groups := []*bftview.Committee{r.x.Authority()}
	switch f.Kind {
	case exRequestView:
		view := r.viewToRecover()
		if view == nil {
			return
		}
		targets := new(bftview.Committee)
		for _, i := range r.s.protocolMng.MissingNewViews(view.EncodeToBytes()) {
			if i < len(r.x.Active.List) {
				targets.List = append(targets.List, r.x.Active.List[i])
			}
		}
		groups = []*bftview.Committee{targets}
	case exPulse, exAck:
		groups = []*bftview.Committee{r.x.Standby, r.x.Active}
	}
	for _, cm := range groups {
		for _, m := range cm.List {
			r.sendTo(f, m)
		}
	}
}

func (r *exRound) sendTo(f *exFrame, m *common.Cnode) {
	if m.Public == r.me.Public {
		return
	}
	if !r.config.AllowsEndpoint(m.Address) {
		return
	}
	link := r.links[m.Public]
	select {
	case link <- struct{}{}:
	default:
		return
	}
	select {
	case r.limit <- struct{}{}:
	default:
		<-link
		return
	}
	addr := m.Address
	packet := f
	if f.Kind == exPulse {
		monitor := r.monitor.Load()
		monitor.mu.Lock()
		body := monitor.peers[m.Public].encode(r.height - 1)
		monitor.mu.Unlock()
		packet = r.frame(exPulse, body, nil, nil)
	}
	r.senders.Go(func() {
		defer func() { <-r.limit; <-link }()
		timeout := defaultSendResultTimeout
		if f.Kind == exPulse || f.Kind == exIntroduce {
			timeout = time.Second
		}
		ctx, cancel := context.WithTimeout(r.ctx, timeout)
		defer cancel()
		if err := r.s.netService.sendQUIC(ctx, addr, packet); err != nil && r.ctx.Err() == nil {
			log.Debug("Ex-Committee send", "kind", f.Kind, "to", addr, "err", err)
		}
	})
}

// A new winner and an earlier retiree can both lack the other's address.
// Ask one known peer to forward our signed address to the missing seats.
// The hint only allows an initial pulse over that key's own authenticated
// QUIC connection. It cannot change a roster or refresh a failure timer.
func (f *exFrame) introductionDigest() []byte {
	return types.GetCommitteeHash([]any{"CypherBFT/Ex-Committee/route/v1", uint64(params.TestnetChainID), f.Epoch, f.Data, f.Mask}).Bytes()
}

func (r *exRound) requestRoutes() error {
	if r.x.Active.HasIP() && r.x.Standby.HasIP() {
		return nil
	}
	members := slices.Concat(r.x.Active.List, r.x.Standby.List)
	f := r.frame(exIntroduce, nil, nil, make([]byte, (len(members)+7)/8))
	var helpers []*common.Cnode
	for seat, m := range members {
		switch {
		case m.Public == r.me.Public:
			f.Data = append(binary.BigEndian.AppendUint32(nil, uint32(seat)), r.me.Address...)
		case m.Address == "":
			f.Mask[seat/8] |= 1 << (seat % 8)
		default:
			helpers = append(helpers, m)
		}
	}
	if len(helpers) == 0 || f.Data == nil {
		return nil
	}
	sig, err := r.s.signQUIC(r.me, f.introductionDigest())
	if err != nil {
		return err
	}
	f.Signature = sig
	r.sendTo(f, helpers[r.helper%len(helpers)])
	r.helper++
	return nil
}

func (r *exRound) introduce(f *exFrame, from network.QUICIdentity, now time.Time) error {
	members := slices.Concat(r.x.Active.List, r.x.Standby.List)
	if len(f.Data) <= 4 || len(f.Mask) != (len(members)+7)/8 {
		return types.ErrInvalidCommittee
	}
	seat := binary.BigEndian.Uint32(f.Data)
	requested := func(i int) bool { return f.Mask[i/8]&(1<<(i%8)) != 0 }
	if uint64(seat) >= uint64(len(members)) || requested(int(seat)) {
		return types.ErrInvalidCommittee
	}
	id := network.QUICIdentity{Public: members[seat].Public, Address: string(f.Data[4:])}
	if !r.config.AllowsEndpoint(id.Address) || !verifyQUICSignature(id.Public, f.introductionDigest(), f.Signature) {
		return types.ErrInvalidSignature
	}
	// Only the direct recipient of the owner's request may relay it, at
	// most once per heartbeat interval. No third-party address is trusted.
	if from == id {
		if now.Sub(r.forwarded[id.Public]) >= params.HeatBeatTimeout {
			r.forwarded[id.Public] = now
			for i, m := range members {
				if requested(i) {
					r.sendTo(f, m)
				}
			}
		}
		return nil
	}
	own := slices.IndexFunc(members, func(m *common.Cnode) bool { return m.Public == r.me.Public })
	if own < 0 || !requested(own) || members[seat].Address != "" {
		return types.ErrInvalidCommittee
	}
	if exRoute(r.config, r.x.Active, r.x.Standby, id) == nil && exRoute(r.config, r.x.Standby, r.x.Active, id) == nil {
		return types.ErrInvalidCommittee
	}
	m := r.monitor.Load()
	m.mu.Lock()
	p := m.peers[id.Public]
	if now.Sub(p.lastProbe) < params.HeatBeatTimeout {
		m.mu.Unlock()
		return nil
	}
	p.hint, p.lastProbe = id.Address, now
	m.mu.Unlock()
	r.sendTo(r.frame(exPulse, nil, nil, nil), &common.Cnode{Public: id.Public, Address: id.Address})
	return nil
}

func (r *exRound) sign(v *pq.Voters, phase pq.Phase, data []byte) ([]byte, error) {
	s := r.s
	s.muSigner.Lock()
	defer s.muSigner.Unlock()
	if r.ctx.Err() != nil || s.pqKey == nil || r.voter < 0 ||
		(r.x.Protected() && !s.isPQCandidate()) || (!r.x.Protected() && !s.isRunning()) ||
		s.bc.CurrentBlock().Hash() != r.parent || s.kbc.CurrentBlock().Hash() != r.x.Key.Hash() ||
		v.Index(s.Self(), s.pqKey.PublicKey().Bytes()) != r.voter {
		return nil, types.ErrUnknownAncestor
	}
	_, sig, err := v.Sign(s.pqKey, s.Self(), phase, data, nil)
	return sig, err
}

func collectEx(v *pq.Voters, ballots []exBallot, id common.Hash, q int) ([]byte, []byte, bool) {
	set := make([][]byte, len(ballots))
	count := 0
	for i, b := range ballots {
		if b.value == id && len(b.sig) > 0 {
			set[i] = b.sig
			count++
		}
	}
	if count < q {
		return nil, nil, false
	}
	cert, mask, err := v.Pack(set)
	return cert, mask, err == nil
}

// Only the confirmed member's own authenticated QUIC connection (or the
// local miner's identity) can fill a missing route. Never overwrite another
// address or mutate a roster shared with the verifier.
func exRoute(cfg *params.ExCommitteeConfig, cm, other *bftview.Committee, id network.QUICIdentity) *bftview.Committee {
	if cm == nil || id.Public == "" || !cfg.AllowsEndpoint(id.Address) {
		return nil
	}
	current, seat := cm.Get(id.Public, bftview.PublicKey)
	if current == nil || current.Address != "" {
		return nil
	}
	if used, _ := cm.Get(id.Address, bftview.Address); used != nil {
		return nil
	}
	if other != nil {
		if used, _ := other.Get(id.Address, bftview.Address); used != nil {
			return nil
		}
	}
	updated := cm.Copy()
	member := *current
	member.Address = id.Address
	updated.List[seat] = &member
	return updated
}

func (s *exSession) learnRoute(id network.QUICIdentity, standby bool) error {
	updated := *s.x
	target, other := &updated.Active, updated.Standby
	if standby {
		target, other = &updated.Standby, updated.Active
	}
	*target = exRoute(s.config, *target, other, id)
	if *target == nil {
		return types.ErrInvalidCommittee
	}
	// A standby endpoint is live routing data. Never rewrite a retired
	// committee on disk. The next epoch checks its own authenticated peers.
	if updated.Active.HasIP() {
		if !standby && !updated.Active.StoreWithoutCallback(updated.Key) {
			return types.ErrInvalidCommittee
		}
		s.snapshot.Store(&updated)
	}
	s.x = &updated
	return nil
}

func (r *exRound) receive(ev exInput) error {
	f := ev.frame
	if f.Epoch != r.x.Key.Hash() || (f.Kind != exPulse && f.Kind != exIntroduce && f.Parent != r.parent) {
		return types.ErrUnknownAncestor
	}
	if ev.local {
		if r.x.Protected() && r.standby < 0 && (f.Kind == exVote || f.Kind == exDecide) {
			if f.Kind == exDecide {
				r.relay = f
			}
			r.send(f)
		}
		return nil
	}
	if !r.allowed(r.x.Key, r.me, ev.id, f, false) {
		return types.ErrInvalidCommittee
	}
	if f.Kind == exIntroduce {
		return r.introduce(f, ev.id, time.Now())
	}
	_, c := r.x.Active.Get(ev.id.Public, bftview.PublicKey)
	_, e := r.x.Standby.Get(ev.id.Public, bftview.PublicKey)
	seat := c
	var from *common.Cnode
	if c >= 0 {
		from = r.x.Active.List[c]
	} else if e >= 0 {
		seat = len(r.x.Active.List) + e
		from = r.x.Standby.List[e]
	} else {
		return types.ErrInvalidCommittee
	}
	if from.Address == "" {
		if err := r.learnRoute(ev.id, e >= 0); err != nil {
			return err
		}
	}
	if f.Kind == exRequestView || f.Kind == exPulse {
		r.s.netService.quic.DropStalePeer(ev.id)
	}
	now := time.Now()
	if f.Kind == exRequestView {
		p := r.newView.Load()
		if now.Sub(r.lastReplay) >= time.Second && r.s.consensusReady() && p.matchesLeader(r, ev.id, f) {
			r.lastReplay = now
			log.Debug("Replaying signed NewView on request", "number", r.height)
			r.resendNewView(p)
		}
		return nil
	}
	r.last[seat] = now
	sender := e
	if !r.x.Protected() {
		sender = c
	}
	switch f.Kind {
	case exPulse:
		m := r.monitor.Load()
		m.mu.Lock()
		m.peers[ev.id.Public].accept(f, now)
		m.mu.Unlock()
		return nil
	case exVote:
		if r.pending != nil || c < 0 || r.prepares[c].sig != nil {
			return nil
		}
		_, v, err := r.parse(f.Data, false)
		if err != nil {
			return err
		}
		if !v.Verify(c, pq.Prepare, f.Data, nil, f.Signature) {
			return types.ErrInvalidSignature
		}
		id := crypto.Keccak256Hash(f.Data)
		r.prepares[c] = exBallot{id, f.Signature}
		if qc, mask, ok := collectEx(v, r.prepares, id, hotstuff.CalcThreshold(v.Size())); ok {
			return r.accept(r.frame(exDecide, f.Data, qc, mask), &r.me)
		}
	case exDecide, exPropose:
		if r.pending == nil {
			if err := r.accept(f, &ev.id); err != nil {
				return err
			}
		}
		// Once the active Decide arrives we have exactly the same bytes
		// that a subsequent ETH import would verify. Never accelerate a
		// rotation, or import with only a provisional set of Prepare votes.
		if c >= 0 && f.Kind == exDecide && r.pending.Kind == exDecide && !r.activeDecide &&
			r.decoded != nil && r.decoded.BlockType() == types.Normal_Block && bytes.Equal(f.Data, r.pending.Data) {
			if (!bytes.Equal(f.Mask, r.pending.Mask) || !bytes.Equal(f.Signature, r.pending.Signature)) &&
				!r.voters.VerifyQC(pq.Prepare, f.Data, f.Signature, f.Mask, hotstuff.CalcThreshold(r.voters.Size())) {
				return types.ErrInvalidSignature
			}
			r.pending = f
			r.activeDecide = true
			return r.finish(time.Now())
		}
	case exAck:
		if e < 0 || len(f.Data) != 32 || !r.custody.Verify(e, pq.Prepare, f.Data, nil, f.Signature) {
			return types.ErrInvalidSignature
		}
		return r.ack(e, f)
	case exApprove:
		// Control acknowledgments may overtake the larger proposal on a
		// different QUIC stream. Drop them until the signed proposal arrives.
		if r.pending == nil || r.pending.Kind != exPropose {
			return nil
		}
		if sender < 0 || len(f.Data) != 32 || !bytes.Equal(crypto.Keccak256(r.pending.Data), f.Data) ||
			!r.recovery.Verify(sender, pq.Prepare, r.pending.Data, nil, f.Signature) {
			return types.ErrInvalidSignature
		}
		r.approvals[sender] = exBallot{common.BytesToHash(f.Data), f.Signature}
		return r.finish(time.Now())
	case exReport:
		if sender < 0 || !r.recovery.Verify(sender, pq.NewView, f.Data, nil, f.Signature) {
			return types.ErrInvalidSignature
		}
		r.reports[sender] = exBallot{crypto.Keccak256Hash(f.Data), f.Signature}
	}
	return nil
}

// Parse only canonical unsigned proposals for this exact slot. In
// particular, an emergency vote can never be used for a transfer.
func (r *exRound) parse(data []byte, emergency bool) (*types.Block, *pq.Voters, error) {
	if !emergency && r.decoded != nil && bytes.Equal(data, r.raw) {
		return r.decoded, r.voters, nil
	}
	b := new(types.Block)
	if len(data) == 0 || len(data) > exMaxFrame || rlp.DecodeBytes(data, b) != nil || b.SanityCheck() != nil ||
		b.NumberU64() != r.height || b.ParentHash() != r.parent || b.KeyHash() != r.x.Key.Hash() ||
		!bytes.Equal(data, b.CopyOrg().EncodeToBytes()) {
		return nil, nil, types.ErrInvalidCommittee
	}
	isRecovery := false
	if b.BlockType() == types.Key_Block {
		k := types.DecodeToKeyBlock(b.KeyInfo())
		if k == nil {
			return nil, nil, types.ErrInvalidCommittee
		}
		isRecovery = k.BlockType() == types.ExReconfig
	}
	if isRecovery != emergency {
		return nil, nil, types.ErrInvalidCommittee
	}
	v, err := r.s.bc.PQBlockVoters(b)
	if err != nil || v == nil {
		return nil, nil, types.ErrInvalidCommittee
	}
	if !emergency {
		r.decoded, r.raw, r.voters = b, data, v
	}
	return b, v, nil
}

func (r *exRound) ack(i int, f *exFrame) error {
	id := common.BytesToHash(f.Data)
	if r.acknowledgments[i].sig != nil {
		return nil
	}
	r.acknowledgments[i] = exBallot{id, f.Signature}
	sig, mask, ok := collectEx(r.custody, r.acknowledgments, id, r.x.Quorum())
	if !ok {
		return nil
	}
	r.ready.Store(&exProof{id, sig, mask})
	if r.standby < 0 {
		r.s.schedulePendingRetry(r.height)
	} else if r.activeDecide {
		return r.finish(time.Now())
	}
	return nil
}

func (r *exRound) failures(now time.Time) []uint64 {
	var failed []uint64
	n := len(r.x.Active.List)
	for i, t := range r.last {
		if now.Sub(t) < params.AckTimeout {
			continue
		}
		if i < n {
			if r.standby < 0 && i == r.voter {
				continue
			}
			failed = append(failed, uint64(i))
		} else if i-n != r.standby {
			failed = append(failed, r.x.StandbySeat(i-n))
		}
	}
	slices.Sort(failed)
	return failed
}

// In warm-up only incumbents approve the handover. Before nominating
// a standby, require two-way contact in this epoch at the same tip.
func (r *exRound) nomineesReady(p *core.ExPlan) bool {
	if r.x.Protected() {
		return true // The new members must sign the final certificate themselves.
	}
	m := r.monitor.Load()
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for i, excluded := range p.Excluded {
		if !excluded {
			continue
		}
		peer := m.peers[p.Next.List[i].Public]
		if peer == nil || peer.head != r.parent || peer.height != r.height-1 || now.Sub(peer.confirmed) >= params.AckTimeout {
			return false
		}
	}
	return true
}

// A timeout is a hint. Every signer checks the exact failed set and
// verifies an independent report quorum before signing a replacement.
// Only replaying our own persisted decision has no live sender. It still
// requires all the original certificates and the same locked value.
func (r *exRound) accept(f *exFrame, sender *network.QUICIdentity) error {
	emergency := f.Kind == exPropose
	if r.voter < 0 || (!emergency && (!r.x.Protected() || f.Kind != exDecide)) {
		return types.ErrInvalidCommittee
	}
	block, v, err := r.parse(f.Data, emergency)
	if err != nil {
		return err
	}
	if emergency {
		failed := types.DecodeToKeyBlock(block.KeyInfo()).FailedSeats()
		plan, err := r.x.Plan(failed)
		if err != nil || plan.Excluded[r.voter] {
			return types.ErrInvalidCommittee
		}
		if sender != nil && (sender.Public != r.x.Authority().List[plan.Coordinator].Public ||
			!slices.Equal(failed, r.failures(time.Now())) || !r.nomineesReady(plan)) {
			return types.ErrInvalidCommittee
		}
		if !plan.CheckFaults(v, f.Signature, f.Mask) {
			return types.ErrInvalidSignature
		}
		r.plan = plan
	} else if !v.VerifyQC(pq.Prepare, f.Data, f.Signature, f.Mask, hotstuff.CalcThreshold(v.Size())) {
		return types.ErrInvalidSignature
	}
	// Re-execute the block before durably promising custody or a transfer.
	if err = r.s.txService.verifyTxBlock(block); err != nil {
		return err
	}
	id := crypto.Keccak256Hash(f.Data)
	if err = r.store.lock(exRecord{Height: r.height, Key: exIdentity(r.me.Public), Mode: f.Kind, Value: id, Data: f.Data, Extra: f.Signature, Mask: f.Mask}); err != nil {
		log.Error("Ex-Committee signature refused", "height", r.height, "err", err)
		return err
	}
	if emergency {
		sig, err := r.sign(r.recovery, pq.Prepare, f.Data)
		if err != nil {
			return err
		}
		r.approvals[r.voter] = exBallot{id, sig}
		r.myVote = r.frame(exApprove, id.Bytes(), sig, nil)
	} else {
		sig, err := r.sign(r.custody, pq.Prepare, id.Bytes())
		if err != nil {
			return err
		}
		r.myVote = r.frame(exAck, id.Bytes(), sig, nil)
		if err = r.ack(r.standby, r.myVote); err != nil {
			return err
		}
	}
	r.pending = f
	r.proposalAt = time.Now()
	r.lastSend = r.proposalAt
	if emergency && r.voter == r.plan.Coordinator {
		r.send(f)
	}
	r.send(r.myVote)
	return nil
}

// Ordinarily the original active Decide installs the head. A custodian
// with all required signatures can relay the exact bytes if the senders
// disappear between sending votes and broadcasting the certified block.
func (r *exRound) finish(now time.Time) error {
	f := r.pending
	if f == nil || r.decided || r.ctx.Err() != nil {
		return nil
	}
	id := crypto.Keccak256Hash(f.Data)
	var assembly core.ExCertificate
	var mask []byte
	if f.Kind == exPropose {
		if r.voter != r.plan.Coordinator && now.Sub(r.proposalAt) < time.Second {
			return nil
		}
		sig, m, ok := collectEx(r.recovery, r.approvals, id, r.x.Quorum())
		if !ok {
			return nil
		}
		if !r.plan.Allows(m, true) {
			return nil
		}
		assembly = core.ExCertificate{Prepare: sig, Evidence: f.Signature, Mask: f.Mask}
		mask = m
	} else {
		if !r.activeDecide && now.Sub(r.proposalAt) < time.Second {
			return nil
		}
		ready := r.ready.Load()
		if ready == nil || ready.id != id {
			return nil
		}
		assembly = core.ExCertificate{Prepare: f.Signature, Evidence: ready.signatures, Mask: ready.mask}
		mask = f.Mask
	}
	encoded, err := assembly.Encode()
	if err != nil {
		return err
	}
	if r.s.bc.CurrentBlock().Hash() != r.parent || r.s.kbc.CurrentBlock().Hash() != r.x.Key.Hash() {
		return types.ErrUnknownAncestor
	}
	if err = r.s.txService.decideNewBlock(types.DecodeToBlock(f.Data), encoded, mask); err != nil {
		return err
	}
	r.decided = true
	if f.Kind == exPropose {
		log.Info("Ex-Committee recovery certified", "number", r.height, "previousKey", r.x.Key.NumberU64(), "quorum", r.x.Quorum())
	} else if !r.activeDecide {
		log.Info("Ex-Committee replayed a stored QC", "number", r.height)
	}
	return nil
}

// The first eligible member of the epoch authority coordinates the handover.
// No timeout may skip a candidate locally, change the denominator, or
// override a lock. Removing a missing coordinator needs the old quorum.
func (r *exRound) tick(now time.Time) error {
	if !now.Before(r.nextRequest) {
		if r.relay != nil {
			r.send(r.relay)
		} else {
			r.send(r.frame(exRequestView, nil, nil, nil))
		}
		r.nextRequest = now.Add(time.Second)
	}
	if len(r.x.Standby.List) != 0 && now.Sub(r.pulse) >= params.HeatBeatTimeout {
		r.send(r.frame(exPulse, nil, nil, nil))
		r.pulse = now
		if err := r.requestRoutes(); err != nil {
			log.Debug("Ex-Committee route request", "err", err)
		}
	}
	if r.voter < 0 {
		return nil
	}
	if r.pending != nil {
		if now.Sub(r.lastSend) >= time.Second {
			if r.pending.Kind == exDecide || r.voter == r.plan.Coordinator {
				r.send(r.pending)
			}
			r.send(r.myVote)
			r.lastSend = now
		}
		return r.finish(now)
	}
	failed := r.failures(now)
	if len(failed) == 0 {
		return nil
	}
	data, err := rlp.EncodeToBytes(failed)
	if err != nil {
		return err
	}
	id := crypto.Keccak256Hash(data)
	if now.Sub(r.lastReport) >= time.Second || r.reports[r.voter].value != id {
		sig, err := r.sign(r.recovery, pq.NewView, data)
		if err != nil {
			return err
		}
		if r.reports[r.voter].value != id {
			log.Info("Ex-Committee fault report", "number", r.height, "failed", failed)
		}
		r.reports[r.voter] = exBallot{id, sig}
		r.send(r.frame(exReport, data, sig, nil))
		r.lastReport = now
	}
	plan, err := r.x.Plan(failed)
	if err != nil || r.voter != plan.Coordinator || !r.nomineesReady(plan) {
		return nil
	}
	qc, mask, ok := collectEx(r.recovery, r.reports, id, r.x.Quorum())
	if !ok {
		return nil
	}
	key, err := plan.RecoveryKey(r.height-1, uint64(now.Unix()))
	if err != nil {
		return err
	}
	block, err := r.s.txService.tryProposalNewKeyBlock(key)
	if err != nil {
		return err
	}
	return r.accept(r.frame(exPropose, block, qc, mask), &r.me)
}
