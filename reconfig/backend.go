package reconfig

import (
	"context"
	"crypto/hpke"
	"crypto/mldsa"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/cypherium/cypher/accounts"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/consensus"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/eth/downloader"
	"github.com/cypherium/cypher/ethdb"
	"github.com/cypherium/cypher/event"
	"github.com/cypherium/cypher/log"
	"github.com/cypherium/cypher/miner"
	"github.com/cypherium/cypher/node"
	"github.com/cypherium/cypher/p2p"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/rlp"
	"github.com/cypherium/cypher/rnet/network"
	"github.com/cypherium/cypher/rpc"
	"golang.org/x/time/rate"
)

// Backend wraps all methods required for mining.
type Backend interface {
	ChainDb() ethdb.Database
	BlockChain() *core.BlockChain
	KeyBlockChain() *core.KeyBlockChain
	TxPool() *core.TxPool
	AccountManager() *accounts.Manager
	GetCalcGasLimit() func(block *types.Block) uint64
	ConsensusServicePendingLogsFeed() *event.Feed

	CandidatePool() *core.CandidatePool
	Engine() consensus.Engine
	Miner() *miner.Miner
	ExtIP() net.IP
	RequestSync()
}

type ReconfigBackend struct {
	blockchain     *core.BlockChain
	keyBlockchain  *core.KeyBlockChain
	chainDb        ethdb.Database // Block chain database
	txMu           sync.Mutex
	txPool         *core.TxPool
	accountManager *accounts.Manager
	downloader     *downloader.Downloader
	requestSync    func()
	setMiningKey   func([]byte)
	rnetPeers      []string

	// we need an event mux to instantiate the blockchain
	eventMux         *event.TypeMux
	calcGasLimitFunc func(block *types.Block) uint64

	pendingLogsFeed *event.Feed
	candidatePool   *core.CandidatePool
	engine          consensus.Engine
	//-----------------------------------------------
	service *Service
}

// Public interface of service class
type serviceI interface {
	isRunning() bool
	updateCommittee(keyBlock *types.KeyBlock) bool
	procBlockDone(block *types.Block)
	GetCurrentView() *bftview.View
	getBestCandidate(refresh bool) *types.Candidate
	syncCommittee(mb *bftview.Committee, keyblock *types.KeyBlock)
	setNextLeader(isDone bool) bool
	sendNewViewMsg(curN uint64)
	LeaderAckTime() time.Time
	ResetLeaderAckTime()
	SwitchOK() bool
}

func New(stack *node.Node, chainConfig *params.ChainConfig, e Backend, rnetPeers ...string) (*ReconfigBackend, error) {
	backend := &ReconfigBackend{
		eventMux:         stack.EventMux(),
		chainDb:          e.ChainDb(),
		blockchain:       e.BlockChain(),
		keyBlockchain:    e.KeyBlockChain(),
		txPool:           e.TxPool(),
		accountManager:   e.AccountManager(),
		calcGasLimitFunc: e.GetCalcGasLimit(),
		pendingLogsFeed:  e.ConsensusServicePendingLogsFeed(),
		candidatePool:    e.CandidatePool(),
		engine:           e.Engine(),
		requestSync:      e.RequestSync,
		setMiningKey:     e.Miner().SetPubKey,
		rnetPeers:        rnetPeers,
	}
	sIp := e.ExtIP().String() + ":" + chainConfig.RnetPort
	//backend.minter = newMinter(chainConfig, backend, blockTime)
	var err error
	backend.service, err = newService("cypherBFTService", sIp, chainConfig, backend)
	if err != nil {
		return nil, err
	}
	backend.candidatePool.CheckMinerPort = backend.CheckMinerPort
	if audit := backend.service.netService.audit; audit != nil {
		// Reports are also available on fully synced nodes that never mine.
		audit.reports = newAuditReports(backend.service.netService, backend.chainDb, backend.service)
		stack.RegisterProtocols([]p2p.Protocol{audit.reports.protocol(stack.Server().Protocols)})
		if chainConfig.PQFromGenesis() {
			// PQFromGenesis always starts QUIC, including on Common nodes.
			audit.proofs = newProofExchange(func() common.Hash { return backend.keyBlockchain.CurrentBlock().Hash() },
				backend.service.netService.quic.WaitBulk)
			stack.RegisterProtocols([]p2p.Protocol{audit.proofs.protocol(stack.Server().Protocols)})
		}
	}

	if r := backend.service.netService.routes; r != nil {
		r.discovery = newRouteDiscovery(backend.service)
		stack.RegisterProtocols([]p2p.Protocol{r.discovery.protocol(stack.Server().Protocols)})
	}
	stack.RegisterAPIs(backend.apis())
	stack.RegisterLifecycle(backend)

	return backend, nil
}

// Utility methods
func (backend *ReconfigBackend) apis() []rpc.API {
	return []rpc.API{
		{
			Namespace: "personal",
			Version:   "1.0",
			Service:   &pqWalletAPI{backend},
		}, {
			Namespace: "eth",
			Version:   "1.0",
			Service:   &pqEnrollmentAPI{backend},
		}, {
			Namespace: "reconfig",
			Version:   "1.0",
			Service:   NewPublicReconfigAPI(backend),
			Public:    true,
		},
	}
}

// Backend interface methods:

func (backend *ReconfigBackend) AccountManager() *accounts.Manager  { return backend.accountManager }
func (backend *ReconfigBackend) BlockChain() *core.BlockChain       { return backend.blockchain }
func (backend *ReconfigBackend) KeyBlockChain() *core.KeyBlockChain { return backend.keyBlockchain }
func (backend *ReconfigBackend) ChainDb() ethdb.Database            { return backend.chainDb }
func (backend *ReconfigBackend) DappDb() ethdb.Database             { return nil }
func (backend *ReconfigBackend) EventMux() *event.TypeMux           { return backend.eventMux }
func (backend *ReconfigBackend) TxPool() *core.TxPool               { return backend.txPool }
func (backend *ReconfigBackend) CandidatePool() *core.CandidatePool { return backend.candidatePool }
func (backend *ReconfigBackend) Engine() consensus.Engine           { return backend.engine }
func (backend *ReconfigBackend) RequestSync() {
	if backend.requestSync != nil {
		backend.requestSync()
	}
}
func (backend *ReconfigBackend) ConsensusServicePendingLogsFeed() *event.Feed {
	return backend.pendingLogsFeed
}

// node.Lifecycle interface methods:

// Start implements node.Service, starting the background data propagation thread
// of the protocol.
func (backend *ReconfigBackend) Start() error {
	// Common verification is independent of miner.start and miner.stop.
	n := backend.service.netService
	if n.audit != nil && n.audit.proofs != nil {
		x := n.audit.proofs
		x.wg.Go(func() { x.run(n) })
	}
	return nil
}

// Stop implements node.Service, stopping the background data propagation thread
// of the protocol.
func (backend *ReconfigBackend) Stop() error {
	backend.service.stop()
	if r := backend.service.netService.routes; r != nil && r.discovery != nil {
		r.discovery.close()
	}
	backend.service.netService.closeTransport()
	if audit := backend.service.netService.audit; audit != nil && audit.reports != nil {
		if x := audit.proofs; x != nil {
			x.cancel()
			x.wg.Wait()
		}
		audit.reports.close()
	}
	backend.blockchain.Stop()
	backend.eventMux.Stop()

	// handles gracefully if freezedb process is already stopped
	backend.chainDb.Close()

	log.Info("Raft stopped")
	return nil
}

//------------------------------------------------------------------
func (backend *ReconfigBackend) MinerStart(config *common.NodeConfig) error {
	if err := backend.service.start(config); err != nil {
		log.Error("reconfig start failed", "error", err)
		return err
	}
	log.Info("reconfig start")
	return nil
}

func (backend *ReconfigBackend) MinerStop() error {
	backend.service.stop()
	log.Info("reconfig stop")
	return nil
}

//ReconfigIsRunning call by api
func (backend *ReconfigBackend) ServiceIsRunning() bool {
	return backend.service.isRunning() || backend.service.isPQCandidate()
}

func (backend *ReconfigBackend) Exceptions(blockNumber int64) []string {
	return backend.service.Exceptions(blockNumber)
}

func (backend *ReconfigBackend) CheckMinerPort(addr string, blockN uint64, keyblockN uint64) {
	backend.service.netService.CheckMinerPort(addr, blockN, keyblockN, 111)
}

// Discovery may cross non-mining nodes. Only the requesting seat has the
// ephemeral decryption key. A reply is a dialing hint, never a stored binding.
const (
	discoveryDomain = "Cypherium/RNet/discovery/v1"
	queryLifetime   = 30 * time.Second
	queryRetry      = 15 * time.Second
)

// The query contains only an HPKE public key. Answers name the signed query
// digest and contain one sealed IPv4 endpoint, never a list of other seats.
type routePacket struct {
	Head      common.Hash
	From      uint64
	Until     uint64
	Query     common.Hash
	Data      []byte
	Signature []byte
}

func (p *routePacket) digest(domain common.Hash) common.Hash {
	return types.GetCommitteeHash([]any{discoveryDomain, domain, p.Head, p.From, p.Until, p.Query, p.Data})
}

func (p *routePacket) valid(cm *bftview.Committee, digest common.Hash) bool {
	if p.From >= uint64(len(cm.List)) || len(p.Signature) != mldsa.MLDSA44SignatureSize {
		return false
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA44(), common.Hex2Bytes(cm.List[p.From].Public))
	return err == nil && mldsa.Verify(pub, digest[:], p.Signature, &mldsa.Options{Context: discoveryDomain}) == nil
}

func (p *routePacket) info() []byte {
	// Query already commits to the chain, head, requesting seat and HPKE key.
	h := types.GetCommitteeHash([]any{discoveryDomain, p.Query, p.From})
	return h[:]
}

func (p *routePacket) seal(pk hpke.PublicKey, endpoint *signedEndpoint) error {
	addr, err := netip.ParseAddrPort(endpoint.Address)
	if err != nil {
		return err
	}
	// Fixed size avoids disclosing the length of the textual address.
	data := binary.BigEndian.AppendUint64(nil, endpoint.Revision)
	data, err = addr.AppendBinary(data)
	if err != nil {
		return err
	}
	p.Data, err = hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), p.info(), data)
	return err
}

func (p *routePacket) open(key hpke.PrivateKey) (address string, revision uint64, ok bool) {
	data, err := hpke.Open(key, hpke.HKDFSHA256(), hpke.AES256GCM(), p.info(), p.Data)
	var addr netip.AddrPort
	if err != nil || len(data) != 8+4+2 || addr.UnmarshalBinary(data[8:]) != nil || !addr.Addr().Is4() {
		return "", 0, false
	}
	return addr.String(), binary.BigEndian.Uint64(data), true
}

// One reverse path per seat at this key head. Relays keep no endpoint,
// ciphertext archive, mining key or HPKE private key.
type routeTrail struct {
	digest   common.Hash
	until    uint64
	previous *routePeer
	answered map[uint64]bool
	// Only a local request has a private key and decrypted hints.
	// Dropping the request on expiry or a head change discards both.
	private hpke.PrivateKey
	hints   map[uint64]string
}

type routeDiscovery struct {
	s      *Service
	mu     sync.Mutex
	closed bool
	peers  map[*routePeer]struct{}
	head   common.Hash
	roster *bftview.Committee
	trails map[uint64]*routeTrail
}

func newRouteDiscovery(s *Service) *routeDiscovery {
	return &routeDiscovery{s: s, peers: make(map[*routePeer]struct{}),
		trails: make(map[uint64]*routeTrail)}
}

// All discovery state is short lived and protected by mu. No network writes
// occur under this lock. The chain, never the received message, selects a view.
func (d *routeDiscovery) current(head common.Hash, now uint64) bool {
	if d.closed {
		return false
	}
	chain := d.s.kbc
	block := chain.CurrentBlock()
	if block == nil || d.head != block.Hash() {
		clear(d.trails)
		d.roster = nil
	}
	if block == nil || block.Hash() != head {
		return false
	}
	if d.roster == nil {
		cm, err := chain.PQMiningCommittee(block)
		if err != nil {
			return false
		}
		d.roster, d.head = cm.WithoutAddresses(), head
	}
	for i, path := range d.trails {
		if path.until <= now {
			delete(d.trails, i)
		}
	}
	return true
}

func (d *routeDiscovery) local() (*signedEndpoint, uint64) {
	if !d.s.consensusReady() {
		return nil, 0
	}
	n := d.s.netService
	id := n.quicIdentity()
	_, i := d.roster.Get(id.Public, bftview.PublicKey)
	if i < 0 {
		return nil, 0
	}
	e := n.routes.lookup(id.Public)
	if e == nil || e.Address != id.Address {
		return nil, 0
	}
	return e, uint64(i)
}

func (d *routeDiscovery) sign(p *routePacket, digest common.Hash) bool {
	s := d.s
	s.muSigner.Lock()
	defer s.muSigner.Unlock()
	if !s.consensusReady() || s.pqKey == nil || s.kbc.CurrentBlock().Hash() != p.Head ||
		common.HexString(s.pqKey.PublicKey().Bytes()) != d.roster.List[p.From].Public {
		return false
	}
	sig, err := s.pqKey.Sign(nil, digest[:], &mldsa.Options{Context: discoveryDomain})
	p.Signature = sig
	return err == nil
}

func (d *routeDiscovery) forgetLocal() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for seat, path := range d.trails {
		if path.private != nil {
			delete(d.trails, seat)
		}
	}
}

// Called by the existing QUIC preflight, including on wakeups. A completely
// connected roster never needs to publish discovery requests.
func (d *routeDiscovery) discover(ctx context.Context, head common.Hash, cm *bftview.Committee, targets map[string]bool, needed bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := uint64(time.Now().Unix())
	if ctx.Err() != nil || !d.current(head, now) {
		return
	}
	self, seat := d.local()
	if self == nil || cm == nil || len(cm.List) != len(d.roster.List) {
		return
	}
	old := d.trails[seat]
	if old != nil {
		for i, address := range old.hints {
			if needed && d.s.netService.routes.member(cm, network.QUICIdentity{Public: d.roster.List[i].Public, Address: address}) {
				targets[address] = true
			}
		}
		clear(old.hints)
	}
	if !needed || len(d.peers) == 0 {
		return
	}
	until := now + uint64(queryLifetime/time.Second)
	if old != nil && until < old.until+uint64(queryRetry/time.Second) {
		return
	}
	key, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		return
	}
	p := &routePacket{Head: head, From: seat, Until: until, Data: key.PublicKey().Bytes()}
	digest := p.digest(d.s.netService.routes.domain)
	if !d.sign(p, digest) {
		return
	}
	d.trails[seat] = &routeTrail{digest: digest, until: until, private: key,
		answered: make(map[uint64]bool), hints: make(map[uint64]string)}
	d.forward(nil, p)
}

func (d *routeDiscovery) receive(from *routePeer, p *routePacket) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := uint64(time.Now().Unix())
	if p.Until <= now || p.Until > now+uint64(queryLifetime/time.Second)+5 || !d.current(p.Head, now) {
		return
	}
	digest := p.digest(d.s.netService.routes.domain)
	if p.Query == (common.Hash{}) {
		d.query(from, p, digest)
		return
	}
	for i, path := range d.trails {
		if path.digest == p.Query && p.From != i && path.until == p.Until && !path.answered[p.From] && path.previous != from {
			if p.valid(d.roster, digest) {
				d.answer(path, p, i)
			}
			return
		}
	}
}

func (d *routeDiscovery) query(from *routePeer, p *routePacket, digest common.Hash) {
	if old := d.trails[p.From]; old != nil && p.Until < old.until+uint64(queryRetry/time.Second) {
		return
	}
	if !p.valid(d.roster, digest) {
		return
	}
	pk, err := hpke.MLKEM768X25519().NewPublicKey(p.Data)
	if err != nil {
		return
	}
	self, seat := d.local()
	if self != nil && seat == p.From {
		return
	}
	d.trails[p.From] = &routeTrail{digest: digest, until: p.Until, previous: from, answered: make(map[uint64]bool)}
	d.forward(from, p)
	if self == nil {
		return
	}
	reply := &routePacket{Head: p.Head, From: seat, Until: p.Until, Query: digest}
	if reply.seal(pk, self) == nil && d.sign(reply, reply.digest(d.s.netService.routes.domain)) {
		from.enqueue(reply)
	}
}

func (d *routeDiscovery) answer(path *routeTrail, p *routePacket, requester uint64) {
	if path.previous != nil {
		path.answered[p.From] = true
		path.previous.enqueue(p)
		return
	}
	self, seat := d.local()
	if self == nil || seat != requester || path.private == nil {
		return
	}
	address, revision, ok := p.open(path.private)
	if !ok {
		return
	}
	n := d.s.netService
	public := d.roster.List[p.From].Public
	if !n.routes.validAddress(address) || address == self.Address || revision > uint64(time.Now().Add(5*time.Minute).UnixMilli()) {
		return
	}
	if old := n.routes.lookup(public); old != nil && old.Revision >= revision {
		return
	}
	if n.kbc.CurrentBlock().Hash() != p.Head {
		return
	}
	path.answered[p.From] = true
	path.hints[p.From] = address
	select {
	case n.quicWake <- struct{}{}:
	default:
	}
}

// Transport for encrypted discovery over ordinary P2P peers.
const (
	routePacketLimit = 4096 // ML-DSA-44 signature, HPKE public key or box, metadata
	routeQueueSize   = 128
)

type routePeer struct {
	out chan *routePacket
}

func (p *routePeer) enqueue(packet *routePacket) {
	select {
	case p.out <- packet:
	default: // Do not block block sync. An unanswered query is retried.
	}
}

func (d *routeDiscovery) forward(from *routePeer, query *routePacket) {
	for p := range d.peers {
		if p != from {
			p.enqueue(query)
		}
	}
}

func (d *routeDiscovery) close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	clear(d.trails)
	clear(d.peers)
}

// Recheck after the per-peer queue and rate limiter. An old request or
// reply must not cross a committee change while waiting for a slow peer.
func (d *routeDiscovery) sendable(p *routePacket) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := uint64(time.Now().Unix())
	if p.Until <= now || !d.current(p.Head, now) {
		return false
	}
	if p.Query == (common.Hash{}) {
		path := d.trails[p.From]
		return path != nil && path.digest == p.digest(d.s.netService.routes.domain)
	}
	for _, path := range d.trails {
		if path.digest == p.Query {
			return true
		}
	}
	return false
}

// cyrnet/1 is independent of ETH message codes and the RNet voting protocol.
// Only negotiate it with peers also supporting a common ETH version.
func (d *routeDiscovery) protocol(existing []p2p.Protocol) p2p.Protocol {
	return p2p.Protocol{Name: "cyrnet", Version: 1, Length: 1, Run: func(peer *p2p.Peer, rw p2p.MsgReadWriter) error {
		for _, cap := range peer.Caps() {
			for _, p := range existing {
				if p.Name == "eth" && cap.Name == p.Name && cap.Version == p.Version {
					return d.runPeer(rw)
				}
			}
		}
		return p2p.DiscUselessPeer
	}}
}

func (d *routeDiscovery) runPeer(rw p2p.MsgReadWriter) error {
	peer := &routePeer{out: make(chan *routePacket, routeQueueSize)}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return io.EOF
	}
	d.peers[peer] = struct{}{}
	d.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		d.mu.Lock()
		delete(d.peers, peer)
		for seat, path := range d.trails {
			if path.previous == peer {
				delete(d.trails, seat)
			}
		}
		d.mu.Unlock()
	}()
	// devp2p interrupts ReadMsg when the writer fails or the peer disconnects.
	go func() {
		pace := rate.NewLimiter(64, 32)
		for {
			select {
			case <-ctx.Done():
				return
			case p := <-peer.out:
				if pace.Wait(ctx) != nil {
					return
				}
				if !d.sendable(p) {
					continue
				}
				if p2p.Send(rw, 0, p) != nil {
					return
				}
			}
		}
	}()
	incoming := rate.NewLimiter(96, routeQueueSize)
	for {
		msg, err := rw.ReadMsg()
		if err != nil {
			return err
		}
		if msg.Code != 0 || msg.Size == 0 || msg.Size > routePacketLimit {
			return errors.New("invalid RNet discovery message")
		}
		if !incoming.Allow() {
			if err := msg.Discard(); err != nil {
				return err
			}
			continue
		}
		payload := make([]byte, msg.Size)
		if _, err := io.ReadFull(msg.Payload, payload); err != nil {
			return err
		}
		var p routePacket
		if err := rlp.DecodeBytes(payload, &p); err != nil {
			return err
		}
		d.receive(peer, &p)
	}
}
