package network

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha3"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/rlp"
	"github.com/quic-go/quic-go"
	"golang.org/x/time/rate"
)

// The roster retains its original RNet address. Only the UDP socket moves.
func QUICAddress(address string) (*net.UDPAddr, error) {
	endpoint, err := netip.ParseAddrPort(address)
	if err != nil || endpoint.Port() == 0 || endpoint.Port() > 65535-params.RNetQUICPortOffset || endpoint.Addr().IsUnspecified() ||
		endpoint.Addr().IsMulticast() || endpoint.Addr().Zone() != "" || endpoint.String() != address {
		return nil, errors.New("invalid RNet address or QUIC port overflow")
	}
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(endpoint.Addr(), endpoint.Port()+params.RNetQUICPortOffset)), nil
}

type QUICLane byte

const (
	QUICControl QUICLane = iota
	QUICProposal
	QUICCommittee
	QUICBulk
	laneCount

	quicProtocol   = "cypherium-rnet/1"
	quicBindingURI = "cypherium:rnet:"
	bulkChunk      = 8192
	// Limit the encoded payload across all destinations. Header, encryption,
	// retransmission and unrelated traffic are outside this byte budget.
	bulkThreshold      = 256 << 10
	maxProbeSessions   = 16
	bulkBytesPerSecond = 500_000_000 / 8
)

// NewBulkLimiter budgets outbound payloads for a single node. A full
// cyproof/1 chunk must fit in the bucket. QUIC still writes 8 KiB at a time.
func NewBulkLimiter() *rate.Limiter {
	return rate.NewLimiter(bulkBytesPerSecond, 128<<10)
}

// WaitBulk charges both committee streams and public proof relays to the
// same bucket. Control messages and votes do not pass through it.
func (q *QUIC) WaitBulk(ctx context.Context, size int) error {
	return q.bulk.WaitN(ctx, size)
}

// Public identifies a validator, never a reward address. An observer without a
// mining key may only participate in a restricted candidate reachability check.
type QUICIdentity struct {
	Address string
	Public  string
}

// QUICPolicy is owned by CypherBFT. Verify checks a certificate delegation.
// Allow checks the current committee and message on every use of a connection.
type QUICPolicy struct {
	Network        []byte
	CommitteeSize  int
	Local          func() QUICIdentity
	Sign           func(QUICIdentity, []byte) ([]byte, error)
	Verify         func(QUICIdentity, []byte, []byte) bool
	Member         func(QUICIdentity) bool
	Allow          func(QUICIdentity, Message, bool) bool // true on send
	Reauthenticate func(QUICIdentity, Message) bool       // optional, never grants access
	Lane           func(Message) QUICLane
	Deliver        func(QUICIdentity, Message)
}

type delegation struct {
	Identity  QUICIdentity
	Signature []byte
}

type QUIC struct {
	policy    QUICPolicy
	transport *quic.Transport
	listener  *quic.Listener
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
	bulk      *rate.Limiter
	certMu    sync.Mutex
	certID    QUICIdentity
	cert      *tls.Certificate
	mu        sync.Mutex
	maxPeers  int
	probes    chan struct{}
	peers     map[string]*quicPeer
	incoming  map[QUICIdentity]*quic.Conn
}

type quicPeer struct {
	dial    chan struct{}
	mu      sync.Mutex
	session *quicSession
	last    time.Time
}
type quicSession struct {
	conn          *quic.Conn
	local, remote QUICIdentity
	expires       time.Time
	probe         bool // A reachability session may expire early at either endpoint.
	lanes         [laneCount]sendLane
}
type sendLane struct {
	gate   chan struct{}
	queued atomic.Int32
	stream *quic.SendStream
}

func (q *QUIC) binding(id QUICIdentity, pub []byte, from, until time.Time) []byte {
	data, err := rlp.EncodeToBytes([]any{"Cypherium/RNet/certificate/v1", q.policy.Network, id, pub, uint64(from.Unix()), uint64(until.Unix())})
	if err != nil {
		return nil
	}
	hash := sha3.Sum512(data)
	return hash[:]
}

// Mint one short-lived, in-memory ML-DSA credential per unlocked identity.
// The consensus key authorizes only this transport key, address and chain.
// Its private material is never handed to TLS or written to disk.
func (q *QUIC) certificate(id QUICIdentity) (*tls.Certificate, error) {
	q.certMu.Lock()
	defer q.certMu.Unlock()
	now := time.Now().UTC().Truncate(time.Second)
	if q.policy.Local() != id {
		return nil, errors.New("RNet identity changed")
	}
	if q.cert != nil && q.certID == id && now.Add(time.Minute).Before(q.cert.Leaf.NotAfter) {
		return q.cert, nil
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	leaf := &x509.Certificate{SerialNumber: serial, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	digest := q.binding(id, key.PublicKey().Bytes(), leaf.NotBefore, leaf.NotAfter)
	if digest == nil {
		return nil, errors.New("RNet certificate binding failed")
	}
	proof, err := q.policy.Sign(id, digest)
	if err != nil {
		return nil, err
	}
	raw, err := rlp.EncodeToBytes(delegation{id, proof})
	if err != nil {
		return nil, err
	}
	leaf.URIs = []*url.URL{{Scheme: "cypherium", Opaque: "rnet:" + base64.RawURLEncoding.EncodeToString(raw)}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, key.PublicKey(), key)
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	q.certID = id
	q.cert = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}
	return q.cert, nil
}

func parseDelegation(cert *x509.Certificate) (delegation, error) {
	var d delegation
	if len(cert.URIs) != 1 {
		return d, errors.New("missing RNet identity")
	}
	uri := cert.URIs[0].String()
	if len(uri) > 12000 || !strings.HasPrefix(uri, quicBindingURI) {
		return d, errors.New("invalid RNet identity")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(uri[len(quicBindingURI):])
	if err != nil || rlp.DecodeBytes(raw, &d) != nil {
		return d, errors.New("malformed RNet identity")
	}
	if _, err = QUICAddress(d.Identity.Address); err != nil {
		return d, err
	}
	return d, nil
}

func (q *QUIC) verifyTLS(st tls.ConnectionState, expected string) error {
	if st.Version != tls.VersionTLS13 || st.CurveID != tls.X25519MLKEM768 || st.NegotiatedProtocol != quicProtocol || st.DidResume || len(st.PeerCertificates) != 1 {
		return errors.New("RNet requires QUIC with a fresh hybrid TLS 1.3 exchange and one certificate")
	}
	leaf := st.PeerCertificates[0]
	usage := x509.ExtKeyUsageClientAuth
	if expected != "" {
		usage = x509.ExtKeyUsageServerAuth
	}
	if leaf == nil || !slices.Contains(leaf.ExtKeyUsage, usage) {
		return errors.New("RNet certificate usage does not match TLS role")
	}
	pub, ok := leaf.PublicKey.(*mldsa.PublicKey)
	now := time.Now()
	if !ok || pub.Parameters() != mldsa.MLDSA44() || leaf.SignatureAlgorithm != x509.MLDSA44 ||
		leaf.KeyUsage != x509.KeyUsageDigitalSignature || leaf.IsCA || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) ||
		leaf.NotAfter.Sub(leaf.NotBefore) > 24*time.Hour+time.Minute || len(leaf.UnhandledCriticalExtensions) != 0 ||
		leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) != nil {
		return errors.New("invalid ML-DSA-44 transport certificate")
	}
	d, err := parseDelegation(leaf)
	if err != nil {
		return err
	}
	if d.Identity.Address == q.policy.Local().Address || (expected != "" && d.Identity.Address != expected) {
		return errors.New("unexpected RNet endpoint")
	}
	digest := q.binding(d.Identity, pub.Bytes(), leaf.NotBefore, leaf.NotAfter)
	if digest == nil || !q.policy.Verify(d.Identity, digest, d.Signature) {
		return errors.New("invalid RNet validator delegation")
	}
	return nil
}

func (q *QUIC) tlsConfig(expected string) *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		NextProtos: []string{quicProtocol}, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		SessionTicketsDisabled: true, VerifyConnection: func(st tls.ConnectionState) error { return q.verifyTLS(st, expected) }}
	if expected == "" {
		cfg.ClientAuth = tls.RequireAnyClientCert
		cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return q.certificate(q.policy.Local()) }
	} else {
		// VerifyConnection pins the validator delegation in place of a DNS CA.
		cfg.InsecureSkipVerify = true
	}
	return cfg
}

func quicOptions() *quic.Config {
	return &quic.Config{Versions: []quic.Version{quic.Version1}, Allow0RTT: false,
		HandshakeIdleTimeout: DefaultSendTimeout, MaxIdleTimeout: 30 * time.Second, KeepAlivePeriod: 5 * time.Second,
		MaxIncomingStreams: -1, MaxIncomingUniStreams: int64(laneCount),
		InitialStreamReceiveWindow: 64 << 10, MaxStreamReceiveWindow: 1 << 20,
		InitialConnectionReceiveWindow: 256 << 10, MaxConnectionReceiveWindow: 4 << 20}
}

// NewQUIC takes ownership of a dedicated socket. No KCP packet or address
// in the committee database changes. One server-wide limiter covers all peers.
func NewQUIC(socket net.PacketConn, policy QUICPolicy) (*QUIC, error) {
	if socket == nil {
		return nil, errors.New("RNet QUIC socket is missing")
	}
	if len(policy.Network) == 0 || policy.Local == nil || policy.Sign == nil || policy.Verify == nil ||
		policy.Member == nil || policy.Allow == nil || policy.Lane == nil || policy.Deliver == nil {
		socket.Close()
		return nil, errors.New("incomplete RNet QUIC policy")
	}
	ctx, cancel := context.WithCancel(context.Background())
	q := &QUIC{policy: policy, ctx: ctx, cancel: cancel, bulk: NewBulkLimiter(),
		peers: make(map[string]*quicPeer), incoming: make(map[QUICIdentity]*quic.Conn),
		maxPeers: max(64, 2*policy.CommitteeSize+2*maxProbeSessions), probes: make(chan struct{}, maxProbeSessions)}
	// Bound pre-authentication work, including connections that never finish TLS.
	var reset quic.StatelessResetKey
	rand.Read(reset[:])
	attempts := rate.NewLimiter(64, 128)
	slots := make(chan struct{}, q.maxPeers)
	q.transport = &quic.Transport{Conn: socket, StatelessResetKey: &reset,
		VerifySourceAddress: func(net.Addr) bool { return true },
		ConnContext: func(ctx context.Context, _ *quic.ClientInfo) (context.Context, error) {
			if attempts.Allow() {
				select {
				case slots <- struct{}{}:
					context.AfterFunc(ctx, func() { <-slots })
					return ctx, nil
				default:
				}
			}
			return nil, errors.New("RNet QUIC admission limit")
		}}
	var err error
	q.listener, err = q.transport.Listen(q.tlsConfig(""), quicOptions())
	if err != nil {
		cancel()
		q.transport.Close()
		socket.Close()
		return nil, err
	}
	q.wg.Go(q.accept)
	return q, nil
}

func (q *QUIC) Close() {
	q.closeOnce.Do(func() {
		q.cancel()
		q.listener.Close()
		q.transport.Close()
		q.transport.Conn.Close()
		q.wg.Wait()
		q.Reset()
	})
}

// Reset releases the previous miner's delegated key without stopping the
// listener used for reachability checks between mining runs.
func (q *QUIC) Reset() {
	q.certMu.Lock()
	q.cert, q.certID = nil, QUICIdentity{}
	q.certMu.Unlock()
	q.mu.Lock()
	peers, incoming := q.peers, q.incoming
	q.peers = make(map[string]*quicPeer)
	q.incoming = make(map[QUICIdentity]*quic.Conn)
	q.mu.Unlock()
	for _, p := range peers {
		p.mu.Lock()
		s := p.session
		p.mu.Unlock()
		if s != nil {
			s.conn.CloseWithError(0, "miner stopped")
		}
	}
	for _, c := range incoming {
		c.CloseWithError(0, "miner stopped")
	}
}

func remoteIdentity(c *quic.Conn) (QUICIdentity, error) {
	state := c.ConnectionState()
	if state.Version != quic.Version1 || state.Used0RTT || !state.TLS.HandshakeComplete || len(state.TLS.PeerCertificates) != 1 {
		return QUICIdentity{}, errors.New("incomplete QUIC v1 authentication")
	}
	d, err := parseDelegation(state.TLS.PeerCertificates[0])
	return d.Identity, err
}

func (q *QUIC) accept() {
	for {
		c, err := q.listener.Accept(q.ctx)
		if err != nil {
			return
		}
		q.wg.Go(func() { q.receive(c) })
	}
}

func (q *QUIC) receive(c *quic.Conn) {
	defer c.CloseWithError(0, "")
	id, err := remoteIdentity(c)
	if err != nil {
		return
	}
	// A non-member may request a port reply only at its actual endpoint.
	lifetime := time.Until(c.ConnectionState().TLS.PeerCertificates[0].NotAfter)
	if !q.policy.Member(id) {
		addr, _ := QUICAddress(id.Address)
		if addr.String() != c.RemoteAddr().String() {
			return
		}
		select {
		case q.probes <- struct{}{}:
			defer func() { <-q.probes }()
		default:
			return
		}
		lifetime = min(lifetime, 2*DefaultSendTimeout)
	}
	expire := time.AfterFunc(lifetime, func() { c.CloseWithError(0, "RNet reauthentication required") })
	defer expire.Stop()
	q.mu.Lock()
	old := q.incoming[id]
	q.incoming[id] = c
	q.mu.Unlock()
	defer func() {
		q.mu.Lock()
		if q.incoming[id] == c {
			delete(q.incoming, id)
		}
		q.mu.Unlock()
	}()
	if old != nil {
		old.CloseWithError(0, "reconnected")
	}

	// The dialer must not mark the peer ready until the server has actually
	// checked its client certificate. No application data is sent as 0-RTT.
	ack, err := c.OpenUniStream()
	if err != nil {
		return
	}
	ack.SetWriteDeadline(time.Now().Add(DefaultSendTimeout))
	if _, err = ack.Write([]byte{1}); err != nil || ack.Close() != nil {
		return
	}
	var lanes [laneCount]chan struct{}
	for i := range lanes {
		lanes[i] = make(chan struct{}, 1)
	}
	for {
		stream, err := c.AcceptUniStream(q.ctx)
		if err != nil {
			return
		}
		q.wg.Go(func() {
			defer stream.CancelRead(1)
			deadline := time.Now().Add(DefaultSendTimeout)
			stream.SetReadDeadline(deadline)
			var name [1]byte
			if _, err := io.ReadFull(stream, name[:]); err != nil {
				return
			}
			lane := QUICLane(name[0])
			if lane >= laneCount {
				return
			}
			// A replacement can arrive before the previous reader observes
			// its reset. Serialize readers per lane within the opening deadline.
			select {
			case lanes[lane] <- struct{}{}:
				defer func() { <-lanes[lane] }()
			case <-c.Context().Done():
				return
			case <-time.After(time.Until(deadline)):
				return
			}
			q.receiveFrames(c, stream, id, lane)
		})
	}
}

func (q *QUIC) receiveFrames(c *quic.Conn, s *quic.ReceiveStream, id QUICIdentity, lane QUICLane) {
	expiry := c.ConnectionState().TLS.PeerCertificates[0].NotAfter
	var probes *rate.Limiter
	for {
		var hdr [def_headerSize]byte
		s.SetReadDeadline(expiry)
		if _, err := io.ReadFull(s, hdr[:]); err != nil {
			return
		}
		n := readInt24(hdr[:])
		if n < 16 || n > def_MaxPacketSize || !bytes.Equal(hdr[3:], def_headerMagic) {
			return
		}
		if n >= bulkThreshold && lane != QUICBulk {
			return
		}
		if !q.policy.Member(id) {
			if probes == nil {
				probes = rate.NewLimiter(2, 4)
			}
			if n > 256 || lane != QUICCommittee || !probes.Allow() {
				c.CloseWithError(1, "invalid port probe")
				return
			}
		}
		timeout := DefaultSendTimeout
		if lane == QUICBulk {
			timeout = time.Minute
		}
		s.SetReadDeadline(time.Now().Add(timeout))
		payload := make([]byte, n)
		if _, err := io.ReadFull(s, payload); err != nil {
			return
		}
		_, msg, err := Unmarshal(payload)
		if err != nil || q.frameLane(msg, n) != lane || !time.Now().Before(expiry) {
			c.CloseWithError(1, "unauthorized RNet frame")
			return
		}
		if q.policy.Allow(id, msg, false) {
			q.policy.Deliver(id, msg)
		}
	}
}

// Each endpoint dials independently. An inbound session can never redirect a
// vote or satisfy a candidate port test for an outbound destination.
func (q *QUIC) dial(ctx context.Context, id QUICIdentity, addr string) (*quicSession, error) {
	remote, err := QUICAddress(addr)
	if err != nil {
		return nil, err
	}
	// A candidate can be elected while the handshake is in flight. Its
	// reverse connection was also subject to the receiver's probe limit.
	localMember := q.policy.Member(id)
	cert, err := q.certificate(id)
	if err != nil {
		return nil, err
	}
	tlsConf := q.tlsConfig(addr)
	tlsConf.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert, nil }
	c, err := q.transport.Dial(ctx, remote, tlsConf, quicOptions())
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			c.CloseWithError(1, "RNet handshake incomplete")
		}
	}()
	peer, err := remoteIdentity(c)
	if err != nil {
		return nil, err
	}
	ack, err := c.AcceptUniStream(ctx)
	if err != nil {
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	ack.SetReadDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { ack.CancelRead(1) })
	defer stop()
	var b [1]byte
	if _, err = io.ReadFull(ack, b[:]); err != nil || b[0] != 1 || q.policy.Local() != id {
		return nil, errors.New("RNet authentication not confirmed")
	}
	if err = sendContextError(ctx); err != nil {
		return nil, err
	}
	expires := c.ConnectionState().TLS.PeerCertificates[0].NotAfter
	if cert.Leaf.NotAfter.Before(expires) {
		expires = cert.Leaf.NotAfter
	}
	remoteMember := q.policy.Member(peer)
	if !remoteMember {
		timer := time.AfterFunc(2*DefaultSendTimeout, func() { c.CloseWithError(0, "probe complete") })
		context.AfterFunc(c.Context(), func() { timer.Stop() })
	}
	session := &quicSession{conn: c, local: id, remote: peer, expires: expires, probe: !localMember || !remoteMember}
	for i := range session.lanes {
		session.lanes[i].gate = make(chan struct{}, 1)
	}
	ok = true
	return session, nil
}

func (s *quicSession) live(id QUICIdentity) bool {
	return s != nil && s.local == id && s.conn.Context().Err() == nil && time.Now().Before(s.expires)
}

func (q *QUIC) peer(addr string) (*quicPeer, error) {
	q.mu.Lock()
	var expired []*quic.Conn
	defer func() {
		q.mu.Unlock()
		for _, conn := range expired {
			conn.CloseWithError(0, "RNet session retired")
		}
	}()
	p := q.peers[addr]
	if p == nil {
		if len(q.peers) >= q.maxPeers {
			for key, entry := range q.peers {
				entry.mu.Lock()
				session := entry.session
				if time.Since(entry.last) > 2*DefaultSendTimeout &&
					(!session.live(q.policy.Local()) || !q.policy.Member(session.remote)) {
					delete(q.peers, key)
					if session != nil {
						expired = append(expired, session.conn)
					}
				}
				entry.mu.Unlock()
			}
			if len(q.peers) >= q.maxPeers {
				return nil, errors.New("RNet QUIC peer limit")
			}
		}
		p = &quicPeer{dial: make(chan struct{}, 1)}
		q.peers[addr] = p
	}
	p.last = time.Now()
	return p, nil
}

func (q *QUIC) connect(ctx context.Context, addr string, stale *quicSession) (*quicSession, error) {
	p, err := q.peer(addr)
	if err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-q.ctx.Done():
		return nil, ErrClosed
	case p.dial <- struct{}{}:
	}
	defer func() { <-p.dial }()
	id := q.policy.Local()
	p.mu.Lock()
	old := p.session
	p.mu.Unlock()
	// Another lane may already have renewed this endpoint. Never evict
	// that replacement based on the identity of an earlier session.
	if old != stale && old.live(id) {
		if !old.probe || !q.policy.Member(id) || !q.policy.Member(old.remote) {
			return old, nil
		}
		// Redial under the per-peer dial lock before sending any committee
		// traffic. Never extend a probe's lifetime or inherit its privileges.
		// The new session must pass mTLS and the normal per-frame policy.
		stale = old
	}
	if old != nil && old != stale {
		old.conn.CloseWithError(0, "identity changed")
	}
	s, err := q.dial(ctx, id, addr)
	if err != nil {
		return nil, err
	}
	q.mu.Lock()
	if q.peers[addr] != p || q.ctx.Err() != nil || id != q.policy.Local() {
		q.mu.Unlock()
		s.conn.CloseWithError(0, "RNet identity changed")
		return nil, ErrClosed
	}
	p.mu.Lock()
	p.session = s
	p.mu.Unlock()
	q.mu.Unlock()
	if old != nil && old == stale {
		old.conn.CloseWithError(0, "peer identity changed")
	}
	return s, nil
}

// Peer returns only the identity authenticated on a live outbound connection.
func (q *QUIC) Peer(addr string) (QUICIdentity, bool) {
	q.mu.Lock()
	p := q.peers[addr]
	q.mu.Unlock()
	if p != nil {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.session.live(q.policy.Local()) {
			return p.session.remote, true
		}
	}
	return QUICIdentity{}, false
}

// Disconnect evicts an outbound session without dropping a newly authenticated
// reverse session from the next validator at this endpoint.
func (q *QUIC) Disconnect(addr string) {
	q.mu.Lock()
	p := q.peers[addr]
	delete(q.peers, addr)
	q.mu.Unlock()
	if p != nil {
		p.mu.Lock()
		s := p.session
		p.mu.Unlock()
		if s != nil {
			s.conn.CloseWithError(0, "peer removed")
		}
	}
}

func (q *QUIC) frameLane(msg Message, size uint32) QUICLane {
	lane := q.policy.Lane(msg)
	if lane < laneCount && size >= bulkThreshold {
		return QUICBulk
	}
	return lane
}

var errQUICDestination = errors.New("unauthorized RNet destination")

// Independent writers keep a blocked proof off the vote path. Each stream has
// one owner, one frame order, and one absolute deadline including dial time.
func (q *QUIC) Send(ctx context.Context, addr string, msg Message) error {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, DefaultSendTimeout)
		defer cancel()
	}
	if err := sendContextError(ctx); err != nil {
		return err
	}
	if _, err := QUICAddress(addr); err != nil {
		return err
	}
	if q.policy.Lane(msg) >= laneCount {
		return errors.New("unknown RNet message")
	}
	var stale *quicSession
	for attempt := 0; ; attempt++ {
		session, err := q.connect(ctx, addr, stale)
		if err != nil {
			return err
		}
		err = q.sendFrame(ctx, session, msg)
		// Only a local rejection before writing any bytes can be retried.
		// A partial write or a remote error must never replay a frame.
		if err != errQUICDestination || attempt >= 4 || q.policy.Reauthenticate == nil ||
			!q.policy.Reauthenticate(session.remote, msg) {
			return err
		}
		stale = session
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-q.ctx.Done():
			return ErrClosed
		case <-time.After((5 * time.Millisecond) << attempt):
		}
	}
}

func (q *QUIC) sendFrame(ctx context.Context, session *quicSession, msg Message) error {
	if !q.policy.Allow(session.remote, msg, true) {
		return errQUICDestination
	}
	data, err := Marshal(msg)
	if err != nil {
		return err
	}
	if len(data) > def_MaxPacketSize {
		return errors.New("RNet message too large")
	}
	lane := q.frameLane(msg, uint32(len(data)))
	writer := &session.lanes[lane]
	n := writer.queued.Add(1)
	defer writer.queued.Add(-1)
	if n > params.MaxSendBlocks+1 {
		return errors.New("RNet QUIC send queue full")
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-session.conn.Context().Done():
		return ErrClosed
	case writer.gate <- struct{}{}:
	}
	defer func() { <-writer.gate }()
	if !session.live(q.policy.Local()) || !q.policy.Allow(session.remote, msg, true) {
		return errQUICDestination
	}
	if err = sendContextError(ctx); err != nil {
		return err
	}
	fresh := writer.stream == nil
	if fresh {
		writer.stream, err = session.conn.OpenUniStreamSync(ctx)
		if err != nil {
			return err
		}
		writer.stream.SetPriority([laneCount]int8{0, 1, 3, 7}[lane], true)
	}
	stream := writer.stream
	deadline, _ := ctx.Deadline()
	stream.SetWriteDeadline(deadline)
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { stream.SetWriteDeadline(time.Now()); close(interrupted) })
	defer func() {
		if !stop() {
			<-interrupted
		}
		stream.SetWriteDeadline(time.Time{})
	}()
	var header [1 + def_headerSize]byte
	header[0] = byte(lane)
	putInt24(uint32(len(data)), header[1:4])
	copy(header[4:], def_headerMagic)
	start := 1
	if fresh {
		start = 0
	}
	if _, err = stream.Write(header[start:]); err == nil {
		for len(data) > 0 {
			size := len(data)
			if lane == QUICBulk {
				size = min(size, bulkChunk)
				if err = q.WaitBulk(ctx, size); err != nil {
					break
				}
			}
			if err = sendContextError(ctx); err != nil {
				break
			}
			if _, err = stream.Write(data[:size]); err != nil {
				break
			}
			data = data[size:]
		}
	}
	if err != nil {
		stream.CancelWrite(1)
		writer.stream = nil
		if cause := sendContextError(ctx); cause != nil {
			return cause
		}
	}
	return err
}

// IncomingIdentities returns discovery hints only. Callers must check the
// current roster and authenticate a return connection before using a route.
func (q *QUIC) IncomingIdentities() []QUICIdentity {
	q.mu.Lock()
	defer q.mu.Unlock()
	ids := make([]QUICIdentity, 0, len(q.incoming))
	for id, c := range q.incoming {
		if id.Public != "" && c.Context().Err() == nil {
			ids = append(ids, id)
		}
	}
	return ids
}

// Incoming also verifies the reverse session. An outbound TLS exchange by
// itself is insufficient to declare both UDP endpoints ready for cutover.
func (q *QUIC) Incoming(id QUICIdentity) bool {
	q.mu.Lock()
	c := q.incoming[id]
	q.mu.Unlock()
	if c == nil || c.Context().Err() != nil {
		return false
	}
	got, err := remoteIdentity(c)
	return err == nil && got == id && time.Now().Before(c.ConnectionState().TLS.PeerCertificates[0].NotAfter)
}
