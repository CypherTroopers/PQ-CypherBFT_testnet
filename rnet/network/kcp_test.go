package network

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	kcp "github.com/xtaci/kcp-go"
)

// Exercise the real KCP send window with no sockets and no acknowledgements.
type silentPackets struct {
	net.PacketConn
	wrote chan struct{}
	done  chan struct{}
	once  sync.Once
}

func (p *silentPackets) WriteTo(b []byte, _ net.Addr) (int, error) {
	p.once.Do(func() { close(p.wrote) })
	return len(b), nil
}

func (p *silentPackets) ReadFrom([]byte) (int, net.Addr, error) {
	<-p.done
	return 0, nil, io.EOF
}

func (p *silentPackets) Close() error {
	close(p.done)
	return nil
}

func silentSession(t *testing.T) (*KCPConn, *silentPackets) {
	t.Helper()
	p := &silentPackets{wrote: make(chan struct{}), done: make(chan struct{})}
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9000}
	sess, err := kcp.NewConn3(1, addr, nil, 10, 3, p)
	if err != nil {
		t.Fatal(err)
	}
	c := wrapKCP(sess)
	t.Cleanup(func() { c.Close() })
	return c, p
}

func TestKCPPartialFrameCancellation(t *testing.T) {
	c, p := silentSession(t)
	c.conn.SetWindowSize(1, 32) // the header alone fills the window
	c.conn.SetNoDelay(1, 10, 2, 1)
	msg := NewServerIdentity("127.0.0.1:9001")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		n, err := c.SendContext(ctx, msg)
		if n != def_headerSize {
			t.Errorf("wrote %d bytes, want one header", n)
		}
		done <- err
	}()
	select {
	case <-p.wrote:
	case <-time.After(time.Second):
		t.Fatal("header was not sent")
	}
	// A second writer must time out without disturbing the current writer.
	wait, release := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer release()
	if n, err := c.SendContext(wait, msg); n != 0 || !errors.Is(err, context.DeadlineExceeded) || c.IsClosed() {
		t.Fatalf("waiting writer affected active frame: %d, %v", n, err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || !c.IsClosed() {
			t.Fatalf("partial frame not discarded: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation did not interrupt the full send window")
	}
	if _, err := c.Send(msg); !errors.Is(err, ErrClosed) {
		t.Fatalf("reused an incomplete stream: %v", err)
	}
}

func TestKCPWriteDeadline(t *testing.T) {
	c, _ := silentSession(t)
	c.conn.SetWindowSize(1, 32)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	n, err := c.SendContext(ctx, NewServerIdentity("127.0.0.1:9001"))
	if !errors.Is(err, context.DeadlineExceeded) || n != def_headerSize || !c.IsClosed() || time.Since(start) > time.Second {
		t.Fatalf("deadline failed: n=%d err=%v elapsed=%v", n, err, time.Since(start))
	}
}

// A healthy sender must not inherit a previous caller's cancellation callback.
func TestKCPWriteDeadlineReset(t *testing.T) {
	c, _ := silentSession(t)
	msg := NewServerIdentity("127.0.0.1:9001")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	_, err := c.SendContext(ctx, msg)
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	// Force the next frame to wait for window space, then make space.
	c.conn.SetWindowSize(1, 32)
	go func() {
		time.Sleep(20 * time.Millisecond)
		c.conn.SetWindowSize(32, 32)
	}()
	if _, err := c.Send(msg); err != nil {
		t.Fatal(err)
	}
}

type retryHost struct {
	Host
	next  Conn
	want  context.Context
	calls int
}

func (h *retryHost) Address() Address { return NewKCPAddress("127.0.0.1:9001") }

func (h *retryHost) ConnectContext(ctx context.Context, _ *ServerIdentity) (Conn, error) {
	h.calls++
	if ctx != h.want {
		return nil, errors.New("new deadline on reconnect")
	}
	return h.next, nil
}

type retryConn struct {
	Conn
	want  context.Context
	done  chan struct{}
	once  sync.Once
	sends int
	fail  bool
}

func (c *retryConn) SendContext(ctx context.Context, _ Message) (uint64, error) {
	c.sends++
	if ctx != c.want {
		return 0, errors.New("new deadline on send")
	}
	if c.fail {
		c.Close()
		return 0, ErrClosed
	}
	return 1, nil
}

func (c *retryConn) Receive() (*Envelope, error) { <-c.done; return nil, ErrClosed }
func (c *retryConn) IsClosed() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}
func (c *retryConn) Close() error    { c.once.Do(func() { close(c.done) }); return nil }
func (c *retryConn) Remote() Address { return NewKCPAddress("127.0.0.1:9002") }
func (c *retryConn) Rx() uint64      { return 0 }
func (c *retryConn) Tx() uint64      { return 0 }

func TestRouterRetryBudgetAndCleanup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	old := &retryConn{want: ctx, done: make(chan struct{}), fail: true}
	next := &retryConn{want: ctx, done: make(chan struct{})}
	host := &retryHost{want: ctx, next: next}
	router := NewRouter(NewServerIdentity("127.0.0.1:9001"), host)
	peer := NewServerIdentity("127.0.0.1:9002")
	if err := router.registerConnection(peer, old); err != nil {
		t.Fatal(err)
	}
	if _, err := router.SendContext(ctx, peer, peer, false); err != nil || old.sends != 1 || next.sends != 2 || host.calls != 1 {
		t.Fatalf("expected one retry including identity: %v", err)
	}
	cancel()
	if _, err := router.SendContext(ctx, peer, peer, true); !errors.Is(err, context.Canceled) || host.calls != 1 {
		t.Fatalf("reconnected after stop: %v", err)
	}
	router.CloseConnectByID(peer.ID)
	router.AdjustConnect(nil)
	router.wg.Wait()
	if len(router.connections[peer.ID]) != 0 {
		t.Fatal("closed connection was retained")
	}
}

type quicTestMessage struct {
	Class uint32
	Data  []byte
}

type quicTestNode struct {
	*QUIC
	id       QUICIdentity
	received chan *quicTestMessage
}

func newQUICTestNode(t *testing.T, domain string, customize func(*QUICPolicy)) *quicTestNode {
	t.Helper()
	RegisterMessage(&quicTestMessage{})
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	addr := "127.0.0.1:" + strconv.Itoa(socket.LocalAddr().(*net.UDPAddr).Port-10)
	id := QUICIdentity{Address: addr, Public: hex.EncodeToString(key.PublicKey().Bytes())}
	got := make(chan *quicTestMessage, 32)
	policy := QUICPolicy{
		Network: []byte(domain),
		Local:   func() QUICIdentity { return id },
		Sign: func(_ QUICIdentity, d []byte) ([]byte, error) {
			return key.Sign(nil, d, &mldsa.Options{Context: "test"})
		},
		Verify: func(other QUICIdentity, d, sig []byte) bool {
			raw, _ := hex.DecodeString(other.Public)
			pub, err := mldsa.NewPublicKey(mldsa.MLDSA44(), raw)
			return err == nil && mldsa.Verify(pub, d, sig, &mldsa.Options{Context: "test"}) == nil
		},
		Member:  func(QUICIdentity) bool { return true },
		Allow:   func(QUICIdentity, Message, bool) bool { return true },
		Deliver: func(_ QUICIdentity, m Message) { got <- m.(*quicTestMessage) },
		Lane:    func(m Message) QUICLane { return QUICLane(m.(*quicTestMessage).Class) },
	}
	if customize != nil {
		customize(&policy)
	}
	q, err := NewQUIC(socket, policy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(q.Close)
	return &quicTestNode{q, id, got}
}

func (n *quicTestNode) expect(t *testing.T, class QUICLane, data []byte) {
	t.Helper()
	select {
	case m := <-n.received:
		if m.Class != uint32(class) || !bytes.Equal(m.Data, data) {
			t.Fatalf("unexpected frame %d (%d bytes)", m.Class, len(m.Data))
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("no frame on stream %d", class)
	}
}

func TestQUICAddress(t *testing.T) {
	for in, want := range map[string]string{"127.0.0.1:7100": "127.0.0.1:7110", "[::1]:65525": "[::1]:65535"} {
		if got, err := QUICAddress(in); err != nil || got.String() != want {
			t.Fatal(in, got, err)
		}
	}
	for _, bad := range []string{"", "localhost:7100", "0.0.0.0:9000", "127.0.0.1:0", "127.0.0.1:65526", "127.0.0.1:65535", "[ff02::1]:9999"} {
		if _, err := QUICAddress(bad); err == nil {
			t.Fatal("invalid address accepted", bad)
		}
	}
}

func TestQUICMutualAuthentication(t *testing.T) {
	a := newQUICTestNode(t, "chain", nil)
	b := newQUICTestNode(t, "chain", nil)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	for _, n := range []*quicTestNode{a, b} {
		other := b
		if n == b {
			other = a
		}
		var first *quicSession
		for i := 0; i < 2; i++ {
			for class := QUICControl; class < laneCount; class++ {
				frame := &quicTestMessage{uint32(class), []byte{byte(i), byte(class)}}
				if err := n.Send(ctx, other.id.Address, frame); err != nil {
					t.Fatal(err)
				}
				other.expect(t, class, frame.Data)
				id, ok := n.Peer(other.id.Address)
				if !ok || id != other.id {
					t.Fatal("wrong authenticated remote")
				}
				s, err := n.connect(ctx, other.id.Address, nil)
				if err != nil || first != nil && first != s {
					t.Fatal("connection not reused", err)
				}
				first = s
			}
		}
		state := first.conn.ConnectionState()
		if state.Version != quic.Version1 || state.Used0RTT || state.TLS.Version != tls.VersionTLS13 || state.TLS.CurveID != tls.X25519MLKEM768 || state.TLS.DidResume {
			t.Fatal("incorrect QUIC/TLS parameters")
		}
		if err := n.verifyTLS(state.TLS, n.id.Address); err == nil {
			t.Fatal("accepted wrong endpoint")
		}
		mutated := state.TLS
		mutated.CurveID = tls.X25519
		if n.verifyTLS(mutated, other.id.Address) == nil {
			t.Fatal("accepted nonhybrid exchange")
		}
		mutated = state.TLS
		mutated.PeerCertificates = nil
		if n.verifyTLS(mutated, other.id.Address) == nil {
			t.Fatal("accepted absent certificate")
		}
	}
	old, err := a.connect(ctx, b.id.Address, nil)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := a.connect(ctx, b.id.Address, old)
	if err != nil || fresh == old {
		t.Fatal("stale session was reused", err)
	}
	if concurrent, err := a.connect(ctx, b.id.Address, old); err != nil || concurrent != fresh {
		t.Fatal("a concurrent renewal evicted the fresh session", err)
	}
	a.Disconnect(b.id.Address)
	if _, ok := a.Peer(b.id.Address); ok {
		t.Fatal("stale peer")
	}
	if err := a.Send(ctx, b.id.Address, &quicTestMessage{}); err != nil {
		t.Fatal(err)
	}
	b.expect(t, QUICControl, nil)
}

func TestQUICPromotedCandidateRenewsProbe(t *testing.T) {
	for _, local := range []bool{false, true} {
		t.Run(map[bool]string{false: "remote", true: "local"}[local], func(t *testing.T) {
			var elected atomic.Bool
			b := newQUICTestNode(t, "chain", nil)
			a := newQUICTestNode(t, "chain", func(p *QUICPolicy) {
				p.Member = func(id QUICIdentity) bool {
					return elected.Load() || (id == b.id) == local
				}
				p.Allow = func(_ QUICIdentity, m Message, _ bool) bool {
					return elected.Load() || QUICLane(m.(*quicTestMessage).Class) == QUICCommittee
				}
			})
			ctx, cancel := context.WithTimeout(t.Context(), DefaultSendTimeout)
			defer cancel()
			probe := &quicTestMessage{Class: uint32(QUICCommittee)}
			proof := &quicTestMessage{Class: uint32(QUICBulk), Data: []byte("audit")}
			if err := a.Send(ctx, b.id.Address, probe); err != nil {
				t.Fatal(err)
			}
			b.expect(t, QUICCommittee, nil)
			first, err := a.connect(ctx, b.id.Address, nil)
			if err != nil || !first.probe {
				t.Fatalf("missing short-lived probe session: %v", err)
			}
			if err := a.Send(ctx, b.id.Address, proof); !errors.Is(err, errQUICDestination) {
				t.Fatalf("candidate received committee traffic: %v", err)
			}
			elected.Store(true)
			if err := a.Send(ctx, b.id.Address, proof); err != nil {
				t.Fatal(err)
			}
			b.expect(t, QUICBulk, proof.Data)
			fresh, err := a.connect(ctx, b.id.Address, nil)
			if err != nil || fresh == first || fresh.probe || fresh.remote != b.id {
				t.Fatalf("did not reauthenticate the promoted validator: %v", err)
			}
			if again, err := a.connect(ctx, b.id.Address, nil); err != nil || again != fresh {
				t.Fatalf("unnecessary redial: %v", err)
			}
			elected.Store(false)
			if err := a.Send(ctx, b.id.Address, proof); !errors.Is(err, errQUICDestination) {
				t.Fatalf("former member retained privileges: %v", err)
			}
		})
	}
}

func TestQUICRejectDelegation(t *testing.T) {
	a := newQUICTestNode(t, "chain", nil)
	b := newQUICTestNode(t, "other", nil)
	c := newQUICTestNode(t, "chain", func(p *QUICPolicy) {
		p.Sign = func(QUICIdentity, []byte) ([]byte, error) { return []byte{1}, nil }
	})
	for _, pair := range [][2]*quicTestNode{{a, b}, {a, c}, {c, a}} {
		from, to := pair[0], pair[1]
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		err := from.Send(ctx, to.id.Address, &quicTestMessage{})
		cancel()
		if err == nil || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected prompt certificate rejection, got %v", err)
		}
		if _, ok := from.Peer(to.id.Address); ok || len(to.received) != 0 {
			t.Fatal("unauthenticated peer or frame")
		}
	}
}

func TestQUICSharedBulkBudget(t *testing.T) {
	a := newQUICTestNode(t, "chain", nil)
	b := newQUICTestNode(t, "chain", nil)
	c := newQUICTestNode(t, "chain", nil)
	const wantBytesPerSecond = 500_000_000 / 8
	const relayChunk = 128 << 10
	if a.bulk.Limit() != wantBytesPerSecond || a.bulk.Burst() != relayChunk {
		t.Fatal("expected 500 Mbps shared payload budget")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	for _, n := range []*quicTestNode{b, c} {
		if _, err := a.connect(ctx, n.id.Address, nil); err != nil {
			t.Fatal(err)
		}
	}
	s, _ := a.connect(ctx, b.id.Address, nil)
	// A large frame tagged as a normal proposal must still use the bulk lane.
	proof := &quicTestMessage{uint32(QUICProposal), bytes.Repeat([]byte{0xab}, 4<<20)}
	done := make(chan error, 3)
	start := time.Now()
	// A concurrent cyproof/1 relay reserves another 4 MiB from this node.
	go func() {
		for i := 0; i < len(proof.Data); i += relayChunk {
			if err := a.WaitBulk(ctx, relayChunk); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for _, n := range []*quicTestNode{b, c} {
		go func() { done <- a.Send(ctx, n.id.Address, proof) }()
	}
	for s.lanes[QUICBulk].queued.Load() == 0 {
		select {
		case <-ctx.Done():
			t.Fatal("no proof writer")
		case <-time.After(time.Millisecond):
		}
	}
	vote := &quicTestMessage{uint32(QUICControl), []byte("vote")}
	at := time.Now()
	if err := a.Send(ctx, b.id.Address, vote); err != nil {
		t.Fatal(err)
	}
	b.expect(t, QUICControl, vote.Data)
	delay := time.Since(at)
	if s.lanes[QUICBulk].queued.Load() == 0 {
		t.Fatal("vote waited behind outgoing bulk")
	}
	for range 3 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	b.expect(t, QUICProposal, proof.Data)
	c.expect(t, QUICProposal, proof.Data)
	d := time.Since(start)
	floor := time.Second * time.Duration(3*len(proof.Data)-relayChunk) / wantBytesPerSecond
	if d < floor {
		t.Fatalf("per-node bulk budget exceeded: elapsed %v min %v", d, floor)
	}
	t.Logf("vote %v; two QUIC sends and one relay shared 500 Mbps for %v", delay, d)
}

func TestQUICCancelStream(t *testing.T) {
	a := newQUICTestNode(t, "chain", nil)
	b := newQUICTestNode(t, "chain", nil)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	s, err := a.connect(ctx, b.id.Address, nil)
	if err != nil {
		t.Fatal(err)
	}
	bulk, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- a.Send(bulk, b.id.Address, &quicTestMessage{uint32(QUICBulk), make([]byte, 4<<20)}) }()
	for s.lanes[QUICBulk].queued.Load() == 0 && ctx.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	// Cancel after a partial payload has crossed the socket.
	time.Sleep(40 * time.Millisecond)
	stop()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("bulk cancel: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancel blocked")
	}
	for _, lane := range []QUICLane{QUICControl, QUICBulk} {
		if err := a.Send(ctx, b.id.Address, &quicTestMessage{uint32(lane), []byte("next")}); err != nil {
			t.Fatal(err)
		}
		b.expect(t, lane, []byte("next"))
	}
}

// A stream reset and its replacement can arrive before the previous
// delivery callback returns. Control traffic must remain independent.
func TestQUICBulkStreamHandoff(t *testing.T) {
	a := newQUICTestNode(t, "chain", nil)
	entered, release := make(chan struct{}), make(chan struct{})
	b := newQUICTestNode(t, "chain", func(p *QUICPolicy) {
		deliver := p.Deliver
		p.Deliver = func(id QUICIdentity, msg Message) {
			if bytes.Equal(msg.(*quicTestMessage).Data, []byte("first")) {
				close(entered)
				<-release
				return
			}
			deliver(id, msg)
		}
	})
	resume := sync.OnceFunc(func() { close(release) })
	defer resume()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	s, err := a.connect(ctx, b.id.Address, nil)
	if err != nil {
		t.Fatal(err)
	}
	send := func(lane QUICLane, body string) {
		t.Helper()
		if err := a.Send(ctx, b.id.Address, &quicTestMessage{uint32(lane), []byte(body)}); err != nil {
			t.Fatal(err)
		}
	}
	send(QUICBulk, "first")
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("first frame not delivered")
	}
	// Reset exactly as sendFrame does on a partial write. No other sender
	// uses this connection while we replace the stream.
	writer := &s.lanes[QUICBulk]
	writer.stream.CancelWrite(1)
	writer.stream = nil
	send(QUICBulk, "next")
	send(QUICControl, "vote")
	b.expect(t, QUICControl, []byte("vote"))
	select {
	case <-writer.stream.Context().Done():
		t.Fatal("receiver rejected the replacement stream")
	case <-time.After(100 * time.Millisecond):
	}
	resume()
	b.expect(t, QUICBulk, []byte("next"))
	send(QUICBulk, "last")
	b.expect(t, QUICBulk, []byte("last"))
}

func TestQUICRejectDowngrade(t *testing.T) {
	a := newQUICTestNode(t, "chain", nil)
	b := newQUICTestNode(t, "chain", nil)
	addr, err := QUICAddress(b.id.Address)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := a.certificate(a.id)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"no-client-cert", "x25519-only", "v2-only", "other-protocol"} {
		t.Run(mode, func(t *testing.T) {
			tlsConf := a.tlsConfig(b.id.Address)
			tlsConf.Certificates = []tls.Certificate{*cert}
			opts := quicOptions()
			switch mode {
			case "no-client-cert":
				tlsConf.Certificates = nil
			case "x25519-only":
				tlsConf.CurvePreferences = []tls.CurveID{tls.X25519}
			case "v2-only":
				opts.Versions = []quic.Version{quic.Version2}
			case "other-protocol":
				tlsConf.NextProtos = []string{"other"}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			conn, err := a.transport.Dial(ctx, addr, tlsConf, opts)
			if err == nil {
				defer conn.CloseWithError(0, "")
				// TLS on a client can complete before the server sees its certificate.
				_, err = conn.AcceptUniStream(ctx)
			}
			if err == nil || ctx.Err() != nil || b.Incoming(a.id) {
				t.Fatalf("expected handshake refusal, got %v", err)
			}
		})
	}
}
