package network

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"

	//	"net"
	"strings"
	"sync"
	"time"

	"github.com/cypherium/cypher/log"
	kcp "github.com/xtaci/kcp-go"
)

//----------------------------------------------------------------------------------------------------
const (
	def_headerSize    = 6
	def_MaxPacketSize = 10 * 1024 * 1024
)

var (
	def_headerMagic = []byte{0xCC, 0xFF, 0xDD}
)

//----------------------------------------------------------------------------------------------------

// a connection will return an io.EOF after ReadTimeout if nothing has been
// sent.
var ReadTimeout = 3 * time.Minute // 60 * time.Second

// Global lock for 'ReadTimeout'
// Using a 'RWMutex' to be as efficient as possible, because it will be used
// quite a lot in 'Receive()'.
var readTimeoutLock = sync.RWMutex{}

// NewKCPAddress returns a new Address that has type PlainKCP with the given
// address addr.
func NewKCPAddress(addr string) Address {
	return NewAddress(PlainKCP, addr)
}

// NewKCPRouter returns a new Router using KCPHost as the underlying Host.
func NewKCPRouter(sid *ServerIdentity) (*Router, error) {
	return NewKCPRouterWithListenAddr(sid, "")
}

// NewKCPRouterWithListenAddr returns a new Router using KCPHost with the
// given listen address as the underlying Host.
func NewKCPRouterWithListenAddr(sid *ServerIdentity, listenAddr string) (*Router, error) {
	h, err := NewKCPHostWithListenAddr(sid, listenAddr)
	if err != nil {
		return nil, err
	}
	r := NewRouter(sid, h)
	return r, nil
}

// KCPConn implements the Conn interface using plain, unencrypted KCP.
type KCPConn struct {
	// The connection used
	//conn net.Conn
	conn      *kcp.UDPSession
	closed    bool
	closedMut sync.Mutex
	// So we only handle one receiving packet at a time
	receiveMutex sync.Mutex
	// A waiting writer can abandon the queue without changing the active writer's deadline.
	writeGate chan struct{}

	counterSafe
}

func wrapKCP(sess *kcp.UDPSession) *KCPConn {
	return &KCPConn{conn: sess, writeGate: make(chan struct{}, 1)}
}

// NewKCPConn opens a KCP connection with the normal RNet send budget.
func NewKCPConn(addr Address) (*KCPConn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), DefaultSendTimeout)
	defer cancel()
	return dialKCP(ctx, addr)
}

func dialKCP(ctx context.Context, addr Address) (*KCPConn, error) {
	host, port, err := net.SplitHostPort(addr.NetworkAddress())
	if err != nil {
		return nil, err
	}
	// DialWithOptions resolves names without a context. Pass it a numeric
	// endpoint so name resolution shares the send deadline.
	if host != "" && net.ParseIP(host) == nil {
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("no addresses for %s", host)
		}
		host = addrs[0].String()
		for _, ip := range addrs {
			if ip.IP.To4() != nil {
				host = ip.String()
				break
			}
		}
	}
	netAddr := net.JoinHostPort(host, port)
	for i := 1; i <= MaxRetryConnect; i++ {
		if err := sendContextError(ctx); err != nil {
			return nil, err
		}
		var sess *kcp.UDPSession
		sess, err = kcp.DialWithOptions(netAddr, nil, 10, 3)
		if err == nil {
			if err := sendContextError(ctx); err != nil {
				sess.Close()
				return nil, err
			}
			return wrapKCP(sess), nil
		}
		if i < MaxRetryConnect {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(WaitRetry):
			}
		}
	}
	return nil, err
}

// Receive get the bytes from the connection then decodes the buffer.
// It returns the Envelope containing the message,
// or EmptyEnvelope and an error if something wrong happened.
func (c *KCPConn) Receive() (env *Envelope, e error) {
	buff, err := c.receiveRaw()
	if err != nil {
		return nil, err
	}

	id, body, err := Unmarshal(buff)
	return &Envelope{
		MsgType: id,
		Msg:     body,
	}, err
}

// receiveRaw reads the size of the message, then the
// whole message. It returns the raw message as slice of bytes.
// If there is no message available, it blocks until one becomes
// available.
// In case of an error it returns a nil slice and the error.
func (c *KCPConn) setReadDeadline(d time.Duration) {
	readTimeoutLock.RLock()
	if d > 0 {
		c.conn.SetReadDeadline(time.Now().Add(d))
	} else {
		c.conn.SetReadDeadline(time.Time{})
	}
	readTimeoutLock.RUnlock()
}

func (c *KCPConn) receiveRaw() ([]byte, error) {
	c.receiveMutex.Lock()
	defer c.receiveMutex.Unlock()

	headBuf := make([]byte, def_headerSize)
	c.setReadDeadline(ReadTimeout)
	_, err := io.ReadFull(c.conn, headBuf)
	c.setReadDeadline(0)
	if err != nil {
		//log.Debug("read message header fail", "error", err)
		return nil, err
	}

	// Check the message header
	total := readInt24(headBuf)
	if headBuf[3] != def_headerMagic[0] || headBuf[4] != def_headerMagic[1] || headBuf[5] != def_headerMagic[2] {
		err := fmt.Errorf("Buffer head not match! ")
		log.Info("receiveRaw", "header check fail", "error", err)
		return nil, err
	}

	if total > def_MaxPacketSize {
		return nil, fmt.Errorf("%v sends too big packet: %v>%v", c.conn.RemoteAddr().String(), total, def_MaxPacketSize)
	}

	b := make([]byte, total)
	//------------------------------------------------------------------------------
	var read uint32
	var buffer bytes.Buffer
	for read < total {
		// Read the size of the next packet.
		c.setReadDeadline(ReadTimeout)
		n, err := c.conn.Read(b)
		c.setReadDeadline(0)
		// Quit if there is an error.
		if err != nil {
			c.updateRx(def_headerSize + uint64(read))
			return nil, handleError(err)
		}
		// Append the read bytes into the buffer.
		if _, err := buffer.Write(b[:n]); err != nil {
			log.Error("receiveRaw", "Couldn't write to buffer:", err)
		}
		read += uint32(n)
		b = b[n:]
	}

	// register how many bytes we read. (4 is for the frame size
	// that we read up above).
	c.updateRx(def_headerSize + uint64(read))
	return buffer.Bytes(), nil
}

// Send converts the NetworkMessage into an ApplicationMessage
// and sends it using send().
// It returns the number of bytes sent and an error if anything was wrong.
func (c *KCPConn) Send(msg Message) (uint64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), DefaultSendTimeout)
	defer cancel()
	return c.SendContext(ctx, msg)
}

// SendContext serializes complete frames. Cancellation only interrupts the
// session while this writer owns it, including a full KCP send window.
func (c *KCPConn) SendContext(ctx context.Context, msg Message) (uint64, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, DefaultSendTimeout)
		defer cancel()
	}
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case c.writeGate <- struct{}{}:
	}
	defer func() { <-c.writeGate }()
	if err := sendContextError(ctx); err != nil {
		return 0, err
	}
	if c.IsClosed() {
		return 0, ErrClosed
	}
	b, err := Marshal(msg)
	if err != nil {
		return 0, fmt.Errorf("error marshaling message: %w", err)
	}
	deadline, _ := ctx.Deadline()
	if err := c.conn.SetWriteDeadline(deadline); err != nil {
		return 0, err
	}
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		c.conn.SetWriteDeadline(time.Now())
		close(interrupted)
	})
	defer func() {
		if !stop() {
			<-interrupted
		}
		c.conn.SetWriteDeadline(time.Time{})
	}()
	if err := sendContextError(ctx); err != nil {
		return 0, err
	}
	n, err := c.sendRaw(ctx, b)
	c.updateTx(n)
	if err != nil {
		// Once a frame has started, another message must never follow an
		// incomplete header or body on this byte stream.
		c.Close()
		if cause := sendContextError(ctx); cause != nil {
			return n, cause
		}
	}
	return n, err
}

func (c *KCPConn) sendRaw(ctx context.Context, b []byte) (uint64, error) {
	var head [def_headerSize]byte
	putInt24(uint32(len(b)), head[:])
	copy(head[3:], def_headerMagic)
	var sent uint64
	for _, part := range [][]byte{head[:], b} {
		for len(part) > 0 {
			if err := sendContextError(ctx); err != nil {
				return sent, err
			}
			n, err := c.conn.Write(part)
			sent += uint64(n)
			if err != nil {
				return sent, handleError(err)
			}
			if n == 0 {
				return sent, io.ErrShortWrite
			}
			part = part[n:]
		}
	}
	return sent, nil
}

// Remote returns the name of the peer at the end point of
// the connection.
func (c *KCPConn) Remote() Address {
	return Address(c.conn.RemoteAddr().String())
}

// Local returns the local address and port.
func (c *KCPConn) Local() Address {
	return NewKCPAddress(c.conn.LocalAddr().String())
}

// Type returns PlainKCP.
func (c *KCPConn) Type() ConnType {
	return PlainKCP
}

//IsClosed  return connection closing
func (c *KCPConn) IsClosed() bool {
	c.closedMut.Lock()
	defer c.closedMut.Unlock()
	return c.closed
}

// Close the connection.
// Returns error if it couldn't close the connection.
func (c *KCPConn) Close() error {
	c.closedMut.Lock()
	if c.closed {
		c.closedMut.Unlock()
		return ErrClosed
	}
	c.closed = true
	c.closedMut.Unlock()
	// KCP may flush buffered packets on close. Let the router skip this
	// stream immediately without waiting for that flush under its map lock.
	if err := c.conn.Close(); err != nil {
		return handleError(err)
	}
	return nil
}

// handleError translates the network-layer error to a set of errors
// used in our packages.
func handleError(err error) error {
	if strings.Contains(err.Error(), "use of closed") || strings.Contains(err.Error(), "broken pipe") {
		return ErrClosed
	} else if strings.Contains(err.Error(), "canceled") {
		return ErrCanceled
	} else if err == io.EOF || strings.Contains(err.Error(), "EOF") {
		return ErrEOF
	}

	netErr, ok := err.(net.Error)
	if !ok {
		return ErrUnknown
	}
	if netErr.Timeout() {
		return ErrTimeout
	}
	return ErrUnknown
}

// KCPListener implements the Host-interface using Kcp as a communication
// channel.
type KCPListener struct {
	// the underlying golang/net listener.
	listener *kcp.Listener //net.Listener
	// the close channel used to indicate to the listener we want to quit.
	quit chan bool
	// quitListener is a channel to indicate to the closing function that the
	// listener has actually really quit.
	quitListener  chan bool
	listeningLock sync.Mutex
	listening     bool

	// closed tells the listen routine to return immediately if a
	// Stop() has been called.
	closed bool

	// actual listening addr which might differ from initial address in
	// case of ":0"-address.
	addr net.Addr

	// Is this a KCP or a TLS listener?
	conntype ConnType
}

// NewKCPListener returns a KCPListener. This function binds globally using
// the port of 'addr'.
// It returns the listener and an error if one occurred during
// the binding.
// A subsequent call to Address() gives the actual listening
// address which is different if you gave it a ":0"-address.
func NewKCPListener(addr Address) (*KCPListener, error) {
	return NewKCPListenerWithListenAddr(addr, "")
}

// NewKCPListenerWithListenAddr returns a KCPListener. This function binds to the
// given 'listenAddr'. If it is empty, the function binds globally using
// the port of 'addr'.
// It returns the listener and an error if one occurred during
// the binding.
// A subsequent call to Address() gives the actual listening
// address which is different if you gave it a ":0"-address.
func NewKCPListenerWithListenAddr(addr Address, listenAddr string) (*KCPListener, error) {
	if addr.ConnType() != PlainKCP && addr.ConnType() != TLS {
		return nil, errors.New("KCPListener can only listen on KCP and TLS addresses")
	}
	t := &KCPListener{
		conntype:     addr.ConnType(),
		quit:         make(chan bool),
		quitListener: make(chan bool),
	}
	listenOn, err := getListenAddress(addr, listenAddr)
	if err != nil {
		return nil, err
	}
	ln, err := kcp.ListenWithOptions(listenOn, nil, 10, 3) //Listen(listenOn)
	if err != nil {
		return nil, errors.New("Error opening listener: " + err.Error())
	}
	t.listener = ln
	t.addr = t.listener.Addr()
	return t, nil
}

// Listen starts to listen for incoming connections and calls fn for every
// connection-request it receives.
// If the connection is closed, an error will be returned.
func (t *KCPListener) Listen(fn func(Conn)) error {
	receiver := func(tc Conn) {
		go fn(tc)
	}
	return t.listen(receiver)
}

// listen is the private function that takes a function that takes a KCPConn.
// That way we can control what to do of the KCPConn before returning it to the
// function given by the user. fn is called in the same routine.
func (t *KCPListener) listen(fn func(Conn)) error {
	t.listeningLock.Lock()
	if t.closed == true {
		t.listeningLock.Unlock()
		return nil
	}
	log.Info("Listener Start !!")

	t.listening = true
	t.listeningLock.Unlock()
	for {
		conn, err := t.listener.AcceptKCP()
		if err != nil {
			select {
			case <-t.quit:
				t.quitListener <- true
				return nil
			default:
			}
			continue
		}
		fn(wrapKCP(conn))
	}
}

// Stop the listener. It waits till all connections are closed
// and returned from.
// If there is no listener it will return an error.
func (t *KCPListener) Stop() error {
	// lets see if we launched a listening routing
	t.listeningLock.Lock()
	defer t.listeningLock.Unlock()

	log.Info("Listener Stop !!")

	close(t.quit)

	if t.listener != nil {
		if err := t.listener.Close(); err != nil {
			if handleError(err) != ErrClosed {
				return err
			}
		}
	}
	var stop bool
	if t.listening {
		for !stop {
			select {
			case <-t.quitListener:
				stop = true
			case <-time.After(time.Millisecond * 50):
				continue
			}
		}
	}

	t.quit = make(chan bool)
	t.listening = false
	t.closed = true
	return nil
}

// Address returns the listening address.
func (t *KCPListener) Address() Address {
	t.listeningLock.Lock()
	defer t.listeningLock.Unlock()
	return NewAddress(t.conntype, t.addr.String())
}

// Listening returns whether it's already listening.
func (t *KCPListener) Listening() bool {
	t.listeningLock.Lock()
	defer t.listeningLock.Unlock()
	return t.listening
}

// getListenAddress returns the address the listener should listen
// on given the server's address (addr) and the address it was told to listen
// on (listenAddr), which could be empty.
// Rules:
// 1. If there is no listenAddr, bind globally with addr.
// 2. If there is only an IP in listenAddr, take the port from addr.
// 3. If there is an IP:Port in listenAddr, take only listenAddr.
// Otherwise return an error.
func getListenAddress(addr Address, listenAddr string) (string, error) {
	// If no `listenAddr`, bind globally.
	if listenAddr == "" {
		return GlobalBind(addr.NetworkAddress())
	}
	_, port, err := net.SplitHostPort(addr.NetworkAddress())
	if err != nil {
		return "", err
	}

	// If 'listenAddr' only contains the host, combine it with the port
	// of 'addr'.
	splitted := strings.Split(listenAddr, ":")
	if len(splitted) == 1 && port != "" {
		return splitted[0] + ":" + port, nil
	}

	// If host and port in `listenAddr`, choose this one.
	hostListen, portListen, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return "", err
	}
	if hostListen != "" && portListen != "" {
		return listenAddr, nil
	}

	return "", fmt.Errorf("Invalid combination of 'addr' (%s) and 'listenAddr' (%s)", addr.NetworkAddress(), listenAddr)
}

// KCPHost implements the Host interface using KCP connections.
type KCPHost struct {
	sid *ServerIdentity
	*KCPListener
}

// NewKCPHost returns a new Host using KCP connection based type.
func NewKCPHost(sid *ServerIdentity) (*KCPHost, error) {
	return NewKCPHostWithListenAddr(sid, "")
}

// NewKCPHostWithListenAddr returns a new Host using KCP connection based type
// listening on the given address.
func NewKCPHostWithListenAddr(sid *ServerIdentity, listenAddr string) (*KCPHost, error) {
	h := &KCPHost{sid: sid}
	var err error
	h.KCPListener, err = NewKCPListenerWithListenAddr(sid.Address, listenAddr)
	return h, err
}

// Connect can only connect to PlainKCP connections.
// It will return an error if it is not a PlainKCP-connection-type.
func (t *KCPHost) Connect(si *ServerIdentity) (Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), DefaultSendTimeout)
	defer cancel()
	return t.ConnectContext(ctx, si)
}

func (t *KCPHost) ConnectContext(ctx context.Context, si *ServerIdentity) (Conn, error) {
	switch si.Address.ConnType() {
	case PlainKCP:
		return dialKCP(ctx, si.Address)
	case InvalidConnType:
		return nil, errors.New("This address is not correctly formatted: " + si.Address.String())
	}
	return nil, fmt.Errorf("KCPHost %s can't handle this type of connection: %s", si.Address, si.Address.ConnType())
}

func readInt24(b []byte) uint32 {
	return uint32(b[2]) | uint32(b[1])<<8 | uint32(b[0])<<16
}

func putInt24(v uint32, b []byte) {
	b[0] = byte(v >> 16)
	b[1] = byte(v >> 8)
	b[2] = byte(v)
}
