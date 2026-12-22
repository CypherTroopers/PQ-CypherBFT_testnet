package reconfig

import (
	"bytes"
	"crypto/hpke"
	"crypto/mldsa"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/p2p"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/rlp"
)

func testRoutePacket(t *testing.T, peer *routePeer, hidden string) *routePacket {
	t.Helper()
	select {
	case p := <-peer.out:
		raw, err := rlp.EncodeToBytes(p)
		if err != nil || len(raw) > routePacketLimit || bytes.Contains(raw, []byte(hidden)) {
			t.Fatal("invalid wire size or cleartext route")
		}
		var decoded routePacket
		if err := rlp.DecodeBytes(raw, &decoded); err != nil {
			t.Fatal(err)
		}
		return &decoded
	case <-time.After(2 * time.Second):
		t.Fatal("missing discovery packet")
		return nil
	}
}

// Use a real genesis, active signer and local route. A different wallet at
// seat 1 communicates through a third node without a signer or any routes.
func checkRouteDiscovery(t *testing.T, s *Service, remote *mldsa.PrivateKey) {
	t.Helper()
	n := s.netService
	head, cm := s.kbc.CurrentBlock(), bftview.GetCurrentMember()
	local := newRouteDiscovery(s)
	defer local.close()
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	r, err := newValidatorRoutes(db, s.kbc.Config(), head.Hash(), "127.0.0.3:7002", nil)
	if err != nil {
		t.Fatal(err)
	}
	relay := newRouteDiscovery(&Service{kbc: s.kbc, netService: &netService{routes: r}})
	defer relay.close()
	peer := func() *routePeer { return &routePeer{out: make(chan *routePacket, 4)} }
	toLocal, toRemote, toRelay := peer(), peer(), peer()
	relay.peers[toLocal], relay.peers[toRemote] = struct{}{}, struct{}{}
	local.peers[toRelay] = struct{}{}
	key, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sign := func(p routePacket, domain common.Hash) *routePacket {
		t.Helper()
		h := p.digest(domain)
		p.Signature, err = remote.Sign(nil, h[:], &mldsa.Options{Context: discoveryDomain})
		if err != nil {
			t.Fatal(err)
		}
		return &p
	}
	request := routePacket{Head: head.Hash(), From: 1, Until: uint64(time.Now().Add(queryLifetime).Unix()), Data: key.PublicKey().Bytes()}
	for _, mutate := range []func(*routePacket){
		func(p *routePacket) { p.Head[0]++ },
		func(p *routePacket) { p.From = 2 },
		func(p *routePacket) { p.From = ^uint64(0) },
		func(p *routePacket) { p.Until = 1 },
		func(p *routePacket) { p.Until = ^uint64(0) },
		func(p *routePacket) { p.Data = []byte{1} },
	} {
		p := request
		mutate(&p)
		relay.receive(toRemote, sign(p, r.domain))
	}
	relay.receive(toRemote, sign(request, common.Hash{5}))
	if len(toLocal.out) != 0 || len(relay.trails) != 0 {
		t.Fatal("relayed unauthorized query")
	}
	query := sign(request, r.domain)
	relay.receive(toRemote, query)
	relay.receive(toRemote, query)
	if len(toLocal.out) != 1 || len(toRemote.out) != 0 || relay.trails[1].private != nil {
		t.Fatal("query loop, duplicate or relay learned private state")
	}
	local.receive(toRelay, testRoutePacket(t, toLocal, n.serverAddress))
	box := testRoutePacket(t, toRelay, n.serverAddress)
	tampered := *box
	tampered.Data = bytes.Clone(box.Data)
	tampered.Data[0] ^= 1
	relay.receive(toLocal, &tampered)
	if _, _, ok := tampered.open(key); ok || len(toRemote.out) > 0 {
		t.Fatal("accepted altered ciphertext")
	}
	relay.receive(toLocal, box)
	relay.receive(toLocal, box)
	if len(toRemote.out) != 1 || len(toLocal.out) != 0 || len(relay.trails[1].hints) != 0 || r.lookup(cm.List[0].Public) != nil {
		t.Fatal("reply was not confined to the return path")
	}
	got := testRoutePacket(t, toRemote, n.serverAddress)
	if address, revision, ok := got.open(key); !ok || address != n.serverAddress || revision != 0 {
		t.Fatal("owner's sealed reply did not round-trip")
	}
	other, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := got.open(other); ok {
		t.Fatal("another recipient opened a reply")
	}
	got.Query[0]++
	if _, _, ok := got.open(key); ok {
		t.Fatal("reply did not bind the exact query")
	}

	// The other direction uses the actual requester. A hint can prompt
	// direct authentication but cannot replace the signed QUIC exchange.
	targets := make(map[string]bool)
	local.discover(t.Context(), head.Hash(), cm, targets, false)
	if len(toRelay.out) != 0 {
		t.Fatal("queried despite complete connectivity")
	}
	local.discover(t.Context(), head.Hash(), cm, targets, true)
	local.discover(t.Context(), head.Hash(), cm, targets, true)
	if len(toRelay.out) != 1 {
		t.Fatal("missing query or retry was not limited")
	}
	q := testRoutePacket(t, toRelay, n.serverAddress)
	pk, err := hpke.MLKEM768X25519().NewPublicKey(q.Data)
	if err != nil {
		t.Fatal(err)
	}
	reply := routePacket{Head: head.Hash(), From: 1, Until: q.Until, Query: q.digest(r.domain)}
	const destination = "127.0.0.2:7002"
	if err := reply.seal(pk, &signedEndpoint{Address: destination}); err != nil {
		t.Fatal(err)
	}
	invalid := reply
	invalid.Query[0]++
	local.receive(toRelay, sign(invalid, r.domain))
	if len(local.trails[0].hints) != 0 {
		t.Fatal("accepted unsolicited reply")
	}
	local.receive(toRelay, sign(reply, r.domain))
	local.discover(t.Context(), head.Hash(), cm, targets, true)
	if !targets[destination] || n.routes.lookup(cm.List[1].Public) != nil {
		t.Fatal("hint failed to trigger direct lookup or bypassed QUIC ownership")
	}
	local.receive(toRelay, sign(reply, r.domain))
	if len(local.trails[0].hints) != 0 {
		t.Fatal("replayed reply")
	}
	// A stalled preflight must not act on a hint after its query expired.
	local.trails[0].hints[1] = destination
	local.current(q.Head, q.Until)
	if local.trails[0] != nil || local.sendable(q) {
		t.Fatal("retained an expired query")
	}
	clear(targets)
	local.discover(t.Context(), head.Hash(), cm, targets, true)
	if len(targets) != 0 || local.trails[0] == nil || local.trails[0].private == nil {
		t.Fatal("retried with an expired dialing hint or failed to start a fresh query")
	}
	local.forgetLocal()
	if local.trails[0] != nil {
		t.Fatal("retained local decryption key after stop")
	}
	relay.current(head.Hash(), request.Until+1)
	if len(relay.trails) != 0 {
		t.Fatal("expired reverse path retained")
	}
}

// The former seat zero keeps its signing key, but it no longer has the
// right to learn an endpoint. Only the new holder may ask at the new head.
func checkDiscoveryRotation(t *testing.T, s *Service, previous common.Hash, removed, current *mldsa.PrivateKey) {
	t.Helper()
	d := newRouteDiscovery(s)
	defer d.close()
	peer := &routePeer{out: make(chan *routePacket, 4)}
	d.peers[peer] = struct{}{}
	key, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	query := func(head common.Hash, signer *mldsa.PrivateKey) *routePacket {
		t.Helper()
		p := &routePacket{Head: head, From: 0, Until: uint64(time.Now().Add(queryLifetime).Unix()), Data: key.PublicKey().Bytes()}
		h := p.digest(s.netService.routes.domain)
		p.Signature, err = signer.Sign(nil, h[:], &mldsa.Options{Context: discoveryDomain})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	head := s.kbc.CurrentBlock().Hash()
	stale := query(previous, removed)
	d.receive(peer, stale)
	d.receive(peer, query(head, removed))
	if d.sendable(stale) || len(d.trails) != 0 || len(peer.out) != 0 {
		t.Fatal("former member could still request or relay an endpoint")
	}
	d.receive(peer, query(head, current))
	reply := testRoutePacket(t, peer, s.netService.serverAddress)
	address, _, ok := reply.open(key)
	if !ok || !d.sendable(reply) || address != s.netService.serverAddress || reply.Head != head {
		t.Fatal("new seat did not receive a valid encrypted reply")
	}
	d.close()
	if d.sendable(reply) {
		t.Fatal("queued reply survived shutdown")
	}
}

func TestRouteDiscoveryPacketLimit(t *testing.T) {
	d := newRouteDiscovery(nil)
	a, b := p2p.MsgPipe()
	defer a.Close()
	done := make(chan error, 1)
	go func() { done <- d.runPeer(a) }()
	go b.WriteMsg(p2p.Msg{Size: routePacketLimit + 1, Payload: bytes.NewReader(make([]byte, routePacketLimit+1))})
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("oversized discovery packet accepted")
		}
	case <-time.After(time.Second):
		t.Fatal("reader stalled on over-limit packet")
	}
	d.close()
}

func TestRouteDiscoveryPrivateError(t *testing.T) {
	cause := errors.New("dial 127.0.0.1:7012")
	err := privateTransportError{cause}
	if strings.Contains(err.Error(), "127.0.0.1") || !errors.Is(err, cause) {
		t.Fatal("transport diagnostics exposed the address or lost the cause")
	}
}
