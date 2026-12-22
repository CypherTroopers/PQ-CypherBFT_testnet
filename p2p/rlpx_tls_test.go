package p2p

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/tls"
	"errors"
	"testing"
	"time"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/p2p/simulations/pipes"
)

func hybridNodeKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestHybridRLPX(t *testing.T) {
	genesis := common.Hash{1}
	left, right, other := hybridNodeKey(t), hybridNodeKey(t), hybridNodeKey(t)
	for _, mode := range []string{"normal", "wrong-genesis", "wrong-enode", "mixed-identity", "legacy-client", "legacy-server", "x25519-only"} {
		t.Run(mode, func(t *testing.T) {
			server, client := new(Server), new(Server)
			if err := server.RequireHybridRLPX(genesis); err != nil {
				t.Fatal(err)
			}
			g := genesis
			if mode == "wrong-genesis" {
				g[0]++
			}
			if err := client.RequireHybridRLPX(g); err != nil {
				t.Fatal(err)
			}
			if mode == "legacy-server" {
				server.newTransport = newRLPX
			}
			if mode == "legacy-client" {
				client.newTransport = newRLPX
			}
			a, b, err := pipes.TCPPipe()
			if err != nil {
				t.Fatal(err)
			}
			defer a.Close()
			defer b.Close()
			srv, cli := server.newTransport(a).(*rlpx), client.newTransport(b).(*rlpx)
			if mode == "mixed-identity" {
				// A TLS peer cannot forward another node's RLPx session.
				if _, err := cli.hybrid.certificate(other); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan error, 1)
			go func() {
				defer a.Close()
				id, err := srv.doEncHandshake(left, nil)
				if err == nil && mode == "normal" {
					if !id.Equal(&right.PublicKey) {
						err = DiscUnexpectedIdentity
					} else {
						err = hybridHello(srv, left, right)
					}
				}
				done <- err
			}()
			switch mode {
			case "x25519-only":
				cert, err := cli.hybrid.certificate(right)
				if err != nil {
					t.Fatal(err)
				}
				conn := tls.Client(b, &tls.Config{
					MinVersion: tls.VersionTLS13, InsecureSkipVerify: true,
					NextProtos: []string{rlpxALPN}, Certificates: []tls.Certificate{*cert},
					CurvePreferences: []tls.CurveID{tls.X25519},
				})
				if err := conn.Handshake(); err == nil {
					t.Fatal("accepted classical-only TLS")
				}
			default:
				target := &left.PublicKey
				if mode == "wrong-enode" {
					target = &other.PublicKey
				}
				id, err := cli.doEncHandshake(right, target)
				if mode == "normal" {
					if err != nil || !id.Equal(target) {
						t.Fatal("hybrid handshake", err)
					}
					if err := hybridHello(cli, right, left); err != nil {
						t.Fatal(err)
					}
				} else if err == nil && mode != "mixed-identity" {
					t.Fatal("client accepted incompatible connection")
				}
			}
			b.Close()
			err = <-done
			if (mode == "normal") != (err == nil) {
				t.Fatal("unexpected server handshake result", err)
			}
			if mode == "mixed-identity" && !errors.Is(err, DiscUnexpectedIdentity) {
				t.Fatal("expected enode mismatch", err)
			}
		})
	}
}

func hybridHello(c *rlpx, local, remote *ecdsa.PrivateKey) error {
	wire, ok := c.rw.conn.(*tls.Conn)
	if !ok {
		return errors.New("RLPx frames not on TLS")
	}
	state := wire.ConnectionState()
	if !state.HandshakeComplete || state.DidResume || state.CurveID != tls.X25519MLKEM768 || state.Version != tls.VersionTLS13 {
		return errors.New("unexpected TLS session")
	}
	hello, err := c.doProtoHandshake(&protoHandshake{Version: 5, ID: crypto.FromECDSAPub(&local.PublicKey)[1:], Caps: []Cap{{"eth", 69}}})
	if err != nil {
		return err
	}
	if !bytes.Equal(hello.ID, crypto.FromECDSAPub(&remote.PublicKey)[1:]) {
		return errors.New("wrong protocol identity")
	}
	return nil
}

func TestHybridCertificateRotation(t *testing.T) {
	p, node := new(rlpxTLS), hybridNodeKey(t)
	cert, err := p.certificate(node)
	if err != nil {
		t.Fatal(err)
	}
	second, err := p.certificate(node)
	if err != nil || cert != second {
		t.Fatal("did not reuse the certificate")
	}
	cert.Leaf.NotAfter = time.Now().Add(-time.Second)
	fresh, err := p.certificate(node)
	if err != nil || cert == fresh {
		t.Fatal("expired certificate remained installed")
	}
}
