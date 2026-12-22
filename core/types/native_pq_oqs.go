package types

/*
#cgo CFLAGS: -I${SRCDIR}/../../build/cache/liboqs-0.17.0/native/include
#cgo LDFLAGS: ${SRCDIR}/../../build/cache/liboqs-0.17.0/native/lib/liboqs.a -lm
#include <oqs/oqs.h>
*/
import "C"

import (
	"sync"
	"unsafe"

	"github.com/cypherium/cypher/common"
)

// These are testnet transaction formats. They do not select a committee
// signature algorithm. The liboqs descriptors are immutable for the lifetime
// of the process. Every operation uses separate key and signature buffers.
type oqsScheme struct {
	alg    *C.OQS_SIG
	domain string
}

func newOQSScheme(alg *C.OQS_SIG, domain string, pk, sig int) *oqsScheme {
	if alg == nil || int(alg.length_public_key) != pk || int(alg.length_signature) != sig {
		panic("incompatible liboqs transaction format: " + domain)
	}
	return &oqsScheme{alg: alg, domain: domain}
}

var oqsSchemes = map[byte]*oqsScheme{
	Falcon512TxType:     newOQSScheme(C.OQS_SIG_falcon_padded_512_new(), "Falcon-padded-512/v1", 897, 666),
	Falcon1024TxType:    newOQSScheme(C.OQS_SIG_falcon_padded_1024_new(), "Falcon-padded-1024/v1", 1793, 1280),
	MAYO1TxType:         newOQSScheme(C.OQS_SIG_mayo_1_new(), "MAYO-1/round3/v1", 1456, 464),
	SQIsignLevel1TxType: newOQSScheme(C.OQS_SIG_sqisign_p324_3_new(), "SQIsign-p324-3/v3", 83, 200),
	SQIsignLevel5TxType: newOQSScheme(C.OQS_SIG_sqisign_p664_17_new(), "SQIsign-p664-17/v3", 169, 406),
}

// These algorithms sign bytes without a separate context parameter.
func (s *oqsScheme) message(h common.Hash) []byte {
	return append([]byte("Cypherium/EVM/native/"+s.domain+"\x00"), h[:]...)
}

func oqsBytes(buf []byte) *C.uint8_t { return (*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(buf))) }

func (s *oqsScheme) verify(h common.Hash, pk, sig []byte) bool {
	if len(pk) != int(s.alg.length_public_key) || len(sig) != int(s.alg.length_signature) {
		return false
	}
	msg := s.message(h)
	return C.OQS_SIG_verify(s.alg, oqsBytes(msg), C.size_t(len(msg)), oqsBytes(sig), C.size_t(len(sig)), oqsBytes(pk)) == C.OQS_SUCCESS
}

// ExperimentalPQKey is a local signing key for SignNativePQTx. Call Close
// after use. Browser wallets generate and retain their own keys in a worker.
type ExperimentalPQKey struct {
	mu             sync.Mutex
	kind           byte
	public, secret []byte
}

// GenerateExperimentalPQKey uses liboqs's system RNG and the selected
// fixed-size testnet scheme. No private key is accepted through RPC.
func GenerateExperimentalPQKey(kind byte) (*ExperimentalPQKey, error) {
	s := oqsSchemes[kind]
	if s == nil {
		return nil, ErrInvalidNativePQ
	}
	key := &ExperimentalPQKey{kind: kind, public: make([]byte, s.alg.length_public_key), secret: make([]byte, s.alg.length_secret_key)}
	if C.OQS_SIG_keypair(s.alg, oqsBytes(key.public), oqsBytes(key.secret)) != C.OQS_SUCCESS {
		key.Close()
		return nil, ErrInvalidNativePQ
	}
	return key, nil
}

func (key *ExperimentalPQKey) Close() {
	key.mu.Lock()
	defer key.mu.Unlock()
	clear(key.secret)
	key.secret = nil
}

func (key *ExperimentalPQKey) sign(p *nativePQEnvelope) error {
	if key == nil {
		return ErrInvalidNativePQ
	}
	key.mu.Lock()
	defer key.mu.Unlock()
	s := oqsSchemes[key.kind]
	if s == nil || len(key.secret) != int(s.alg.length_secret_key) || len(key.public) != int(s.alg.length_public_key) {
		return ErrInvalidNativePQ
	}
	p.kind, p.PublicKey = key.kind, common.CopyBytes(key.public)
	h := p.signingHash()
	msg := s.message(h)
	p.Signature = make([]byte, s.alg.length_signature)
	var n C.size_t
	if C.OQS_SIG_sign(s.alg, oqsBytes(p.Signature), &n, oqsBytes(msg), C.size_t(len(msg)), oqsBytes(key.secret)) != C.OQS_SUCCESS ||
		n != s.alg.length_signature || !s.verify(h, p.PublicKey, p.Signature) {
		return ErrInvalidNativePQ
	}
	return nil
}
