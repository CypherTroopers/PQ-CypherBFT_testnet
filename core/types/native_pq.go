package types

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"errors"
	"math/big"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"
	leanpq "leanvm.org/go"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/common/hexutil"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/rlp"
)

// Native account types follow EIP-2718 framing and are specific to Newchain.
// The type selects exactly one verifier, address domain and wire format.
const (
	NativePQTxType      = 0x44 // ML-DSA-44
	LeanSphincsTxType   = 0x45 // leanSPHINCS
	SLHDSATxType        = 0x46 // SLH-DSA-SHA2-128s (FIPS 205)
	Falcon512TxType     = 0x47 // Falcon-padded-512
	Falcon1024TxType    = 0x48 // Falcon-padded-1024
	MAYO1TxType         = 0x49 // MAYO-1, round 3
	SQIsignLevel1TxType = 0x4a // SQIsign v3 p324-3
	SQIsignLevel5TxType = 0x4b // SQIsign v3 p664-17
	MLDSA65TxType       = 0x4c // ML-DSA-65 (FIPS 204)
	MLDSA87TxType       = 0x4d // ML-DSA-87 (FIPS 204)
	slhContext          = "Cypherium/EVM/native/SLH-DSA-SHA2-128s/v1"
)

var ErrInvalidNativePQ = errors.New("invalid native PQ transaction")

var mlDSASchemes = map[byte]struct {
	params mldsa.Parameters
	domain string
}{
	NativePQTxType: {mldsa.MLDSA44(), "ML-DSA-44/v1"},
	MLDSA65TxType:  {mldsa.MLDSA65(), "ML-DSA-65/v1"},
	MLDSA87TxType:  {mldsa.MLDSA87(), "ML-DSA-87/v1"},
}

func IsNativePQType(kind byte) bool {
	pk, _ := nativePQSizes(kind)
	return pk != 0
}

// TransferGas is the fixed gas used for a plain BFT transfer. The reference
// is ceil(21000 * signedBytes / 112) for a 1 BFT transfer at 1 gwei,
// nonce zero and a 21000 gas field. Pin the results independently of future
// library versions, the actual amount, nonce, gas limit and Set-key framing.
func TransferGas(kind byte) uint64 {
	switch kind {
	case NativePQTxType:
		return 709875
	case MLDSA65TxType:
		return 996563
	case MLDSA87TxType:
		return 1363688
	case SLHDSATxType:
		return 1488750
	case LeanSphincsTxType:
		return 1287000
	case Falcon512TxType:
		return 303188
	case Falcon1024TxType:
		return 586313
	case MAYO1TxType:
		return 370125
	case SQIsignLevel1TxType:
		return 62813
	case SQIsignLevel5TxType:
		return 117750
	default:
		return params.TxGas
	}
}

func nativePQSizes(kind byte) (publicKey, signature int) {
	switch kind {
	case NativePQTxType, MLDSA65TxType, MLDSA87TxType:
		params := mlDSASchemes[kind].params
		return params.PublicKeySize(), params.SignatureSize()
	case LeanSphincsTxType:
		return 40, len(leanpq.SphincsSignature{})
	case SLHDSATxType:
		return 32, 7856
	}
	if s := oqsSchemes[kind]; s != nil {
		return int(s.alg.length_public_key), int(s.alg.length_signature)
	}
	return 0, 0
}

// NativePQAddress derives the 20-byte account ID. A public key alone does
// not authorize a transaction. The sender path below first verifies the signature.
func NativePQAddress(kind byte, public []byte) (common.Address, error) {
	want, _ := nativePQSizes(kind)
	if want == 0 || len(public) != want || bytes.Equal(public, make([]byte, want)) {
		return common.Address{}, ErrInvalidNativePQ
	}
	var domain string
	switch kind {
	case NativePQTxType:
		return crypto.NativePQAddress(public), nil
	case MLDSA65TxType, MLDSA87TxType:
		domain = "Cypherium/EVM/native/address/" + mlDSASchemes[kind].domain
	case LeanSphincsTxType:
		// This address domain stays fixed across leanVM upgrades.
		domain = "Cypherium/EVM/native/address/leanSPHINCS/0.25.0"
	case SLHDSATxType:
		domain = "Cypherium/EVM/native/address/SLH-DSA-SHA2-128s/v1"
	default:
		domain = "Cypherium/EVM/native/address/" + oqsSchemes[kind].domain
	}
	return common.BytesToAddress(crypto.Keccak256([]byte(domain), public)), nil
}

// Only the exported fields are RLP encoded. The outer type byte is also
// committed by the signature. No caller-supplied "from" enters the envelope.
type nativePQEnvelope struct {
	kind      byte
	ChainID   uint64
	Nonce     uint64
	GasPrice  *big.Int
	Gas       uint64
	To        *common.Address `rlp:"nil"`
	Value     *big.Int
	Input     []byte
	PublicKey []byte
	Signature []byte
}

func (p *nativePQEnvelope) validate() error {
	if p.ChainID != params.NewchainID {
		return ErrInvalidChainId
	}
	key, sig := nativePQSizes(p.kind)
	if key == 0 || len(p.PublicKey) != key || len(p.Signature) != sig ||
		p.GasPrice == nil || p.GasPrice.Sign() < 0 || p.GasPrice.BitLen() > 256 ||
		p.Value == nil || p.Value.Sign() < 0 || p.Value.BitLen() > 256 ||
		bytes.Equal(p.PublicKey, make([]byte, key)) {
		return ErrInvalidNativePQ
	}
	return nil
}

// signingHash commits to the type, chain and every field except the signature.
// Only validated, non-negative integers and fixed RLP types reach this method.
func (p *nativePQEnvelope) signingHash() common.Hash {
	body, err := rlp.EncodeToBytes([]interface{}{p.ChainID, p.Nonce, p.GasPrice, p.Gas, p.To, p.Value, p.Input, p.PublicKey})
	if err != nil {
		panic(err)
	}
	return crypto.Keccak256Hash([]byte{p.kind}, body)
}

func (p *nativePQEnvelope) encode() ([]byte, error) {
	body, err := rlp.EncodeToBytes(p)
	if err != nil {
		return nil, err
	}
	return append([]byte{p.kind}, body...), nil
}

func (tx *Transaction) setNativePQ(p *nativePQEnvelope) error {
	if err := p.validate(); err != nil {
		return err
	}
	*tx = Transaction{pq: p, time: time.Now(), data: txdata{
		AccountNonce: p.Nonce, Price: p.GasPrice, GasLimit: p.Gas, Recipient: p.To,
		Amount: p.Value, Payload: p.Input, V: new(big.Int), R: new(big.Int), S: new(big.Int),
	}}
	return nil
}

// leanSPHINCS accepts a fixed 40-byte message. Its prefix binds this
// transaction protocol independently of any validator or proof messages.
func leanMessage(h common.Hash) (msg [40]byte) {
	copy(msg[:8], "CPHPQT01")
	copy(msg[8:], h[:])
	return msg
}

func (p *nativePQEnvelope) sender(chainID *big.Int) (common.Address, error) {
	if chainID == nil || !chainID.IsUint64() || chainID.Uint64() != p.ChainID {
		return common.Address{}, ErrInvalidChainId
	}
	if !p.verify(p.signingHash()) {
		return common.Address{}, ErrInvalidNativePQ
	}
	return NativePQAddress(p.kind, p.PublicKey)
}

// Both envelope decoders check lengths before conversion to fixed-size arrays.
func (p *nativePQEnvelope) verify(h common.Hash) bool {
	var valid bool
	switch p.kind {
	case NativePQTxType, MLDSA65TxType, MLDSA87TxType:
		scheme := mlDSASchemes[p.kind]
		key, err := mldsa.NewPublicKey(scheme.params, p.PublicKey)
		valid = err == nil && mldsa.Verify(key, h[:], p.Signature, &mldsa.Options{Context: "Cypherium/EVM/native/" + scheme.domain}) == nil
	case LeanSphincsTxType:
		valid = leanpq.SphincsVerify([40]byte(p.PublicKey), leanMessage(h), leanpq.SphincsSignature(p.Signature)) == nil
	case SLHDSATxType:
		key := slhdsa.PublicKey{ID: slhdsa.SHA2_128s}
		valid = key.UnmarshalBinary(p.PublicKey) == nil &&
			slhdsa.Verify(&key, slhdsa.NewMessage(h[:]), p.Signature, []byte(slhContext))
	default:
		s := oqsSchemes[p.kind]
		valid = s != nil && s.verify(h, p.PublicKey, p.Signature)
	}
	return valid
}

// SignNativePQTx signs a fixed-price transfer, call or creation with a single
// native PQ transaction key. Explicitly reject signed
// input so an Ethereum signature can never be silently discarded.
func SignNativePQTx(tx *Transaction, chainID *big.Int, key any) (*Transaction, error) {
	if chainID == nil || !chainID.IsUint64() || chainID.Uint64() != params.NewchainID {
		return nil, ErrInvalidChainId
	}
	if tx == nil || tx.Type() != 0 || tx.data.V == nil || tx.data.V.Sign() != 0 ||
		tx.data.R.Sign() != 0 || tx.data.S.Sign() != 0 || tx.data.Price.Sign() < 0 ||
		tx.data.Amount.Sign() < 0 || tx.data.Price.BitLen() > 256 || tx.data.Amount.BitLen() > 256 {
		return nil, ErrInvalidNativePQ
	}
	p := &nativePQEnvelope{ChainID: chainID.Uint64(), Nonce: tx.Nonce(), GasPrice: tx.GasPrice(),
		Gas: tx.Gas(), To: tx.To(), Value: tx.Value(), Input: tx.Data()}
	var err error
	switch sk := key.(type) {
	case *ExperimentalPQKey:
		err = sk.sign(p)
	case *mldsa.PrivateKey:
		if sk == nil || sk.Equal(new(mldsa.PrivateKey)) {
			return nil, ErrInvalidNativePQ
		}
		pub := sk.PublicKey()
		switch pub.Parameters() {
		case mldsa.MLDSA44():
			p.kind = NativePQTxType
		case mldsa.MLDSA65():
			p.kind = MLDSA65TxType
		case mldsa.MLDSA87():
			p.kind = MLDSA87TxType
		default:
			return nil, ErrInvalidNativePQ
		}
		p.PublicKey = pub.Bytes()
		h := p.signingHash()
		p.Signature, err = sk.Sign(nil, h[:], &mldsa.Options{Context: "Cypherium/EVM/native/" + mlDSASchemes[p.kind].domain})
	case *leanpq.SphincsSecretKey:
		pub, e := sk.PublicKey()
		if e != nil {
			return nil, e
		}
		p.kind, p.PublicKey = LeanSphincsTxType, pub[:]
		sig, e := sk.Sign(leanMessage(p.signingHash()))
		p.Signature, err = sig[:], e
	case *slhdsa.PrivateKey:
		if sk == nil || sk.ID != slhdsa.SHA2_128s {
			return nil, ErrInvalidNativePQ
		}
		p.kind = SLHDSATxType
		p.PublicKey, err = sk.PublicKey().MarshalBinary()
		if err != nil {
			return nil, err
		}
		if len(p.PublicKey) != 32 {
			return nil, ErrInvalidNativePQ
		}
		h := p.signingHash()
		p.Signature, err = slhdsa.SignRandomized(sk, rand.Reader, slhdsa.NewMessage(h[:]), []byte(slhContext))
	default:
		return nil, ErrInvalidNativePQ
	}
	if err != nil {
		return nil, err
	}
	signed := new(Transaction)
	if err := signed.setNativePQ(p); err != nil {
		return nil, err
	}
	return signed, nil
}

// NativePQSignature returns copies, preserving the transaction's cached sender.
func (tx *Transaction) NativePQSignature() (publicKey, signature []byte) {
	if tx.pq == nil {
		return nil, nil
	}
	return common.CopyBytes(tx.pq.PublicKey[:]), common.CopyBytes(tx.pq.Signature[:])
}

type nativePQJSON struct {
	Type      hexutil.Uint64  `json:"type"`
	ChainID   hexutil.Uint64  `json:"chainId"`
	Nonce     *hexutil.Uint64 `json:"nonce"`
	GasPrice  *hexutil.Big    `json:"gasPrice"`
	Gas       *hexutil.Uint64 `json:"gas"`
	To        *common.Address `json:"to"`
	Value     *hexutil.Big    `json:"value"`
	Input     *hexutil.Bytes  `json:"input"`
	PublicKey hexutil.Bytes   `json:"pqPublicKey"`
	Signature hexutil.Bytes   `json:"pqSignature"`
	Hash      *common.Hash    `json:"hash"`
}

func (tx *Transaction) marshalNativePQJSON() ([]byte, error) {
	p := tx.pq
	hash := tx.Hash()
	return json.Marshal(nativePQJSON{Type: hexutil.Uint64(p.kind), ChainID: hexutil.Uint64(p.ChainID),
		Nonce: (*hexutil.Uint64)(&p.Nonce), GasPrice: (*hexutil.Big)(p.GasPrice), Gas: (*hexutil.Uint64)(&p.Gas),
		To: p.To, Value: (*hexutil.Big)(p.Value), Input: (*hexutil.Bytes)(&p.Input),
		PublicKey: p.PublicKey[:], Signature: p.Signature[:], Hash: &hash})
}

func (tx *Transaction) unmarshalNativePQJSON(input []byte) error {
	var dec nativePQJSON
	if err := json.Unmarshal(input, &dec); err != nil {
		return err
	}
	if dec.Nonce == nil || dec.Gas == nil || dec.Input == nil || dec.Type > 0x7f {
		return ErrInvalidNativePQ
	}
	p := &nativePQEnvelope{kind: byte(dec.Type), ChainID: uint64(dec.ChainID), Nonce: uint64(*dec.Nonce),
		GasPrice: (*big.Int)(dec.GasPrice), Gas: uint64(*dec.Gas), To: dec.To, Value: (*big.Int)(dec.Value), Input: *dec.Input}
	p.PublicKey, p.Signature = dec.PublicKey, dec.Signature
	if err := p.validate(); err != nil {
		return err
	}
	if dec.Hash != nil {
		raw, err := p.encode()
		if err != nil || crypto.Keccak256Hash(raw) != *dec.Hash {
			return ErrInvalidNativePQ
		}
	}
	return tx.setNativePQ(p)
}
