// Copyright 2026 The Cypherium Authors
// Licensed under the GNU Lesser General Public License, version 3 or later.

package types

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"strconv"
	"time"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/common/hexutil"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/rlp"
	ethmath "github.com/ethereum/go-ethereum/common/math"
	"github.com/ethereum/go-ethereum/signer/core/apitypes"
	leanpq "leanvm.org/go"
)

// This is an opt-in Newchain profile of EIP-8141, not a general frame VM.
// Only [current proof, new proof, verify, set-key] and [PQ proof, verify,
// call] are accepted. Fees and receipts use the chain's existing Osaka rules.
const (
	FrameTxType   byte   = 0x06
	SetKeyProfile        = "newchain-set-key-v1"
	SetKeyGas     uint64 = 80_000

	frameVerify = 1
	frameSender = 2
	frameProof  = 3
)

var (
	errFrame      = errors.New("invalid Newchain Set-key frame")
	ecVerifier    = common.HexToAddress("0x81a1")
	leanVerifier  = common.HexToAddress("0x81a3")
	typedVerifier = common.HexToAddress("0x81b1")
)

type frame struct {
	Mode, Flags byte
	Target      *common.Address `rlp:"nil"`
	Limits      [2]uint64
	Value       *big.Int
	Data        []byte
}

type framePayload struct {
	ChainID    uint64
	NonceKeys  [0]uint64
	Nonce      uint64
	Sender     common.Address
	Frames     []frame
	Fees       [2]*big.Int
	BlobHashes [0]common.Hash
}

// A zero Current denotes the EOA's ECDSA authority. A zero Next denotes a
// regular PQ call. Each nonzero key is the two-word EIP-8141 storage image:
// verifier (20), length (1), key (32 or 40), zero padding.
type FrameAuthorization struct {
	Current, Next [64]byte
	MetaMaskUntil uint64 // Unix seconds, zero for ordinary frame proofs
}

func (a FrameAuthorization) Initial() bool    { return a.Current == [64]byte{} }
func (a FrameAuthorization) ChangesKey() bool { return a.Next != [64]byte{} }

// Enabled gates the extra EIP-712 verifier independently of the raw profile.
func (a FrameAuthorization) Enabled(c *params.ChainConfig, number *big.Int) bool {
	if a.MetaMaskUntil != 0 {
		return a.Initial() && a.ChangesKey() && c.IsMetaMaskSetKey(number)
	}
	return c.IsSetKey(number)
}

func (a FrameAuthorization) Expired(timestamp uint64) bool {
	return a.MetaMaskUntil != 0 && timestamp > a.MetaMaskUntil
}

type frameEnvelope struct {
	body   framePayload
	auth   FrameAuthorization
	digest [40]byte
	kind   byte // New PQ key for Set-key, signing PQ key otherwise.
}

func (p *framePayload) encode() ([]byte, error) {
	body, err := rlp.EncodeToBytes(p)
	if err != nil {
		return nil, err
	}
	return append([]byte{FrameTxType}, body...), nil
}

// Hash a separate copy. Signers commit to proof lengths and claims, never
// to their own signatures. The first 32 bytes also identify the transaction.
func (p framePayload) signingDigest() ([40]byte, error) {
	p.Frames = append([]frame(nil), p.Frames...)
	for i := range p.Frames {
		f := &p.Frames[i]
		if f.Mode != frameProof {
			continue
		}
		if len(f.Data) < 2 {
			return [40]byte{}, errFrame
		}
		end := 2 + int(f.Data[0]) + int(f.Data[1])
		if end > len(f.Data) {
			return [40]byte{}, errFrame
		}
		f.Flags = 0x40
		f.Data = binary.BigEndian.AppendUint32(common.CopyBytes(f.Data[:end]), uint32(len(f.Data)-end))
	}
	raw, err := p.encode()
	if err != nil {
		return [40]byte{}, err
	}
	return [40]byte(sha3.SumSHAKE256(raw, 40)), nil
}

// The two draft verifier IDs are preserved. Other IDs are local to this
// profile. Large public keys travel in the proof and are committed by hash.
func framePQKind(verifier common.Address) byte {
	if verifier == leanVerifier {
		return LeanSphincsTxType
	}
	kind := verifier[19]
	if verifier != (common.Address{18: 0x82, 19: kind}) || !IsNativePQType(kind) || kind == LeanSphincsTxType {
		return 0
	}
	return kind
}

type frameClaim struct {
	kind     byte
	key      [64]byte
	pub, sig []byte
	until    uint64
}

func (f *frame) claim(owner common.Address) (frameClaim, error) {
	var c frameClaim
	if f.Mode != frameProof || f.Flags != 0 || f.Target == nil || f.Value.Sign() != 0 || f.Limits[1] != 0 {
		return c, errFrame
	}
	d := f.Data
	if *f.Target == ecVerifier || *f.Target == typedVerifier {
		k := 32
		if *f.Target == typedVerifier {
			// A separate claim commits the expiration to both signatures.
			k = 40
			if len(d) != 139 || binary.BigEndian.Uint64(d[34:42]) == 0 {
				return c, errFrame
			}
			c.until = binary.BigEndian.Uint64(d[34:42])
		}
		if f.Limits[0] != 3000 || len(d) != 99+k || int(d[0]) != k || d[1] != 32 ||
			!bytes.Equal(d[2:34], common.LeftPadBytes(owner[:], 32)) || !bytes.Equal(d[2+k:34+k], make([]byte, 32)) {
			return c, errFrame
		}
		c.sig = d[34+k:]
		return c, nil
	}
	c.kind = framePQKind(*f.Target)
	pk, sig := nativePQSizes(c.kind)
	if pk == 0 || f.Limits[0] != 23500 {
		return c, errFrame
	}
	k, m, extra := 32, 32, pk
	if pk <= 43 {
		k, extra = pk, 0
	}
	if c.kind == LeanSphincsTxType {
		m = 40
	}
	end := 2 + k + m
	if len(d) != end+extra+sig || int(d[0]) != k || int(d[1]) != m ||
		!bytes.Equal(d[2+k:end], make([]byte, m)) {
		return c, errFrame
	}
	id := d[2 : 2+k]
	c.pub = id
	if extra != 0 {
		c.pub = d[end : end+extra]
		if !bytes.Equal(id, crypto.Keccak256(c.pub)) {
			return c, errFrame
		}
	}
	if bytes.Equal(c.pub, make([]byte, pk)) || bytes.Equal(id, make([]byte, k)) {
		return c, errFrame
	}
	copy(c.key[:20], f.Target[:])
	c.key[20] = byte(k)
	copy(c.key[21:], id)
	c.sig = d[end+extra:]
	return c, nil
}

func (c frameClaim) verify(owner common.Address, digest [40]byte) bool {
	switch c.kind {
	case 0:
		// The draft encodes ECDSA as parity || r || s, with canonical low s.
		v := c.sig[0]
		r, s := new(big.Int).SetBytes(c.sig[1:33]), new(big.Int).SetBytes(c.sig[33:])
		if !crypto.ValidateSignatureValues(v, r, s, true) {
			return false
		}
		pub, err := crypto.SigToPub(digest[:32], append(common.CopyBytes(c.sig[1:]), v))
		return err == nil && crypto.PubkeyToAddress(*pub) == owner
	case LeanSphincsTxType:
		return leanpq.SphincsVerify([40]byte(c.pub), digest, leanpq.SphincsSignature(c.sig)) == nil
	default:
		// Keep the native algorithms and contexts, with a separate frame domain.
		p := nativePQEnvelope{kind: c.kind, PublicKey: c.pub, Signature: c.sig}
		return p.verify(crypto.Keccak256Hash([]byte("PQ-CypherBFT/SetKey/v1\x00"), digest[:32]))
	}
}

func (tx *Transaction) decodeFrame(raw []byte) error {
	if len(raw) > 64*1024 || len(raw) < 2 || raw[0] != FrameTxType {
		return errFrame
	}
	var e frameEnvelope
	p := &e.body
	if err := rlp.DecodeBytes(raw[1:], p); err != nil {
		return err
	}
	if p.ChainID != params.NewchainID {
		return ErrInvalidChainId
	}
	n := len(p.Frames)
	if (n != 3 && n != 4) || p.Nonce == ^uint64(0) || p.Sender == (common.Address{}) {
		return errFrame
	}
	v, s := p.Frames[n-2], p.Frames[n-1]
	if v.Mode != frameVerify || v.Flags != 3 || v.Target != nil || v.Limits != [2]uint64{5000, 0} ||
		v.Value.Sign() != 0 || len(v.Data) != 0 || s.Mode != frameSender || s.Flags != 0 || s.Limits[1] != 0 ||
		s.Value.BitLen() > 256 {
		return errFrame
	}
	// In this profile the SENDER execution limit is the Osaka gas limit.
	// No separate state gas, sponsor, blob or unsigned fee fields.
	gas, price := s.Limits[0], p.Fees[1]
	if gas < params.TxGas || gas > 1<<24 || price.Sign() <= 0 || p.Fees[0].BitLen() > 128 ||
		p.Fees[0].Cmp(new(big.Int).Mul(price, new(big.Int).SetUint64(gas))) != 0 {
		return errFrame
	}
	curr, err := p.Frames[0].claim(p.Sender)
	if err != nil {
		return err
	}
	e.auth.Current, e.kind = curr.key, curr.kind
	e.auth.MetaMaskUntil = curr.until
	to := s.Target
	if n == 4 {
		next, err := p.Frames[1].claim(p.Sender)
		if err != nil || next.kind == 0 || next.key == curr.key || to != nil || gas != SetKeyGas ||
			s.Value.Sign() != 0 || len(s.Data) != 21+int(next.key[20]) || s.Data[0] != 1 ||
			!bytes.Equal(s.Data[1:21], next.key[:20]) || !bytes.Equal(s.Data[21:], next.key[21:len(s.Data)]) {
			return errFrame
		}
		e.auth.Next, e.kind = next.key, next.kind
		to = &p.Sender
	} else if curr.kind == 0 || to == nil || (*to == p.Sender && len(s.Data) != 0) {
		// Null means self in the draft, never contract creation. Do not
		// interpret arbitrary self-call data as a key change.
		return errFrame
	}
	e.digest, err = p.signingDigest()
	if err != nil {
		return err
	}
	*tx = Transaction{frame: &e, time: time.Now(), data: txdata{
		AccountNonce: p.Nonce, Price: price, GasLimit: gas, Recipient: to, Amount: s.Value, Payload: s.Data,
		V: new(big.Int), R: new(big.Int), S: new(big.Int),
	}}
	tx.size.Store(common.StorageSize(len(raw)))
	return nil
}

// This validates the proofs, not their current on-chain authority. The pool
// and state transition both match Current against the account on every use.
func (e *frameEnvelope) sender(chainID *big.Int) (common.Address, error) {
	if chainID == nil || !chainID.IsUint64() || chainID.Uint64() != e.body.ChainID {
		return common.Address{}, ErrInvalidChainId
	}
	for i := 0; i < len(e.body.Frames)-2; i++ {
		c, err := e.body.Frames[i].claim(e.body.Sender)
		if err != nil {
			return common.Address{}, err
		}
		digest := e.digest
		if c.until != 0 {
			if i != 0 || !e.auth.Initial() || !e.auth.ChangesKey() {
				return common.Address{}, errFrame
			}
			approval, err := e.approvalDigest()
			if err != nil {
				return common.Address{}, err
			}
			copy(digest[:], approval[:])
		}
		if !c.verify(e.body.Sender, digest) {
			return common.Address{}, ErrInvalidSig
		}
	}
	return e.body.Sender, nil
}

// Only this tightly scoped initial registration accepts an EIP-712 signature.
// No typed data, display text, verifier selection or digest is trusted from RPC.
// The PQ signature still covers the full EIP-8141 signing preimage.
func (e *frameEnvelope) approvalDigest() (common.Hash, error) {
	p := &e.body
	scheme := map[byte]string{
		NativePQTxType: "ML-DSA-44", MLDSA65TxType: "ML-DSA-65", MLDSA87TxType: "ML-DSA-87",
		SLHDSATxType: "SLH-DSA-SHA2-128s", LeanSphincsTxType: "LeanSPHINCS",
		Falcon512TxType: "Falcon-512", Falcon1024TxType: "Falcon-1024", MAYO1TxType: "MAYO-1",
		SQIsignLevel1TxType: "SQIsign Level I", SQIsignLevel5TxType: "SQIsign Level V",
	}[e.kind]
	next, err := p.Frames[1].claim(p.Sender)
	if err != nil || scheme == "" || next.kind != e.kind {
		return common.Hash{}, errFrame
	}
	data := apitypes.TypedData{
		PrimaryType: "SetAccountKey",
		Domain: apitypes.TypedDataDomain{
			Name: "PQ-CypherBFT testnet", Version: "1", ChainId: ethmath.NewHexOrDecimal256(params.NewchainID),
			VerifyingContract: typedVerifier.Hex(), Salt: params.MainnetGenesisHash.Hex(),
		},
		Types: apitypes.Types{
			"EIP712Domain": {
				{Name: "name", Type: "string"}, {Name: "version", Type: "string"}, {Name: "chainId", Type: "uint256"},
				{Name: "verifyingContract", Type: "address"}, {Name: "salt", Type: "bytes32"},
			},
			"SetAccountKey": {
				{Name: "action", Type: "string"}, {Name: "account", Type: "address"}, {Name: "newSignature", Type: "string"},
				{Name: "keyFingerprint", Type: "bytes32"}, {Name: "nonce", Type: "uint256"}, {Name: "maximumFeeWei", Type: "uint256"},
				{Name: "validUntil", Type: "uint256"}, {Name: "frameHash", Type: "bytes32"},
			},
		},
		Message: apitypes.TypedDataMessage{
			"action":  "Replace my signing key and permanently disable ECDSA on this testnet",
			"account": p.Sender.Hex(), "newSignature": scheme,
			"keyFingerprint": crypto.Keccak256Hash(next.pub).Hex(), "nonce": strconv.FormatUint(p.Nonce, 10),
			"maximumFeeWei": p.Fees[0].String(), "validUntil": strconv.FormatUint(e.auth.MetaMaskUntil, 10),
			"frameHash": hexutil.Encode(e.digest[:32]),
		},
	}
	hash, _, err := apitypes.TypedDataAndHash(data)
	return common.BytesToHash(hash), err
}

func (tx *Transaction) FrameAuthorization() (FrameAuthorization, bool) {
	if tx.frame == nil {
		return FrameAuthorization{}, false
	}
	return tx.frame.auth, true
}

// FrameScheme returns the native PQ type ID for indexing and RPC display.
func (tx *Transaction) FrameScheme() byte {
	if tx.frame == nil {
		return 0
	}
	return tx.frame.kind
}

type frameJSON struct {
	Type     hexutil.Uint64  `json:"type"`
	ChainID  hexutil.Uint64  `json:"chainId"`
	From     common.Address  `json:"from"`
	To       *common.Address `json:"to"`
	Nonce    hexutil.Uint64  `json:"nonce"`
	Gas      hexutil.Uint64  `json:"gas"`
	GasPrice *hexutil.Big    `json:"gasPrice"`
	Value    *hexutil.Big    `json:"value"`
	Input    hexutil.Bytes   `json:"input"`
	Hash     common.Hash     `json:"hash"`
	Raw      hexutil.Bytes   `json:"frameRaw"`
	Scheme   hexutil.Uint64  `json:"pqType"`
	SetKey   bool            `json:"setKey"`
}

func (tx *Transaction) frameJSON() frameJSON {
	raw, _ := tx.MarshalBinary()
	return frameJSON{hexutil.Uint64(FrameTxType), hexutil.Uint64(tx.frame.body.ChainID), tx.frame.body.Sender,
		tx.To(), hexutil.Uint64(tx.Nonce()), hexutil.Uint64(tx.Gas()), (*hexutil.Big)(tx.GasPrice()), (*hexutil.Big)(tx.Value()),
		tx.Data(), tx.Hash(), raw, hexutil.Uint64(tx.frame.kind), tx.frame.auth.ChangesKey()}
}

func (tx *Transaction) unmarshalFrameJSON(input []byte) error {
	var dec frameJSON
	if err := json.Unmarshal(input, &dec); err != nil {
		return err
	}
	if err := tx.decodeFrame(dec.Raw); err != nil {
		return err
	}
	// RPC metadata cannot override any signed field.
	p := tx.frameJSON()
	if dec.GasPrice == nil || dec.Value == nil || dec.To == nil || dec.ChainID != p.ChainID || dec.From != p.From ||
		*dec.To != *p.To || dec.Nonce != p.Nonce || dec.Gas != p.Gas || dec.Scheme != p.Scheme ||
		dec.SetKey != p.SetKey || dec.Hash != p.Hash || !bytes.Equal(dec.Input, p.Input) ||
		(*big.Int)(dec.Value).Cmp((*big.Int)(p.Value)) != 0 || (*big.Int)(dec.GasPrice).Cmp((*big.Int)(p.GasPrice)) != 0 {
		return errFrame
	}
	return nil
}
