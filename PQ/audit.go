package pq

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/log"
)

// The proof is an off-chain audit artifact. Neither this limit nor the
// availability of the worker is a condition for importing a block.
const MaxAuditProof = 10 << 20

// Audit holds a public statement and, on a proving node only, a separate
// copy of the ordered ML-DSA signatures. Verify never reads the witness.
type Audit struct {
	height    uint64
	statement []byte
	witness   []byte
	id        common.Hash
}

// PrepareAudit rechecks both components when required. The AIR proves
// ML-DSA-44 verification for all selected seats, with the full certificate
// commitment in its transcript. It does not replace the direct BLS checks.
func (v *Voters) PrepareAudit(data, cert, mask []byte, threshold int) (*Audit, error) {
	const pk, sig = mldsa.MLDSA44PublicKeySize, mldsa.MLDSA44SignatureSize
	if v.view.LeaderIndex == 0 || len(data) == 0 || v.Size() > MaxAuditProof/pk ||
		len(cert) > MaxAuditProof || !v.VerifyQC(Prepare, data, cert, mask, threshold) {
		return nil, types.ErrInvalidSignature
	}
	full := sha3.Sum256(cert)
	ml := full
	witness := make([]byte, 0, len(cert)/v.sigSize*sig)
	for len(cert) > 0 {
		witness = append(witness, cert[:sig]...)
		cert = cert[v.sigSize:]
	}
	if v.Dual() {
		ml = sha3.Sum256(witness)
	}
	a, err := v.auditStatement(data, ml, full, mask, threshold)
	if err != nil {
		return nil, err
	}
	a.witness = witness
	return a, nil
}

// PreparePublicAudit reconstructs a verifier for an ordinary ML-DSA-only
// key rotation without the signatures. The caller must authenticate the
// historical view, proposal, mask and SHA3-256 of the ordered certificate.
// A block hash alone does not authenticate SignInfo. Dual certificates
// also require the canonical block's BLS checks.
func (v *Voters) PreparePublicAudit(data []byte, commitment [32]byte, mask []byte, threshold int) (*Audit, error) {
	if v.Dual() || v.view.LeaderIndex == 0 {
		return nil, types.ErrInvalidSignature
	}
	return v.auditStatement(data, commitment, commitment, mask, threshold)
}

func (v *Voters) auditStatement(data []byte, ml, full [32]byte, mask []byte, threshold int) (*Audit, error) {
	const pk = mldsa.MLDSA44PublicKeySize
	n := v.Size()
	// Match hotstuff.CalcThreshold for every ordinary rotation.
	minimum := (n + 1) * 2 / 3
	if v.view.LeaderIndex == 0 || len(data) == 0 || n < 2 || n > MaxAuditProof/pk ||
		threshold != minimum || len(mask) != (n+7)/8 ||
		(n%8 != 0 && mask[len(mask)-1]>>(n%8) != 0) {
		return nil, types.ErrInvalidSignature
	}
	count := 0
	for _, b := range mask {
		count += bits.OnesCount8(b)
	}
	if count < threshold {
		return nil, types.ErrInvalidSignature
	}
	// Match air/src/statement.rs. The mask is little-endian within each
	// byte. Inactive seats count towards the denominator and cannot sign.
	statement := make([]byte, 0, 4+64+32+4+32+len(mask)+pk*n)
	statement = binary.BigEndian.AppendUint32(statement, uint32(n))
	statement = append(statement, v.digest(Prepare, data, nil)...)
	statement = append(statement, ml[:]...)
	statement = binary.BigEndian.AppendUint32(statement, uint32(threshold))
	statement = append(statement, full[:]...)
	statement = append(statement, mask...)
	for i, key := range v.keys {
		if key == nil {
			if mask[i/8]&(1<<(i%8)) != 0 {
				return nil, types.ErrInvalidSignature
			}
			statement = append(statement, make([]byte, pk)...)
		} else {
			statement = append(statement, key.Bytes()...)
		}
	}
	id := sha3.Sum256(append([]byte("Cypherium/CypherBFT/Plonky3/PrepareQC/v3"), statement...))
	return &Audit{height: v.view.KeyNumber + 1, statement: statement, id: id}, nil
}

func (a *Audit) ID() common.Hash { return a.id }

type auditOutput struct {
	buf   bytes.Buffer
	limit int
}

func (w *auditOutput) Write(p []byte) (int, error) {
	if len(p) > w.limit-w.buf.Len() {
		return 0, errors.New("oversize output from QC worker")
	}
	return w.buf.Write(p)
}

// Only run the sibling built with cypher. Never search PATH, the working
// directory or the chain data directory, or pass wallet credentials.
func (a *Audit) run(ctx context.Context, operation string, input []byte, limit int) ([]byte, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	worker := "qc"
	if runtime.GOOS == "windows" {
		worker += ".exe"
	}
	cmd := exec.CommandContext(ctx, filepath.Join(filepath.Dir(exe), worker), operation)
	cmd.Env = []string{"RAYON_NUM_THREADS=" + strconv.Itoa(min(6, runtime.GOMAXPROCS(0))), "RUST_MIN_STACK=33554432"}
	cmd.Stdin = io.MultiReader(bytes.NewReader(a.statement), bytes.NewReader(input))
	output := auditOutput{limit: limit}
	cmd.Stdout = &output
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("QC worker %s: %w", operation, err)
	}
	return output.buf.Bytes(), nil
}

// Prove includes an independent verification in a fresh process before
// distributing any proof, even when generated by the local leader.
func (a *Audit) Prove(ctx context.Context) ([]byte, error) {
	if len(a.witness) == 0 {
		return nil, errors.New("QC proof generation requires signatures")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	if ctx.Err() == nil {
		log.Info("zk-STARK proof generation started", "height", a.height)
	}
	started := time.Now()
	proof, err := a.run(ctx, "prove", a.witness, MaxAuditProof)
	if err != nil {
		return nil, err
	}
	if len(proof) > 0 {
		log.Info("zk-STARK proof generated", "elapsed", time.Since(started).Round(time.Millisecond), "height", a.height, "bytes", len(proof))
	}
	if err := a.Verify(ctx, proof); err != nil {
		return nil, err
	}
	return proof, nil
}

func (a *Audit) Verify(ctx context.Context, proof []byte) error {
	const verified = "CypherBFT/Plonky3/v3/verified\n"
	if len(proof) == 0 || len(proof) > MaxAuditProof {
		return errors.New("invalid QC proof length")
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	started := time.Now()
	out, err := a.run(ctx, "verify", proof, len(verified))
	if err != nil {
		return err
	}
	if string(out) != verified {
		return errors.New("invalid QC verifier response")
	}
	log.Info("zk-STARK proof verified", "elapsed", time.Since(started).Round(time.Millisecond), "height", a.height, "bytes", len(proof))
	return nil
}
