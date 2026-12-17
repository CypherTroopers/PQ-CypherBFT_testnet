package core

import (
	"crypto/mldsa"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"sync/atomic"
	"testing"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/consensus"
	"github.com/cypherium/cypher/consensus/ethash"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/crypto/bls"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
)

func testnetCommitteeFixture(t *testing.T) (params.TestnetFork, [4]bls.SecretKey) {
	t.Helper()
	if err := bls.Init(bls.CurveFp254BNb); err != nil {
		t.Fatal(err)
	}
	// Build a temporary roster so the test needs no operator configuration.
	var keys [4]bls.SecretKey
	spec := params.TestnetFork{
		Block: params.TestnetForkBlock, ParentHash: params.TestnetParentHash,
		KeyNumber: params.TestnetParentKey, KeyHash: params.TestnetParentKeyHash,
	}
	for i := range keys {
		keys[i].SetByCSPRNG()
		spec.Committee = append(spec.Committee, &common.Cnode{
			Address:  fmt.Sprintf("127.0.0.1:%d", 7100+i),
			CoinBase: common.BytesToAddress([]byte{byte(i + 1)}).Hex(),
			Public:   keys[i].GetPublicKey().SerializeToHexStr(),
		})
	}
	spec.CommitteeHash = (&bftview.Committee{List: spec.Committee}).RlpHash()
	return spec, keys
}

func TestPublicTestnetCommittee(t *testing.T) {
	spec, keys := testnetCommitteeFixture(t)
	data, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	manifest := t.TempDir() + "/committee.json"
	if err := os.WriteFile(manifest, data, 0600); err != nil {
		t.Fatal(err)
	}
	fork, err := readTestnetFork(manifest)
	if err != nil {
		t.Fatal(err)
	}
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	for _, tc := range []struct {
		id   uint64
		path string
	}{{16166, manifest}, {params.TestnetChainID, ""}, {params.TestnetChainID, manifest}} {
		if _, _, err := SetupGenesisBlockForNetwork(db, nil, tc.id, tc.path); err == nil ||
			rawdb.ReadCanonicalHash(db, 0) != (common.Hash{}) {
			t.Fatal("fork without the exact snapshot and explicit flags initialized the database")
		}
	}
	bad := t.TempDir() + "/committee.json"
	for _, change := range []func(*params.TestnetFork){
		func(f *params.TestnetFork) { f.Block++ },
		func(f *params.TestnetFork) { f.ParentHash[0] ^= 1 },
		func(f *params.TestnetFork) { f.KeyHash[0] ^= 1 },
		func(f *params.TestnetFork) { f.CommitteeHash[0] ^= 1 },
		func(f *params.TestnetFork) { f.Committee[1].Address = f.Committee[0].Address },
		func(f *params.TestnetFork) {
			f.Committee[1].Public = f.Committee[0].Public
			f.CommitteeHash = (&bftview.Committee{List: f.Committee}).RlpHash()
		},
	} {
		cpy, err := readTestnetFork(manifest)
		if err != nil {
			t.Fatal(err)
		}
		change(cpy)
		data, err := json.Marshal(cpy)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(bad, data, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readTestnetFork(bad); err == nil {
			t.Fatal("accepted invalid testnet anchor or duplicate seat")
		}
	}

	h := executionHeader(params.TestnetForkBlock)
	h.ParentHash, h.KeyHash = fork.ParentHash, fork.KeyHash
	block := types.NewBlockWithHeader(h)
	hash := crypto.Keccak256(block.CopyOrg().EncodeToBytes())
	cm := &bftview.Committee{List: fork.Committee}
	sig := keys[0].SignHash(hash)
	sig.Add(keys[1].SignHash(hash))
	block.SetSignature(sig.Serialize(), []byte{3})
	if verifyTestnetQC(block, cm) {
		t.Fatal("two of four seats cannot finalize a block")
	}
	sig.Add(keys[2].SignHash(hash))
	for _, mask := range [][]byte{{7}, {11}, {0x87}, {7, 0}, nil} {
		block.SetSignature(sig.Serialize(), mask)
		if verifyTestnetQC(block, cm) != (len(mask) == 1 && mask[0] == 7) {
			t.Fatalf("incorrect fork QC decision for %x", mask)
		}
	}
	h.ParentHash[0] ^= 1
	other := types.NewBlockWithHeader(h)
	other.SetSignature(sig.Serialize(), []byte{7})
	if verifyTestnetQC(other, cm) {
		t.Fatal("QC replayed against a different parent")
	}
}

type candidateTestBackend struct {
	bc   BlockChain
	kbc  KeyBlockChain
	pool CandidatePool
	pow  consensus.Engine
}

func (b *candidateTestBackend) BlockChain() *BlockChain       { return &b.bc }
func (b *candidateTestBackend) KeyBlockChain() *KeyBlockChain { return &b.kbc }
func (b *candidateTestBackend) CandidatePool() *CandidatePool { return &b.pool }
func (b *candidateTestBackend) Engine() consensus.Engine      { return b.pow }

type countingSealEngine struct {
	consensus.Engine
	calls atomic.Int32
	first func()
}

func (e *countingSealEngine) VerifyCandidate(chain types.KeyChainReader, c *types.Candidate) error {
	if e.calls.Add(1) == 1 && e.first != nil {
		e.first()
	}
	return e.Engine.VerifyCandidate(chain, c)
}

func TestCandidatePoWReuse(t *testing.T) {
	fork, _ := testnetCommitteeFixture(t)
	cfg := params.MainnetChainConfig.WithTestnetFork(&fork)
	height := cfg.PQActivationKeyHeight.Uint64()
	head := types.NewKeyBlock(&types.KeyBlockHeader{Number: new(big.Int).SetUint64(height), Difficulty: big.NewInt(1)})
	pow := ethash.NewTester()
	defer pow.Close()
	pow.SetThreads(1)
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	c := types.NewCandidate(head.Hash(), big.NewInt(1), height+1, 25, nil,
		[]byte{127, 0, 0, 1}, common.HexString(key.PublicKey().Bytes()), common.Address{}.Hex(), 9200)
	sealed, err := pow.SealCandidate(c, t.Context().Done())
	if err != nil || sealed == nil {
		t.Fatal("cannot seal candidate", err)
	}
	raw := sealed.EncodeToBytes()
	e := &countingSealEngine{Engine: pow}
	b := &candidateTestBackend{pow: e}
	b.kbc.engine, b.kbc.chainConfig, b.pool.backend = e, cfg, b
	b.kbc.CurrentBlockStore(head)

	// A pool check and independently decoded relays share one local result.
	if err := b.pool.verify(sealed); err != nil {
		t.Fatal(err)
	}
	verify := func(c *types.Candidate) error { return b.kbc.VerifyCandidatePoW(e, c) }
	for range 10 {
		if err := verify(types.DecodeToCandidate(raw)); err != nil {
			t.Fatal(err)
		}
	}
	if got := e.calls.Load(); got != 1 {
		t.Fatalf("verified one seal %d times", got)
	}
	for name, change := range map[string]func(*types.Candidate){
		"nonce":      func(v *types.Candidate) { v.KeyCandidate.Nonce[0] ^= 1 },
		"mix":        func(v *types.Candidate) { v.KeyCandidate.MixDigest[0] ^= 1 },
		"parent":     func(v *types.Candidate) { v.KeyCandidate.ParentHash[0] ^= 1 },
		"number":     func(v *types.Candidate) { v.KeyCandidate.Number.SetUint64(height + 2) },
		"difficulty": func(v *types.Candidate) { v.KeyCandidate.Difficulty.SetInt64(2) },
		"time":       func(v *types.Candidate) { v.KeyCandidate.Time++ },
		"committee":  func(v *types.Candidate) { v.KeyCandidate.CommitteeHash[0] ^= 1 },
		"tx height":  func(v *types.Candidate) { v.KeyCandidate.T_Number++ },
		"key":        func(v *types.Candidate) { v.PubKey += "00" },
		"payout":     func(v *types.Candidate) { v.Coinbase = common.BigToAddress(common.Big1).Hex() },
		"ip":         func(v *types.Candidate) { v.IP[3]++ },
		"port":       func(v *types.Candidate) { v.Port++ },
	} {
		v := types.DecodeToCandidate(raw)
		v.Hash() // Prime the candidate's own memoized hash before mutation.
		change(v)
		before := e.calls.Load()
		if verify(v) == nil || verify(v) == nil || e.calls.Load() != before+2 {
			t.Fatalf("%s: altered seal accepted or failed verification cached", name)
		}
	}

	// A changed block type does not affect Ethash, but it is a distinct candidate.
	other := types.DecodeToCandidate(raw)
	other.KeyCandidate.BlockType = types.PacePowReconfig
	before := e.calls.Load()
	if verify(other) != nil || verify(other) != nil || e.calls.Load() != before+1 {
		t.Fatal("distinct valid seal not checked exactly once")
	}
	foreign := &countingSealEngine{Engine: pow}
	if b.kbc.VerifyCandidatePoW(foreign, sealed) != nil || foreign.calls.Load() != 1 {
		t.Fatal("verification shared across engines")
	}

	// Overlapping checks on a cold head must not warm a replacement head.
	entered, release := make(chan struct{}), make(chan struct{})
	e = &countingSealEngine{Engine: pow, first: func() { close(entered); <-release }}
	b.kbc.engine = e
	b.kbc.CurrentBlockStore(head)
	done := make(chan error, 1)
	go func() { done <- verify(sealed) }()
	<-entered
	h := head.Header()
	h.Time++
	b.kbc.CurrentBlockStore(types.NewKeyBlock(h))
	b.kbc.CurrentBlockStore(head)
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 32)
	for range cap(results) {
		go func() { results <- verify(types.DecodeToCandidate(raw)) }()
	}
	for range cap(results) {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if got := e.calls.Load(); got != 2 {
		t.Fatalf("expected one check per head, got %d", got)
	}
}

func TestPublicTestnetCandidateAdmission(t *testing.T) {
	fork, _ := testnetCommitteeFixture(t)
	engine := ethash.NewTester()
	defer engine.Close()
	engine.SetThreads(1)
	newPublic := func() string {
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		return common.HexString(key.PublicKey().Bytes())
	}
	var native bftview.Committee
	for _, m := range fork.Committee {
		native.List = append(native.List, &common.Cnode{Public: newPublic(), CoinBase: m.CoinBase, Address: m.Address})
	}
	cfg := params.MainnetChainConfig.WithTestnetFork(&fork)
	activation := cfg.PQActivationKeyHeight.Uint64()
	mainnet := *cfg
	mainnet.ChainID, mainnet.Testnet = params.MainnetChainConfig.ChainID, nil
	noFork := *cfg
	noFork.Testnet = nil
	noActivation := *cfg
	noActivation.PQActivationKeyHeight = nil
	var legacy bls.SecretKey
	legacy.SetByCSPRNG()
	pqPublic := newPublic()
	limit := params.NonTrustedCountThresold
	for _, tc := range []struct {
		name    string
		config  *params.ChainConfig
		head    uint64
		outside int
		want    int
	}{
		{"below cap", cfg, cfg.PQRegistrationStartKeyHeight.Uint64(), limit - 1, 1},
		{"enrollment", cfg, cfg.PQRegistrationStartKeyHeight.Uint64(), limit, 0},
		{"dual", cfg, activation - 2, limit, 0},
		{"activation reserved", cfg, activation - 1, 0, 0},
		{"first open rotation", cfg, activation, limit, 1},
		{"entire roster replaced", cfg, activation + 1, len(fork.Committee), 1},
		{"16166 with PQ", &mainnet, activation, limit, 0},
		{"161666 without fork", &noFork, activation, limit, 0},
		{"161666 without activation", &noActivation, activation, limit, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := rawdb.NewMemoryDatabase()
			defer db.Close()
			counter := &countingSealEngine{Engine: engine}
			b := &candidateTestBackend{pow: counter}
			b.kbc.chainConfig, b.kbc.engine = tc.config, counter
			b.bc.currentBlock.Store(types.NewBlockWithHeader(executionHeader(params.TestnetForkBlock)))
			cm := &bftview.Committee{List: fork.Committee}
			public := legacy.GetPublicKey().SerializeToHexStr()
			if tc.config.PQMiningActive(tc.head) {
				cm, public = &native, pqPublic
			}
			// The legacy cap counts incumbent payouts outside the initial roster.
			cm = cm.Copy()
			for i := 0; i < tc.outside; i++ {
				m := *cm.List[i]
				m.CoinBase = common.BigToAddress(big.NewInt(int64(i + 100))).Hex()
				cm.List[i] = &m
			}
			head := types.NewKeyBlock(&types.KeyBlockHeader{
				Number: new(big.Int).SetUint64(tc.head), Difficulty: big.NewInt(1), CommitteeHash: cm.RlpHash(),
			})
			b.kbc.CurrentBlockStore(head)
			bftview.SetCommitteeConfig(db, nil, nil)
			defer bftview.SetCommitteeConfig(nil, nil, nil)
			if !cm.StoreWithoutCallback(head) {
				t.Fatal("cannot store committee")
			}
			bftview.SetCommitteeConfig(db, &b.kbc, nil)
			var probe string
			pool := &b.pool
			pool.backend, pool.candidates = b, newCandidateLookup(b)
			pool.CheckMinerPort = func(addr string, _, _ uint64) { probe = addr }
			candidate := types.NewCandidate(head.Hash(), big.NewInt(1), tc.head+1, params.TestnetForkBlock, nil,
				[]byte{127, 0, 0, 1}, public, common.HexToAddress("0x9876").Hex(), 9200)
			sealed, err := engine.SealCandidate(candidate, t.Context().Done())
			if err != nil || sealed == nil {
				t.Fatal("could not seal candidate", err)
			}
			err = pool.AddRemote(sealed, false)
			wantChecks := int32(2)
			if tc.config.PQMiningActive(tc.head) {
				wantChecks = 1
			}
			if repeat := pool.verify(sealed); repeat != nil || counter.calls.Load() != wantChecks {
				t.Fatalf("repeated seal check: error %v, checks %d, want %d", repeat, counter.calls.Load(), wantChecks)
			}
			if tc.head == activation-1 {
				if err == nil || probe != "" {
					t.Fatal("admitted a candidate for the activation block")
				}
				return
			}
			if err != nil || probe != "127.0.0.1:9200" || len(pool.Content()) != 0 {
				t.Fatal("expected a pending candidate awaiting a port reply", err)
			}
			if tc.config.RNetQUICActive(tc.head) {
				pool.CheckQUICMinerAck(probe, public, tc.head)
			} else {
				pool.CheckMinerMsgAck(probe, params.TestnetForkBlock, tc.head)
			}
			if got := pool.Content(); len(got) != tc.want || (len(got) == 1 && got[0].Hash() != sealed.Hash()) {
				t.Fatalf("key parent %d: admitted %d candidates, want %d", tc.head, len(got), tc.want)
			}
		})
	}
}

func TestHistoricalCommitteeCheckpointFixtures(t *testing.T) {
	if len(historicalCommitteeCheckpoints) != 4 {
		t.Fatalf("checkpoint count have %d, want 4", len(historicalCommitteeCheckpoints))
	}
	var previousActivation uint64
	for i := range historicalCommitteeCheckpoints {
		checkpoint := &historicalCommitteeCheckpoints[i]
		if checkpoint.activationTx <= previousActivation {
			t.Fatalf("checkpoint %d activation %d is not increasing", checkpoint.keyBlock, checkpoint.activationTx)
		}
		previousActivation = checkpoint.activationTx

		encoded, committee, err := decodeHistoricalCommittee(checkpoint)
		if err != nil {
			t.Fatalf("checkpoint %d: %v", checkpoint.keyBlock, err)
		}
		if len(encoded) != checkpoint.encodedSize {
			t.Fatalf("checkpoint %d encoded size have %d, want %d", checkpoint.keyBlock, len(encoded), checkpoint.encodedSize)
		}
		if len(committee.List) != checkpoint.memberCount {
			t.Fatalf("checkpoint %d members have %d, want %d", checkpoint.keyBlock, len(committee.List), checkpoint.memberCount)
		}
		if committee.RlpHash() != checkpoint.committeeHash {
			t.Fatalf("checkpoint %d hash have %s, want %s", checkpoint.keyBlock, committee.RlpHash(), checkpoint.committeeHash)
		}

		if got := historicalCommitteeCheckpointFor(checkpoint.activationTx-1, checkpoint.keyHash); got != nil {
			t.Fatalf("checkpoint %d selected before activation", checkpoint.keyBlock)
		}
		if got := historicalCommitteeCheckpointFor(checkpoint.activationTx, common.Hash{}); got != nil {
			t.Fatalf("checkpoint %d selected for wrong key hash", checkpoint.keyBlock)
		}
		if got := historicalCommitteeCheckpointFor(checkpoint.activationTx, checkpoint.keyHash); got != checkpoint {
			t.Fatalf("checkpoint %d not selected at activation", checkpoint.keyBlock)
		}
		if got := historicalCommitteeCheckpointFor(checkpoint.activationTx+1, checkpoint.keyHash); got != checkpoint {
			t.Fatalf("checkpoint %d not selected after activation", checkpoint.keyBlock)
		}
	}
}

func TestHistoricalCommitteeCheckpointRejectsCorruption(t *testing.T) {
	checkpoint := historicalCommitteeCheckpoints[0]
	checkpoint.encodedSHA256 = "00"
	if _, _, err := decodeHistoricalCommittee(&checkpoint); err == nil {
		t.Fatal("corrupt checkpoint metadata was accepted")
	}
}
