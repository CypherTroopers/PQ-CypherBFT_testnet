package core

import (
	"bytes"
	"crypto/mldsa"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"os"
	"slices"
	"testing"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/reconfig/hotstuff"
	"github.com/cypherium/cypher/rlp"
	lru "github.com/hashicorp/golang-lru"
)

func TestExCommitteeIsolation(t *testing.T) {
	f, _ := testnetCommitteeFixture(t)
	start := params.MainnetChainConfig.WithTestnetFork(&f).PQActivationKeyHeight.Uint64()
	path := t.TempDir() + "/manifest"
	check := func(ok bool) {
		t.Helper()
		data, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		got, err := readTestnetFork(path)
		if (err == nil) != ok || ok && (got.ExCommittee == nil) != (f.ExCommittee == nil) {
			t.Fatalf("unexpected opt-in behavior for %v: %v", f.ExCommittee, err)
		}
	}
	check(true)
	identity := start - 1
	f.PQIdentityStartKey = &identity
	check(false)
	identity++
	check(true)
	f.PQIdentityStartKey = nil
	f.ExCommittee = &params.ExCommitteeConfig{StartKey: start - 1, Policy: params.ExOldest}
	check(false)
	f.ExCommittee.StartKey = start
	check(true)
	f.ExCommittee.Policy = "unsupported"
	check(false)
	f.ExCommittee.Policy = params.ExNewest
	check(true)
	f.Committee[1].Address = "192.0.2.1:7101"
	check(false)
	for i, m := range f.Committee {
		m.Address = fmt.Sprintf("77.216.193.77:%d", 32000+i)
	}
	f.ExCommittee.Policy = params.ExOldest
	check(false)
	f.ExCommittee.Public = true
	check(true)
	f.ExCommittee.Policy = params.ExNewest
	check(false)
	f.ExCommittee.Policy = params.ExOldest
	for _, invalid := range []string{
		"127.0.0.1:7102", "0.0.0.0:7102", "0.1.2.3:7102", "10.1.2.3:7102",
		"172.21.1.1:7102", "192.168.10.1:7102", "100.64.0.1:7102", "100.127.255.255:7102",
		"169.254.1.1:7102", "192.0.0.1:7102", "192.0.0.254:7102",
		"192.0.2.1:7102", "198.18.1.1:7102", "224.1.2.3:7102", "240.1.1.1:7102",
		"77.216.193.77:0", "77.216.193.77:65526", "[::ffff:77.216.193.77]:7102",
		"77.216.193.77:07102", "localhost:7102",
	} {
		f.Committee[1].Address = invalid
		check(false)
	}
	f.Committee[1].Address = "77.216.193.77:65525"
	check(true)
	f.Committee[1].Address = "192.0.2.1:7101"
	f.ExCommittee = nil
	check(true)
}

func TestExCommittee(t *testing.T) {
	for _, n := range []int{4, 7, 21} {
		for _, policy := range []string{params.ExOldest, params.ExNewest} {
			t.Run(fmt.Sprintf("%d-%s", n, policy), func(t *testing.T) { checkEx(t, n, policy, false) })
		}
	}
	t.Run("public-oldest-pow", func(t *testing.T) { checkEx(t, 4, params.ExOldest, true) })
}

// Normal finality and emergency recovery must share an honest signer in
// the same authority. Check the bound as the standby set fills or shrinks.
func TestExCommitteeQuorumIntersection(t *testing.T) {
	for n := 2; n <= 256; n++ {
		seats := make([]*common.Cnode, n+1)
		x := ExCommittee{Active: &bftview.Committee{List: seats[:n]}, Standby: new(bftview.Committee)}
		for m := 0; m <= n+1; m++ {
			x.Standby.List = seats[:m]
			for _, vacancy := range []bool{false, true} {
				x.Vacancy = vacancy
				size, q := len(x.Authority().List), x.Quorum()
				if q > size || 2*q-size <= (size-1)/3 {
					t.Fatalf("insufficient quorum overlap: n=%d m=%d vacancy=%t quorum=%d/%d", n, m, vacancy, q, size)
				}
				if x.Protected() && (x.Authority() != x.Standby || q <= 2*max(n, m)/3) {
					t.Fatalf("custody threshold lowered: n=%d m=%d vacancy=%t quorum=%d", n, m, vacancy, q)
				}
			}
		}
	}
}

func TestExCommitteeWireCompatibility(t *testing.T) {
	// Historical key bodies have exactly these six fields, in this order.
	h := &types.KeyBlockHeader{Number: big.NewInt(9), Difficulty: common.Big1, BlockType: types.PowReconfig}
	k := types.NewKeyBlock(h).WithBody("in", "i", "out", "o", "leader", "l")
	fields := []any{"leader", "l", "in", "i", "out", "o"}
	body, err := rlp.EncodeToBytes(k.Body())
	want, _ := rlp.EncodeToBytes(fields)
	if err != nil || !bytes.Equal(body, want) {
		t.Fatal("ordinary on-disk key body changed", err)
	}
	wire, _ := rlp.EncodeToBytes(append([]any{h}, fields...))
	if !bytes.Equal(k.EncodeToBytes(), wire) {
		t.Fatal("ordinary key block encoding changed")
	}
	var decoded types.KeyBlock
	if err := rlp.DecodeBytes(wire, &decoded); err != nil || decoded.Hash() != k.Hash() {
		t.Fatal("historical key block rejected", err)
	}
	if err := rlp.DecodeBytes(k.WithFailedSeats([]uint64{0}).EncodeToBytes(), &decoded); err == nil {
		t.Fatal("ordinary rotation accepted a recovery extension")
	}
}

// Exhaust the small committee's failure sets, including simultaneous
// incumbent and standby outages. These are plans, not timeout authorizations.
func checkExPlans(t *testing.T, x *ExCommittee) {
	t.Helper()
	n, m := len(x.Active.List), len(x.Standby.List)
	if n != 4 {
		return
	}
	for mask := 1; mask < 1<<(n+m); mask++ {
		var failed []uint64
		var missing, ready []int
		for i := range x.Active.List {
			if mask&(1<<i) != 0 {
				missing = append(missing, i)
				failed = append(failed, uint64(i))
			}
		}
		for i := range x.Standby.List {
			if mask&(1<<(n+i)) == 0 {
				ready = append(ready, i)
			} else {
				failed = append(failed, x.StandbySeat(i))
			}
		}
		slices.Sort(failed)
		quorum := n-len(missing) >= 3
		if x.Protected() {
			quorum = len(ready) >= max(n, m)*2/3+1
		}
		plan, err := x.Plan(failed)
		if (err == nil) != (quorum && len(ready) >= len(missing)) {
			t.Fatalf("standbys %d, failed %v, unexpected plan result %v", m, failed, err)
		}
		if err != nil {
			continue
		}
		if len(ready) < m {
			slices.SortFunc(ready, func(i, j int) int { return int(x.Retired[i]) - int(x.Retired[j]) })
		}
		want := x.Active.Copy()
		for i, seat := range missing {
			want.List[seat] = x.Standby.List[ready[i]]
			if x.Protected() && !plan.Required[ready[i]] {
				t.Fatal("promotion without nominee approval", failed)
			}
		}
		if plan.Next.RlpHash() != want.RlpHash() || !plan.Required[plan.Coordinator] || plan.Excluded[plan.Coordinator] {
			t.Fatal("wrong roster or ineligible coordinator", failed)
		}
	}
}

// Exercise ordinary PQ mining without Ex-Committee on the same roster. A
// pre-fork signed rotation must still replay with the historical payout rule.
func checkPQIdentity(t *testing.T, spec params.TestnetFork, kc *KeyBlockChain, parent *types.KeyBlock, cm *bftview.Committee, in *common.Cnode, signer *mldsa.PrivateKey) {
	t.Helper()
	height := parent.NumberU64()
	spec.ExCommittee = nil
	cfg := params.MainnetChainConfig.WithTestnetFork(&spec)
	chain := &KeyBlockChain{chainConfig: cfg, db: kc.db, blockCache: kc.blockCache}
	first, last := cm.List[0], cm.List[len(cm.List)-1]
	build := func(next *bftview.Committee, out *common.Cnode, prefix string) *types.KeyBlock {
		h := &types.KeyBlockHeader{Number: new(big.Int).SetUint64(height + 1), Time: 2, Difficulty: big.NewInt(2),
			ParentHash: parent.Hash(), BlockType: types.PowReconfig, CommitteeHash: next.RlpHash(), T_Number: 1}
		return types.NewKeyBlock(h).WithBody(in.Public, in.CoinBase, out.Public, prefix+out.CoinBase, next.Leader().Public, next.Leader().CoinBase)
	}
	historical := cm.Copy()
	if out := chain.RotatePoW(height, historical, in, 1, first.CoinBase); out != last {
		t.Fatal("historical payout selection changed")
	}
	old := build(historical, last, "")
	view := bftview.View{KeyNumber: height, KeyHash: parent.Hash(), CommitteeHash: cm.RlpHash(), NoDone: true}
	current := func() *pq.Voters {
		t.Helper()
		voters, err := chain.PQViewVoters(parent, view)
		if err != nil {
			t.Fatal(err)
		}
		return voters
	}
	body := []byte("rotation")
	_, signature, err := current().Sign(signer, first.Address, pq.Prepare, body, nil)
	if err != nil {
		t.Fatal(err)
	}
	start := height + 1
	spec.PQIdentityStartKey = &start
	if cfg.PQIdentityActive(height) || !current().Verify(0, pq.Prepare, body, nil, signature) {
		t.Fatal("identity rules applied before their key parent")
	}
	if _, err := chain.DerivePQCommittee(old, in.Address); err != nil {
		t.Fatal("historical committee replay changed", err)
	}
	start = height
	if !cfg.PQIdentityActive(height) || cfg.ExActive(height) || current().Verify(0, pq.Prepare, body, nil, signature) {
		t.Fatal("independent selection failed to separate voting domains")
	}
	if _, err := chain.DerivePQCommittee(old, in.Address); err == nil {
		t.Fatal("unmarked removal by payout at the new height")
	}
	for _, tc := range []struct {
		hint, marker string
		want         *common.Cnode
	}{{"", "", first}, {first.Public, "*", first}, {last.Public, "*", last}} {
		next := cm.Copy()
		if out := chain.RotatePoW(height, next, in, 1, tc.hint); out != tc.want {
			t.Fatal("failed to remove the selected public key")
		}
		if derived, err := chain.DerivePQCommittee(build(next, tc.want, tc.marker), in.Address); err != nil || derived.RlpHash() != next.RlpHash() {
			t.Fatal("identity rotation did not replay", err)
		}
		other := first
		if tc.want == first {
			other = last
		}
		if _, err := chain.DerivePQCommittee(build(next, other, tc.marker), in.Address); err == nil {
			t.Fatal("outgoing public key with same payout was substituted")
		}
		altered := *tc.want
		altered.CoinBase = in.CoinBase
		if _, err := chain.DerivePQCommittee(build(next, &altered, tc.marker), in.Address); err == nil {
			t.Fatal("altered signed reward address")
		}
	}
}

func checkEx(t *testing.T, n int, policy string, public bool) {
	spec, _ := testnetCommitteeFixture(t)
	cfg := params.MainnetChainConfig.WithTestnetFork(&spec)
	start := cfg.PQActivationKeyHeight.Uint64() + 1
	ip := net.IPv4(127, 0, 0, 1)
	if public {
		start = cfg.PQActivationKeyHeight.Uint64()
		ip = net.IPv4(77, 216, 193, 77)
	}
	if cfg.ExActive(start) || params.MainnetChainConfig.ExActive(start) {
		t.Fatal("experiment enabled without a manifest")
	}
	spec.ExCommittee = &params.ExCommitteeConfig{StartKey: start, Policy: policy, Public: public}
	if cfg.ExActive(start-1) || !cfg.ExActive(start) {
		t.Fatal("unexpected activation boundary")
	}
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	cache, _ := lru.New(4)
	kc := &KeyBlockChain{chainConfig: cfg, db: db, blockCache: cache}
	bc := &BlockChain{chainConfig: cfg, keyBlockChain: kc}
	bftview.SetCommitteeConfig(db, nil, nil)
	defer bftview.SetCommitteeConfig(nil, nil, nil)
	keys := map[string]*mldsa.PrivateKey{}
	all := make([]*common.Cnode, n*2+1)
	for i := range all {
		k, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		pub := common.HexString(k.PublicKey().Bytes())
		keys[pub] = k
		all[i] = &common.Cnode{Public: pub, Address: fmt.Sprintf("%s:%d", ip, 9000+i), CoinBase: pq.Address(k.PublicKey().Bytes()).Hex()}
	}
	// Distinct miners may direct rewards to the same EVM wallet. The last
	// seat shares the leader's payout but must never take its place on exit.
	all[n-1].CoinBase = all[0].CoinBase
	cm := &bftview.Committee{List: slices.Clone(all[:n])}
	var head *types.KeyBlock
	appendKey := func(in *common.Cnode) {
		h := &types.KeyBlockHeader{Number: new(big.Int).SetUint64(start), Time: 1, Difficulty: big.NewInt(2), BlockType: types.TimeReconfig}
		var out common.Cnode
		if head != nil {
			h.Number.Add(head.Number(), common.Big1)
			h.Time = head.Time() + 1
			h.ParentHash = head.Hash()
			h.T_Number = head.T_Number() + 1
			cm = cm.Copy()
			if in != nil {
				h.BlockType = types.PowReconfig
				out = *cm.Add(in, 1, "")
			} else {
				cm.Add(nil, 1, "")
			}
		}
		h.CommitteeHash = cm.RlpHash()
		head = types.NewKeyBlock(h).WithBody(cm.In().Public, cm.In().CoinBase, out.Public, out.CoinBase, cm.Leader().Public, cm.Leader().CoinBase)
		rawdb.WriteKeyBlock(db, head)
		if !cm.StoreWithoutCallback(head) {
			t.Fatal("store roster")
		}
	}
	appendKey(nil)
	if public {
		c := types.NewCandidate(head.Hash(), nil, start+1, 1, nil, ip.To4(), all[n].Public, all[n].CoinBase, 7102)
		if err := kc.ValidateMiningCandidate(head, c); err != nil {
			t.Fatal("first public PoW candidate", err)
		}
		c.IP = net.IPv4(127, 0, 0, 1)
		if kc.ValidateMiningCandidate(head, c) == nil {
			t.Fatal("private candidate on the public fork")
		}
	}
	if policy == params.ExOldest {
		checkPQIdentity(t, spec, kc, head, cm, all[n], keys[all[0].Public])
	}
	// Every eligible proposer must compute the same outgoing identity as
	// import. A pacemaker retry can elect a seat other than the second one.
	for i := 1; i < n; i++ {
		next := cm.Copy()
		in := all[n]
		out := kc.RotatePoW(start, next, in, i, "")
		if out != all[0] || next.Leader() != all[i] || next.In() != in {
			t.Fatal("timeout displaced the wrong seat", i)
		}
		h := &types.KeyBlockHeader{Number: new(big.Int).SetUint64(start + 1), Time: 2, Difficulty: big.NewInt(2),
			ParentHash: head.Hash(), BlockType: types.PacePowReconfig, CommitteeHash: next.RlpHash(), T_Number: 1}
		successor := types.NewKeyBlock(h).WithBody(in.Public, in.CoinBase, out.Public, out.CoinBase, next.Leader().Public, next.Leader().CoinBase)
		derived, err := kc.DerivePQCommittee(successor, in.Address)
		if err != nil || derived.RlpHash() != next.RlpHash() {
			t.Fatal("shared payout changed the outgoing validator", i, err)
		}
		wrong := successor.WithBody(in.Public, in.CoinBase, all[n-1].Public, out.CoinBase, next.Leader().Public, next.Leader().CoinBase)
		if _, err := kc.DerivePQCommittee(wrong, ""); err == nil {
			t.Fatal("different outgoing key accepted with the same payout")
		}
	}
	for j, m := range all[n : 2*n] {
		x, err := kc.ExCommitteeAt(head)
		if err != nil || x.Protected() {
			t.Fatal("premature protection", err)
		}
		checkExPlans(t, x)
		if j == 2 {
			// A partial standby roster cannot certify its own promotion.
			v, err := x.Voters(cfg, 99, common.Hash{1}, true)
			if err != nil || x.Authority() != x.Active || v.Size() != n || x.Quorum() != hotstuff.CalcThreshold(n) {
				t.Fatal("wrong warm-up authority", err)
			}
			if _, err = x.Voters(cfg, 99, common.Hash{1}, false); err == nil {
				t.Fatal("premature custody")
			}
			lost := x.StandbySeat(0)
			failed := []uint64{0, lost}
			p, err := x.Plan(failed)
			if err != nil || p.Coordinator != 1 || !p.Excluded[0] || p.Next.Leader().Public != x.Standby.List[1].Public {
				t.Fatal("warm-up removal or replacement", err)
			}
			both := []uint64{x.StandbySeat(0), x.StandbySeat(1)}
			slices.Sort(both)
			if _, err = x.Plan(both); err != nil {
				t.Fatal("failed to remove all standbys with active quorum", err)
			}
			if _, err = x.Plan([]uint64{0, 1, lost}); err == nil {
				t.Fatal("overfilled vacancy")
			}
			rep, _ := rlp.EncodeToBytes(failed)
			sigs := make([][]byte, n)
			for i, member := range cm.List {
				_, sig, err := v.Sign(keys[member.Public], member.Address, pq.NewView, rep, nil)
				if err != nil {
					t.Fatal(err)
				}
				sigs[i] = sig
			}
			for _, test := range []struct {
				first, last int
				ok          bool
			}{{0, n, false}, {1, x.Quorum(), false}, {1, 1 + x.Quorum(), true}} {
				picked := make([][]byte, n)
				copy(picked[test.first:test.last], sigs[test.first:test.last])
				qc, mask, err := v.Pack(picked)
				if err != nil || p.CheckFaults(v, qc, mask) != test.ok {
					t.Fatal("wrong active quorum", test, err)
				}
			}
		}
		appendKey(m)
	}
	x, err := kc.ExCommitteeAt(head)
	if err != nil || !x.Protected() || len(x.Standby.List) != n {
		t.Fatal("missing former leaders", err)
	}
	checkExPlans(t, x)
	for i, m := range x.Standby.List {
		index := i
		if policy == params.ExNewest {
			index = n - 1 - i
		}
		if m.Public != all[index].Public || x.Retired[i] != start+uint64(index+1) {
			t.Fatal("wrong standby priority", i)
		}
		if (kc.checkExAdmission(head, m.Public) == ErrStandbyReserved) != (policy == params.ExNewest) {
			t.Fatal("PoW policy", i)
		}
	}
	for _, bad := range [][]uint64{nil, {0, 0}, {1, 0}, {uint64(2*n + 1)}} {
		if _, err := x.Plan(bad); err == nil {
			t.Fatal("invalid removal", bad)
		}
	}
	failed := make([]uint64, n)
	for i := range failed {
		failed[i] = uint64(i)
	}
	parent := common.HexToHash("0x9876")
	number := uint64(400000)
	approval, err := x.Voters(cfg, number, parent, true)
	if err != nil {
		t.Fatal(err)
	}
	custody, err := x.Voters(cfg, number, parent, false)
	if err != nil {
		t.Fatal(err)
	}
	current, err := pq.NewVoters(cfg, custody.View(), x.Active)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(v *pq.Voters, roster *bftview.Committee, phase pq.Phase, body []byte, count int) ([]byte, []byte) {
		sigs := make([][]byte, v.Size())
		for i, m := range roster.List[:count] {
			_, sig, err := v.Sign(keys[m.Public], m.Address, phase, body, nil)
			if err != nil {
				t.Fatal(err)
			}
			sigs[i] = sig
		}
		sig, mask, err := v.Pack(sigs)
		if err != nil {
			t.Fatal(err)
		}
		return sig, mask
	}
	b := types.NewBlockWithHeader(&types.Header{Number: new(big.Int).SetUint64(number + 1), ParentHash: parent, KeyHash: head.Hash(), Difficulty: big.NewInt(2)})
	raw := b.CopyOrg().EncodeToBytes()
	qc, mask := sign(current, cm, pq.Prepare, raw, hotstuff.CalcThreshold(n))
	// The same snapshot without an opt-in must require the original QC
	// and refuse both the new signature domain and a standby authority.
	off := spec
	off.ExCommittee = nil
	plain := &BlockChain{chainConfig: params.MainnetChainConfig.WithTestnetFork(&off)}
	original, err := pq.NewVoters(plain.chainConfig, custody.View(), cm)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.Voters(plain.chainConfig, number, parent, true); err == nil {
		t.Fatal("recovery enabled with no policy")
	}
	oldQC, oldMask := sign(original, cm, pq.Prepare, raw, hotstuff.CalcThreshold(n))
	b.SetSignature(oldQC, oldMask)
	if _, _, err := plain.VerifyPQCertificate(b, original); err != nil || current.VerifyQC(pq.Prepare, raw, oldQC, oldMask, hotstuff.CalcThreshold(n)) {
		t.Fatal("original QC not isolated from experimental signatures", err)
	}
	b.SetSignature(qc, mask)
	if _, _, err := plain.VerifyPQCertificate(b, original); err == nil {
		t.Fatal("experiment vote accepted on the unmodified fork")
	}
	if _, _, err := bc.VerifyPQCertificate(b, current); err == nil {
		t.Fatal("active signatures alone finalized protected block")
	}
	evidence, who := sign(custody, x.Standby, pq.Prepare, crypto.Keccak256(raw), x.Quorum())
	alternate := *spec.ExCommittee
	alternate.Policy = params.ExNewest
	if policy == params.ExNewest {
		alternate.Policy = params.ExOldest
	}
	other := spec
	other.ExCommittee = &alternate
	altConfig := params.MainnetChainConfig.WithTestnetFork(&other)
	for _, test := range []struct {
		cfg    *params.ChainConfig
		number uint64
		parent common.Hash
	}{
		{altConfig, number, parent}, {cfg, number + 1, parent}, {cfg, number, head.Hash()},
	} {
		wrong, err := x.Voters(test.cfg, test.number, test.parent, false)
		if err != nil || wrong.VerifyQC(pq.Prepare, crypto.Keccak256(raw), evidence, who, x.Quorum()) {
			t.Fatal("custody replay across contexts", err)
		}
	}
	if approval.VerifyQC(pq.Prepare, crypto.Keccak256(raw), evidence, who, x.Quorum()) {
		t.Fatal("custody signature counted for recovery")
	}
	wrapped, err := (ExCertificate{qc, evidence, who}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	b.SetSignature(wrapped, mask)
	if sig, _, err := bc.VerifyPQCertificate(b, current); err != nil || !bytes.Equal(sig, qc) {
		t.Fatal("custody QC", err)
	}
	wrapped[len(wrapped)-1] ^= 1
	if _, _, err := bc.VerifyPQCertificate(b, current); err == nil {
		t.Fatal("altered mask accepted")
	}
	recovery, err := x.Plan(failed)
	if err != nil {
		t.Fatal(err)
	}
	key, err := recovery.RecoveryKey(number, head.Time()+1)
	if err != nil {
		t.Fatal(err)
	}
	rawdb.WriteKeyBlock(db, key)
	k := rawdb.ReadKeyBlock(db, key.Hash(), key.NumberU64())
	if k == nil || !slices.Equal(k.FailedSeats(), failed) || !bytes.Equal(key.EncodeToBytes(), k.EncodeToBytes()) {
		t.Fatal("emergency body not preserved")
	}
	next, err := kc.deriveCommittee(k, "")
	if err != nil || next.RlpHash() != x.Standby.RlpHash() {
		t.Fatal("wrong successor", err)
	}
	if _, err := kc.deriveCommittee(k.WithFailedSeats(failed[:1]), ""); err == nil {
		t.Fatal("changed seats accepted")
	}
	report, _ := rlp.EncodeToBytes(failed)
	short, sm := sign(approval, x.Standby, pq.NewView, report, x.Quorum()-1)
	if recovery.CheckFaults(approval, short, sm) {
		t.Fatal("too few reports accepted")
	}
	faults, fm := sign(approval, x.Standby, pq.NewView, report, x.Quorum())
	if otherPlan, err := x.Plan(failed[:1]); err != nil || otherPlan.CheckFaults(approval, faults, fm) {
		t.Fatal("other fault set accepted")
	}
	h := b.Header()
	h.BlockType = types.Key_Block
	h.KeyInfo = k.EncodeToBytes()
	h.SetSignInfoNull()
	change := types.NewBlockWithHeader(h)
	raw = change.CopyOrg().EncodeToBytes()
	for _, count := range []int{x.Quorum(), n} {
		signed, m := sign(approval, x.Standby, pq.Prepare, raw, count)
		cert, err := (ExCertificate{signed, faults, fm}).Encode()
		if err != nil {
			t.Fatal(err)
		}
		change.SetSignature(cert, m)
		_, _, err = bc.VerifyPQCertificate(change, approval)
		if (err == nil) != (count == n) {
			t.Fatal("readiness mismatch", count, err)
		}
		if _, _, err := bc.VerifyPQCertificate(change, current); err == nil {
			t.Fatal("old committee authorized recovery")
		}
	}
	// A loss on the standby side itself must be approved by the old
	// denominator. Both policies choose the oldest survivor.
	lost := x.StandbySeat(0)
	plan, err := x.Plan([]uint64{0, lost})
	want := 1
	if policy == params.ExNewest {
		want = n - 1
	}
	if err != nil || plan.Coordinator != want || plan.Next.Leader().Public != x.Standby.List[want].Public || plan.Allows(fm, false) {
		t.Fatal("failed standby or priority", err)
	}
	if _, err := x.Plan(append(slices.Clone(failed), lost)); err == nil {
		t.Fatal("replaced more seats than available")
	}
	removal, err := x.Plan([]uint64{lost})
	if err != nil {
		t.Fatal(err)
	}
	drop, err := removal.RecoveryKey(number, head.Time()+1)
	if err != nil || !cm.StoreWithoutCallback(drop) {
		t.Fatal("standby removal", err)
	}
	rawdb.WriteKeyBlock(db, drop)
	remaining, err := kc.ExCommitteeAt(drop)
	if err != nil || !remaining.Protected() || remaining.Quorum() != x.Quorum() || !slices.IsSorted(remaining.Retired) || len(remaining.Retired) != n-1 {
		t.Fatal("lost standby changed quorum or priority", err)
	}
	checkExPlans(t, remaining)
	if revived, _ := remaining.Standby.Get(x.Standby.List[0].Public, bftview.PublicKey); revived != nil {
		t.Fatal("revoked standby still eligible")
	}
	if !next.StoreWithoutCallback(k) {
		t.Fatal("store successor")
	}
	after, err := kc.ExCommitteeAt(k)
	if err != nil || len(after.Standby.List) != 0 {
		t.Fatal("revoked seat retained", err)
	}
	// A full N+1 window leaves enough for all N seats after one
	// standby loss. Internal rotations can leave fewer than N+1.
	height, roster := head, cm
	appendKey(all[2*n])
	full, err := kc.ExCommitteeAt(head)
	if err != nil || len(full.Retired) != n+1 || !full.Protected() {
		t.Fatal("full retirement window", err)
	}
	checkExPlans(t, full)
	both := append(slices.Clone(failed), full.StandbySeat(0))
	plan, err = full.Plan(both)
	if err != nil || plan.Next.RlpHash() == full.Active.RlpHash() || !plan.Excluded[0] {
		t.Fatal("N active failures plus a failed standby", err)
	}
	for i, m := range plan.Next.List {
		want := i + 1
		if policy == params.ExNewest {
			want = n - i
		}
		if m.Public != full.Standby.List[want].Public {
			t.Fatal("did not promote oldest survivors first", i)
		}
	}
	head, cm = height, roster
	appendKey(nil)
	x, err = kc.ExCommitteeAt(head)
	if err != nil || len(x.Standby.List) != n {
		t.Fatal("retirement expired early", err)
	}
	appendKey(nil)
	x, err = kc.ExCommitteeAt(head)
	if err != nil || len(x.Standby.List) != n-1 || x.Protected() {
		t.Fatal("retirement did not expire after N+1 keys", err)
	}
	// Candidate admission and replay of the winning key must agree. Neither
	// policy reserves a seat beyond the member's actual retirement window.
	candidate := func(m *common.Cnode) error {
		c := types.NewCandidate(head.Hash(), nil, head.NumberU64()+1, head.T_Number()+1, nil,
			ip.To4(), m.Public, m.CoinBase, 9000)
		return kc.ValidateMiningCandidate(head, c)
	}
	if err := candidate(all[0]); err != nil {
		t.Fatal("expired standby cannot mine", err)
	}
	appendKey(all[0])
	if _, err := kc.deriveCommittee(head, ""); err != nil {
		t.Fatal("expired standby cannot enter through PoW", err)
	}
	head, cm = height, roster
	admission := candidate(all[0])
	appendKey(all[0])
	_, replay := kc.deriveCommittee(head, "")
	if policy == params.ExNewest {
		if admission != ErrStandbyReserved || replay != ErrStandbyReserved {
			t.Fatal("reserved standby admitted through PoW", admission, replay)
		}
		return
	}
	if admission != nil || replay != nil {
		t.Fatal("standby re-entry failed", admission, replay)
	}
	rejoined, err := kc.ExCommitteeAt(head)
	if err != nil || len(rejoined.Standby.List) != n || rejoined.Active.In().Public != all[0].Public {
		t.Fatal("lost seat after re-entry", err)
	}
	if m, _ := rejoined.Standby.Get(all[0].Public, bftview.PublicKey); m != nil || candidate(all[0]) != ErrCandidateIsMember {
		t.Fatal("promoted miner still eligible as a standby or candidate")
	}
}
