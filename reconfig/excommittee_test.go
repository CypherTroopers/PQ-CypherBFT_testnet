package reconfig

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/consensus/ethash"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/core/vm"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/reconfig/hotstuff"
	"github.com/cypherium/cypher/rnet/network"
)

func TestExCommitteeTransport(t *testing.T) {
	t.Run("loopback", func(t *testing.T) {
		checkExTransport(t, nil, "127.0.0.1", "127.0.0.1")
	})
	t.Run("public", func(t *testing.T) {
		cfg := &params.ExCommitteeConfig{StartKey: 374698, Policy: params.ExOldest, Public: true}
		checkExTransport(t, cfg, "77.216.193.77", "11.0.0.2")
	})
}

func checkExTransport(t *testing.T, cfg *params.ExCommitteeConfig, active, standby string) {
	key := types.NewKeyBlock(&types.KeyBlockHeader{Number: big.NewInt(374700), Difficulty: common.Big1})
	a := &common.Cnode{Public: "A", Address: active + ":31000"}
	b := &common.Cnode{Public: "B", Address: active + ":31001"}
	c := &common.Cnode{Public: "C", Address: standby + ":31002"}
	d := &common.Cnode{Public: "D", Address: standby + ":31003"}
	x := &core.ExCommittee{Key: key, Active: &bftview.Committee{List: []*common.Cnode{a, b}},
		Standby: &bftview.Committee{List: []*common.Cnode{c, d}}, Retired: []uint64{374699, 374700}}
	e := &exService{config: cfg}
	e.snapshot.Store(x)
	frame := &exFrame{Kind: exPulse, Epoch: key.Hash(), Data: make([]byte, exPulseBytes)}
	check := func(from, to *common.Cnode, want bool) {
		t.Helper()
		left := network.QUICIdentity{Public: from.Public, Address: from.Address}
		right := network.QUICIdentity{Public: to.Public, Address: to.Address}
		if e.allowed(key, left, right, frame, true) != want || e.allowed(key, right, left, frame, false) != want {
			t.Fatalf("unexpected permission for %s to %s, kind %d", from.Public, to.Public, frame.Kind)
		}
	}
	check(a, c, true)
	check(c, a, true)
	check(a, b, true)
	check(c, d, true)
	check(c, c, false)
	check(&common.Cnode{Public: a.Public, Address: b.Address}, c, false)
	check(&common.Cnode{Public: "outsider", Address: a.Address}, c, false)

	// A later winner can have the earlier leader's public key and no
	// endpoint. Only an authenticated heartbeat may fill that blank.
	partial := *x
	partial.Standby = x.Standby.Copy()
	partial.Standby.List[0] = &common.Cnode{Public: c.Public}
	e.snapshot.Store(&partial)
	self := network.QUICIdentity{Public: a.Public, Address: a.Address}
	peer := network.QUICIdentity{Public: c.Public, Address: c.Address}
	if !e.allowed(key, self, peer, frame, false) || e.allowed(key, self, peer, frame, true) {
		t.Fatal("missing standby route cannot be learned from its own pulse")
	}
	if cm := exRoute(e.config, partial.Standby, partial.Active, peer); cm == nil || cm.Leader().Address != peer.Address ||
		cm.RlpHash() != partial.Standby.RlpHash() || partial.Standby.Leader().Address != "" {
		t.Fatal("local standby cannot restore its own route without changing membership")
	}
	ack := &exFrame{Kind: exAck, Epoch: key.Hash(), Data: make([]byte, 32), Signature: make([]byte, mldsa.MLDSA44SignatureSize)}
	if e.allowed(key, self, peer, ack, false) {
		t.Fatal("authorized standby before learning its route")
	}
	sess := &exSession{exService: e, x: &partial}
	for _, addr := range []string{a.Address, d.Address, "192.0.2.1:31000"} {
		if sess.learnRoute(network.QUICIdentity{Public: c.Public, Address: addr}, true) == nil {
			t.Fatal("accepted conflicting or disallowed standby route")
		}
	}
	if sess.learnRoute(peer, true) != nil || !e.allowed(key, self, peer, frame, true) || !e.allowed(key, self, peer, ack, false) ||
		sess.x.Standby.RlpHash() != partial.Standby.RlpHash() || partial.Standby.Leader().Address != "" {
		t.Fatal("standby route was not restored independently of historical membership")
	}
	e.snapshot.Store(x)

	frame.Epoch = common.Hash{}
	check(a, c, false)
	frame.Epoch = key.Hash()
	frame.Signature = make([]byte, mldsa.MLDSA44SignatureSize)
	check(c, d, false)
	frame.Kind = exVote
	frame.Data = []byte{1}
	check(a, c, true)
	check(c, a, false)
	check(c, d, false)
	frame.Kind = exReport
	check(a, b, false)
	check(c, d, true)
	frame.Kind = exAck
	check(c, a, false)
	frame.Data = make([]byte, 32)
	check(c, a, true)
	check(a, c, false)
	x.Standby.List = x.Standby.List[:1]
	check(c, a, false)
	frame.Kind = exReport
	check(a, b, true)
	check(c, b, false)
	frame.Kind = exPulse
	frame.Data, frame.Signature = nil, nil
	check(c, a, false)
	frame.Data = make([]byte, exPulseBytes)
	check(c, a, true)
	check(a, b, true)
	frame.Kind, frame.Data = exRequestView, nil
	check(a, b, true)
	check(b, a, false)
	check(c, a, false)
	check(a, c, false)
	x.Standby.List = nil
	check(a, b, true)
	frame.Data = []byte{1}
	check(a, b, false)
}

func TestExCommitteeIntroduction(t *testing.T) {
	// Two peers have the other's public key but neither knows the route.
	// Use a real owner signature. No network is needed for the policy checks.
	k, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	key := types.NewKeyBlock(&types.KeyBlockHeader{Number: big.NewInt(300), Difficulty: common.Big1})
	local := network.QUICIdentity{Public: "local", Address: "127.0.0.1:31000"}
	helper := network.QUICIdentity{Public: "helper", Address: "127.0.0.1:31001"}
	owner := network.QUICIdentity{Public: common.HexString(k.PublicKey().Bytes()), Address: "127.0.0.1:31002"}
	x := &core.ExCommittee{Key: key, Active: &bftview.Committee{List: []*common.Cnode{{Public: local.Public, Address: local.Address}, {Public: helper.Public, Address: helper.Address}}},
		Standby: &bftview.Committee{List: []*common.Cnode{{Public: owner.Public}}}, Retired: []uint64{299}}
	e := &exService{s: &Service{netService: &netService{quic: new(network.QUIC)}}}
	e.snapshot.Store(x)
	s := &exSession{exService: e, me: local, standby: -1}
	s.transition(x, time.Now())
	r := &exRound{exSession: s, height: 999}
	sign := func(addr string, mask byte) *exFrame {
		f := r.frame(exIntroduce, append([]byte{0, 0, 0, 2}, addr...), nil, []byte{mask})
		sig, err := k.Sign(nil, f.introductionDigest(), &mldsa.Options{Context: quicPQDomain})
		if err != nil {
			t.Fatal(err)
		}
		f.Signature = sig
		return f
	}
	pulse := r.frame(exPulse, make([]byte, exPulseBytes), nil, nil)
	if e.allowed(key, local, owner, pulse, true) {
		t.Fatal("unconfirmed endpoint allowed")
	}
	other := network.QUICIdentity{Public: "other", Address: "127.0.0.1:31004"}
	good := sign(owner.Address, 1)
	if r.receive(exInput{id: other, frame: good}) == nil {
		t.Fatal("unrecognized relay")
	}
	for _, bad := range []*exFrame{sign("192.0.2.1:31", 1), sign(helper.Address, 1), sign(owner.Address, 2), sign(owner.Address, 5)} {
		if r.receive(exInput{id: helper, frame: bad}) == nil {
			t.Fatal("invalid address or recipient mask")
		}
	}
	for i := range 5 {
		bad := sign(owner.Address, 1)
		switch i {
		case 0:
			bad.Data[len(bad.Data)-1] ^= 1
		case 1:
			bad.Signature[10] ^= 1
		case 2:
			bad.Epoch[0] ^= 1
		case 3:
			bad.Mask[0] ^= 2
		case 4:
			bad.Data[3] = 3
		}
		if r.receive(exInput{id: helper, frame: bad}) == nil {
			t.Fatal("accepted altered introduction", i)
		}
	}
	before := slices.Clone(s.last)
	if err := r.receive(exInput{id: helper, frame: good}); err != nil {
		t.Fatal(err)
	}
	monitor := e.monitor.Load()
	if len(monitor.contacts(x, r.parent)) != 0 || !slices.Equal(s.last, before) || s.x != x || x.Standby.Leader().Address != "" {
		t.Fatal("relayed address affected a route, an observation or the failure timer")
	}
	wrong := owner
	wrong.Address = "127.0.0.1:31003"
	if !e.allowed(key, local, owner, pulse, true) || e.allowed(key, local, wrong, pulse, true) ||
		e.allowed(key, local, owner, good, true) {
		t.Fatal("hint must permit only a direct heartbeat to the authenticated key and address")
	}
	p := monitor.peers[owner.Public]
	p.lastProbe = time.Now().Add(-2 * time.Second)
	if err := r.receive(exInput{id: helper, frame: good}); err != nil || e.allowed(key, local, owner, pulse, true) {
		t.Fatal("unlimited replay")
	}
	if err := r.receive(exInput{id: owner, frame: pulse}); err != nil {
		t.Fatal(err)
	}
	if r.x.Standby.Leader().Address != owner.Address || !e.allowed(key, local, owner, pulse, true) || len(monitor.contacts(r.x, r.parent)) != 1 {
		t.Fatal("owner's direct pulse did not authenticate the route")
	}
}

func TestExCommitteeBidirectionalPulse(t *testing.T) {
	var a, b, outsider exPing
	now := time.Now()
	key := types.NewKeyBlock(&types.KeyBlockHeader{Number: big.NewInt(300), Difficulty: common.Big1})
	x := &core.ExCommittee{Key: key, Active: &bftview.Committee{List: []*common.Cnode{{Public: "a"}}},
		Standby: &bftview.Committee{List: []*common.Cnode{{Public: "b"}}}}
	m := &exMonitor{epoch: key.Hash(), peers: map[string]*exPing{"b": &a}}
	hash := common.Hash{1}
	first := &exFrame{Parent: hash, Data: a.encode(100)}
	b.accept(first, now)
	if !b.confirmed.IsZero() {
		t.Fatal("one way contact counted as mutual")
	}
	crossed := &exFrame{Parent: hash, Data: a.encode(101)}
	reply := &exFrame{Parent: hash, Data: b.encode(100)}
	a.accept(reply, now)
	outsider.accept(reply, now)
	if !outsider.confirmed.IsZero() || !a.confirmed.Equal(now) {
		t.Fatal("challenge was not bound to a single peer")
	}
	a.accept(reply, now.Add(time.Second))
	if !a.confirmed.Equal(now) {
		t.Fatal("acknowledgment replay refreshed the link")
	}
	b.accept(crossed, now)
	b.accept(&exFrame{Parent: hash, Data: a.encode(102)}, now)
	if !b.confirmed.Equal(now) || b.height != 102 {
		t.Fatal("reverse contact missing")
	}
	contacts := m.contacts(x, hash)
	if len(contacts) != 1 || contacts[0].Group != "Ex-Committee" || !contacts[0].AtHead ||
		contacts[0].Height != 100 || contacts[0].LastEcho != now.UnixMilli() {
		t.Fatal("incorrect heartbeat status", contacts)
	}
	if m.contacts(x, common.Hash{2})[0].AtHead {
		t.Fatal("different transaction head reported as current")
	}
	m.epoch = common.Hash{}
	if m.contacts(x, hash) != nil {
		t.Fatal("old epoch trace carried over")
	}
}

func TestExCommitteeRestoreRoute(t *testing.T) {
	cm := &bftview.Committee{List: []*common.Cnode{{Public: "A", Address: "127.0.0.1:31000"}, {Public: "B"}}}
	for _, id := range []network.QUICIdentity{
		{Public: "A", Address: "127.0.0.1:31001"},
		{Public: "B", Address: cm.Leader().Address},
		{Public: "B", Address: "192.0.2.1:31001"},
		{Public: "unknown", Address: "127.0.0.1:31001"},
	} {
		if exRoute(nil, cm, nil, id) != nil {
			t.Fatal("accepted conflicting or unauthorized route", id)
		}
	}
	id := network.QUICIdentity{Public: "B", Address: "127.0.0.1:31001"}
	got := exRoute(nil, cm, nil, id)
	if got == nil || got.In().Address != id.Address || got.RlpHash() != cm.RlpHash() || cm.In().Address != "" {
		t.Fatal("restoring the winning miner's own route changed the source roster or its membership")
	}
}

// A joining miner can receive the certified public roster before the full
// endpoint list. A stale partial cache must not lose the audit notification.
func TestExCommitteeAuditRoutes(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	bftview.SetCommitteeConfig(db, nil, nil)
	defer bftview.SetCommitteeConfig(nil, nil, nil)
	h := uint64(374700)
	cfg := params.MainnetChainConfig.WithTestnetFork(&params.TestnetFork{PQIdentityStartKey: &h,
		ExCommittee: &params.ExCommitteeConfig{StartKey: h + 2, Policy: params.ExOldest}})
	cfg.GenCommittee = params.GenesisCommittee{0: {Public: "A"}, 1: {Public: "C"}}
	(&core.GenesisKey{Config: cfg, Difficulty: common.Big1}).MustCommit(db)
	kc, err := core.NewKeyBlockChain(&ReconfigBackend{}, db, nil, cfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer kc.Stop()
	(&core.Genesis{Config: cfg, Difficulty: common.Big1, GasLimit: 8000000}).MustCommit(db)
	bc, err := core.NewBlockChain(db, &core.CacheConfig{TrieDirtyDisabled: true}, cfg, ethash.NewFaker(), vm.Config{}, nil, nil, kc)
	if err != nil {
		t.Fatal(err)
	}
	defer bc.Stop()
	n := &netService{audit: newQCAuditor(), kbc: kc}
	s := &Service{kbc: kc, netService: n, bc: bc}
	partial := &bftview.Committee{List: []*common.Cnode{{Public: "A", Address: "127.0.0.1:31000"}, {Public: "B"}}}
	full := exRoute(nil, partial, nil, network.QUICIdentity{Public: "B", Address: "127.0.0.1:31001"})
	head := types.NewKeyBlock(&types.KeyBlockHeader{Number: new(big.Int).SetUint64(h + 1), Difficulty: common.Big1,
		BlockType: types.PowReconfig, CommitteeHash: partial.RlpHash()}).WithBody("B", "", "C", "", "A", "")
	kc.CurrentBlockStore(head)
	bftview.SetCommitteeConfig(db, kc, s)
	if !partial.Store(head) || bftview.LoadMember(h+1, head.Hash(), false).HasIP() || len(n.audit.wake) != 0 {
		t.Fatal("incomplete routing woke the auditor")
	}
	if !full.Store(head) || len(n.audit.wake) != 1 || !bftview.LoadMember(h+1, head.Hash(), false).HasIP() {
		t.Fatal("confirmed route did not refresh the audit worker")
	}

	// The winning miner already knows its own authenticated local endpoint.
	// Use it before the first NewView, even without standby recovery.
	<-n.audit.wake
	n.serverAddress = full.In().Address
	defer bftview.SetServerInfo(bftview.GetServerAddress(), bftview.GetServerInfo(bftview.PublicKey))
	bftview.SetServerInfo(n.serverAddress, full.In().Public)
	join := types.NewKeyBlock(&types.KeyBlockHeader{Number: new(big.Int).SetUint64(h + 2), Difficulty: common.Big1,
		BlockType: types.PowReconfig, CommitteeHash: partial.RlpHash()}).WithBody("B", "", "C", "", "A", "")
	kc.CurrentBlockStore(join)
	if !partial.StoreWithoutCallback(join) || !s.updateCommittee(join) || len(n.audit.wake) != 1 {
		t.Fatal("joining miner waited for its own endpoint before the first NewView")
	}
	if cm := bftview.GetCurrentMember(); cm == nil || cm.In().Address != n.serverAddress || cm.RlpHash() != join.CommitteeHash() {
		t.Fatal("first view must use the unchanged roster and the local winner's route")
	}

	// Promotion can bring in a member whose endpoint was missing from
	// historical storage but has already been authenticated in this epoch.
	standby := &bftview.Committee{List: []*common.Cnode{{Public: "C", Address: "127.0.0.1:31002"}, {Public: "D", Address: "127.0.0.1:31003"}}}
	x := &core.ExCommittee{Key: join, Active: full, Standby: standby, Retired: []uint64{h + 1, h + 2}}
	plan, err := x.Plan([]uint64{0})
	if err != nil {
		t.Fatal(err)
	}
	promotion, err := plan.RecoveryKey(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	missing := plan.Next.Copy()
	missing.List[0] = &common.Cnode{Public: "C"}
	n.ex = new(exService)
	n.ex.snapshot.Store(x)
	kc.CurrentBlockStore(promotion)
	if !missing.StoreWithoutCallback(promotion) || !s.updateCommittee(promotion) {
		t.Fatal("recovery lost the authenticated standby route")
	}
	if cm := bftview.GetCurrentMember(); cm == nil || cm.Leader().Address != standby.Leader().Address || cm.RlpHash() != promotion.CommitteeHash() {
		t.Fatal("recovery changed the electorate or did not restore the new leader")
	}
}

func TestExCommitteeFirstView(t *testing.T) {
	e := new(exService)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.writing.Store(&exWrite{number: 42, cancel: cancel})
	e.cancelOldView(41)
	if ctx.Err() != nil {
		t.Fatal("canceled the new epoch")
	}
	e.cancelOldView(42)
	if ctx.Err() == nil {
		t.Fatal("obsolete NewView write was not stopped")
	}
	k := types.NewKeyBlock(&types.KeyBlockHeader{Number: big.NewInt(30), T_Number: 41, Difficulty: common.Big1})
	v := bftview.View{KeyNumber: 30, KeyHash: k.Hash(), TxNumber: 42, NoDone: true}
	msg := &hotstuff.HotstuffMessage{Code: hotstuff.MsgNewView, Number: 43, DataA: v.EncodeToBytes(),
		DataB: make([]byte, mldsa.MLDSA44SignatureSize)}
	e.rememberNewView(k, "leader", msg)
	if p := e.newView.Swap(nil); p == nil || p.msg != msg {
		t.Fatal("ordinary request was not preserved")
	}
	k = types.NewKeyBlock(&types.KeyBlockHeader{Number: big.NewInt(30), T_Number: 41, Difficulty: common.Big1, BlockType: types.ExReconfig})
	for _, m := range []*hotstuff.HotstuffMessage{msg, {Code: hotstuff.MsgPrepare, Number: 43}, {Code: hotstuff.MsgNewView, Number: 44}} {
		e.rememberNewView(k, "leader", m)
		if e.newView.Load() != nil {
			t.Fatal("unexpected message retained for replay")
		}
	}
	v.KeyHash = k.Hash()
	msg.DataA = v.EncodeToBytes()
	e.rememberNewView(k, "leader", msg)
	if p := e.newView.Load(); p == nil || p.to != "leader" || p.msg != msg {
		t.Fatal("first signed view was not preserved")
	}
	v.TxNumber++
	next := *msg
	next.Number++
	next.DataA = v.EncodeToBytes()
	e.rememberNewView(k, "leader", &next)
	if p := e.newView.Load(); p == nil || p.msg != &next {
		t.Fatal("a later slot did not replace the previous message")
	}
}

func TestExCommitteeReturningLeader(t *testing.T) {
	k := types.NewKeyBlock(&types.KeyBlockHeader{Number: big.NewInt(30), Difficulty: common.Big1, CommitteeHash: common.Hash{1}})
	leader := network.QUICIdentity{Public: "leader", Address: "127.0.0.1:10101"}
	active := &bftview.Committee{List: []*common.Cnode{{Public: leader.Public}, {Public: "member"}}}
	e := new(exService)
	pub := []byte{5}
	x := &core.ExCommittee{Key: k, Active: active}
	session := &exSession{exService: e, x: x, me: network.QUICIdentity{Public: common.HexString(pub)}, standby: -1}
	r := &exRound{exSession: session, parent: common.Hash{2}, height: 45}
	view := bftview.View{KeyNumber: 30, KeyHash: k.Hash(), CommitteeHash: k.CommitteeHash(), TxNumber: 44, TxHash: r.parent, NoDone: true}
	msg := &hotstuff.HotstuffMessage{Code: hotstuff.MsgNewView, Number: 45, DataA: view.EncodeToBytes(),
		DataB: make([]byte, mldsa.MLDSA44SignatureSize), PubKey: pub}
	e.rememberNewView(k, leader.Address, msg)
	other := *msg
	view.LeaderIndex = 1
	other.DataA = view.EncodeToBytes()
	e.rememberNewView(k, "127.0.0.1:10102", &other)
	f := &exFrame{Kind: exRequestView, Epoch: k.Hash(), Parent: r.parent}
	p := e.newView.Load()
	if !p.matchesLeader(r, leader, f) || p.msg != msg {
		t.Fatal("original NewView lost to timeout")
	}
	wrong := leader
	wrong.Public = "other"
	if p.matchesLeader(r, wrong, f) {
		t.Fatal("another validator requested replay")
	}
	for _, field := range []*common.Hash{&f.Epoch, &f.Parent, &r.parent} {
		field[0] ^= 1
		if p.matchesLeader(r, leader, f) {
			t.Fatal("replay on another branch")
		}
		field[0] ^= 1
	}
	session.standby = 0
	if p.matchesLeader(r, leader, f) {
		t.Fatal("standby replayed an active vote")
	}
	session.standby = -1
	e.s = &Service{runningState: 1, currentView: p.view}
	if r.viewToRecover() != nil {
		t.Fatal("replica requested votes")
	}
	session.me = leader
	if r.viewToRecover() == nil {
		t.Fatal("restarted leader with an empty view must request the same signed messages")
	}
	e.s.currentView.KeyHash = common.Hash{}
	if r.viewToRecover() != nil {
		t.Fatal("leader requested votes for a different epoch")
	}
}

func TestExCommitteeHeartbeat(t *testing.T) {
	now := time.Now()
	parent := types.NewKeyBlock(&types.KeyBlockHeader{Number: big.NewInt(300), Difficulty: common.Big1})
	child := types.NewKeyBlock(&types.KeyBlockHeader{Number: big.NewInt(301), ParentHash: parent.Hash(), Difficulty: common.Big1})
	before := &core.ExCommittee{Key: parent, Active: &bftview.Committee{List: []*common.Cnode{{Public: "leader"}, {Public: "next"}}}, Standby: &bftview.Committee{List: []*common.Cnode{{Public: "ex"}, {Public: "myself"}}}, Retired: []uint64{299, 300}}
	after := &core.ExCommittee{Key: child, Active: &bftview.Committee{List: []*common.Cnode{{Public: "next"}, {Public: "new"}}}, Standby: &bftview.Committee{List: []*common.Cnode{{Public: "leader"}, {Public: "myself"}, {Public: "ex"}}}, Retired: []uint64{301, 300, 299}}
	r := &exRound{exSession: &exSession{exService: new(exService), standby: 1}}
	r.transition(before, now)
	r.last[0] = now.Add(-params.AckTimeout)
	r.last[2] = now.Add(-params.AckTimeout)
	r.last[3] = now.Add(-params.AckTimeout)
	r.transition(after, now)
	if got := r.failures(now); !slices.Equal(got, []uint64{4}) {
		t.Fatal("lost unrelated seats, timed out self, or forgot failed standby", got)
	}
	r.last[4] = now
	if got := r.failures(now); len(got) != 0 {
		t.Fatal("fresh heartbeat ignored", got)
	}
}

func TestExCommitteeWarmupHeartbeat(t *testing.T) {
	now := time.Now()
	key := types.NewKeyBlock(&types.KeyBlockHeader{Number: big.NewInt(300), Difficulty: common.Big1})
	group := &core.ExCommittee{
		Key: key, Active: &bftview.Committee{List: []*common.Cnode{{Public: "leader"}, {Public: "self"}, {Public: "c"}, {Public: "d"}}},
		Standby: &bftview.Committee{List: []*common.Cnode{{Public: "failed"}, {Public: "oldest"}}},
		Retired: []uint64{300, 299},
	}
	r := &exRound{exSession: &exSession{exService: new(exService), standby: -1, voter: 1}, height: 57, parent: common.Hash{1}}
	r.transition(group, now)
	for _, i := range []int{0, 1, 4} {
		r.last[i] = now.Add(-params.AckTimeout)
	}
	bad := r.failures(now)
	if !slices.Equal(bad, []uint64{0, 4}) {
		t.Fatal("wrong failed seats or timed out self", bad)
	}
	plan, err := group.Plan(bad)
	if err != nil || r.nomineesReady(plan) {
		t.Fatal("unobserved nominee treated as online", err)
	}
	peer := r.monitor.Load().peers["oldest"]
	peer.when, peer.height, peer.head = now, r.height-1, r.parent
	if r.nomineesReady(plan) {
		t.Fatal("one-way heartbeat treated as a synchronized nominee")
	}
	peer.confirmed = now.Add(-params.AckTimeout)
	if r.nomineesReady(plan) {
		t.Fatal("stale confirmation treated as a synchronized nominee")
	}
	peer.confirmed = now
	peer.head = common.Hash{22}
	if r.nomineesReady(plan) {
		t.Fatal("nominee on another chain accepted")
	}
	peer.head = r.parent
	peer.height--
	if r.nomineesReady(plan) {
		t.Fatal("lagging nominee accepted")
	}
	peer.height++
	if !r.nomineesReady(plan) || plan.Coordinator != 1 || plan.Next.Leader().Public != "oldest" {
		t.Fatal("did not recognize the surviving standby")
	}
}

// On restart, replicas need the original rotation to recover its leader
// and timeout flag. Ordinary transaction votes only require a commitment.
func TestExCommitteeReplicaRotation(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	cfg := params.MainnetChainConfig.WithTestnetFork(&params.TestnetFork{})
	height := cfg.PQActivationKeyHeight.Uint64() + 1
	cfg.Testnet.ExCommittee = &params.ExCommitteeConfig{StartKey: height, Policy: params.ExOldest}
	cm := &bftview.Committee{}
	var key *mldsa.PrivateKey
	var err error
	for _, addr := range []string{"127.0.0.1:31000", "127.0.0.1:31001", "127.0.0.1:31002"} {
		key, err = mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		cm.List = append(cm.List, &common.Cnode{Public: common.HexString(key.PublicKey().Bytes()), Address: addr})
	}
	e := &exService{store: exStore{dir: t.TempDir(), db: db}, queue: make(chan exInput, 2),
		s: &Service{netService: &netService{serverID: cm.List[2].Address}}}
	for _, leader := range []uint{1, 0} {
		view := bftview.View{KeyNumber: height, TxNumber: height, LeaderIndex: leader, NoDone: true, CommitteeHash: cm.RlpHash()}
		voters, err := pq.NewVoters(cfg, view, cm)
		if err != nil {
			t.Fatal(err)
		}
		data := []byte{1, byte(leader)}
		if leader != 0 {
			if _, _, err := e.signActive(key, voters, pq.Proposal, data, nil); err != types.ErrInvalidCommittee {
				t.Fatal("malformed rotation proposal", err)
			}
			if rec, err := e.store.load(exIdentity(cm.List[2].Public)); err != nil || rec != nil {
				t.Fatal("invalid rotation locked the next height", err)
			}
		}
		_, sig, err := e.signActive(key, voters, pq.Prepare, data, nil)
		if err != nil || !voters.Verify(2, pq.Prepare, data, nil, sig) {
			t.Fatal("replica vote", err)
		}
		var want []byte
		if leader != 0 {
			want = data
		}
		rec, err := e.store.load(exIdentity(cm.List[2].Public))
		if err != nil || rec == nil || rec.Value != crypto.Keccak256Hash(data) || !bytes.Equal(rec.Data, want) {
			t.Fatal("incorrect restart material", err)
		}
		if _, _, err := e.signActive(key, voters, pq.Prepare, []byte{2}, nil); err == nil {
			t.Fatal("conflicting vote allowed")
		}
		height++
	}
}

func TestExCommitteePersistentLock(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	dir := t.TempDir()
	key := exIdentity("test standby")
	store := &exStore{dir: dir, db: db}
	record := func(h uint64, mode uint32, value byte) exRecord {
		data := []byte{value}
		return exRecord{Height: h, Mode: mode, Key: key, Value: crypto.Keccak256Hash(data), Data: data}
	}
	a, b := record(1, exDecide, 1), record(1, exPropose, 2)
	// Custody and promotion can race when the old leader sends the last QC
	// just as fault reports reach quorum. Exactly one value may win.
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, r := range []exRecord{a, b} {
		wg.Go(func() { errs[i] = store.lock(r) })
	}
	wg.Wait()
	if (errs[0] == nil) == (errs[1] == nil) {
		t.Fatal("expected exactly one reservation", errs)
	}
	if errs[1] == nil {
		a, b = b, a
	}
	p := filepath.Join(dir, key.Hex())
	old, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a crash after the journal rename and before the DB write.
	// Only the same value may finish the interrupted write on restart.
	if err := db.Delete(exWatermark(key)); err != nil {
		t.Fatal(err)
	}
	store = &exStore{dir: dir, db: db}
	if r, err := store.load(key); err != nil || r == nil || r.anchored || store.lock(b) == nil {
		t.Fatal("incomplete watermark allowed a different vote", err)
	}
	if err = store.lock(a); err != nil {
		t.Fatal("same proposal could not resume", err)
	}
	if r, err := store.load(key); err != nil || r == nil || !r.anchored || r.digest != common.BytesToHash(old[:32]) {
		t.Fatal("failed to restore the original vote watermark", err)
	}
	if store.lock(b) == nil || store.lock(record(1, a.Mode, 3)) == nil || store.lock(record(1, b.Mode, a.Data[0])) == nil {
		t.Fatal("allowed conflicting mode or value after restart")
	}
	leader := record(2, exVote, 4)
	leader.Extra = []byte("original PoW")
	if err = store.lock(leader); err != nil {
		t.Fatal(err)
	}
	prepare := leader
	prepare.Data, prepare.Extra = nil, nil
	if err := store.lock(prepare); err != nil {
		t.Fatal("leader's Prepare for its own proposal", err)
	}
	store = &exStore{dir: dir, db: db}
	recovered, err := store.load(key)
	if err != nil || recovered == nil || !bytes.Equal(recovered.Data, leader.Data) || !bytes.Equal(recovered.Extra, leader.Extra) {
		t.Fatal("lost signed proposal on restart", err)
	}
	if store.lock(*recovered) != nil || store.lock(record(2, exVote, 4)) == nil || store.lock(record(2, exVote, 5)) == nil {
		t.Fatal("restart must permit only the original proposal and PoW")
	}
	if store.lock(a) == nil {
		t.Fatal("stale signature after promotion")
	}
	for _, buf := range [][]byte{old, []byte("corrupt"), nil} {
		if buf == nil {
			err = os.Remove(p)
		} else {
			err = os.WriteFile(p, buf, 0600)
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err = store.load(key); err == nil {
			t.Fatal("invalid lock accepted")
		}
		if store.lock(record(3, exVote, 5)) == nil {
			t.Fatal("signed over missing, corrupt or rolled-back journal")
		}
	}
}

func TestExCommitteeJournal(t *testing.T) {
	key := exIdentity("slot key")
	makeRecord := func(i uint64, size int) exRecord {
		data := bytes.Repeat([]byte{byte(i)}, size)
		return exRecord{Height: i, Mode: exDecide, Key: key, Value: crypto.Keccak256Hash(data), Data: data}
	}
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, key.Hex())
	store := exStore{dir: dir, db: db}
	// Exercise reuse, resizing, single-record fallback and skipped heights.
	var last, current []byte
	var prev os.FileInfo
	for n, size := range []int{1, 1, 1, 1, 8300, 2200, 65410, 66121, 3 << 20, 7, 3, 8300, 77, 5} {
		h := uint64(n*2 + 9)
		record := makeRecord(h, size)
		if err := store.lock(record); err != nil {
			t.Fatal(n, err)
		}
		next := &exStore{dir: dir, db: db}
		r, err := next.load(key)
		if err != nil || r == nil || !r.anchored || r.Height != h || r.Value != record.Value || !bytes.Equal(r.Data, record.Data) {
			t.Fatal(n, err)
		}
		if err = next.lock(record); err != nil {
			t.Fatal("retry", n, err)
		}
		if next.lock(makeRecord(h, size+5)) == nil || next.lock(makeRecord(h-1, size)) == nil {
			t.Fatal("vote changed", n)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if n == 1 && !os.SameFile(prev, info) {
			t.Fatal("a small update replaced the file")
		}
		prev, last = info, current
		current, err = os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(last) != len(current) {
		t.Fatal("fixture unexpectedly grew")
	}
	check := func(b []byte) {
		t.Helper()
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := store.load(key); err == nil || store.lock(makeRecord(88, 5)) == nil {
			t.Fatal("accepted corrupt or rollback journal")
		}
	}
	check(last)
	check(current[:len(current)/2])
	for _, off := range []int{0, len(current) / 2} {
		for _, i := range []int{1, 32, 35, 38, 86} {
			b := slices.Clone(current)
			b[off+i] ^= 1
			check(b)
		}
	}
}
