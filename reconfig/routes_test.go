package reconfig

import (
	"context"
	"crypto/mldsa"
	"testing"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
)

func TestPQGenesisRoutes(t *testing.T) {
	cfg := params.MainnetChainConfig
	genesis := common.HexToHash("0x01")
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	cm := new(bftview.Committee)
	var keys [3]*mldsa.PrivateKey
	for i := range keys {
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = key
		if i < 2 {
			cm.List = append(cm.List, &common.Cnode{Public: common.HexString(key.PublicKey().Bytes())})
		}
	}
	old, next := "127.0.0.1:8900", "127.0.0.2:8901"
	open := func(addr string) *validatorRoutes {
		t.Helper()
		r, err := newValidatorRoutes(db, cfg, genesis, addr, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	a := open(old)
	if a.bind(cm, keys[2], false) == nil || a.bind(cm, keys[0], false) != nil || a.bind(cm, keys[1], false) == nil {
		t.Fatal("unseated wallet or duplicate route binding")
	}
	first := a.lookup(cm.List[0].Public)
	if first == nil || first.Revision != 0 || !a.valid(first) {
		t.Fatal("invalid first record")
	}
	other, err := newValidatorRoutes(db, cfg, common.HexToHash("0x02"), old, nil)
	if err != nil || other.valid(first) || other.lookup(first.Public) != nil {
		t.Fatal("record crossed genesis boundary", err)
	}
	for _, change := range []func(*signedEndpoint){
		func(e *signedEndpoint) { e.Address = next },
		func(e *signedEndpoint) { e.Public = cm.List[1].Public },
		func(e *signedEndpoint) { e.Revision++ },
		func(e *signedEndpoint) { e.Signature = e.Signature[1:] },
	} {
		bad := *first
		change(&bad)
		if a.store(cm, &bad) == nil {
			t.Fatal("tampered route accepted")
		}
	}
	b := open(next)
	if b.bind(cm, keys[0], false) == nil {
		t.Fatal("ordinary start replaced a saved route")
	}
	// An ordinary start in a fresh database cannot move an existing peer.
	blank := rawdb.NewMemoryDatabase()
	defer blank.Close()
	fresh, err := newValidatorRoutes(blank, cfg, genesis, next, nil)
	if err != nil || fresh.bind(cm, keys[0], false) != nil || b.store(cm, fresh.lookup(first.Public)) == nil {
		t.Fatal("conflicting initial announcement accepted", err)
	}
	if err = b.bind(cm, keys[0], true); err != nil {
		t.Fatal(err)
	}
	restored := open(next)
	cm.List[1].Address = old
	resolved := restored.resolve(cm)
	if restored.store(cm, first) == nil || restored.bind(cm, keys[0], false) != nil || resolved.List[0].Address != next ||
		resolved.List[1].Address != "" || cm.List[0].Address != "" || cm.RlpHash() != resolved.RlpHash() ||
		pq.NodeID(cfg, old, first.Public) != pq.NodeID(cfg, next, first.Public) {
		t.Fatal("stale route, unverified hint or changed validator identity")
	}
	// The leader captured this roster before the second member connected.
	// Use a fresh route at distribution time without changing that snapshot.
	n := &netService{routes: restored}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if n.auditAddress(cancelled, cm.List[1]) != "" {
		t.Fatal("used an unsigned route hint")
	}
	joining := open(old)
	if err := joining.bind(cm, keys[1], false); err != nil {
		t.Fatal(err)
	}
	if err := restored.store(cm, joining.lookup(cm.List[1].Public)); err != nil {
		t.Fatal(err)
	}
	if n.auditAddress(t.Context(), resolved.List[1]) != old || resolved.List[1].Address != "" ||
		n.auditAddress(t.Context(), &common.Cnode{Public: first.Public, Address: old}) != next {
		t.Fatal("proof delivery used a stale address or changed the captured roster")
	}
	if err := db.Put(restored.dbKey(first.Public), []byte{1}); err != nil {
		t.Fatal(err)
	}
	if open(next).bind(cm, keys[0], false) == nil {
		t.Fatal("corrupt binding was silently reset")
	}
	for _, bad := range []string{"127.0.0.1:65530", "0.0.0.0:9000", "localhost:9000", "192.168.1.1:9000"} {
		if _, err := newValidatorRoutes(db, cfg, genesis, old, []string{bad}); err == nil {
			t.Fatal("invalid loopback seed", bad)
		}
	}
}
