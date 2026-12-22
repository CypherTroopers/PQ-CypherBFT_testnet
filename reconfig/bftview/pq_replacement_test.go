package bftview

import (
	"strconv"
	"testing"

	"github.com/cypherium/cypher/common"
)

func TestPQReplacementByKey(t *testing.T) {
	// Deliberately share an EVM payout across all seats.
	initial := &Committee{}
	for i := range 21 {
		initial.List = append(initial.List, &common.Cnode{Public: strconv.Itoa(i), CoinBase: "shared"})
	}
	incoming := &common.Cnode{Public: "incoming", CoinBase: "shared"}
	for leader := 1; leader < len(initial.List); leader++ {
		normal := initial.Copy()
		fallback := normal.Add(incoming, leader, "")
		for target := -1; target < len(initial.List); target++ {
			key := ""
			want := fallback
			if target >= 0 {
				want = initial.List[target]
				key = want.Public
			}
			next := initial.Copy()
			got := next.AddByPublicKey(incoming, leader, key)
			if target == leader {
				if got != nil || next.RlpHash() != initial.RlpHash() {
					t.Fatal("accepted a request to replace the new leader")
				}
				continue
			}
			if got != want || next.Leader() != initial.List[leader] || next.In() != incoming {
				t.Fatalf("leader %d, target %d, wrong rotation", leader, target)
			}
			for i, member := range normal.List {
				if member == want {
					member = fallback
				}
				if next.List[i] != member {
					t.Fatalf("leader %d, target %d, unexpected member at %d", leader, target, i)
				}
			}
		}
	}
	for _, tc := range []struct {
		node   *common.Cnode
		leader int
		target string
	}{
		{initial.List[3], 2, "4"}, {incoming, 1, "unknown"}, {incoming, 0, "4"}, {incoming, 21, "4"},
	} {
		c := initial.Copy()
		if c.AddByPublicKey(tc.node, tc.leader, tc.target) != nil || c.RlpHash() != initial.RlpHash() {
			t.Fatal("invalid replacement changed roster")
		}
	}
}
