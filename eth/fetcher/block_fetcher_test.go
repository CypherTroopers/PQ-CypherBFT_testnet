package fetcher

import (
	"bytes"
	"errors"
	"math/big"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/consensus"
	"github.com/cypherium/cypher/core/types"
)

// The receiver can request the advertised header immediately. Hold the
// insert open to check both sides of that boundary without wall-clock sleeps.
func TestBlockRelayAfterImport(t *testing.T) {
	failed := errors.New("rejected")
	for _, tc := range []struct {
		name                 string
		verifyErr, insertErr error
		stored, drop         bool
		wantRelay            []bool // true sends the block, false announces its hash
	}{
		{name: "imported", stored: true, wantRelay: []bool{true, false}},
		{name: "skipped"},
		{name: "failed import", insertErr: failed},
		{name: "invalid header", verifyErr: failed, drop: true},
		{name: "queued", verifyErr: consensus.ErrFutureBlock},
		{name: "future but stored", verifyErr: consensus.ErrFutureBlock, stored: true, wantRelay: []bool{false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				parent := types.NewBlockWithHeader(&types.Header{Number: big.NewInt(0)})
				block := types.NewBlockWithHeader(&types.Header{Number: big.NewInt(1), ParentHash: parent.Hash()})
				block.ReceivedAt = time.Now()
				// A concurrent import may store the same hash with a different certificate.
				stored := block.WithSeal(block.Header())
				stored.SetSignature([]byte{1}, []byte{1})

				release := make(chan struct{})
				var inserted, dropped bool
				var sent []bool
				f := &BlockFetcher{
					done: make(chan common.Hash),
					getBlock: func(hash common.Hash) *types.Block {
						if hash == parent.Hash() {
							return parent
						}
						if inserted && tc.stored && hash == block.Hash() {
							return stored
						}
						return nil
					},
					verifyHeader: func(*types.Header) error { return tc.verifyErr },
					insertChain: func(types.Blocks) (int, error) {
						<-release
						inserted = true
						return 0, tc.insertErr
					},
					dropPeer: func(string) { dropped = true },
					broadcastBlock: func(b *types.Block, full bool) {
						sent = append(sent, full)
						if b.Hash() != stored.Hash() || !bytes.Equal(b.SignInfo().Signature, stored.SignInfo().Signature) {
							t.Error("wrong block or certificate")
						}
						if b.ReceivedAt != block.ReceivedAt {
							t.Error("lost arrival time")
						}
					},
				}
				f.importBlocks("source", block)
				synctest.Wait()
				if len(sent) != 0 {
					t.Error("relayed before import completed")
				}
				close(release)
				if <-f.done != block.Hash() {
					t.Fatal("wrong import result")
				}
				synctest.Wait()
				if dropped != tc.drop || inserted == tc.drop {
					t.Errorf("dropped=%t inserted=%t", dropped, inserted)
				}
				if !slices.Equal(sent, tc.wantRelay) {
					t.Errorf("relay calls %v, want %v", sent, tc.wantRelay)
				}
				if !stored.ReceivedAt.IsZero() {
					t.Error("modified cached block")
				}
			})
		})
	}
}
