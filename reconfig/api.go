package reconfig

import (
	"context"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/rpc"
)

type PublicReconfigAPI struct {
	reconfig *ReconfigBackend
}

func NewPublicReconfigAPI(reconfig *ReconfigBackend) *PublicReconfigAPI {
	return &PublicReconfigAPI{reconfig}
}

func (s *PublicReconfigAPI) Role() string {
	i := bftview.IamMember()
	rs := ""
	if i >= 0 {
		if i == 0 {
			rs += "I'm leader."
		} else {
			rs += "I'm committee member."
		}
	} else {
		rs += "I'm common node."
	}
	return rs
}

func (s *PublicReconfigAPI) Leader() *common.Cnode {
	members := s.RoleList()
	if len(members) > 0 {
		return members[0]
	}
	return nil
}

func (s *PublicReconfigAPI) RoleList() []*common.Cnode {
	mb := bftview.GetCurrentMember()
	if mb == nil {
		return nil
	}
	return PublicCommittee(s.reconfig.KeyBlockChain(), mb.List)
}

// PublicCommittee drops locally resolved routes from RPC snapshots only.
// A live committee (including one loaded by historical hash) is never mutated.
func PublicCommittee(chain *core.KeyBlockChain, list []*common.Cnode) []*common.Cnode {
	if list == nil || !chain.Config().PQFromGenesis() {
		return list
	}
	return (&bftview.Committee{List: list}).WithoutAddresses().List
}

func (s *PublicReconfigAPI) Id(enodeId string) string {
	coinbase := bftview.GetServerCoinBase()
	return bftview.GetServerInfo(bftview.PublicKey) + "\n" + coinbase.String()
}

func (s *PublicReconfigAPI) Members(ctx context.Context, blockNr rpc.BlockNumber) ([]*common.Cnode, error) {
	chain := s.reconfig.KeyBlockChain()
	if blockNr == rpc.LatestBlockNumber {
		return PublicCommittee(chain, chain.CurrentCommittee()), nil
	}
	return PublicCommittee(chain, chain.GetCommitteeByNumber(uint64(blockNr))), nil
}

func (s *PublicReconfigAPI) Exceptions(ctx context.Context, blockNr rpc.BlockNumber) []string {
	return s.reconfig.Exceptions(int64(blockNr))
}

func (s *PublicReconfigAPI) takePartInBlocks(ctx context.Context, addr common.Address, blockNr rpc.BlockNumber) []string {
	return s.reconfig.service.TakePartInBlocks(addr, int64(blockNr))
}
