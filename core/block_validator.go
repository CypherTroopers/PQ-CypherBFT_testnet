// Copyright 2015 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package core

import (
	"bytes"
	"fmt"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/consensus"
	"github.com/cypherium/cypher/core/state"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/crypto/bls"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/reconfig/hotstuff"
	"github.com/cypherium/cypher/trie"
)

// BlockValidator is responsible for validating block headers, uncles and
// processed state.
//
// BlockValidator implements Validator.
type BlockValidator struct {
	config *params.ChainConfig // Chain configuration options
	bc     *BlockChain         // Canonical block chain
	engine consensus.Engine    // Consensus engine used for validating
}

// NewBlockValidator returns a new block validator which is safe for re-use
func NewBlockValidator(config *params.ChainConfig, blockchain *BlockChain, engine consensus.Engine) *BlockValidator {
	validator := &BlockValidator{
		config: config,
		engine: engine,
		bc:     blockchain,
	}
	return validator
}

// ValidateBody validates the given block's uncles and verifies the block
// header's transaction and uncle roots. The headers are assumed to be already
// validated at this point.
func (v *BlockValidator) ValidateBody(block *types.Block) error {
	if err := ValidateExecutionBody(v.config, block); err != nil {
		return err
	}
	mainnet := v.config.HasMainnetHistory(v.bc.Genesis().Hash(), block.NumberU64())
	if mainnet && params.IsBadBlock(block.NumberU64(), block.Hash()) {
		return fmt.Errorf("transaction root hash mismatch: number:%x, has:%x", params.BadBlockNumber, params.BadBlockHash)
	}
	// The fork retains the deployed address rules and their original heights.
	if mainnet || v.config.IsPublicTestnet() {
		for _, tx := range block.Transactions() {
			to := tx.To()
			if to == nil {
				continue
			}
			for _, banned := range params.BlackAddressList {
				if *to == banned && params.IsBlackAddressToActive(banned, block.NumberU64()) {
					return fmt.Errorf("block %d contains banned transaction to %s",
						block.NumberU64(), banned.Hex())
				}
			}
			// Sender blocking was deployed at block 286278. Avoid recovering
			// historical Frontier signatures before the rule exists.
			if !params.HasActiveBlackAddressFromRule(block.NumberU64()) {
				continue
			}
			from, err := types.Sender(types.NewEIP155Signer(v.config.ChainIDAt(block.Number())), tx)
			if err != nil {
				return err
			}
			for _, banned := range params.BlackAddressList {
				if from == banned && params.IsBlackAddressFromActive(banned, block.NumberU64()) {
					return fmt.Errorf("block %d contains banned transaction from %s",
						block.NumberU64(), banned.Hex())
				}
			}
		}
	}
	// Check whether the block's known, and if not, that it's linkable
	if v.bc.HasBlockAndState(block.Hash(), block.NumberU64()) {
		return ErrKnownBlock
	}
	// Header validity is known at this point, check the uncles and transactions
	header := block.Header()
	/*??
	if err := v.engine.VerifyUncles(v.bc, block); err != nil {
		return err
	}
	if hash := types.CalcUncleHash(block.Uncles()); hash != header.UncleHash {
		return fmt.Errorf("uncle root hash mismatch: have %x, want %x", hash, header.UncleHash)
	}
	*/
	if hash := types.DeriveSha(block.Transactions(), new(trie.Trie)); hash != header.TxHash {
		return fmt.Errorf("transaction root hash mismatch: have %x, want %x", hash, header.TxHash)
	}
	if !v.bc.HasBlockAndState(block.ParentHash(), block.NumberU64()-1) {
		if !v.bc.HasBlock(block.ParentHash(), block.NumberU64()-1) {
			return consensus.ErrUnknownAncestor
		}
		return consensus.ErrPrunedAncestor
	}

	return nil
}

// ValidateState validates the various changes that happen after a state
// transition, such as amount of used gas, the receipt roots and the state root
// itself. ValidateState returns a database batch if the validation was a success
// otherwise nil and an error is returned.
//
// it also verifies if the canonical hash in the blocks state points to a valid parent hash.
func (v *BlockValidator) ValidateState(block *types.Block, statedb *state.StateDB, receipts types.Receipts, usedGas uint64) error {
	header := block.Header()
	if block.GasUsed() != usedGas {
		return fmt.Errorf("invalid gas used (remote: %d local: %d)", block.GasUsed(), usedGas)
	}
	// Validate the received block's bloom with the one derived from the generated receipts.
	// For valid blocks this should always validate to true.
	rbloom := types.CreateBloom(receipts)
	if rbloom != header.Bloom {
		return fmt.Errorf("invalid bloom (remote: %x  local: %x)", header.Bloom, rbloom)
	}
	// Tre receipt Trie's root (R = (Tr [[H1, R1], ... [Hn, R1]]))
	receiptSha := types.DeriveSha(receipts, new(trie.Trie))
	if receiptSha != header.ReceiptHash {
		return fmt.Errorf("invalid receipt root hash (remote: %x local: %x)", header.ReceiptHash, receiptSha)
	}
	// Validate the state root against the received state root and throw
	// an error if they don't match.
	if root := statedb.IntermediateRoot(v.config.IsEIP158(header.Number)); header.Root != root {
		return fmt.Errorf("invalid merkle root (remote: %x local: %x)", header.Root, root)
	}
	return nil
}

// CalcGasLimit computes the gas limit of the next block after parent. It aims
// to keep the baseline gas above the provided floor, and increase it towards the
// ceil if the blocks are full. If the ceil is exceeded, it will always decrease
// the gas allowance.
func CalcGasLimit(parent *types.Block, gasFloor, gasCeil uint64) uint64 {
	// contrib = (parentGasUsed * 3 / 2) / 1024
	contrib := (parent.GasUsed() + parent.GasUsed()/2) / params.GasLimitBoundDivisor

	// decay = parentGasLimit / 1024 -1
	decay := parent.GasLimit()/params.GasLimitBoundDivisor - 1

	/*
		strategy: gasLimit of block-to-mine is set based on parent's
		gasUsed value.  if parentGasUsed > parentGasLimit * (2/3) then we
		increase it, otherwise lower it (or leave it unchanged if it's right
		at that usage) the amount increased/decreased depends on how far away
		from parentGasLimit * (2/3) parentGasUsed is.
	*/
	limit := parent.GasLimit() - decay + contrib
	if limit < params.MinGasLimit {
		limit = params.MinGasLimit
	}
	// If we're outside our allowed gas range, we try to hone towards them
	if limit < gasFloor {
		limit = parent.GasLimit() + decay
		if limit > gasFloor {
			limit = gasFloor
		}
	} else if limit > gasCeil {
		limit = parent.GasLimit() - decay
		if limit < gasCeil {
			limit = gasCeil
		}
	}
	return limit
}

// PQBlockVoters reconstructs exactly the view a replica must sign. Derive the
// key parent from the previous transaction block, including its embedded key.
// An old KeyHash supplied by the proposer must never select the BLS verifier.
func (bc *BlockChain) PQBlockVoters(block *types.Block) (*pq.Voters, error) {
	cfg := bc.chainConfig
	testnet := cfg.IsPublicTestnet() && block.NumberU64() >= params.TestnetForkBlock
	if (!cfg.HasPQRegistration() && !testnet) || block.NumberU64() == 0 {
		return nil, nil
	}
	if err := cfg.CheckPQWindow(); err != nil {
		return nil, err
	}
	prev := bc.GetHeader(block.ParentHash(), block.NumberU64()-1)
	if prev == nil || prev.Number == nil || prev.Number.Uint64() != block.NumberU64()-1 {
		return nil, types.ErrUnknownAncestor
	}
	expected := prev.KeyHash
	if prev.Number.Sign() == 0 {
		expected = bc.keyBlockChain.Genesis().Hash()
	} else if prev.BlockType == types.Key_Block {
		last := types.DecodeToKeyBlock(prev.KeyInfo)
		if last == nil {
			return nil, types.ErrUnknownAncestor
		}
		expected = last.Hash()
	}
	parent := bc.keyBlockChain.GetBlockByHash(expected)
	keyProposal := block.BlockType() == types.Key_Block
	var key *types.KeyBlock
	if keyProposal {
		key = types.DecodeToKeyBlock(block.KeyInfo())
		if key == nil {
			return nil, types.ErrInvalidCommittee
		}
	}
	// Historical checkpoints and old snapshots retain their own BLS rules.
	// Older transaction headers may have no usable key reference.
	if testnet && (parent == nil || parent.NumberU64() < params.TestnetParentKey ||
		(parent.NumberU64() == params.TestnetParentKey && expected != params.TestnetParentKeyHash) ||
		(block.NumberU64() == params.TestnetForkBlock && (block.ParentHash() != params.TestnetParentHash || expected != params.TestnetParentKeyHash))) {
		return nil, types.ErrUnknownAncestor
	}
	if !testnet && (parent == nil || !cfg.PQConsensusActive(parent.NumberU64(), true)) {
		if key != nil && cfg.PQConsensusActive(key.NumberU64(), false) {
			return nil, types.ErrInvalidCommittee
		}
		if claimed := bc.keyBlockChain.GetBlockByHash(block.KeyHash()); claimed != nil && cfg.PQConsensusActive(claimed.NumberU64(), false) {
			return nil, types.ErrInvalidCommittee
		}
		if parent == nil && cfg.PQConsensusActive(bc.keyBlockChain.CurrentBlockN(), true) {
			return nil, types.ErrUnknownAncestor
		}
		return nil, nil
	}
	if parent.Hash() != expected || block.KeyHash() != expected || !block.Number().IsUint64() {
		return nil, types.ErrUnknownAncestor
	}
	if !keyProposal && (block.BlockType() != types.Normal_Block || len(block.KeyInfo()) != 0) {
		return nil, types.ErrInvalidCommittee
	}
	active := cfg.PQConsensusActive(parent.NumberU64(), keyProposal)
	if !active && !testnet {
		return nil, nil
	}
	view := bftview.View{TxNumber: block.NumberU64() - 1, TxHash: block.ParentHash(),
		KeyNumber: parent.NumberU64(), KeyHash: expected, CommitteeHash: bc.keyBlockChain.VotingCommitteeHash(parent), NoDone: true}
	if key != nil {
		if key.ParentHash() != expected || !key.Number().IsUint64() || key.NumberU64() == 0 ||
			key.NumberU64()-1 != parent.NumberU64() || key.T_Number() != view.TxNumber ||
			!bytes.Equal(key.EncodeToBytes(), block.KeyInfo()) || key.Difficulty().Cmp(block.Difficulty()) != 0 ||
			key.MixDigest() != block.MixDigest() || key.Nonce() != block.Nonce() {
			return nil, types.ErrInvalidCommittee
		}
		if err := bc.keyBlockChain.validateKeyMembership(key); err != nil {
			return nil, err
		}
		if !active {
			return nil, nil
		}
		if key.BlockType() == types.ExReconfig {
			if !cfg.ExActive(parent.NumberU64()) || len(block.Transactions()) != 0 || len(block.Uncles()) != 0 ||
				block.Time()/1000 != key.Time() || block.Time() <= prev.Time || len(block.Extra()) != 0 {
				return nil, types.ErrInvalidCommittee
			}
			x, err := bc.keyBlockChain.ExCommitteeAt(parent)
			if err != nil {
				return nil, err
			}
			return x.Voters(cfg, view.TxNumber, view.TxHash, true)
		}
		cm, err := bc.keyBlockChain.PQRotationCommittee(parent)
		if err != nil {
			return nil, err
		}
		_, index := cm.Get(key.LeaderPubKey(), bftview.PublicKey)
		if index <= 0 {
			return nil, types.ErrInvalidCommittee
		}
		view.LeaderIndex = uint(index)
		view.NoDone = key.BlockType() == types.PaceReconfig || key.BlockType() == types.PacePowReconfig
	}
	if !active {
		return nil, nil
	}
	return bc.keyBlockChain.PQViewVoters(parent, view)
}

func (bc *BlockChain) verifyScheduledConsensus(block *types.Block) (bool, error) {
	voters, err := bc.PQBlockVoters(block)
	if err != nil {
		return false, err
	}
	if voters == nil {
		if !bc.chainConfig.IsPublicTestnet() || block.NumberU64() < params.TestnetForkBlock {
			return false, nil
		}
		// The same checks apply to local Decide, peer imports, cached blocks
		// and reorgs. Never accept a QC selected by a stale key reference.
		if err := ValidateExecutionBody(bc.chainConfig, block); err != nil {
			return true, err
		}
		parent := bc.keyBlockChain.GetBlockByHash(block.KeyHash())
		cm, err := bc.keyBlockChain.legacyVotingCommittee(parent)
		if err != nil {
			return true, err
		}
		if !verifyTestnetQC(block, cm) {
			return true, types.ErrInvalidSignature
		}
		return true, nil
	}
	_, _, err = bc.VerifyPQCertificate(block, voters)
	return true, err
}

func (v *BlockValidator) VerifySignature(block *types.Block) error {
	if active, err := v.bc.verifyScheduledConsensus(block); active || err != nil {
		return err
	}
	//TxHash  verify
	resolved, err := v.resolveHistoricalCommittee(block)
	if err != nil {
		return err
	}
	var mycommittee *bftview.Committee
	if resolved != nil {
		mycommittee = resolved.committee
	} else {
		mycommittee = &bftview.Committee{List: v.bc.keyBlockChain.GetCommitteeByHash(block.KeyHash())}
	}
	if len(mycommittee.List) < 2 {
		return types.ErrInvalidCommittee
	}
	var pubs []*bls.PublicKey
	if resolved != nil {
		// The old committee's public keys can still be cached under the same
		// key hash at an out-of-band transition. Verify from the checkpoint
		// itself before replacing any local data.
		pubs = mycommittee.ToBlsPublicKeysUncached()
	} else {
		pubs = mycommittee.ToBlsPublicKeys(block.KeyHash())
	}

	buf := block.CopyOrg().EncodeToBytes()
	if buf == nil {
		return types.ErrEncodeRLP
	}
	si := block.SignInfo()
	if si == nil {
		return types.ErrEmptySignature
	}

	if !hotstuff.VerifySignature(si.Signature, si.Exceptions, buf, pubs, hotstuff.CalcThreshold(len(pubs))) {
		return types.ErrInvalidSignature
	}
	if block.BlockType() == types.Key_Block {
		key := types.DecodeToKeyBlock(block.KeyInfo())
		if key == nil {
			return types.ErrInvalidCommittee
		}
		h := key.Header()
		if len(h.PQRegistrations) != 0 && h.ParentHash != block.KeyHash() {
			return types.ErrInvalidCommittee
		}
		if err := v.bc.keyBlockChain.validateKeyMembership(key); err != nil {
			return err
		}
	}
	if err := installHistoricalCommittee(resolved); err != nil {
		return err
	}
	return nil
}
