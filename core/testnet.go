// The public fork inherits the original databases and replaces only the
// authority for children of the pinned parent. Never overwrite its roster.
package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/state"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/ethdb"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/reconfig/hotstuff"
	"github.com/cypherium/cypher/rlp"
)

func readTestnetFork(path string) (*params.TestnetFork, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 64*1024 {
		return nil, errors.New("invalid testnet committee file")
	}
	var f params.TestnetFork
	dec := json.NewDecoder(file)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("decode testnet committee: %w", err)
	}
	if dec.Decode(new(any)) != io.EOF || f.Block != params.TestnetForkBlock || f.ParentHash != params.TestnetParentHash ||
		f.KeyNumber != params.TestnetParentKey || f.KeyHash != params.TestnetParentKeyHash || len(f.Committee) != 4 {
		return nil, errors.New("expected four testnet members at the 393884/374688 checkpoint")
	}
	cfg := params.MainnetChainConfig.WithTestnetFork(&f)
	if start := f.PQIdentityStartKey; start != nil && !cfg.PQMiningActive(*start) {
		return nil, errors.New("PQ identity selection requires a confirmed ML-DSA key parent")
	}
	if x := f.ExCommittee; x != nil {
		if (x.Policy != params.ExOldest && x.Policy != params.ExNewest) || !cfg.ExActive(x.StartKey) {
			return nil, errors.New("invalid Ex-Committee policy or pre-PQ start height")
		}
		if x.Public && x.Policy != params.ExOldest {
			return nil, errors.New("public Ex-Committee requires oldest-pow")
		}
	}
	accounts, keys, hosts := map[common.Address]bool{}, map[string]bool{}, map[netip.AddrPort]bool{}
	for i, m := range f.Committee {
		if m == nil || !common.IsHexAddress(m.CoinBase) || !pq.ValidBLSKey(m.Public) {
			return nil, fmt.Errorf("invalid testnet member %d", i)
		}
		a := common.HexToAddress(m.CoinBase)
		host, err := netip.ParseAddrPort(m.Address)
		if a == (common.Address{}) || m.CoinBase != a.Hex() || err != nil || !host.Addr().Is4() ||
			(f.ExCommittee != nil && !f.ExCommittee.AllowsEndpoint(m.Address)) ||
			host.Addr().IsUnspecified() || host.Addr().IsMulticast() || host.Port() == 0 || host.String() != m.Address ||
			accounts[a] || keys[m.Public] || hosts[host] {
			return nil, fmt.Errorf("invalid or duplicate testnet identity or endpoint at seat %d", i)
		}
		accounts[a], keys[m.Public], hosts[host] = true, true, true
	}
	if (&bftview.Committee{List: f.Committee}).RlpHash() != f.CommitteeHash {
		return nil, errors.New("testnet committee hash mismatch")
	}
	return &f, nil
}

func validateTestnetSnapshot(db ethdb.Database, stored *params.ChainConfig, path string) (*params.TestnetFork, error) {
	f, err := readTestnetFork(path)
	if err != nil {
		return nil, err
	}
	genesis := rawdb.ReadCanonicalHash(db, 0)
	if genesis != params.MainnetGenesisHash || stored == nil ||
		rawdb.ReadKeyBlockHash(db, 0) != common.HexToHash("0xf38ce31440619d8d8d6296709276f54ee40695e353f151fff380544d952bde2a") {
		return nil, errors.New("wrong testnet source genesis or missing configuration")
	}
	head, keyHead := rawdb.ReadHeadBlockHash(db), rawdb.ReadHeadKeyBlockHash(db)
	if stored.Testnet == nil {
		if !params.IsCypheriumMainnet(stored, genesis) || head != f.ParentHash || keyHead != f.KeyHash ||
			rawdb.ReadHeadHeaderHash(db) != head || rawdb.ReadHeadFastBlockHash(db) != head {
			return nil, errors.New("first testnet start requires the unmodified 393884 snapshot")
		}
	} else {
		old := stored.Testnet
		// A restart must not reinterpret a historical key, even if the
		// current payout addresses happen to be distinct.
		if start := old.PQIdentityStartKey; start != nil {
			if f.PQIdentityStartKey == nil || *start != *f.PQIdentityStartKey {
				return nil, errors.New("PQ identity activation changed since first start")
			}
		} else if f.PQIdentityStartKey != nil {
			h := rawdb.ReadKeyHeaderNumber(db, keyHead)
			if h == nil || *h >= *f.PQIdentityStartKey {
				return nil, errors.New("PQ identity activation must be scheduled before its key parent")
			}
		}
		// Once selected a policy cannot be removed or changed on restart.
		if x := old.ExCommittee; x != nil {
			if f.ExCommittee == nil || *x != *f.ExCommittee {
				return nil, errors.New("Ex-Committee configuration changed since first start")
			}
		} else if f.ExCommittee != nil {
			h := rawdb.ReadKeyHeaderNumber(db, keyHead)
			if h == nil || *h >= f.ExCommittee.StartKey {
				return nil, errors.New("Ex-Committee activation must be scheduled before its key parent")
			}
		}
		if !stored.IsPublicTestnet() || old.Block != f.Block || old.ParentHash != f.ParentHash ||
			old.KeyNumber != f.KeyNumber || old.KeyHash != f.KeyHash || old.CommitteeHash != f.CommitteeHash {
			return nil, errors.New("testnet fork or committee changed since first start")
		}
	}
	parent := rawdb.ReadBlock(db, f.ParentHash, f.Block-1)
	key := rawdb.ReadKeyBlock(db, f.KeyHash, f.KeyNumber)
	if rawdb.ReadCanonicalHash(db, f.Block-1) != f.ParentHash || rawdb.ReadKeyBlockHash(db, f.KeyNumber) != f.KeyHash ||
		parent == nil || parent.Hash() != f.ParentHash || key == nil || key.Hash() != f.KeyHash ||
		key.T_Number() != f.Block-2 || parent.BlockType() != types.Key_Block || !bytes.Equal(parent.KeyInfo(), key.EncodeToBytes()) {
		return nil, errors.New("testnet parent or embedded key checkpoint mismatch")
	}
	original, err := db.Get(rawdb.CommitteeKey(f.KeyNumber, f.KeyHash))
	var cm bftview.Committee
	if err != nil || rlp.DecodeBytes(original, &cm) != nil || len(cm.List) == 0 {
		return nil, errors.New("missing historical parent committee")
	}
	for _, old := range cm.List {
		for _, member := range f.Committee {
			if old == nil || old.Public == member.Public || common.HexToAddress(old.CoinBase) == common.HexToAddress(member.CoinBase) || old.Address == member.Address {
				return nil, errors.New("testnet must use new identities and RNet endpoints")
			}
		}
	}
	if cm.RlpHash() != key.CommitteeHash() {
		return nil, errors.New("historical parent committee mismatch")
	}
	n := rawdb.ReadHeaderNumber(db, head)
	kn := rawdb.ReadKeyHeaderNumber(db, keyHead)
	if n == nil || kn == nil || *n < f.Block-1 || *kn < f.KeyNumber || rawdb.ReadCanonicalHash(db, *n) != head || rawdb.ReadKeyBlockHash(db, *kn) != keyHead {
		return nil, errors.New("invalid testnet heads")
	}
	if *n == f.Block-1 {
		if head != f.ParentHash || keyHead != f.KeyHash {
			return nil, errors.New("inconsistent testnet checkpoint heads")
		}
		if _, err := state.New(parent.Root(), state.NewDatabaseWithCache(db, 0, ""), nil); err != nil {
			return nil, fmt.Errorf("missing testnet parent state: %w", err)
		}
	} else {
		first := rawdb.ReadBlock(db, rawdb.ReadCanonicalHash(db, f.Block), f.Block)
		if first == nil || first.ParentHash() != f.ParentHash || first.KeyHash() != f.KeyHash ||
			!verifyTestnetQC(first, &bftview.Committee{List: f.Committee}) {
			return nil, errors.New("stored first testnet block fails fork authentication")
		}
	}
	return f, nil
}

// The signed BLS proposal includes the parent, the key reference and the
// transaction root. Keep signer masks canonical and count distinct seats.
func verifyTestnetQC(block *types.Block, cm *bftview.Committee) bool {
	si := block.SignInfo()
	n := len(cm.List)
	if n == 0 || si == nil || len(si.Exceptions) != (n+7)/8 ||
		(n%8 != 0 && si.Exceptions[n/8]>>uint(n%8) != 0) {
		return false
	}
	for _, m := range cm.List {
		if m == nil || !pq.ValidBLSKey(m.Public) {
			return false
		}
	}
	data := block.CopyOrg().EncodeToBytes()
	return len(data) != 0 && hotstuff.VerifySignature(si.Signature, si.Exceptions, data, cm.ToBlsPublicKeysUncached(), hotstuff.CalcThreshold(n))
}
