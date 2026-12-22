package params

import (
	"math/big"
	"testing"
)

func TestNewchainPQGenesis(t *testing.T) {
	cfg := MainnetChainConfig
	if err := cfg.CheckConfigForkOrder(); err != nil {
		t.Fatal(err)
	}
	if cfg.HasPQRegistration() || cfg.PQRegistrationStartKeyHeight != nil || cfg.PQRegistrationEndKeyHeight != nil ||
		cfg.PQActivationKeyHeight == nil || cfg.PQActivationKeyHeight.Sign() != 0 ||
		cfg.RNetQUICKeyHeight == nil || cfg.RNetQUICKeyHeight.Sign() != 0 {
		t.Fatal("expected PQ and QUIC at genesis without enrollment")
	}
	for _, n := range []uint64{0, 1, 2, 100, ^uint64(0)} {
		if cfg.PQRegistrationOpen(n) || cfg.PQTransitionParent(n) || !cfg.PQMiningActive(n) || !cfg.RNetQUICActive(n) {
			t.Fatalf("invalid genesis mode at %d", n)
		}
		for _, key := range []bool{false, true} {
			if !cfg.PQConsensusActive(n, key) || cfg.PQDualActive(n, key) {
				t.Fatalf("invalid vote mode at %d, key=%t", n, key)
			}
		}
	}
	off := *cfg
	off.RNetQUICKeyHeight, off.PQActivationKeyHeight = nil, nil
	if off.CheckPQWindow() != nil || cfg.CheckPQCompatibility(&off, 0) == nil || off.CheckPQCompatibility(cfg, 0) == nil {
		t.Fatal("genesis signing mode must be immutable")
	}
	for name, edit := range map[string]func(*ChainConfig){
		"missing chain ID":  func(c *ChainConfig) { c.ChainID = nil },
		"zero chain ID":     func(c *ChainConfig) { c.ChainID = big.NewInt(0) },
		"no transport":      func(c *ChainConfig) { c.RNetQUICKeyHeight = nil },
		"no signing":        func(c *ChainConfig) { c.PQActivationKeyHeight = nil },
		"delayed signing":   func(c *ChainConfig) { c.PQActivationKeyHeight = big.NewInt(1) },
		"delayed transport": func(c *ChainConfig) { c.RNetQUICKeyHeight = big.NewInt(1) },
		"registration": func(c *ChainConfig) {
			c.PQRegistrationStartKeyHeight, c.PQRegistrationEndKeyHeight = big.NewInt(1), big.NewInt(2)
		},
	} {
		c := *cfg
		edit(&c)
		if c.CheckPQWindow() == nil || c.PQConsensusActive(0, true) || c.PQMiningActive(0) {
			t.Error("accepted invalid PQ schedule:", name)
		}
	}
}
