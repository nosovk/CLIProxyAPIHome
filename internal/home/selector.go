package home

import (
	"strings"
	"time"

	coreauth "github.com/router-for-me/CLIProxyAPIHome/internal/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPIHome/internal/config"
)

// selectorFromConfig derives selector from config.
func selectorFromConfig(cfg *config.Config, store coreauth.SessionAffinityStore) coreauth.Selector {
	return selectorFromConfigWithQuota(cfg, store, nil)
}

// selectorFromConfigWithQuota derives selector from config with an optional
// quota reset provider for strategies that order candidates by quota expiry.
func selectorFromConfigWithQuota(cfg *config.Config, store coreauth.SessionAffinityStore, quotaResets coreauth.QuotaResetProvider) coreauth.Selector {
	// Build the candidate view before applying availability rules.
	if cfg == nil {
		return &coreauth.RoundRobinSelector{}
	}

	strategy := strings.ToLower(strings.TrimSpace(cfg.Routing.Strategy))
	var selector coreauth.Selector
	switch strategy {
	case "weighted-round-robin", "weightedroundrobin", "wrr":
		selector = &coreauth.WeightedRoundRobinSelector{}
	case "fill-first", "fillfirst", "ff":
		selector = &coreauth.FillFirstSelector{}
	case "earliest-reset", "earliestreset", "er":
		selector = coreauth.NewEarliestResetSelector(quotaResets)
	default:
		selector = &coreauth.RoundRobinSelector{}
	}

	if !cfg.Routing.SessionAffinity {
		return selector
	}

	ttl := time.Hour
	if ttlStr := strings.TrimSpace(cfg.Routing.SessionAffinityTTL); ttlStr != "" {
		if parsed, errParse := time.ParseDuration(ttlStr); errParse == nil && parsed > 0 {
			ttl = parsed
		}
	}

	return coreauth.NewSessionAffinitySelectorWithConfig(coreauth.SessionAffinityConfig{
		Fallback:         selector,
		TTL:              ttl,
		Store:            store,
		SubagentAffinity: cfg.Routing.SessionAffinitySubagents,
		RebindOn:         cfg.Routing.SessionAffinityRebindOn,
		RebindOnModels:   cfg.Routing.SessionAffinityRebindOnModels,
	})
}
