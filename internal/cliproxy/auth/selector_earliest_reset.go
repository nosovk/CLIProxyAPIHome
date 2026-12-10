package auth

import (
	"context"
	"time"
)

// QuotaResetProvider returns cached upcoming quota reset timestamps keyed by credential ID.
// Each timestamp should represent the governing rolling quota window reset for that credential.
type QuotaResetProvider interface {
	QuotaResetTimes(ctx context.Context, now time.Time) map[string]time.Time
}

// EarliestResetSelector selects the highest-priority available credential whose
// governing rolling quota window resets soonest, so expiring quota pools are
// consumed before fresher pools. Credentials without a known future reset sort
// after those with one, breaking ties deterministically by credential ID.
type EarliestResetSelector struct {
	provider QuotaResetProvider
}

// NewEarliestResetSelector creates an EarliestResetSelector backed by provider.
// A nil provider degrades gracefully to deterministic ID order (FillFirst).
func NewEarliestResetSelector(provider QuotaResetProvider) *EarliestResetSelector {
	return &EarliestResetSelector{provider: provider}
}

// Pick selects the available credential in the highest priority tier with the
// earliest upcoming quota reset timestamp.
func (s *EarliestResetSelector) Pick(ctx context.Context, provider, model string, opts Options, auths []*Auth) (*Auth, error) {
	now := time.Now()
	available, err := getAvailableAuths(filterConcurrencyExcludedAuths(auths, model, opts), provider, model, now, opts.candidatesPrevalidated)
	if err != nil {
		return nil, err
	}
	if len(available) == 1 || s == nil || s.provider == nil {
		return available[0], nil
	}

	resets := s.provider.QuotaResetTimes(ctx, now)
	if len(resets) == 0 {
		return available[0], nil
	}

	best := available[0]
	bestReset, bestHasReset := futureQuotaReset(resets, best.ID, now)
	for i := 1; i < len(available); i++ {
		candidate := available[i]
		candReset, candHasReset := futureQuotaReset(resets, candidate.ID, now)
		if isEarlierQuotaCandidate(candidate.ID, candReset, candHasReset, best.ID, bestReset, bestHasReset) {
			best = candidate
			bestReset = candReset
			bestHasReset = candHasReset
		}
	}
	return best, nil
}

func futureQuotaReset(resets map[string]time.Time, authID string, now time.Time) (time.Time, bool) {
	if len(resets) == 0 || authID == "" {
		return time.Time{}, false
	}
	resetAt, ok := resets[authID]
	if !ok || resetAt.IsZero() || !resetAt.After(now) {
		return time.Time{}, false
	}
	return resetAt, true
}

func isEarlierQuotaCandidate(
	candID string,
	candReset time.Time,
	candHasReset bool,
	bestID string,
	bestReset time.Time,
	bestHasReset bool,
) bool {
	if candHasReset != bestHasReset {
		return candHasReset
	}
	if candHasReset && !candReset.Equal(bestReset) {
		return candReset.Before(bestReset)
	}
	return candID < bestID
}
