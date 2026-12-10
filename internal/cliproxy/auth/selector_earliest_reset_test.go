package auth

import (
	"context"
	"net/http"
	"testing"
	"time"
)

type staticQuotaResetProvider struct {
	resets map[string]time.Time
}

func (p *staticQuotaResetProvider) QuotaResetTimes(context.Context, time.Time) map[string]time.Time {
	return p.resets
}

func TestEarliestResetSelectorPicksEarliestFutureReset(t *testing.T) {
	now := time.Now().UTC()
	auths := []*Auth{
		{ID: "01-late", Provider: "codex"},
		{ID: "02-mid", Provider: "codex"},
		{ID: "03-soonest", Provider: "codex"},
	}
	selector := NewEarliestResetSelector(&staticQuotaResetProvider{
		resets: map[string]time.Time{
			"01-late":    now.Add(5 * 24 * time.Hour),
			"02-mid":     now.Add(2 * 24 * time.Hour),
			"03-soonest": now.Add(6 * time.Hour),
		},
	})

	picked, err := selector.Pick(context.Background(), "codex", "gpt-5", Options{}, auths)
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	if picked.ID != "03-soonest" {
		t.Fatalf("Pick() = %q, want %q", picked.ID, "03-soonest")
	}
}

func TestEarliestResetSelectorRespectsPriorityTiers(t *testing.T) {
	now := time.Now().UTC()
	auths := []*Auth{
		{ID: "01-fallback-api", Provider: "codex", Attributes: map[string]string{"priority": "-10"}},
		{ID: "02-oauth-later", Provider: "codex", Attributes: map[string]string{"priority": "0"}},
		{ID: "03-oauth-sooner", Provider: "codex", Attributes: map[string]string{"priority": "0"}},
	}
	selector := NewEarliestResetSelector(&staticQuotaResetProvider{
		resets: map[string]time.Time{
			"01-fallback-api": now.Add(1 * time.Hour),
			"02-oauth-later":  now.Add(72 * time.Hour),
			"03-oauth-sooner": now.Add(24 * time.Hour),
		},
	})

	picked, err := selector.Pick(context.Background(), "codex", "gpt-5", Options{}, auths)
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	if picked.ID != "03-oauth-sooner" {
		t.Fatalf("Pick() = %q, want %q (higher priority tier must win)", picked.ID, "03-oauth-sooner")
	}
}

func TestEarliestResetSelectorUnknownAndExpiredResetFallbackOrder(t *testing.T) {
	now := time.Now().UTC()
	auths := []*Auth{
		{ID: "01-expired", Provider: "codex"},
		{ID: "02-unknown", Provider: "codex"},
		{ID: "03-future-tie-b", Provider: "codex"},
		{ID: "02-future-tie-a", Provider: "codex"},
	}
	tieReset := now.Add(12 * time.Hour)
	selector := NewEarliestResetSelector(&staticQuotaResetProvider{
		resets: map[string]time.Time{
			"01-expired":      now.Add(-5 * time.Minute),
			"03-future-tie-b": tieReset,
			"02-future-tie-a": tieReset,
		},
	})

	picked, err := selector.Pick(context.Background(), "codex", "gpt-5", Options{}, auths)
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	if picked.ID != "02-future-tie-a" {
		t.Fatalf("Pick() = %q, want %q", picked.ID, "02-future-tie-a")
	}

	// When only expired and unknown candidates remain, deterministic ID order applies.
	pickedFallback, err := selector.Pick(context.Background(), "codex", "gpt-5", Options{}, auths[:2])
	if err != nil {
		t.Fatalf("Pick(fallback) error = %v", err)
	}
	if pickedFallback.ID != "01-expired" {
		t.Fatalf("Pick(fallback) = %q, want %q", pickedFallback.ID, "01-expired")
	}
}

func TestEarliestResetSelectorNilProviderDegradesToFillFirst(t *testing.T) {
	auths := []*Auth{
		{ID: "z-auth", Provider: "codex"},
		{ID: "a-auth", Provider: "codex"},
	}
	selector := NewEarliestResetSelector(nil)
	picked, err := selector.Pick(context.Background(), "codex", "gpt-5", Options{}, auths)
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	if picked.ID != "a-auth" {
		t.Fatalf("Pick() = %q, want %q", picked.ID, "a-auth")
	}
}

func TestEarliestResetSelectorSessionAffinityAndRebindOnAny(t *testing.T) {
	now := time.Now().UTC()
	auths := []*Auth{
		{ID: "a-later", Provider: "codex"},
		{ID: "b-sooner", Provider: "codex"},
		{ID: "c-mid", Provider: "codex"},
	}
	fallback := NewEarliestResetSelector(&staticQuotaResetProvider{
		resets: map[string]time.Time{
			"a-later":  now.Add(96 * time.Hour),
			"b-sooner": now.Add(12 * time.Hour),
			"c-mid":    now.Add(48 * time.Hour),
		},
	})
	selector := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{
		Fallback: fallback,
		TTL:      time.Hour,
		RebindOn: "any",
	})
	defer selector.Stop()

	headers := http.Header{"X-Session-ID": []string{"sess-earliest-1"}}
	opts := Options{Headers: headers}

	// Cold pick chooses earliest-reset account b-sooner.
	first, err := selector.Pick(context.Background(), "codex", "gpt-5", opts, auths)
	if err != nil {
		t.Fatalf("first Pick() error = %v", err)
	}
	if first.ID != "b-sooner" {
		t.Fatalf("first Pick() = %q, want %q", first.ID, "b-sooner")
	}

	// Put b-sooner on cooldown; failover should rebind to next earliest (c-mid, not a-later).
	auths[1].ModelStates = map[string]*ModelState{
		"gpt-5": {
			Unavailable:    true,
			NextRetryAfter: now.Add(10 * time.Minute),
			Quota:          QuotaState{Exceeded: true, NextRecoverAt: now.Add(10 * time.Minute)},
		},
	}
	second, err := selector.Pick(context.Background(), "codex", "gpt-5", opts, auths)
	if err != nil {
		t.Fatalf("second Pick() error = %v", err)
	}
	if second.ID != "c-mid" {
		t.Fatalf("second Pick() = %q, want %q", second.ID, "c-mid")
	}
}
