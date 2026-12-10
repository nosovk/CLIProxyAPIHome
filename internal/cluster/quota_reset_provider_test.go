package cluster

import (
	"context"
	"testing"
	"time"

	coreauth "github.com/router-for-me/CLIProxyAPIHome/internal/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPIHome/internal/config"
	"github.com/router-for-me/CLIProxyAPIHome/internal/home"
	"github.com/router-for-me/CLIProxyAPIHome/internal/registry"
)

func TestSelectGoverningQuotaResetsPrefersLongestWindowAndSkipsExhausted(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	fiveHours := int64(18000)
	oneWeek := int64(604800)
	remZero := 0.0
	remMid := 55.0

	t5h := now.Add(2 * time.Hour)
	tWeekHealthy := now.Add(48 * time.Hour)
	tWeekExhausted := now.Add(12 * time.Hour)
	tPast := now.Add(-1 * time.Hour)

	rows := []quotaResetWindowRow{
		// Credential with both 5h and 7d healthy plus a longer non-rolling fixed window:
		// must ignore the fixed window and use the 7d rolling reset.
		{CredentialID: "claude-healthy", Mode: "rolling", Status: "healthy", Remaining: &remMid, ResetAt: &t5h, WindowSeconds: &fiveHours},
		{CredentialID: "claude-healthy", Mode: "rolling", Status: "healthy", Remaining: &remMid, ResetAt: &tWeekHealthy, WindowSeconds: &oneWeek},
		{CredentialID: "claude-healthy", Mode: "fixed", Status: "healthy", Remaining: &remMid, ResetAt: &tWeekExhausted, WindowSeconds: ptrInt64(2592000)},
		// Credential with exhausted 7d and healthy 5h: must be omitted (not fall back to 5h).
		{CredentialID: "claude-week-exhausted", Mode: "rolling", Status: "healthy", Remaining: &remMid, ResetAt: &t5h, WindowSeconds: &fiveHours},
		{CredentialID: "claude-week-exhausted", Mode: "rolling", Status: "exhausted", Remaining: &remZero, ResetAt: &tWeekExhausted, WindowSeconds: &oneWeek},
		// Credential with only expired reset_at: must be omitted.
		{CredentialID: "stale-cred", Mode: "rolling", Status: "healthy", Remaining: &remMid, ResetAt: &tPast, WindowSeconds: &oneWeek},
		// Credential with two 7d windows (one exhausted, one healthy): uses healthy 7d window.
		{CredentialID: "agy-mixed", Mode: "rolling", Status: "exhausted", Remaining: &remZero, ResetAt: &tWeekExhausted, WindowSeconds: &oneWeek},
		{CredentialID: "agy-mixed", Mode: "rolling", Status: "healthy", Remaining: &remMid, ResetAt: &tWeekHealthy, WindowSeconds: &oneWeek},
	}

	got := selectGoverningQuotaResets(rows, now)
	if len(got) != 2 {
		t.Fatalf("len(selectGoverningQuotaResets) = %d, want 2 (got %#v)", len(got), got)
	}
	if !got["claude-healthy"].Equal(tWeekHealthy) {
		t.Fatalf("claude-healthy reset = %v, want %v", got["claude-healthy"], tWeekHealthy)
	}
	if !got["agy-mixed"].Equal(tWeekHealthy) {
		t.Fatalf("agy-mixed reset = %v, want %v", got["agy-mixed"], tWeekHealthy)
	}
	if _, exists := got["claude-week-exhausted"]; exists {
		t.Fatalf("claude-week-exhausted should not be present when weekly window is exhausted")
	}
	if _, exists := got["stale-cred"]; exists {
		t.Fatalf("stale-cred should not be present when reset_at is in the past")
	}
}

func ptrInt64(v int64) *int64 { return &v }

func TestQuotaResetCacheGenerationGuardsStalePublish(t *testing.T) {
	var cache quotaResetTimeCache
	now := time.Now()
	_, genBefore, fresh := cache.read(now)
	if fresh {
		t.Fatal("empty cache unexpectedly reported fresh")
	}
	// Simulate an invalidation racing while a DB read with genBefore is in flight.
	cache.mu.Lock()
	cache.gen++
	cache.loadedAt = time.Time{}
	cache.mu.Unlock()

	stale := map[string]time.Time{"cred-a": now.Add(time.Hour)}
	cache.store(stale, now, genBefore)
	if _, _, freshAfter := cache.read(now); freshAfter {
		t.Fatal("stale store after invalidation unexpectedly marked cache fresh")
	}
}

func TestRepositoryQuotaResetTimesCachesAndInvalidatesOnUpsert(t *testing.T) {
	ctx := context.Background()
	repo, closeRepo := newBillingTestRepository(t, ctx)
	defer closeRepo()

	now := time.Now().UTC().Truncate(time.Second)
	seedQuotaSnapshotAuth(t, repo, "cred-a", "codex", "Codex A", map[string]any{"type": "codex"})
	seedQuotaSnapshotAuth(t, repo, "cred-b", "codex", "Codex B", map[string]any{"type": "codex"})

	oneWeek := int64(604800)
	periodOne := 1.0
	rem60 := 60.0
	rem80 := 80.0
	resetA := now.Add(72 * time.Hour)
	resetB := now.Add(24 * time.Hour)
	expires := now.Add(time.Hour)

	if _, err := repo.UpsertQuotaSnapshot(ctx, QuotaSnapshotWrite{
		CredentialID:     "cred-a",
		QuotaStatus:      "healthy",
		CollectionStatus: "success",
		Source:           "active_probe",
		ObservedAt:       &now,
		ExpiresAt:        &expires,
		ReplaceWindows:   true,
		Windows: []QuotaWindow{{
			ID: "codex-1-week", Scope: "account", Mode: "rolling", Status: "healthy", Unit: "percent",
			Remaining: &rem60, ResetAt: &resetA, WindowSeconds: &oneWeek, PeriodUnit: "week", PeriodValue: &periodOne, Source: "active_probe", ObservedAt: now,
		}},
	}); err != nil {
		t.Fatalf("UpsertQuotaSnapshot(cred-a) error = %v", err)
	}
	if _, err := repo.UpsertQuotaSnapshot(ctx, QuotaSnapshotWrite{
		CredentialID:     "cred-b",
		QuotaStatus:      "healthy",
		CollectionStatus: "success",
		Source:           "active_probe",
		ObservedAt:       &now,
		ExpiresAt:        &expires,
		ReplaceWindows:   true,
		Windows: []QuotaWindow{{
			ID: "codex-1-week", Scope: "account", Mode: "rolling", Status: "healthy", Unit: "percent",
			Remaining: &rem80, ResetAt: &resetB, WindowSeconds: &oneWeek, PeriodUnit: "week", PeriodValue: &periodOne, Source: "active_probe", ObservedAt: now,
		}},
	}); err != nil {
		t.Fatalf("UpsertQuotaSnapshot(cred-b) error = %v", err)
	}

	first := repo.QuotaResetTimes(ctx, now)
	if !first["cred-a"].Equal(resetA) || !first["cred-b"].Equal(resetB) {
		t.Fatalf("QuotaResetTimes() = %#v, want cred-a=%v cred-b=%v", first, resetA, resetB)
	}

	// Upserting a newer snapshot invalidates the cache immediately.
	laterObs := now.Add(time.Minute)
	newResetA := now.Add(6 * time.Hour)
	if updated, err := repo.UpsertQuotaSnapshot(ctx, QuotaSnapshotWrite{
		CredentialID:     "cred-a",
		QuotaStatus:      "low",
		CollectionStatus: "success",
		Source:           "active_probe",
		ObservedAt:       &laterObs,
		ExpiresAt:        &expires,
		ReplaceWindows:   true,
		Windows: []QuotaWindow{{
			ID: "codex-1-week", Scope: "account", Mode: "rolling", Status: "low", Unit: "percent",
			Remaining: &rem60, ResetAt: &newResetA, WindowSeconds: &oneWeek, PeriodUnit: "week", PeriodValue: &periodOne, Source: "active_probe", ObservedAt: laterObs,
		}},
	}); err != nil || !updated {
		t.Fatalf("UpsertQuotaSnapshot(cred-a update) = (%v, %v), want (true, nil)", updated, err)
	}

	second := repo.QuotaResetTimes(ctx, now)
	if !second["cred-a"].Equal(newResetA) {
		t.Fatalf("QuotaResetTimes() after upsert cred-a = %v, want %v", second["cred-a"], newResetA)
	}
}

func TestRuntimeEarliestResetSelectorWiringAndHotReload(t *testing.T) {
	ctx := context.Background()
	repo, closeRepo := newBillingTestRepository(t, ctx)
	defer closeRepo()

	now := time.Now().UTC().Truncate(time.Second)
	seedQuotaSnapshotAuth(t, repo, "a-later-reset", "codex", "Later", map[string]any{"type": "codex"})
	seedQuotaSnapshotAuth(t, repo, "z-sooner-reset", "codex", "Sooner", map[string]any{"type": "codex"})

	oneWeek := int64(604800)
	periodOne := 1.0
	rem := 50.0
	laterReset := now.Add(96 * time.Hour)
	soonerReset := now.Add(12 * time.Hour)
	expires := now.Add(time.Hour)

	for _, tc := range []struct {
		id    string
		reset time.Time
	}{
		{id: "a-later-reset", reset: laterReset},
		{id: "z-sooner-reset", reset: soonerReset},
	} {
		if _, err := repo.UpsertQuotaSnapshot(ctx, QuotaSnapshotWrite{
			CredentialID: tc.id, QuotaStatus: "healthy", CollectionStatus: "success", Source: "active_probe",
			ObservedAt: &now, ExpiresAt: &expires, ReplaceWindows: true,
			Windows: []QuotaWindow{{
				ID: "codex-1-week", Scope: "account", Mode: "rolling", Status: "healthy", Unit: "percent",
				Remaining: &rem, ResetAt: &tc.reset, WindowSeconds: &oneWeek, PeriodUnit: "week", PeriodValue: &periodOne, Source: "active_probe", ObservedAt: now,
			}},
		}); err != nil {
			t.Fatalf("UpsertQuotaSnapshot(%s) error = %v", tc.id, err)
		}
	}

	cfg := &config.Config{
		AuthDir: t.TempDir(),
		Routing: config.RoutingConfig{Strategy: "fill-first"},
	}
	rt, errNew := home.NewRuntime(cfg)
	if errNew != nil {
		t.Fatalf("NewRuntime() error = %v", errNew)
	}
	t.Cleanup(rt.Stop)
	adapter := NewRuntimeAdapter(repo, "127.0.0.1")
	rt.SetClusterAdapter(adapter)

	const model = "earliest-reset-test-model"
	for _, auth := range []*coreauth.Auth{
		{ID: "a-later-reset", Index: "a-later-reset", Provider: "codex", Status: coreauth.StatusActive},
		{ID: "z-sooner-reset", Index: "z-sooner-reset", Provider: "codex", Status: coreauth.StatusActive},
	} {
		registry.GetGlobalRegistry().RegisterClient(auth.ID, auth.Provider, []*registry.ModelInfo{{ID: model}})
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(auth.ID) })
		if _, errRegister := rt.CoreManager().Register(coreauth.WithSkipPersist(ctx), auth); errRegister != nil {
			t.Fatalf("Register(%s) error = %v", auth.ID, errRegister)
		}
	}

	// Under fill-first, a-later-reset wins alphabetically.
	decisionFF, errFF := rt.CoreManager().Dispatch(ctx, []string{"codex"}, model, coreauth.Options{})
	if errFF != nil || decisionFF == nil || decisionFF.Auth == nil || decisionFF.Auth.ID != "a-later-reset" {
		t.Fatalf("fill-first Dispatch() = (%+v, %v), want a-later-reset", decisionFF, errFF)
	}

	// Hot-reload to earliest-reset via ApplyConfigFromCluster: z-sooner-reset must win.
	nextCfg := &config.Config{
		AuthDir: cfg.AuthDir,
		Routing: config.RoutingConfig{Strategy: "earliest-reset"},
	}
	if errApply := rt.ApplyConfigFromCluster(ctx, nextCfg); errApply != nil {
		t.Fatalf("ApplyConfigFromCluster() error = %v", errApply)
	}
	if errLoad := adapter.LoadIndex(ctx); errLoad != nil {
		t.Fatalf("LoadIndex() error = %v", errLoad)
	}
	for _, id := range []string{"a-later-reset", "z-sooner-reset"} {
		registry.GetGlobalRegistry().RegisterClient(id, "codex", []*registry.ModelInfo{{ID: model}})
	}
	decisionER, errER := rt.CoreManager().Dispatch(ctx, []string{"codex"}, model, coreauth.Options{})
	if errER != nil || decisionER == nil || decisionER.Auth == nil || decisionER.Auth.ID != "z-sooner-reset" {
		t.Fatalf("earliest-reset Dispatch() = (%+v, %v), want z-sooner-reset", decisionER, errER)
	}
}
