package cluster

import (
	"context"
	"testing"
	"time"

	coreauth "github.com/router-for-me/CLIProxyAPIHome/internal/cliproxy/auth"
)

func TestCodexOverloadAcrossHomeNodes(t *testing.T) {
	ctx := context.Background()
	repo := newQuotaTestRepository(t)
	const id = "overload-shared"
	now := time.Now().UTC()
	seed := &coreauth.Auth{ID: id, Index: id, Provider: "codex", Status: coreauth.StatusActive,
		ModelStates: map[string]*coreauth.ModelState{"sol": {Status: coreauth.StatusError, OverloadLevel: 1, ProbeID: "probe:test", ProbeUntil: now.Add(5 * time.Minute), NextRetryAfter: now.Add(-time.Millisecond)}},
	}
	if _, err := repo.UpsertAuth(ctx, seed, "register"); err != nil {
		t.Fatal(err)
	}
	a, b := newQuotaTestNode(t, repo, id), newQuotaTestNode(t, repo, id)
	result := coreauth.NewUsageResult(id, "codex", "sol", 503, `{"error":{"code":"server_is_overloaded"}}`)
	result.StartedAt, result.ObservedAt = now.Add(-time.Second), now
	result.SelectionID = "probe:test"
	if err := a.MarkResult(ctx, result); err != nil {
		t.Fatal(err)
	}
	result.ObservedAt = now.Add(time.Second)
	if err := b.MarkResult(ctx, result); err != nil {
		t.Fatal(err)
	}
	stored, _, err := repo.GetAuth(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	s := stored.ModelStates["sol"]
	if s == nil || s.OverloadLevel != 1 || !s.ProbeUntil.IsZero() || s.NextRetryAfter.Before(now.Add(5*time.Minute)) || s.NextRetryAfter.After(now.Add(5*time.Minute+2*time.Second)) || s.Quota.Exceeded {
		t.Fatalf("expected one shared 5m cooldown: %+v", s)
	}
}
