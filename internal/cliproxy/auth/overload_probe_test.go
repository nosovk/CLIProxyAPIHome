package auth

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestCodexOverloadEpisodes(t *testing.T) {
	m := NewManager(nil, nil, nil)
	a := &Auth{ID: "credential", Provider: "codex"}
	now := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	failure := NewUsageResult(a.ID, a.Provider, "sol", 502, `{"error":{"code":"server_is_overloaded"}}`)
	for i, delay := range []time.Duration{10 * time.Second, 10 * time.Minute, 20 * time.Minute, 30 * time.Minute, 30 * time.Minute} {
		failure.StartedAt = now.Add(-time.Second)
		failure.ObservedAt = now
		m.applyResultTransition(a, failure, "sol", now, false)
		s := a.ModelStates["sol"]
		if got := s.NextRetryAfter.Sub(now); got != delay || s.Quota.Exceeded {
			t.Fatalf("episode %d: cooldown=%v quota=%v", i+1, got, s.Quota)
		}
		if i == 0 {
			parallel := failure
			parallel.ObservedAt = now.Add(time.Second)
			hint := 6 * time.Minute
			parallel.RetryAfter = &hint
			m.applyResultTransition(a, parallel, "sol", parallel.ObservedAt, false)
			if s.OverloadLevel != 1 || !s.NextRetryAfter.Equal(parallel.ObservedAt.Add(hint)) {
				t.Fatalf("concurrent failure: %+v", s)
			}
		}
		now = s.NextRetryAfter.Add(time.Second)
	}
	hint := 45 * time.Minute
	failure.RetryAfter = &hint
	failure.StartedAt, failure.ObservedAt = now, now
	m.applyResultTransition(a, failure, "sol", now, false)
	if a.ModelStates["sol"].NextRetryAfter.Sub(now) != hint {
		t.Fatal("shortened provider hint")
	}
	m.applyResultTransition(a, failure, "other", now, false)
	now = now.Add(hint + time.Second)
	m.applyResultTransition(a, Result{Success: true, StartedAt: now, ObservedAt: now}, "sol", now, false)
	if a.ModelStates["sol"].OverloadLevel != 0 || a.ModelStates["other"].OverloadLevel != 1 {
		t.Fatal("reset was not model scoped")
	}
}

func TestCodexOverloadSharedProbe(t *testing.T) {
	ctx := context.Background()
	a := &Auth{ID: "shared-overload", Index: "shared-overload", Provider: "codex", Status: StatusActive,
		ModelStates: map[string]*ModelState{"sol": {Status: StatusError, OverloadLevel: 1, ProbeUntil: time.Now().Add(-time.Minute)}},
	}
	store := &fakeMutatorStore{persisted: a.Clone()}
	var nodes []*Manager
	for _, selector := range []Selector{nil, firstCandidateSelector{}} {
		m := NewManager(store, selector, nil)
		t.Cleanup(m.Shutdown)
		registerDispatchTestAuth(t, m, a.Clone(), "sol", "other")
		nodes = append(nodes, m)
	}
	dispatch := func(m *Manager, model string, selection *SessionAffinitySelection) error {
		_, err := m.Dispatch(ctx, []string{"codex"}, model, Options{SessionAffinity: selection})
		return err
	}
	selection := &SessionAffinitySelection{}
	if err := dispatch(nodes[0], "sol", selection); err != nil {
		t.Fatal(err)
	}
	if store.persistedSnapshot().ModelStates["sol"].ProbeUntil.IsZero() {
		t.Fatal("probe not reserved")
	}
	selection.Finish(false)
	if !store.persistedSnapshot().ModelStates["sol"].ProbeUntil.IsZero() {
		t.Fatal("failed admission leaked probe")
	}
	var wg sync.WaitGroup
	winners := make(chan *Manager, 16)
	for i := range cap(winners) {
		wg.Go(func() {
			m := nodes[i%len(nodes)]
			if dispatch(m, "sol", nil) == nil {
				winners <- m
			}
		})
	}
	wg.Wait()
	if len(winners) != 1 {
		t.Fatalf("got %d concurrent probes", len(winners))
	}
	winner := <-winners
	if err := dispatch(winner, "other", nil); err != nil {
		t.Fatalf("unrelated model blocked: %v", err)
	}
	late := Result{AuthID: a.ID, Provider: a.Provider, Model: "sol", Success: true, StartedAt: time.Now().Add(-time.Minute), ObservedAt: time.Now()}
	if err := winner.MarkResult(ctx, late); err != nil {
		t.Fatal(err)
	}
	if dispatch(winner, "sol", nil) == nil {
		t.Fatal("old success released active probe")
	}
	scoped := Result{AuthID: a.ID, Provider: a.Provider, Model: "sol", StartedAt: time.Now(), ObservedAt: time.Now(), Error: &Error{Code: ErrorCodeRequestScoped, HTTPStatus: 400}}
	if err := winner.MarkResult(ctx, scoped); err != nil {
		t.Fatal(err)
	}
	if s := store.persistedSnapshot().ModelStates["sol"]; s.OverloadLevel != 1 || !s.ProbeUntil.IsZero() {
		t.Fatalf("request-scoped failure should only release lease: %+v", s)
	}
	if err := dispatch(winner, "sol", nil); err != nil {
		t.Fatal(err)
	}
	if err := winner.MarkResult(ctx, Result{AuthID: a.ID, Provider: a.Provider, Model: "sol", Success: true, StartedAt: time.Now(), ObservedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if s := store.persistedSnapshot().ModelStates["sol"]; s.OverloadLevel != 0 || !s.ProbeUntil.IsZero() {
		t.Fatalf("success did not release probe: %+v", s)
	}
	for range 2 {
		if err := dispatch(winner, "sol", nil); err != nil {
			t.Fatal(err)
		}
	}
}
