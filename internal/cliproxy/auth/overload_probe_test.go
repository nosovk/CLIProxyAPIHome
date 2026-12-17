package auth

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCodexOverloadEpisodes(t *testing.T) {
	m := NewManager(nil, nil, nil)
	a := &Auth{ID: "credential", Provider: "codex"}
	now := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	failure := NewUsageResult(a.ID, a.Provider, "sol", 502, `{"error":{"code":"server_is_overloaded"}}`)
	for i := range 4 {
		failure.StartedAt = now.Add(-time.Second)
		failure.ObservedAt = now
		m.applyResultTransition(a, failure, "sol", now, false)
		s := a.ModelStates["sol"]
		if got := s.NextRetryAfter.Sub(now); got != codexOverloadCooldown || s.OverloadLevel != 1 || s.Quota.Exceeded {
			t.Fatalf("episode %d: cooldown=%v level=%d quota=%v", i+1, got, s.OverloadLevel, s.Quota)
		}
		if i == 0 {
			parallel := failure
			parallel.ObservedAt = now.Add(time.Second)
			hint := 6 * time.Minute
			parallel.RetryAfter = &hint
			m.applyResultTransition(a, parallel, "sol", parallel.ObservedAt, false)
			if s.OverloadLevel != 1 || !s.NextRetryAfter.Equal(parallel.ObservedAt.Add(codexOverloadCooldown)) {
				t.Fatalf("concurrent failure: %+v", s)
			}
		}
		now = s.NextRetryAfter.Add(time.Second)
	}
	hint := 45 * time.Minute
	failure.RetryAfter = &hint
	failure.StartedAt, failure.ObservedAt = now, now
	m.applyResultTransition(a, failure, "sol", now, false)
	if got := a.ModelStates["sol"].NextRetryAfter.Sub(now); got != codexOverloadCooldown {
		t.Fatalf("long hint cooldown = %v, want fixed %v", got, codexOverloadCooldown)
	}
	m.applyResultTransition(a, failure, "other", now, false)
	now = now.Add(codexOverloadCooldown + time.Second)
	m.applyResultTransition(a, Result{Success: true, StartedAt: now, ObservedAt: now}, "sol", now, false)
	if a.ModelStates["sol"].OverloadLevel != 0 || a.ModelStates["other"].OverloadLevel != 1 {
		t.Fatal("reset was not model scoped")
	}
}

type flakyProbeStore struct {
	*fakeMutatorStore
	failNext atomic.Bool
}

func (s *flakyProbeStore) MutateAuthState(ctx context.Context, id string, mutate func(*Auth) StateMutation) (*Auth, error) {
	if s.failNext.Swap(false) {
		return nil, errors.New("temporary write failure")
	}
	return s.fakeMutatorStore.MutateAuthState(ctx, id, mutate)
}

func TestCodexOverloadSharedProbe(t *testing.T) {
	ctx := context.Background()
	a := &Auth{ID: "shared-overload", Index: "shared-overload", Provider: "codex", Status: StatusActive,
		ModelStates: map[string]*ModelState{"sol": {Status: StatusError, OverloadLevel: 1, ProbeUntil: time.Now().Add(-time.Minute)}},
	}
	store := &flakyProbeStore{fakeMutatorStore: &fakeMutatorStore{persisted: a.Clone()}}
	var nodes []*Manager
	for _, selector := range []Selector{nil, firstCandidateSelector{}} {
		m := NewManager(store, selector, nil)
		t.Cleanup(m.Shutdown)
		registerDispatchTestAuth(t, m, a.Clone(), "sol", "other")
		nodes = append(nodes, m)
	}
	dispatch := func(m *Manager, model string, selection *SessionAffinitySelection) error {
		decision, err := m.Dispatch(ctx, []string{"codex"}, model, Options{SessionAffinity: selection})
		if err == nil && model == "sol" && decision.SelectionID != store.persistedSnapshot().ModelStates[model].ProbeID {
			t.Error("dispatch did not return the stored probe ID")
		}
		return err
	}
	selection := &SessionAffinitySelection{}
	if err := dispatch(nodes[0], "sol", selection); err != nil {
		t.Fatal(err)
	}
	if store.persistedSnapshot().ModelStates["sol"].ProbeUntil.IsZero() {
		t.Fatal("probe not reserved")
	}
	store.failNext.Store(true)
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
	scoped.SelectionID = store.persistedSnapshot().ModelStates["sol"].ProbeID
	if err := winner.MarkResult(ctx, scoped); err != nil {
		t.Fatal(err)
	}
	if s := store.persistedSnapshot().ModelStates["sol"]; s.OverloadLevel != 1 || !s.ProbeUntil.IsZero() {
		t.Fatalf("request-scoped failure should only release lease: %+v", s)
	}
	if err := dispatch(winner, "sol", nil); err != nil {
		t.Fatal(err)
	}
	owner := store.persistedSnapshot().ModelStates["sol"].ProbeID
	if err := winner.MarkResult(ctx, scoped); err != nil {
		t.Fatal(err)
	}
	if !store.persistedSnapshot().ModelStates["sol"].ownsProbe(owner) {
		t.Fatal("replay released a replacement probe")
	}
	if err := winner.MarkResult(ctx, Result{AuthID: a.ID, Provider: a.Provider, Model: "sol", SelectionID: owner, Success: true, StartedAt: time.Now().Add(-time.Second), ObservedAt: time.Now()}); err != nil {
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

func TestCodexOverloadFencedProbe(t *testing.T) {
	now := time.Now()
	a := &Auth{ID: "fenced-probe", Index: "fenced-probe", Provider: "codex", Status: StatusActive,
		ModelStates: map[string]*ModelState{"sol": {OverloadLevel: 1, ProbeID: "probe:current", ProbeUntil: now.Add(time.Minute), LastObservedAt: now}},
	}
	store := &fakeMutatorStore{persisted: a.Clone()}
	m := NewManager(store, nil, nil)
	t.Cleanup(m.Shutdown)
	registerDispatchTestAuth(t, m, a, "sol")
	ctx := context.Background()
	for _, r := range []Result{NewUsageResult(a.ID, a.Provider, "sol", 500, "old failure"), {AuthID: a.ID, Provider: a.Provider, Model: "sol", Success: true}} {
		if err := m.MarkResult(ctx, r); err != nil {
			t.Fatal(err)
		}
		if !store.persistedSnapshot().ModelStates["sol"].ownsProbe("probe:current") {
			t.Fatal("untimed result released lease")
		}
	}
	fenced := Result{AuthID: a.ID, Provider: a.Provider, Model: "sol", SelectionID: "probe:current", Success: true, ObservedAt: now.Add(-time.Second)}
	if err := m.MarkResult(ctx, fenced); err != nil {
		t.Fatal(err)
	}
	s := store.persistedSnapshot().ModelStates["sol"]
	if s.ProbeID != "" || !s.ProbeUntil.IsZero() || s.OverloadLevel != 1 || !s.LastObservedAt.Equal(now) || !s.NextRetryAfter.After(now) {
		t.Fatalf("fenced result should only release lease: %+v", s)
	}
}
