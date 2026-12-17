package auth

import (
	"context"
	"net/http"
	"testing"
	"time"

	sdk "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestQuotaResetFenceSurvivesConsumedResetMarker(t *testing.T) {
	reset := time.Unix(1000, 0).UTC()
	manager := NewManager(nil, nil, nil)
	auth := &Auth{ID: "reset", Provider: "gemini", ModelStates: map[string]*ModelState{"model": {QuotaResetFenceAt: reset}}}
	result := Result{Success: true, StartedAt: reset.Add(-time.Second), ObservedAt: reset.Add(time.Second)}
	if !manager.resultObservationStale(auth, result, "model") {
		t.Fatal("accepted a pre-reset success after reset marker was consumed")
	}
	result.StartedAt = reset.Add(time.Millisecond)
	if manager.resultObservationStale(auth, result, "model") {
		t.Fatal("rejected a post-reset success")
	}
}

func TestModelQuotaResetAcceptsDelayedIndependentFailure(t *testing.T) {
	const model, sibling = "reset-model", "sibling"
	for _, tc := range []struct {
		name, code string
		status     int
	}{
		{"forbidden", "", http.StatusForbidden},
		{"forced", ErrorCodeForceCooldown, http.StatusForbidden},
		{"capacity", sdk.ErrorCodeTransientRateLimit, http.StatusTooManyRequests},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := t.Name()
			key := &Auth{ID: id, Index: id, Provider: "codex", Status: StatusActive, Attributes: map[string]string{"api_key": "test"}}
			store := &fakeMutatorStore{persisted: key.Clone()}
			node := NewManager(store, nil, nil)
			t.Cleanup(node.Shutdown)
			registerDispatchTestAuth(t, node, key, model, sibling)
			reporter := node
			if tc.code == ErrorCodeForceCooldown {
				// A forced failure on a peer must also pass the fence on the shared row.
				reporter = newHomeNodeManager(t, store, id)
				t.Cleanup(reporter.Shutdown)
			}
			ctx := t.Context()
			at := time.Now().UTC().Add(-time.Minute)
			quota := quotaResult(id, model)
			delay := time.Hour
			quota.ObservedAt, quota.RetryAfter = at, &delay
			if err := node.MarkResult(ctx, quota); err != nil {
				t.Fatal(err)
			}
			if reset, err := node.ClearQuotaCooldown(ctx, id, model); err != nil || !reset.Cleared {
				t.Fatalf("clear quota = %+v, %v", reset, err)
			}
			// All three events happened before the reset. Only the non-quota failure applies.
			retry := 30 * time.Minute
			independent := Result{AuthID: id, Model: model, ObservedAt: at.Add(time.Second), RetryAfter: &retry, Error: &Error{Code: tc.code, HTTPStatus: tc.status, Message: tc.name}}
			success := Result{AuthID: id, Model: model, Success: true, ObservedAt: at.Add(2 * time.Second)}
			quota.ObservedAt = at.Add(3 * time.Second)
			for _, r := range []Result{independent, success, quota} {
				if err := reporter.MarkResult(ctx, r); err != nil {
					t.Fatal(err)
				}
			}
			updated, _ := reporter.GetByID(id)
			state := updated.ModelStates[model]
			if state == nil || state.LastError == nil || state.LastError.HTTPStatus != tc.status || state.Quota.Exceeded || !state.NextRetryAfter.Equal(independent.ObservedAt.Add(retry)) || !state.LastObservedAt.Equal(independent.ObservedAt) {
				t.Fatalf("model after late feedback: %+v", state)
			}
			if _, err := reporter.Dispatch(ctx, []string{"codex"}, model, Options{}); err == nil {
				t.Fatal("dispatched model during its independent cooldown")
			}
			if _, err := reporter.Dispatch(ctx, []string{"codex"}, sibling, Options{}); err != nil {
				t.Fatalf("independent model blocked: %v", err)
			}
		})
	}
}

func TestModelResetUnderAccountQuotaPreservesIndependentForce(t *testing.T) {
	const model = "guarded"
	key := &Auth{ID: t.Name(), Index: t.Name(), Provider: "codex", Status: StatusActive}
	store := &fakeMutatorStore{persisted: key.Clone()}
	m := newHomeNodeManager(t, store, key.ID)
	t.Cleanup(m.Shutdown)
	at := time.Now().UTC().Add(-time.Minute)
	delay := time.Hour
	for _, r := range []Result{
		{AuthID: key.ID, Model: model, ObservedAt: at, Error: &Error{HTTPStatus: 403, Code: ErrorCodeForceCooldown}},
		{AuthID: key.ID, Model: model, ObservedAt: at.Add(time.Second), RetryAfter: &delay, Error: &Error{HTTPStatus: 429}},
		{AuthID: key.ID, Model: "other", ObservedAt: at.Add(2 * time.Second), RetryAfter: &delay, CredentialScope: true, Error: &Error{HTTPStatus: 429}},
	} {
		if err := m.MarkResult(t.Context(), r); err != nil {
			t.Fatal(err)
		}
	}
	if reset, err := m.ClearQuotaCooldown(t.Context(), key.ID, model); err != nil || !reset.Cleared {
		t.Fatalf("model reset=%+v, %v", reset, err)
	}
	if s := store.persistedSnapshot(); !s.Quota.Exceeded || s.ModelStates[model].QuotaResetAt.IsZero() {
		t.Fatalf("model reset discarded account quota or reset marker: %+v", s.Quota)
	}
	if _, err := m.ClearQuotaCooldown(t.Context(), key.ID, ""); err != nil {
		t.Fatal(err)
	}
	s := store.persistedSnapshot()
	if s.Quota.Exceeded || s.ModelStates[model].Quota.Exceeded {
		t.Fatal("old quota survived reset")
	}
	if b, _, until := isAuthBlockedForModel(s, model, time.Now()); !b || !until.Equal(at.Add(30*time.Minute)) {
		t.Fatalf("lost model force: blocked=%v until=%v", b, until)
	}
}

func TestLateModelFailureUnderAccountQuotaKeepsResetFence(t *testing.T) {
	const id, model = "wrapped-model-reset", "reported"
	store := &fakeMutatorStore{persisted: &Auth{ID: id, Index: id, Provider: "codex", Status: StatusActive}}
	node := newHomeNodeManager(t, store, id)
	t.Cleanup(node.Shutdown)
	at := time.Now().UTC().Add(-time.Minute)
	delay := time.Hour
	quota := quotaResult(id, model)
	quota.ObservedAt, quota.RetryAfter = at, &delay
	if err := node.MarkResult(t.Context(), quota); err != nil {
		t.Fatal(err)
	}
	if reset, err := node.ClearQuotaCooldown(t.Context(), id, model); err != nil || !reset.Cleared {
		t.Fatalf("clear quota = %+v, %v", reset, err)
	}
	account := quota
	account.Model, account.CredentialScope = "other", true
	failed := Result{AuthID: id, Model: model, ObservedAt: at.Add(time.Second), Error: &Error{HTTPStatus: http.StatusForbidden, Code: ErrorCodeForceCooldown}}
	quota.ObservedAt = at.Add(2 * time.Second)
	for _, r := range []Result{account, failed, quota} {
		if err := node.MarkResult(t.Context(), r); err != nil {
			t.Fatal(err)
		}
	}
	saved := store.persistedSnapshot()
	state := saved.ModelStates[model]
	if state == nil || !saved.Quota.Exceeded || state.QuotaResetAt.IsZero() || !state.LastObservedAt.Equal(failed.ObservedAt) {
		t.Fatalf("account quota=%+v, model=%+v", saved.Quota, state)
	}
}

func TestMarkResultFencesStaleAndReplayedObservations(t *testing.T) {
	manager := NewManager(nil, nil, nil)
	auth := &Auth{ID: "auth-observation-fence", Provider: "codex"}
	if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
		t.Fatalf("Register returned error: %v", errRegister)
	}
	base := time.Date(2026, 11, 7, 10, 0, 0, 0, time.UTC)

	quota := quotaResult(auth.ID, "gpt-5")
	quota.ObservedAt = base.Add(10 * time.Second)
	if errMark := manager.MarkResult(context.Background(), quota); errMark != nil {
		t.Fatalf("MarkResult(quota) error = %v", errMark)
	}
	cooled, _ := manager.GetByID(auth.ID)
	state := cooled.ModelStates["gpt-5"]
	if state == nil || !state.Quota.Exceeded || state.Quota.BackoffLevel != 1 {
		t.Fatalf("expected quota cooldown after 429, got %+v", state)
	}
	if !state.LastObservedAt.Equal(quota.ObservedAt) {
		t.Fatalf("LastObservedAt = %v, want %v", state.LastObservedAt, quota.ObservedAt)
	}
	deadline := state.Quota.NextRecoverAt

	// An older success delivered late must not clear the newer cooldown.
	stale := Result{AuthID: auth.ID, Provider: "codex", Model: "gpt-5", Success: true, ObservedAt: base}
	if errMark := manager.MarkResult(context.Background(), stale); errMark != nil {
		t.Fatalf("MarkResult(stale success) error = %v", errMark)
	}
	afterStale, _ := manager.GetByID(auth.ID)
	if got := afterStale.ModelStates["gpt-5"]; !got.Quota.Exceeded || !got.Quota.NextRecoverAt.Equal(deadline) {
		t.Fatalf("stale success altered quota state: %+v", got)
	}
	if afterStale.Success != 1 {
		t.Fatalf("stale success must still count request stats, Success = %d", afterStale.Success)
	}

	// A redelivery of the same 429 must not escalate backoff or count again.
	replay := quota
	replay.SkipRequestStats = true
	if errMark := manager.MarkResult(context.Background(), replay); errMark != nil {
		t.Fatalf("MarkResult(replay) error = %v", errMark)
	}
	afterReplay, _ := manager.GetByID(auth.ID)
	if got := afterReplay.ModelStates["gpt-5"]; got.Quota.BackoffLevel != 1 || !got.Quota.NextRecoverAt.Equal(deadline) {
		t.Fatalf("replayed 429 altered quota state: %+v", got)
	}
	if afterReplay.Failed != 1 {
		t.Fatalf("replayed 429 must not count request stats, Failed = %d", afterReplay.Failed)
	}

	// A newer success clears the cooldown and advances the fence.
	newer := Result{AuthID: auth.ID, Provider: "codex", Model: "gpt-5", Success: true, ObservedAt: base.Add(20 * time.Second)}
	if errMark := manager.MarkResult(context.Background(), newer); errMark != nil {
		t.Fatalf("MarkResult(newer success) error = %v", errMark)
	}
	cleared, _ := manager.GetByID(auth.ID)
	if got := cleared.ModelStates["gpt-5"]; got.Quota.Exceeded || !got.LastObservedAt.Equal(newer.ObservedAt) {
		t.Fatalf("newer success did not clear quota or advance fence: %+v", got)
	}

	// Results without an event time are never fenced.
	untimed := quotaResult(auth.ID, "gpt-5")
	if errMark := manager.MarkResult(context.Background(), untimed); errMark != nil {
		t.Fatalf("MarkResult(untimed) error = %v", errMark)
	}
	final, _ := manager.GetByID(auth.ID)
	if got := final.ModelStates["gpt-5"]; !got.Quota.Exceeded {
		t.Fatalf("untimed 429 must apply, got %+v", got)
	}
}

func TestMarkResultInFlightSuccessDoesNotClearActiveCooldown(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	t.Run("502 retry-after cooldown preserved against earlier-started 200", func(t *testing.T) {
		manager := NewManager(nil, nil, nil)
		auth := &Auth{ID: "auth-inflight-502", Provider: "codex"}
		if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
			t.Fatalf("Register returned error: %v", errRegister)
		}

		failStarted := now.Add(-20 * time.Second)
		failObserved := failStarted.Add(800 * time.Millisecond)
		retryAfter := 338 * time.Second
		failResult := Result{
			AuthID:     auth.ID,
			Provider:   "codex",
			Model:      "gpt-6-luna",
			Success:    false,
			Error:      &Error{HTTPStatus: 502, Message: "server_is_overloaded"},
			RetryAfter: &retryAfter,
			StartedAt:  failStarted,
			ObservedAt: failObserved,
		}
		if errMark := manager.MarkResult(context.Background(), failResult); errMark != nil {
			t.Fatalf("MarkResult(502) error = %v", errMark)
		}
		cooled, _ := manager.GetByID(auth.ID)
		state := cooled.ModelStates["gpt-6-luna"]
		if state == nil || !state.Unavailable || !state.NextRetryAfter.Equal(failObserved.Add(retryAfter)) {
			t.Fatalf("expected 502 cooldown until %v, got %+v", failObserved.Add(retryAfter), state)
		}
		deadline := state.NextRetryAfter

		// An already-in-flight request started before the 502 finishes later with 200.
		inFlightSuccess := Result{
			AuthID:     auth.ID,
			Provider:   "codex",
			Model:      "gpt-6-luna",
			Success:    true,
			StartedAt:  failStarted.Add(-2 * time.Second),
			ObservedAt: failObserved.Add(15 * time.Second),
		}
		if errMark := manager.MarkResult(context.Background(), inFlightSuccess); errMark != nil {
			t.Fatalf("MarkResult(in-flight 200) error = %v", errMark)
		}
		afterInFlight, _ := manager.GetByID(auth.ID)
		got := afterInFlight.ModelStates["gpt-6-luna"]
		if got == nil || !got.Unavailable || !got.NextRetryAfter.Equal(deadline) {
			t.Fatalf("in-flight 200 cleared active 502 cooldown: %+v", got)
		}
		if !got.LastObservedAt.Equal(failObserved) {
			t.Fatalf("in-flight 200 advanced LastObservedAt to %v, want %v", got.LastObservedAt, failObserved)
		}
		if afterInFlight.Success != 1 {
			t.Fatalf("in-flight 200 must still count request stats, Success = %d", afterInFlight.Success)
		}

		// Boundary: a request started at the exact failure observation instant is also fenced.
		exactBoundary := Result{
			AuthID:     auth.ID,
			Provider:   "codex",
			Model:      "gpt-6-luna",
			Success:    true,
			StartedAt:  failObserved,
			ObservedAt: failObserved.Add(16 * time.Second),
		}
		if errMark := manager.MarkResult(context.Background(), exactBoundary); errMark != nil {
			t.Fatalf("MarkResult(boundary 200) error = %v", errMark)
		}
		afterBoundary, _ := manager.GetByID(auth.ID)
		if st := afterBoundary.ModelStates["gpt-6-luna"]; st == nil || !st.Unavailable || !st.NextRetryAfter.Equal(deadline) {
			t.Fatalf("boundary 200 cleared active 502 cooldown: %+v", st)
		}

		// A fresh request started strictly after the failure clears the cooldown.
		freshSuccess := Result{
			AuthID:     auth.ID,
			Provider:   "codex",
			Model:      "gpt-6-luna",
			Success:    true,
			StartedAt:  failObserved.Add(time.Second),
			ObservedAt: failObserved.Add(2 * time.Second),
		}
		if errMark := manager.MarkResult(context.Background(), freshSuccess); errMark != nil {
			t.Fatalf("MarkResult(fresh 200) error = %v", errMark)
		}
		cleared, _ := manager.GetByID(auth.ID)
		if st := cleared.ModelStates["gpt-6-luna"]; st == nil || st.Unavailable || !st.NextRetryAfter.IsZero() || !st.LastObservedAt.Equal(freshSuccess.ObservedAt) {
			t.Fatalf("fresh 200 did not clear cooldown or advance fence: %+v", st)
		}
	})

	t.Run("429 quota cooldown preserved against earlier-started 200", func(t *testing.T) {
		manager := NewManager(nil, nil, nil)
		auth := &Auth{ID: "auth-inflight-429", Provider: "codex"}
		if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
			t.Fatalf("Register returned error: %v", errRegister)
		}

		failObserved := now.Add(-15 * time.Second)
		retryAfter := 10 * time.Minute
		quota := quotaResult(auth.ID, "gpt-6.2-sol")
		quota.RetryAfter = &retryAfter
		quota.StartedAt = failObserved.Add(-500 * time.Millisecond)
		quota.ObservedAt = failObserved
		if errMark := manager.MarkResult(context.Background(), quota); errMark != nil {
			t.Fatalf("MarkResult(429) error = %v", errMark)
		}
		cooled, _ := manager.GetByID(auth.ID)
		deadline := cooled.ModelStates["gpt-6.2-sol"].NextRetryAfter

		inFlightSuccess := Result{
			AuthID:     auth.ID,
			Provider:   "codex",
			Model:      "gpt-6.2-sol",
			Success:    true,
			StartedAt:  failObserved.Add(-5 * time.Second),
			ObservedAt: failObserved.Add(10 * time.Second),
		}
		if errMark := manager.MarkResult(context.Background(), inFlightSuccess); errMark != nil {
			t.Fatalf("MarkResult(in-flight 200) error = %v", errMark)
		}
		after, _ := manager.GetByID(auth.ID)
		got := after.ModelStates["gpt-6.2-sol"]
		if got == nil || !got.Quota.Exceeded || !got.Unavailable || !got.NextRetryAfter.Equal(deadline) {
			t.Fatalf("in-flight 200 cleared active 429 cooldown: %+v", got)
		}
		if !got.LastObservedAt.Equal(failObserved) {
			t.Fatalf("LastObservedAt = %v, want %v", got.LastObservedAt, failObserved)
		}
	})

	t.Run("earlier-started 200 still clears already-expired cooldown", func(t *testing.T) {
		manager := NewManager(nil, nil, nil)
		failObserved := now.Add(-2 * time.Minute)
		expiredRetry := now.Add(-30 * time.Second)
		auth := &Auth{
			ID:       "auth-expired-502",
			Provider: "codex",
			Status:   StatusError,
			ModelStates: map[string]*ModelState{
				"gpt-6-luna": {
					Status:         StatusError,
					Unavailable:    true,
					NextRetryAfter: expiredRetry,
					LastObservedAt: failObserved,
				},
			},
		}
		if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
			t.Fatalf("Register returned error: %v", errRegister)
		}

		longStreamSuccess := Result{
			AuthID:     auth.ID,
			Provider:   "codex",
			Model:      "gpt-6-luna",
			Success:    true,
			StartedAt:  failObserved.Add(-5 * time.Second),
			ObservedAt: now.Add(-1 * time.Second),
		}
		if errMark := manager.MarkResult(context.Background(), longStreamSuccess); errMark != nil {
			t.Fatalf("MarkResult(200 after expiry) error = %v", errMark)
		}
		got, _ := manager.GetByID(auth.ID)
		st := got.ModelStates["gpt-6-luna"]
		if st == nil || st.Unavailable || st.Status != StatusActive {
			t.Fatalf("expected expired cooldown to clear, got %+v", st)
		}
	})
}
