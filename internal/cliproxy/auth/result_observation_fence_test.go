package auth

import (
	"context"
	"testing"
	"time"
)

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
