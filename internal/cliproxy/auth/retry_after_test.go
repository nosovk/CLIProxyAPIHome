package auth

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestParseUsageRetryHintsOverloadJSONHeaders(t *testing.T) {
	cases := []struct {
		name      string
		status    int
		body      string
		wantDelay time.Duration
		wantNil   bool
	}{
		{
			name:      "codex_502_server_is_overloaded_with_retry_after_ms",
			status:    http.StatusBadGateway,
			body:      `{"error":{"type":"service_unavailable_error","code":"server_is_overloaded","headers":{"retry-after":"319","retry-after-ms":"319500"},"message":"Our servers are currently overloaded."},"sequence_number":3}`,
			wantDelay: 319500 * time.Millisecond,
		},
		{
			name:      "codex_503_case_insensitive_retry_after",
			status:    http.StatusServiceUnavailable,
			body:      `{"error":{"type":"service_unavailable_error","code":"server_is_overloaded","headers":{"Retry-After":"351"}}}`,
			wantDelay: 351 * time.Second,
		},
		{
			name:      "response_failed_nested_headers",
			status:    http.StatusBadGateway,
			body:      `{"type":"response.failed","response":{"error":{"code":"server_is_overloaded","headers":{"retry-after":"326"}}}}`,
			wantDelay: 326 * time.Second,
		},
		{
			name:      "inner_error_headers_precede_outer_headers",
			status:    http.StatusServiceUnavailable,
			body:      `{"headers":{"retry-after":"120"},"error":{"headers":{"retry-after":"340"}}}`,
			wantDelay: 340 * time.Second,
		},
		{
			name:      "outer_headers_fallback",
			status:    http.StatusGatewayTimeout,
			body:      `{"headers":{"retry-after":"180"}}`,
			wantDelay: 180 * time.Second,
		},
		{
			name:      "fractional_milliseconds_parsed",
			status:    http.StatusServiceUnavailable,
			body:      `{"error":{"headers":{"retry-after-ms":120000.5}}}`,
			wantDelay: 120000*time.Millisecond + 500*time.Microsecond,
		},
		{
			name:      "long_numeric_503_clamped_instead_of_discarded",
			status:    http.StatusServiceUnavailable,
			body:      `{"error":{"headers":{"retry-after":"5270400"}}}`,
			wantDelay: transientRetryAfterMaxHorizon,
		},
		{
			name:      "codex_429_stale_reset_falls_back_to_retry_after_header",
			status:    http.StatusTooManyRequests,
			body:      `{"error":{"type":"usage_limit_reached","resets_at":1,"headers":{"retry-after":"300"}}}`,
			wantDelay: 300 * time.Second,
		},
		{
			name:    "invalid_retry_after_ignored",
			status:  http.StatusServiceUnavailable,
			body:    `{"error":{"headers":{"retry-after":"soon"}}}`,
			wantNil: true,
		},
		{
			name:    "non_retryable_status_ignored",
			status:  http.StatusBadRequest,
			body:    `{"error":{"headers":{"retry-after":"300"}}}`,
			wantNil: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			delay, resetAt := parseUsageRetryHints("codex", tc.body, tc.status)
			if tc.wantNil {
				if delay != nil || resetAt != nil {
					t.Fatalf("parseUsageRetryHints() = (%v, %v), want (nil, nil)", delay, resetAt)
				}
				return
			}
			if delay == nil || *delay != tc.wantDelay {
				t.Fatalf("parseUsageRetryHints() delay = %v, want %v", delay, tc.wantDelay)
			}
		})
	}

	t.Run("http_date_retry_after", func(t *testing.T) {
		target := time.Date(2026, 12, 10, 15, 30, 0, 0, time.UTC)
		body := `{"error":{"headers":{"Retry-After":"` + target.Format(http.TimeFormat) + `"}}}`
		delay, resetAt := parseUsageRetryHints("codex", body, http.StatusServiceUnavailable)
		if delay != nil || resetAt == nil || !resetAt.Equal(target) {
			t.Fatalf("parseUsageRetryHints(http-date) = (%v, %v), want (nil, %v)", delay, resetAt, target)
		}
	})

	t.Run("codex_429_valid_provider_hint_outranks_header_http_date", func(t *testing.T) {
		soonDate := time.Now().UTC().Add(10 * time.Second).Format(http.TimeFormat)
		body := `{"error":{"type":"usage_limit_reached","resets_in_seconds":300,"headers":{"Retry-After":"` + soonDate + `"}}}`
		delay, resetAt := parseUsageRetryHints("codex", body, http.StatusTooManyRequests)
		if resetAt != nil || delay == nil || *delay != 300*time.Second {
			t.Fatalf("parseUsageRetryHints(provider vs header) = (%v, %v), want (300s, nil)", delay, resetAt)
		}
	})

	t.Run("claude_429_header_retry_after_reaches_quota_cooldown", func(t *testing.T) {
		now := time.Date(2026, 12, 10, 14, 0, 0, 0, time.UTC)
		body := `{"type":"error","error":{"type":"rate_limit_error","headers":{"retry-after":"300"}}}`
		res := NewUsageResult("claude-auth", "claude", "claude-opus-5-5", http.StatusTooManyRequests, body)
		deadline, _ := quotaCooldownAfterFailure(QuotaState{}, now, res)
		want := now.Add(300 * time.Second)
		if !deadline.Equal(want) {
			t.Fatalf("claude 429 deadline = %v, want %v", deadline, want)
		}
	})
}

func TestTransient5xxHonorsCodexOverloadRetryAfterAndBounds(t *testing.T) {
	now := time.Date(2026, 12, 10, 14, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, provider, body string
		status               int
		want                 time.Duration
	}{
		{"capacity_without_hint", "codex", `{"error":{"code":"server_is_overloaded"}}`, 502, codexOverloadCooldown},
		{"nested_short_hint", "codex", `{"response":{"error":{"code":"server_is_overloaded","headers":{"retry-after":"3"}}}}`, 503, codexOverloadCooldown},
		{"longer_hint", "codex", `{"error":{"code":"server_is_overloaded","headers":{"retry-after":"35"}}}`, 502, codexOverloadCooldown},
		{"generic_failure", "codex", `{"error":{"message":"server_is_overloaded"}}`, 502, time.Minute},
		{"other_provider", "claude", `{"error":{"code":"server_is_overloaded"}}`, 503, time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := NewUsageResult("cred", tc.provider, "model", tc.status, tc.body)
			got := transientCooldownAfterFailure(time.Time{}, now, res)
			if got.Sub(now) != tc.want {
				t.Fatalf("cooldown = %v, want %v", got.Sub(now), tc.want)
			}
			later := now.Add(6 * time.Minute)
			if !transientCooldownAfterFailure(later, now, res).Equal(later) {
				t.Fatal("shortened an active cooldown")
			}
		})
	}

	t.Run("codex_502_overload_sets_fixed_cooldown", func(t *testing.T) {
		body := `{"error":{"type":"service_unavailable_error","code":"server_is_overloaded","headers":{"retry-after":"351","retry-after-ms":"351000"},"message":"Our servers are currently overloaded."}}`
		res := NewUsageResult("cred-codex", "codex", "gpt-6.2-sol", http.StatusBadGateway, body)
		res.AuthID = "cred-codex"
		res.ObservedAt = now

		mgr := NewManager(nil, &FillFirstSelector{}, nil)
		auth := &Auth{ID: "cred-codex", Index: "cred-codex", Provider: "codex", Status: StatusActive}
		mgr.applyResultTransition(auth, res, "gpt-6.2-sol", now, false)

		state := auth.ModelStates["gpt-6.2-sol"]
		if state == nil || !state.Unavailable {
			t.Fatalf("model state = %#v, want unavailable", state)
		}
		want := now.Add(codexOverloadCooldown)
		if !state.NextRetryAfter.Equal(want) {
			t.Fatalf("NextRetryAfter = %v, want %v", state.NextRetryAfter, want)
		}
	})

	t.Run("redelivered_event_anchors_to_observed_at", func(t *testing.T) {
		observedAt := now.Add(-2 * time.Minute)
		delay := 350 * time.Second
		res := Result{
			AuthID:     "cred-codex",
			Provider:   "codex",
			Model:      "gpt-6.2-sol",
			ObservedAt: observedAt,
			RetryAfter: &delay,
			Error:      &Error{HTTPStatus: http.StatusServiceUnavailable, Message: "overloaded"},
		}
		got := transientCooldownAfterFailure(time.Time{}, now, res)
		want := observedAt.Add(delay).UTC()
		if !got.Equal(want) {
			t.Fatalf("transientCooldownAfterFailure() = %v, want %v", got, want)
		}

		// HTTP-date cap is also anchored to ObservedAt so late redelivery cannot extend the cap.
		lateObservedAt := now.Add(-30 * time.Minute)
		farReset := lateObservedAt.Add(3 * time.Hour)
		gotResetCap := transientCooldownAfterFailure(time.Time{}, now, Result{
			ObservedAt: lateObservedAt,
			ResetAt:    &farReset,
		})
		wantResetCap := lateObservedAt.Add(transientRetryAfterMaxHorizon).UTC()
		if !gotResetCap.Equal(wantResetCap) {
			t.Fatalf("transientCooldownAfterFailure(resetAt cap) = %v, want %v", gotResetCap, wantResetCap)
		}
	})

	t.Run("caps_excessive_retry_after_and_preserves_1m_floor", func(t *testing.T) {
		huge := 24 * time.Hour
		gotHuge := transientCooldownAfterFailure(time.Time{}, now, Result{RetryAfter: &huge})
		wantCap := now.Add(transientRetryAfterMaxHorizon).UTC()
		if !gotHuge.Equal(wantCap) {
			t.Fatalf("capped deadline = %v, want %v", gotHuge, wantCap)
		}

		tiny := 5 * time.Second
		gotTiny := transientCooldownAfterFailure(time.Time{}, now, Result{RetryAfter: &tiny})
		wantFloor := now.Add(time.Minute).UTC()
		if !gotTiny.Equal(wantFloor) {
			t.Fatalf("floor deadline = %v, want %v", gotTiny, wantFloor)
		}
	})

	t.Run("never_shortens_existing_longer_cooldown", func(t *testing.T) {
		existing := now.Add(10 * time.Minute).UTC()
		shorter := 3 * time.Minute
		got := transientCooldownAfterFailure(existing, now, Result{RetryAfter: &shorter})
		if !got.Equal(existing) {
			t.Fatalf("deadline = %v, want preserved %v", got, existing)
		}
	})

	t.Run("disable_cooling_still_suppresses_cooldown", func(t *testing.T) {
		body := `{"error":{"code":"server_is_overloaded","headers":{"retry-after":"351"}}}`
		res := NewUsageResult("cred-codex", "codex", "gpt-6.2-sol", http.StatusServiceUnavailable, body)
		res.AuthID = "cred-codex"
		mgr := NewManager(nil, &FillFirstSelector{}, nil)
		auth := &Auth{ID: "cred-codex", Index: "cred-codex", Provider: "codex", Status: StatusActive}
		mgr.applyResultTransition(auth, res, "gpt-6.2-sol", now, true)
		if !auth.ModelStates["gpt-6.2-sol"].NextRetryAfter.IsZero() {
			t.Fatalf("disableCooling=true set NextRetryAfter = %v, want zero", auth.ModelStates["gpt-6.2-sol"].NextRetryAfter)
		}
	})

	t.Run("mark_result_blocks_overloaded_credential_for_retry_after", func(t *testing.T) {
		mgr := NewManager(nil, &FillFirstSelector{}, nil)
		auth := &Auth{ID: "cred-codex", Index: "cred-codex", Provider: "codex", Status: StatusActive}
		if _, errReg := mgr.Register(context.Background(), auth); errReg != nil {
			t.Fatal(errReg)
		}
		body := `{"error":{"type":"service_unavailable_error","code":"server_is_overloaded","headers":{"retry-after":"360","retry-after-ms":"360000"}}}`
		res := NewUsageResult(auth.ID, "codex", "gpt-6.2-sol", http.StatusBadGateway, body)
		res.AuthID = auth.ID
		if errMark := mgr.MarkResult(context.Background(), res); errMark != nil {
			t.Fatalf("MarkResult() error = %v", errMark)
		}
		updated, ok := mgr.GetByID(auth.ID)
		if !ok || updated == nil {
			t.Fatal("credential missing after MarkResult")
		}
		blocked, _, next := isAuthBlockedForModel(updated, "gpt-6.2-sol", time.Now().Add(2*time.Minute))
		if !blocked || next.IsZero() {
			t.Fatalf("expected credential to stay blocked 2m after 360s overload retry-after (blocked=%v next=%v)", blocked, next)
		}
	})
}
