package home

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	coreauth "github.com/router-for-me/CLIProxyAPIHome/internal/cliproxy/auth"
)

func newUsageResultTestRuntime(t *testing.T, auth *coreauth.Auth) *Runtime {
	t.Helper()
	manager := coreauth.NewManager(nil, nil, nil)
	if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
		t.Fatalf("Register(%s) error = %v", auth.ID, errRegister)
	}
	return &Runtime{coreManager: manager}
}

func TestRecordUsagePayloadUsesModelAsUpstreamKey(t *testing.T) {
	auth := &coreauth.Auth{
		ID:       "usage-model-auth",
		Index:    "usage-model-index",
		Provider: "gemini",
		Status:   coreauth.StatusActive,
	}
	rt := newUsageResultTestRuntime(t, auth)

	rt.RecordUsagePayload(context.Background(), `{
		"auth_index": "usage-model-index",
		"provider": "gemini",
		"model": "upstream-model",
		"alias": "alias-model",
		"failed": true,
		"fail": {
			"status_code": 429,
			"body": "quota exhausted"
		}
	}`)

	got, ok := rt.coreManager.GetByID(auth.ID)
	if !ok || got == nil {
		t.Fatalf("GetByID(%s) missing auth after usage payload", auth.ID)
	}
	state := got.ModelStates["upstream-model"]
	if state == nil {
		t.Fatalf("ModelStates[upstream-model] missing after usage payload: %#v", got.ModelStates)
	}
	if _, exists := got.ModelStates["alias-model"]; exists {
		t.Fatalf("ModelStates contains alias-model, want upstream model only: %#v", got.ModelStates)
	}
	if !state.Unavailable || !state.Quota.Exceeded || state.NextRetryAfter.IsZero() {
		t.Fatalf("ModelStates[upstream-model] = %#v, want 429 cooldown state", state)
	}
}

func TestLocalExecutorUsageLeavesHomeCredentialHealthUntouched(t *testing.T) {
	auth := &coreauth.Auth{
		ID: "local-acp-index-collision", Index: "slot-index", Provider: "antigravity", Status: coreauth.StatusActive,
	}
	rt := newUsageResultTestRuntime(t, auth)
	if err := rt.RecordUsagePayload(t.Context(), `{
		"auth_index":"slot-index","provider":"alpha","executor_type":"plugin:alpha","alias":"acp/team/local-model",
		"model":"local-model","failed":true,"fail":{"status_code":429,"body":"local slots exhausted"}
	}`); err != nil {
		t.Fatal(err)
	}
	got, ok := rt.coreManager.GetByID(auth.ID)
	if !ok || got.Unavailable || len(got.ModelStates) != 0 {
		t.Fatalf("local failure changed Home credential health: %#v", got)
	}
}

func TestRecordUsagePayloadUsesAntigravityQuotaResetTimestamp(t *testing.T) {
	auth := &coreauth.Auth{
		ID:       "usage-reset-timestamp-auth",
		Index:    "usage-reset-timestamp-index",
		Provider: "antigravity",
		Status:   coreauth.StatusActive,
	}
	rt := newUsageResultTestRuntime(t, auth)

	resetAt := time.Now().UTC().Add(45 * time.Minute).Truncate(time.Millisecond)
	body := fmt.Sprintf(`{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXHAUSTED","metadata":{"quotaResetTimeStamp":%q}},{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"2s"}]}}`, resetAt.Format(time.RFC3339Nano))
	encodedBody, errMarshal := json.Marshal(body)
	if errMarshal != nil {
		t.Fatalf("json.Marshal(error body) error = %v", errMarshal)
	}
	rt.RecordUsagePayload(context.Background(), fmt.Sprintf(`{
		"auth_index": "usage-reset-timestamp-index",
		"provider": "antigravity",
		"model": "gemini-3.7-flash-high",
		"failed": true,
		"fail": {
			"status_code": 429,
			"body": %s
		}
	}`, encodedBody))

	got, ok := rt.coreManager.GetByID(auth.ID)
	if !ok || got == nil {
		t.Fatalf("GetByID(%s) missing auth after usage payload", auth.ID)
	}
	state := got.ModelStates["gemini-3.7-flash-high"]
	if state == nil {
		t.Fatalf("ModelStates[gemini-3.7-flash-high] missing after usage payload: %#v", got.ModelStates)
	}
	if !state.NextRetryAfter.Equal(resetAt) {
		t.Fatalf("ModelStates[gemini-3.7-flash-high].NextRetryAfter = %v, want %v", state.NextRetryAfter, resetAt)
	}
	if !state.Quota.NextRecoverAt.Equal(state.NextRetryAfter) {
		t.Fatalf("Quota.NextRecoverAt = %v, want %v", state.Quota.NextRecoverAt, state.NextRetryAfter)
	}
	if state.Quota.BackoffLevel != 0 {
		t.Fatalf("Quota.BackoffLevel = %d, provider hint must keep the exponential level at zero", state.Quota.BackoffLevel)
	}
}

func TestRecordUsagePayloadUsesRetryDelayWhenAntigravityResetTimestampMissing(t *testing.T) {
	auth := &coreauth.Auth{
		ID:       "usage-missing-reset-timestamp-auth",
		Index:    "usage-missing-reset-timestamp-index",
		Provider: "antigravity",
		Status:   coreauth.StatusActive,
	}
	rt := newUsageResultTestRuntime(t, auth)

	before := time.Now()
	rt.RecordUsagePayload(context.Background(), `{
		"auth_index": "usage-missing-reset-timestamp-index",
		"provider": "antigravity",
		"model": "gemini-3.7-flash-high",
		"failed": true,
		"fail": {
			"status_code": 429,
			"body": "{\"error\":{\"code\":429,\"status\":\"RESOURCE_EXHAUSTED\",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\",\"reason\":\"QUOTA_EXHAUSTED\"},{\"@type\":\"type.googleapis.com/google.rpc.RetryInfo\",\"retryDelay\":\"45m\"}]}}"
		}
	}`)

	got, ok := rt.coreManager.GetByID(auth.ID)
	if !ok || got == nil {
		t.Fatalf("GetByID(%s) missing auth after usage payload", auth.ID)
	}
	state := got.ModelStates["gemini-3.7-flash-high"]
	if state == nil {
		t.Fatalf("ModelStates[gemini-3.7-flash-high] missing after usage payload: %#v", got.ModelStates)
	}
	delay := state.NextRetryAfter.Sub(before)
	if delay < 45*time.Minute || delay > 46*time.Minute {
		t.Fatalf("ModelStates[gemini-3.7-flash-high].NextRetryAfter delay = %v, want retryDelay", delay)
	}
	if state.Quota.BackoffLevel != 0 {
		t.Fatalf("Quota.BackoffLevel = %d, provider hint must keep the exponential level at zero", state.Quota.BackoffLevel)
	}
}

func TestRecordUsagePayloadUsesCodexQuotaResetTimestamp(t *testing.T) {
	auth := &coreauth.Auth{
		ID:       "usage-codex-reset-auth",
		Index:    "usage-codex-reset-index",
		Provider: "codex",
		Status:   coreauth.StatusActive,
	}
	rt := newUsageResultTestRuntime(t, auth)

	resetAt := time.Now().UTC().Add(72 * time.Hour).Truncate(time.Second)
	body := fmt.Sprintf(`{"error":{"type":"usage_limit_reached","message":"The usage limit has been reached","resets_at":%d,"resets_in_seconds":30}}`, resetAt.Unix())
	encodedBody, errMarshal := json.Marshal(body)
	if errMarshal != nil {
		t.Fatalf("json.Marshal(error body) error = %v", errMarshal)
	}
	rt.RecordUsagePayload(context.Background(), fmt.Sprintf(`{
		"auth_index": "usage-codex-reset-index",
		"provider": "codex",
		"model": "gpt-5",
		"failed": true,
		"fail": {
			"status_code": 429,
			"body": %s
		}
	}`, encodedBody))

	got, ok := rt.coreManager.GetByID(auth.ID)
	if !ok || got == nil {
		t.Fatalf("GetByID(%s) missing auth after usage payload", auth.ID)
	}
	state := got.ModelStates["gpt-5"]
	if state == nil {
		t.Fatalf("ModelStates[gpt-5] missing after usage payload: %#v", got.ModelStates)
	}
	if !state.NextRetryAfter.Equal(resetAt) {
		t.Fatalf("ModelStates[gpt-5].NextRetryAfter = %v, want %v", state.NextRetryAfter, resetAt)
	}
	if !state.Quota.NextRecoverAt.Equal(state.NextRetryAfter) {
		t.Fatalf("Quota.NextRecoverAt = %v, want %v", state.Quota.NextRecoverAt, state.NextRetryAfter)
	}
	if state.Quota.BackoffLevel != 0 {
		t.Fatalf("Quota.BackoffLevel = %d, provider hint must keep the exponential level at zero", state.Quota.BackoffLevel)
	}
}

func TestRecordUsagePayloadUsesRetryDelayWhenCodexResetTimestampMissing(t *testing.T) {
	auth := &coreauth.Auth{
		ID:       "usage-codex-relative-auth",
		Index:    "usage-codex-relative-index",
		Provider: "codex",
		Status:   coreauth.StatusActive,
	}
	rt := newUsageResultTestRuntime(t, auth)

	before := time.Now()
	rt.RecordUsagePayload(context.Background(), `{
		"auth_index": "usage-codex-relative-index",
		"provider": "codex",
		"model": "gpt-5",
		"failed": true,
		"fail": {
			"status_code": 429,
			"body": "{\"error\":{\"type\":\"usage_limit_reached\",\"message\":\"The usage limit has been reached\",\"resets_in_seconds\":7200}}"
		}
	}`)

	got, ok := rt.coreManager.GetByID(auth.ID)
	if !ok || got == nil {
		t.Fatalf("GetByID(%s) missing auth after usage payload", auth.ID)
	}
	state := got.ModelStates["gpt-5"]
	if state == nil {
		t.Fatalf("ModelStates[gpt-5] missing after usage payload: %#v", got.ModelStates)
	}
	delay := state.NextRetryAfter.Sub(before)
	if delay < 119*time.Minute || delay > 121*time.Minute {
		t.Fatalf("ModelStates[gpt-5].NextRetryAfter delay = %v, want ~2h", delay)
	}
	if state.Quota.BackoffLevel != 0 {
		t.Fatalf("Quota.BackoffLevel = %d, provider hint must keep the exponential level at zero", state.Quota.BackoffLevel)
	}
}

func TestRecordUsagePayloadTransientCodexRateLimitKeepsExponentialBackoff(t *testing.T) {
	auth := &coreauth.Auth{
		ID:       "usage-codex-transient-auth",
		Index:    "usage-codex-transient-index",
		Provider: "codex",
		Status:   coreauth.StatusActive,
	}
	rt := newUsageResultTestRuntime(t, auth)

	before := time.Now()
	rt.RecordUsagePayload(context.Background(), `{
		"auth_index": "usage-codex-transient-index",
		"provider": "codex",
		"model": "gpt-5",
		"failed": true,
		"fail": {
			"status_code": 429,
			"body": "{\"error\":{\"type\":\"rate_limit_error\",\"resets_in_seconds\":999999}}"
		}
	}`)

	got, ok := rt.coreManager.GetByID(auth.ID)
	if !ok || got == nil {
		t.Fatalf("GetByID(%s) missing auth after usage payload", auth.ID)
	}
	state := got.ModelStates["gpt-5"]
	if state == nil {
		t.Fatalf("ModelStates[gpt-5] missing after usage payload: %#v", got.ModelStates)
	}
	delay := state.NextRetryAfter.Sub(before)
	if delay < 500*time.Millisecond || delay > 3*time.Second {
		t.Fatalf("ModelStates[gpt-5].NextRetryAfter delay = %v, want first exponential backoff (1s)", delay)
	}
	if state.Quota.BackoffLevel != 1 {
		t.Fatalf("Quota.BackoffLevel = %d, want first exponential level", state.Quota.BackoffLevel)
	}
}

func TestRecordUsagePayloadHonorsLongCodexReset(t *testing.T) {
	auth := &coreauth.Auth{
		ID:       "usage-codex-horizon-auth",
		Index:    "usage-codex-horizon-index",
		Provider: "codex",
		Status:   coreauth.StatusActive,
	}
	rt := newUsageResultTestRuntime(t, auth)

	farFuture := time.Now().UTC().Truncate(time.Second).Add(90 * 24 * time.Hour)
	rt.RecordUsagePayload(context.Background(), fmt.Sprintf(`{
		"auth_index": "usage-codex-horizon-index",
		"provider": "codex",
		"model": "gpt-5",
		"failed": true,
		"fail": {
			"status_code": 429,
			"body": "{\"error\":{\"type\":\"usage_limit_reached\",\"resets_at\":%d,\"resets_in_seconds\":7776000}}"
		}
	}`, farFuture.Unix()))

	got, ok := rt.coreManager.GetByID(auth.ID)
	if !ok || got == nil {
		t.Fatalf("GetByID(%s) missing auth after usage payload", auth.ID)
	}
	state := got.ModelStates["gpt-5"]
	if state == nil {
		t.Fatalf("ModelStates[gpt-5] missing after usage payload: %#v", got.ModelStates)
	}
	if !state.NextRetryAfter.Equal(farFuture) || state.Quota.BackoffLevel != 0 {
		t.Fatalf("long Codex reset = %v, level %d; want %v, 0", state.NextRetryAfter, state.Quota.BackoffLevel, farFuture)
	}
}

func TestRecordUsagePayloadIgnoresUnauthorizedFromOlderToken(t *testing.T) {
	auth := &coreauth.Auth{
		ID:       "usage-stale-auth",
		Index:    "usage-stale-index",
		Provider: "codex",
		Status:   coreauth.StatusActive,
		Metadata: map[string]any{"access_token": "current-access-token"},
	}
	rt := newUsageResultTestRuntime(t, auth)
	oldHash := coreauth.AccessTokenSHA256(&coreauth.Auth{Metadata: map[string]any{"access_token": "old-access-token"}})

	rt.RecordUsagePayload(context.Background(), `{
		"auth_index": "usage-stale-index",
		"provider": "codex",
		"model": "gpt-5",
		"access_token_sha256": "`+oldHash+`",
		"failed": true,
		"fail": {"status_code": 401, "body": "expired access token"}
	}`)

	got, ok := rt.coreManager.GetByID(auth.ID)
	if !ok || got == nil {
		t.Fatalf("GetByID(%s) missing auth after usage payload", auth.ID)
	}
	if state := got.ModelStates["gpt-5"]; state != nil && state.Unavailable {
		t.Fatalf("late 401 from an older token changed current state: %#v", state)
	}
}

func TestRecordUsagePayloadIgnoresMissingModel(t *testing.T) {
	auth := &coreauth.Auth{
		ID:       "usage-missing-model-auth",
		Index:    "usage-missing-model-index",
		Provider: "gemini",
		Status:   coreauth.StatusActive,
	}
	rt := newUsageResultTestRuntime(t, auth)

	rt.RecordUsagePayload(context.Background(), `{
		"auth_index": "usage-missing-model-index",
		"provider": "gemini",
		"failed": true,
		"fail": {"status_code": 429, "body": "quota exhausted"}
	}`)

	got, ok := rt.coreManager.GetByID(auth.ID)
	if !ok || got == nil {
		t.Fatalf("GetByID(%s) missing auth", auth.ID)
	}
	if len(got.ModelStates) != 0 || got.Status != coreauth.StatusActive || got.Unavailable || got.Quota.Exceeded {
		t.Fatalf("auth changed for model-less result: %#v", got)
	}
}

func TestRecordUsagePayloadIgnoresAliasWithoutModel(t *testing.T) {
	auth := &coreauth.Auth{
		ID:       "usage-alias-auth",
		Index:    "usage-alias-index",
		Provider: "gemini",
		Status:   coreauth.StatusActive,
	}
	rt := newUsageResultTestRuntime(t, auth)

	rt.RecordUsagePayload(context.Background(), `{
		"auth_index": "usage-alias-index",
		"provider": "gemini",
		"model": "",
		"alias": "alias-model",
		"failed": true,
		"fail": {
			"status_code": 429,
			"body": "quota exhausted"
		}
	}`)

	got, ok := rt.coreManager.GetByID(auth.ID)
	if !ok || got == nil {
		t.Fatalf("GetByID(%s) missing auth after usage payload", auth.ID)
	}
	if len(got.ModelStates) != 0 || got.Status != coreauth.StatusActive || got.Unavailable || got.Quota.Exceeded {
		t.Fatalf("alias-only result changed auth: %#v", got)
	}
}

func TestRecordUsagePayloadStreamTruncatedDoesNotCooldown(t *testing.T) {
	auth := &coreauth.Auth{
		ID:       "usage-truncated-auth",
		Index:    "usage-truncated-index",
		Provider: "gemini",
		Status:   coreauth.StatusActive,
	}
	rt := newUsageResultTestRuntime(t, auth)

	rt.RecordUsagePayload(context.Background(), `{
		"auth_index": "usage-truncated-index",
		"provider": "gemini",
		"model": "gemini-3.1-pro-preview",
		"failed": true,
		"fail": {
			"status_code": 502,
			"body": "upstream stream closed before finishReason",
			"code": "stream_truncated"
		}
	}`)

	got, ok := rt.coreManager.GetByID(auth.ID)
	if !ok || got == nil {
		t.Fatalf("GetByID(%s) missing auth after usage payload", auth.ID)
	}
	state := got.ModelStates["gemini-3.1-pro-preview"]
	if state == nil {
		t.Fatalf("ModelStates missing after truncated usage payload: %#v", got.ModelStates)
	}
	if state.Unavailable || !state.NextRetryAfter.IsZero() {
		t.Fatalf("truncated stream cooled the model: unavailable=%t next_retry_after=%v", state.Unavailable, state.NextRetryAfter)
	}
	if got.Unavailable {
		t.Fatal("truncated stream marked auth unavailable")
	}
}

func TestRecordUsagePayloadPlain502StillCooldowns(t *testing.T) {
	auth := &coreauth.Auth{
		ID:       "usage-plain-502-auth",
		Index:    "usage-plain-502-index",
		Provider: "gemini",
		Status:   coreauth.StatusActive,
	}
	rt := newUsageResultTestRuntime(t, auth)

	rt.RecordUsagePayload(context.Background(), `{
		"auth_index": "usage-plain-502-index",
		"provider": "gemini",
		"model": "gemini-3.1-pro-preview",
		"failed": true,
		"fail": {
			"status_code": 502,
			"body": "upstream stream closed before finishReason"
		}
	}`)

	got, ok := rt.coreManager.GetByID(auth.ID)
	if !ok || got == nil {
		t.Fatalf("GetByID(%s) missing auth after usage payload", auth.ID)
	}
	state := got.ModelStates["gemini-3.1-pro-preview"]
	if state == nil || !state.Unavailable || state.NextRetryAfter.IsZero() {
		t.Fatalf("plain 502 must keep cooldown, state=%#v", state)
	}
}

func TestUsageSelectionCompletesOnlyMatchingProbe(t *testing.T) {
	a := &coreauth.Auth{ID: "usage-probe", Index: "usage-probe", Provider: "codex", Status: coreauth.StatusActive,
		ModelStates: map[string]*coreauth.ModelState{"sol": {OverloadLevel: 1, ProbeID: "probe:current", ProbeUntil: time.Now().Add(time.Minute)}},
	}
	rt := newUsageResultTestRuntime(t, a)
	t.Cleanup(rt.coreManager.Shutdown)
	for _, id := range []string{"probe:previous", "probe:current"} {
		payload := fmt.Sprintf(`{"auth_index":"usage-probe","provider":"codex","model":"sol","selection_id":%q}`, id)
		if err := rt.RecordUsagePayload(context.Background(), payload); err != nil {
			t.Fatal(err)
		}
		got, _ := rt.coreManager.GetByID(a.ID)
		if got.ModelStates["sol"].ProbeUntil.IsZero() != (id == "probe:current") {
			t.Fatalf("unexpected probe state after %s: %+v", id, got.ModelStates["sol"])
		}
	}
}

func TestRecordUsagePayloadInFlight200DoesNotClear502RetryAfterCooldown(t *testing.T) {
	auth := &coreauth.Auth{
		ID:       "usage-inflight-502-auth",
		Index:    "usage-inflight-502-index",
		Provider: "codex",
		Status:   coreauth.StatusActive,
	}
	rt := newUsageResultTestRuntime(t, auth)

	base := time.Now().UTC().Add(-30 * time.Second).Truncate(time.Millisecond)
	inFlightStarted := base
	failStarted := base.Add(1500 * time.Millisecond)
	failLatencyMS := int64(822)
	failObserved := failStarted.Add(time.Duration(failLatencyMS) * time.Millisecond)

	// 1. Fast 502 server_is_overloaded with retry-after: 338s establishes cooldown.
	errFail := rt.RecordUsagePayload(context.Background(), fmt.Sprintf(`{
		"timestamp": %q,
		"latency_ms": %d,
		"auth_index": "usage-inflight-502-index",
		"provider": "codex",
		"model": "gpt-6-luna",
		"failed": true,
		"fail": {
			"status_code": 502,
			"body": "{\"error\":{\"message\":\"Our servers are currently overloaded. Please try again later.\",\"type\":\"service_unavailable_error\",\"code\":\"server_is_overloaded\",\"headers\":{\"retry-after\":\"338\",\"retry-after-ms\":\"338000\"}}}"
		}
	}`, failStarted.Format(time.RFC3339Nano), failLatencyMS))
	if errFail != nil {
		t.Fatalf("RecordUsagePayload(502) error = %v", errFail)
	}

	cooled, _ := rt.coreManager.GetByID(auth.ID)
	wantDeadline := failObserved.Add(5 * time.Minute)
	if st := cooled.ModelStates["gpt-6-luna"]; st == nil || !st.Unavailable || !st.NextRetryAfter.Equal(wantDeadline) {
		t.Fatalf("expected 5m 502 overload cooldown until %v, got %#v", wantDeadline, st)
	}

	// 2. Earlier-started streaming 200 completes 15s later and must NOT clear cooldown.
	errInFlight := rt.RecordUsagePayload(context.Background(), fmt.Sprintf(`{
		"timestamp": %q,
		"latency_ms": 17733,
		"auth_index": "usage-inflight-502-index",
		"provider": "codex",
		"model": "gpt-6-luna",
		"failed": false
	}`, inFlightStarted.Format(time.RFC3339Nano)))
	if errInFlight != nil {
		t.Fatalf("RecordUsagePayload(in-flight 200) error = %v", errInFlight)
	}

	afterInFlight, _ := rt.coreManager.GetByID(auth.ID)
	if st := afterInFlight.ModelStates["gpt-6-luna"]; st == nil || !st.Unavailable || !st.NextRetryAfter.Equal(wantDeadline) {
		t.Fatalf("in-flight 200 cleared 502 retry-after cooldown: %#v", st)
	}

	// 3. A newer request started strictly after failObserved DOES clear cooldown.
	freshStarted := failObserved.Add(2 * time.Second)
	errFresh := rt.RecordUsagePayload(context.Background(), fmt.Sprintf(`{
		"timestamp": %q,
		"latency_ms": 500,
		"auth_index": "usage-inflight-502-index",
		"provider": "codex",
		"model": "gpt-6-luna",
		"failed": false
	}`, freshStarted.Format(time.RFC3339Nano)))
	if errFresh != nil {
		t.Fatalf("RecordUsagePayload(fresh 200) error = %v", errFresh)
	}

	cleared, _ := rt.coreManager.GetByID(auth.ID)
	if st := cleared.ModelStates["gpt-6-luna"]; st == nil || st.Unavailable || !st.NextRetryAfter.IsZero() {
		t.Fatalf("fresh 200 did not clear cooldown: %#v", st)
	}
}

func TestRecordUsagePayloadCodexRouteLimitRestsForUpstreamHint(t *testing.T) {
	auth := &coreauth.Auth{ID: "usage-codex-route-auth", Index: "usage-codex-route-index", Provider: "codex", Status: coreauth.StatusActive}
	rt := newUsageResultTestRuntime(t, auth)

	before := time.Now()
	for _, model := range []string{"gpt-6-astra", "gpt-6.2-sol"} {
		if err := rt.RecordUsagePayload(context.Background(), `{
			"auth_index": "usage-codex-route-index",
			"provider": "codex",
			"model": "`+model+`",
			"failed": true,
			"fail": {
				"status_code": 429,
				"retry_after_ns": 51000000000,
				"body": "{\"detail\":\"Rate limit exceeded\",\"error\":{\"code\":\"route_rate_limit_exceeded\",\"message\":\"Rate limit exceeded\"}}"
			}
		}`); err != nil {
			t.Fatal(err)
		}
	}

	got, ok := rt.coreManager.GetByID(auth.ID)
	if !ok || got == nil || !got.Quota.Exceeded {
		t.Fatalf("auth after two route limits = %#v, want a credential-wide cooldown", got)
	}
	if rest := got.Quota.NextRecoverAt.Sub(before); rest < 50*time.Second || rest > 55*time.Second {
		t.Fatalf("credential rests %v, want the upstream's 51s", rest)
	}
}
