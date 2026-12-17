package auth

import (
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/tidwall/gjson"
)

const (
	providerQuotaHintMaxHorizon   = 60 * 24 * time.Hour
	transientRetryAfterMaxHorizon = time.Hour
	transientRetryAfterFloor      = time.Minute
	codexOverloadCooldown         = 5 * time.Minute
)

func isTransientOverloadStatus(status int) bool {
	return status == http.StatusBadGateway || status == http.StatusServiceUnavailable
}

func isTransientRetryStatus(status int) bool {
	switch status {
	case http.StatusRequestTimeout, http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

func isOverloadError(err *Error) bool {
	if err == nil || !isTransientOverloadStatus(statusCodeFromResult(err)) {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(err.Code), "server_is_overloaded") {
		return true
	}
	return gjson.Get(err.Message, "error.code").String() == "server_is_overloaded" ||
		gjson.Get(err.Message, "response.error.code").String() == "server_is_overloaded"
}

func isCodexOverload(result Result) bool {
	return strings.EqualFold(result.Provider, "codex") && isOverloadError(result.Error)
}

// transientCooldownAfterFailure honors bounded Retry-After hints without
// shortening an open cooldown. A Codex overload always cools the model for a
// fixed window: short upstream hints caused immediate re-overloads.
func transientCooldownAfterFailure(currentNextRetry time.Time, now time.Time, result Result) time.Time {
	hintAnchor := now
	if !result.ObservedAt.IsZero() && result.ObservedAt.Before(now) {
		hintAnchor = result.ObservedAt
	}
	if isCodexOverload(result) {
		deadline := hintAnchor.Add(codexOverloadCooldown)
		if currentNextRetry.After(deadline) && currentNextRetry.Sub(now) <= providerQuotaHintMaxHorizon {
			deadline = currentNextRetry
		}
		return deadline.UTC()
	}

	deadline := now.Add(transientRetryAfterFloor)
	if result.RetryAfter != nil && *result.RetryAfter > 0 {
		delay := *result.RetryAfter
		if delay > transientRetryAfterMaxHorizon {
			delay = transientRetryAfterMaxHorizon
		}
		if hinted := hintAnchor.Add(delay); hinted.After(deadline) {
			deadline = hinted
		}
	}
	if result.ResetAt != nil && result.ResetAt.After(now) {
		resetDeadline := result.ResetAt.UTC()
		if maxDeadline := hintAnchor.Add(transientRetryAfterMaxHorizon); resetDeadline.After(maxDeadline) {
			resetDeadline = maxDeadline
		}
		if resetDeadline.After(deadline) {
			deadline = resetDeadline
		}
	}
	if currentNextRetry.After(deadline) && currentNextRetry.Sub(now) <= providerQuotaHintMaxHorizon {
		deadline = currentNextRetry
	}
	return deadline.UTC()
}

// prepareTransientRetryHint turns the bounded transient deadline into the
// relative hint the SDK applies from the event time. The SDK otherwise uses a
// hint verbatim, without the floor, the cap, the fixed Codex overload window,
// or the guarantee that an open cooldown is never shortened.
func prepareTransientRetryHint(auth *Auth, result *Result, resultModel string, now time.Time, disableCooling bool) {
	if auth == nil || result == nil || result.Success || result.Error == nil || disableCooling ||
		result.RequestScoped() || isForceCooldownResultError(result.Error) || !isTransientRetryStatus(statusCodeFromResult(result.Error)) {
		return
	}
	var current time.Time
	if state := auth.ModelStates[resultModel]; state != nil && state.Unavailable {
		current = state.NextRetryAfter
	}
	at := result.eventTime(now)
	deadline := transientCooldownAfterFailure(current, now, *result)
	delay := deadline.Sub(at)
	if delay <= 0 {
		return
	}
	result.RetryAfter = &delay
	result.ResetAt = nil
}

// parseUsageRetryHints extracts provider quota hints and Retry-After headers
// embedded in JSON error payloads. Home uses it when a worker reported no
// classified hint, for example a worker that predates retry_after_ns.
func parseUsageRetryHints(provider, body string, statusCode int) (*time.Duration, *time.Time) {
	if !gjson.Valid(body) {
		return nil, nil
	}
	switch statusCode {
	case http.StatusTooManyRequests:
		var retryAfter *time.Duration
		var resetAt *time.Time
		switch strings.ToLower(strings.TrimSpace(provider)) {
		case "antigravity":
			details := gjson.Get(body, "error.details")
			if details.Exists() && details.IsArray() {
				for _, detail := range details.Array() {
					switch detail.Get("@type").String() {
					case "type.googleapis.com/google.rpc.RetryInfo":
						if retryAfter == nil {
							retryAfter = parseDurationPointer(detail.Get("retryDelay").String())
						}
					case "type.googleapis.com/google.rpc.ErrorInfo":
						if resetAt == nil {
							value := strings.TrimSpace(detail.Get("metadata.quotaResetTimeStamp").String())
							if value != "" {
								parsedResetAt, errParse := time.Parse(time.RFC3339Nano, value)
								if errParse == nil {
									parsedResetAt = parsedResetAt.UTC()
									resetAt = &parsedResetAt
								}
							}
						}
					}
				}
			}
		case "codex":
			if strings.TrimSpace(gjson.Get(body, "error.type").String()) == "usage_limit_reached" {
				if seconds, ok := parseUsageHintSeconds(gjson.Get(body, "error.resets_at")); ok {
					parsedResetAt := time.Unix(seconds, 0).UTC()
					resetAt = &parsedResetAt
				}
				if seconds, ok := parseUsageHintSeconds(gjson.Get(body, "error.resets_in_seconds")); ok {
					duration := time.Duration(seconds) * time.Second
					retryAfter = &duration
				}
			}
		}
		now := time.Now().UTC()
		hasUsableResetAt := resetAt != nil && resetAt.After(now) && resetAt.Sub(now) <= providerQuotaHintMaxHorizon
		if retryAfter != nil || hasUsableResetAt {
			return retryAfter, resetAt
		}
		headerDelay, headerResetAt := parseJSONRetryAfterHeaders(body, providerQuotaHintMaxHorizon)
		if headerDelay != nil || headerResetAt != nil {
			return headerDelay, headerResetAt
		}
		return retryAfter, resetAt
	case http.StatusRequestTimeout, http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return parseJSONRetryAfterHeaders(body, transientRetryAfterMaxHorizon)
	default:
		return nil, nil
	}
}

// parseJSONRetryAfterHeaders extracts Retry-After / Retry-After-Ms hints embedded
// in JSON error payloads (e.g. Codex SSE server_is_overloaded events).
func parseJSONRetryAfterHeaders(body string, maxDuration time.Duration) (*time.Duration, *time.Time) {
	for _, path := range []string{"error.headers", "response.error.headers", "headers"} {
		container := gjson.Get(body, path)
		if !container.Exists() || !container.IsObject() {
			continue
		}
		var msDuration *time.Duration
		var secDuration *time.Duration
		var httpDate *time.Time
		container.ForEach(func(key, val gjson.Result) bool {
			name := strings.ToLower(strings.TrimSpace(key.String()))
			raw := strings.TrimSpace(val.String())
			if raw == "" {
				return true
			}
			switch name {
			case "retry-after-ms":
				if msDuration == nil {
					if d, ok := parsePositiveMillis(raw, maxDuration); ok {
						msDuration = &d
					}
				}
			case "retry-after":
				if secDuration == nil && httpDate == nil {
					if d, ok := parsePositiveSeconds(raw, maxDuration); ok {
						secDuration = &d
					} else if ts, errTime := http.ParseTime(raw); errTime == nil {
						utc := ts.UTC()
						httpDate = &utc
					}
				}
			}
			return true
		})
		if msDuration != nil {
			return msDuration, nil
		}
		if secDuration != nil {
			return secDuration, nil
		}
		if httpDate != nil {
			return nil, httpDate
		}
	}
	return nil, nil
}

func parsePositiveMillis(raw string, maxDuration time.Duration) (time.Duration, bool) {
	maxMillis := int64(maxDuration / time.Millisecond)
	if ms, errInt := strconv.ParseInt(raw, 10, 64); errInt == nil {
		if ms <= 0 {
			return 0, false
		}
		if ms > maxMillis {
			return maxDuration, true
		}
		return time.Duration(ms) * time.Millisecond, true
	}
	msFloat, errFloat := strconv.ParseFloat(raw, 64)
	if errFloat != nil || math.IsNaN(msFloat) || math.IsInf(msFloat, 0) || msFloat <= 0 {
		return 0, false
	}
	if msFloat >= float64(maxMillis) {
		return maxDuration, true
	}
	d := time.Duration(msFloat * float64(time.Millisecond))
	if d <= 0 {
		return 0, false
	}
	return d, true
}

func parsePositiveSeconds(raw string, maxDuration time.Duration) (time.Duration, bool) {
	maxSeconds := int64(maxDuration / time.Second)
	if secs, errInt := strconv.ParseInt(raw, 10, 64); errInt == nil {
		if secs <= 0 {
			return 0, false
		}
		if secs > maxSeconds {
			return maxDuration, true
		}
		return time.Duration(secs) * time.Second, true
	}
	secsFloat, errFloat := strconv.ParseFloat(raw, 64)
	if errFloat != nil || math.IsNaN(secsFloat) || math.IsInf(secsFloat, 0) || secsFloat <= 0 {
		return 0, false
	}
	if secsFloat >= float64(maxSeconds) {
		return maxDuration, true
	}
	d := time.Duration(secsFloat * float64(time.Second))
	if d <= 0 {
		return 0, false
	}
	return d, true
}

func parseUsageHintSeconds(value gjson.Result) (int64, bool) {
	if value.Type != gjson.Number {
		return 0, false
	}
	seconds, errParse := strconv.ParseInt(value.Raw, 10, 64)
	const maxSeconds = int64(1<<63-1) / int64(time.Second)
	if errParse != nil || seconds <= 0 || seconds > maxSeconds {
		return 0, false
	}
	return seconds, true
}

func parseDurationPointer(value string) *time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	duration, errParse := time.ParseDuration(value)
	if errParse != nil || duration <= 0 {
		return nil
	}
	return &duration
}
