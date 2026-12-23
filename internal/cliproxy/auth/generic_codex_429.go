package auth

import (
	"net/http"
	"sort"
	"strings"
	"time"
)

const (
	quotaScopeCredential      = "credential"
	quotaReasonCredential     = "credential_quota"
	genericCodex429Window     = 5 * time.Minute
	genericCodex429Cooldown   = 5 * time.Minute
	genericCodex429ModelLimit = 2
)

// credentialQuotaActive reports whether a credential-wide quota owns dispatch
// availability.
func credentialQuotaActive(auth *Auth, now time.Time) bool {
	if auth == nil || !auth.Quota.Exceeded || !strings.EqualFold(strings.TrimSpace(auth.Quota.Scope), quotaScopeCredential) ||
		!strings.EqualFold(strings.TrimSpace(auth.Quota.Reason), quotaReasonCredential) {
		return false
	}
	return auth.Quota.NextRecoverAt.IsZero() || auth.Quota.NextRecoverAt.After(now)
}

// isGenericCodex429Result identifies an unclassified Codex 429 that may be a
// credential-wide limit. Explicit provider quota, request-scoped, and
// per-model capacity classifications remain on their existing paths.
func isGenericCodex429Result(result Result) bool {
	if result.Success || result.Error == nil || result.CredentialScope || strings.ToLower(strings.TrimSpace(result.Provider)) != "codex" ||
		statusCodeFromResult(result.Error) != http.StatusTooManyRequests || result.RequestScoped() ||
		isForceCooldownResultError(result.Error) || isModelSupportResultError(result.Error) {
		return false
	}
	code := strings.ToLower(strings.TrimSpace(result.Error.Code))
	message := strings.ToLower(strings.TrimSpace(result.Error.Message))
	combined := code + " " + message
	for _, excluded := range []string{
		quotaReasonCredential,
		"insufficient_quota",
		"quota_exceeded",
		"usage_limit_reached",
		"usage limit",
		"billing_hard_limit",
		"quota",
		"turn_rate_limit_exceeded",
		"transient_rate_limit",
	} {
		if strings.Contains(combined, excluded) {
			return false
		}
	}
	return true
}

// recordGenericCodex429 records one distinct model in the bounded escalation
// window and reports whether the credential-wide threshold has been reached.
func recordGenericCodex429(auth *Auth, resultModel string, now time.Time) bool {
	if auth == nil {
		return false
	}
	model := strings.ToLower(strings.TrimSpace(canonicalModelKey(resultModel)))
	if model == "" {
		return false
	}
	state := auth.GenericCodex429.Clone()
	if state == nil || state.WindowStartedAt.IsZero() || now.Before(state.WindowStartedAt) || now.Sub(state.WindowStartedAt) >= genericCodex429Window {
		state = &GenericCodex429State{WindowStartedAt: now.UTC()}
	}
	seen := false
	for _, recordedModel := range state.Models {
		if recordedModel == model {
			seen = true
			break
		}
	}
	if !seen && len(state.Models) < genericCodex429ModelLimit {
		state.Models = append(state.Models, model)
		sort.Strings(state.Models)
	}
	auth.GenericCodex429 = state
	return len(state.Models) >= genericCodex429ModelLimit
}

// observeGenericCodex429 updates the shared cross-model observation window
// before the SDK applies the result. A generic Codex 429 on a second distinct
// model inside the window is reported to the SDK as a credential-scoped
// failure with a retry hint, so the whole credential cools down through the
// same feedback path as an explicit credential quota. The upstream's own hint
// decides how long; genericCodex429Cooldown applies only without one. A success
// discards the observation window. The boolean reports whether the window
// changed and must be published to other Home nodes.
func observeGenericCodex429(auth *Auth, result *Result, resultModel string, now time.Time, disableCooling bool) bool {
	if auth == nil || result == nil {
		return false
	}
	if result.Success {
		changed := auth.GenericCodex429 != nil
		auth.GenericCodex429 = nil
		return changed
	}
	if disableCooling || !isGenericCodex429Result(*result) {
		return false
	}
	before := genericCodex429FingerprintOf(auth.GenericCodex429)
	if recordGenericCodex429(auth, resultModel, now) {
		cooldown := genericCodex429Delay(*result, now)
		if credentialQuotaActive(auth, now) {
			if remaining := auth.Quota.NextRecoverAt.Sub(now); remaining > cooldown {
				cooldown = remaining
			}
		}
		result.CredentialScope = true
		result.RetryAfter = &cooldown
		result.ResetAt = nil
	}
	return before != genericCodex429FingerprintOf(auth.GenericCodex429)
}

// genericCodex429Delay returns how long the credential must rest. Codex limits
// tokens per minute and says when that minute ends, so resting longer would
// leave most of the credential's throughput unused.
func genericCodex429Delay(result Result, now time.Time) time.Duration {
	if result.RetryAfter != nil && *result.RetryAfter > 0 {
		return *result.RetryAfter
	}
	if at := result.eventTime(now); result.ResetAt != nil && result.ResetAt.After(at) {
		return result.ResetAt.Sub(at)
	}
	return genericCodex429Cooldown
}

type genericCodex429Fingerprint struct {
	windowUnix int64
	models     string
}

func genericCodex429FingerprintOf(state *GenericCodex429State) genericCodex429Fingerprint {
	if state == nil {
		return genericCodex429Fingerprint{}
	}
	return genericCodex429Fingerprint{windowUnix: state.WindowStartedAt.UnixNano(), models: strings.Join(state.Models, "\x00")}
}
