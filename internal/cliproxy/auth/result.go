package auth

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"encoding/json"
	"regexp"

	"github.com/router-for-me/CLIProxyAPIHome/internal/config"
	"github.com/router-for-me/CLIProxyAPIHome/internal/registry"
	log "github.com/sirupsen/logrus"
	"github.com/tidwall/gjson"
)

const (
	quotaBackoffBase              = time.Second
	quotaBackoffMax               = 30 * time.Minute
	unauthorizedRetryBackoff      = time.Minute
	quotaScopeModel               = "model"
	quotaScopeCredential          = "credential"
	quotaReasonCredential         = "credential_quota"
	providerQuotaHintMaxHorizon   = 60 * 24 * time.Hour
	transientRetryAfterMaxHorizon = time.Hour
	genericCodex429Window         = 5 * time.Minute
	genericCodex429Cooldown       = 5 * time.Minute
	genericCodex429ModelLimit     = 2
)

// Result captures an upstream execution result reported by a downstream CPA node.
type Result struct {
	AuthID            string
	AuthIndex         string
	Provider          string
	Model             string
	Success           bool
	Error             *Error
	RetryAfter        *time.Duration
	ResetAt           *time.Time
	AccessTokenSHA256 string
	// StartedAt is the request start time of the usage result, when known.
	// A success that started at or before an active cooldown's observation time
	// was already in flight when the failure happened and must not clear it.
	StartedAt time.Time
	// ObservedAt is the event time of the usage result. Non-zero values fence
	// replayed or out-of-order deliveries against the model state.
	ObservedAt time.Time
	// RequestStatsEventID identifies a completed execution independently of usage
	// persistence. Identified replays count only if this manager has not counted it.
	RequestStatsEventID string
	// SelectionID echoes the Home dispatch decision, independent of worker clocks.
	SelectionID string
	// SkipRequestStats suppresses statistics for legacy replays without an event ID.
	SkipRequestStats bool
}

// ErrAuthNotLoaded reports a result for a credential this manager has not
// loaded. Callers that can resolve the authoritative credential should load it
// and retry instead of dropping the result.
var ErrAuthNotLoaded = errors.New("auth manager: credential is not loaded")

// markResultTransition captures the registry side effects derived from a result transition.
type markResultTransition struct {
	shouldResumeModel  bool
	shouldSuspendModel bool
	suspendReason      string
	clearModelQuota    bool
	setModelQuota      bool
}

// MarkResult records a downstream execution result and updates auth cooldown state.
func (m *Manager) MarkResult(ctx context.Context, result Result) error {
	// Keep validation before state changes so failures leave existing data intact.
	if m == nil || (strings.TrimSpace(result.AuthID) == "" && strings.TrimSpace(result.AuthIndex) == "") {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	transition := markResultTransition{}
	transitionVersion := int64(0)
	var authSnapshot *Auth
	skipResultPersist := false
	localOnlyDisabledQuota := false
	localAvailabilityBefore := availabilityFingerprintValue{}
	disableCooling := false
	resultModel := canonicalModelKey(result.Model)
	if resultModel == "" {
		return nil
	}
	resultAuthID := m.resultAuthID(result)
	if resultAuthID == "" {
		return ErrAuthNotLoaded
	}
	now := time.Now()

	unlockUpdate := m.updateLocks.lock(resultAuthID)
	m.mu.Lock()
	auth := m.resultAuthLocked(result)
	if auth == nil || auth.ID != resultAuthID {
		m.mu.Unlock()
		unlockUpdate()
		return ErrAuthNotLoaded
	}
	reg := registry.GetGlobalRegistry()
	resultModel = publishedResultModelKey(reg, auth, resultModel)
	var mutator StateMutator
	stateMutatorAvailable := false
	cfg, _ := m.runtimeConfig.Load().(*config.Config)
	evaluateResultErrorCode := func(target *Auth) {
		if !result.Success && result.Error != nil && strings.TrimSpace(result.Error.Code) == "" {
			if action, matched := matchRequestScopedErrorActionForResult(target, result.Error, cfg); matched {
				switch action {
				case "stop", "continue":
					result.Error.Code = ErrorCodeRequestScoped
				case "stop-and-cooldown", "continue-and-cooldown":
					result.Error.Code = ErrorCodeForceCooldown
				}
			}
		}
	}
	evaluateResultErrorCode(auth)
	disableCooling = m.quotaCooldownDisabledForAuth(auth)
	if isForceCooldownResultError(result.Error) {
		disableCooling = false
	}
	m.recordResultRequestStatsLocked(auth, result, now)
	modelStateKey := publishedModelStateKey(auth, resultModel)
	if result.RequestScoped() ||
		resultObservationStale(auth, result, modelStateKey) ||
		successPredatesActiveCooldown(auth, result, modelStateKey, now) {
		// Count the request failure without publishing a stale credential snapshot
		// or adopting shared availability state through the status-based paths.
		// The local model state never runs ahead of the persisted one, so a
		// locally fenced result is also fenced in the database.
		m.mu.Unlock()
		unlockUpdate()
		// Even a fenced result completes its own probe. The receiving node
		// may not have observed the reservation yet, so check the stored ID.
		if result.SelectionID != "" {
			return m.releaseOverloadProbe(ctx, resultAuthID, resultModel, result.SelectionID, time.Time{})
		}
		return nil
	}
	migratedModelState := migratePublishedModelState(auth, resultModel)
	localOnlyDisabledQuota = statusCodeFromResult(result.Error) == http.StatusTooManyRequests &&
		!isModelSupportResultError(result.Error) &&
		disableCooling &&
		disabledQuotaStateAlreadyApplied(auth, resultModel)
	if localOnlyDisabledQuota {
		localAvailabilityBefore = availabilityFingerprint(auth, resultModel)
	}
	if stateMutator, ok := m.store.(StateMutator); ok {
		stateMutatorAvailable = true
		if migratedModelState || m.resultNeedsGlobalTransition(auth, result, resultModel, now, disableCooling) {
			mutator = stateMutator
		}
	}
	wasRefreshDisabled := authRefreshDisabled(auth)
	wasTOSSkipped := m.shouldSkipAntigravityTOSRefresh(auth)
	// A locally clean token-versioned success has no state to clear. Drop its
	// transition rather than enqueue a stale row or read the database per success;
	// cluster events reconcile any newer authoritative state.
	if mutator == nil && !(stateMutatorAvailable && isTokenVersionedSuccessResult(result)) {
		transition = m.applyResultTransition(auth, result, resultModel, now, disableCooling)
		if localOnlyDisabledQuota {
			localAvailabilityAfter := availabilityFingerprint(auth, resultModel)
			// With cooling disabled, advancing a local observation alone must not
			// enqueue a full auth save or publish a reload event.
			localAvailabilityBefore.modelObservedAt, localAvailabilityAfter.modelObservedAt = time.Time{}, time.Time{}
			skipResultPersist = localAvailabilityAfter == localAvailabilityBefore
		}
		authSnapshot = auth.Clone()
	}
	m.mu.Unlock()
	unlockUpdate()

	if mutator != nil {
		// Apply the transition against the persisted auth so concurrent quota
		// results reported to other Home nodes cannot clobber the shared state.
		effectiveResultModel := resultModel
		persisted, errMutate := mutator.MutateAuthState(ctx, resultAuthID, func(persisted *Auth) StateMutation {
			evaluateResultErrorCode(persisted)
			effectiveDisableCooling := disableCooling
			if isForceCooldownResultError(result.Error) {
				effectiveDisableCooling = false
			}
			effectiveResultModel = publishedResultModelKey(reg, persisted, resultModel)
			migratedPersistedModelState := migratePublishedModelState(persisted, effectiveResultModel)
			wasRefreshDisabled = authRefreshDisabled(persisted)
			if m.shouldSkipAntigravityTOSRefresh(persisted) {
				wasTOSSkipped = true
			}
			before := availabilityFingerprint(persisted, effectiveResultModel)
			baseVersion := persisted.StateVersion
			transition = m.applyResultTransition(persisted, result, effectiveResultModel, now, effectiveDisableCooling)
			after := availabilityFingerprint(persisted, effectiveResultModel)
			changed := migratedPersistedModelState || after != before
			if baseVersion > 0 {
				transitionVersion = baseVersion
				if changed {
					transitionVersion++
				}
			}
			if !changed {
				return StateMutationUnchanged
			}
			// Peers read the authoritative fence before applying timestamped results.
			// Advancing it alone must not trigger a full credential reload per request.
			before.modelObservedAt, after.modelObservedAt = time.Time{}, time.Time{}
			if !migratedPersistedModelState && before == after {
				return StateMutationObservation
			}
			return StateMutationChanged
		})
		if errMutate != nil {
			return fmt.Errorf("auth manager: persist result transition for %s: %w", resultAuthID, errMutate)
		}
		if persisted == nil {
			return fmt.Errorf("auth manager: persisted result transition returned no auth for %s", resultAuthID)
		}
		if transitionVersion > 0 && persisted.StateVersion > transitionVersion {
			transition = markResultTransition{}
		}
		var adopted bool
		authSnapshot, adopted = m.adoptPersistedResultState(result, effectiveResultModel, persisted, now)
		if !adopted {
			transition = markResultTransition{}
		}
	} else if !skipResultPersist {
		persistAuthID, schedulePersist := m.stageResultPersist(ctx, authSnapshot)
		if schedulePersist {
			defer m.scheduleResultPersist(persistAuthID)
		}
	}

	m.RefreshSchedulerEntry(resultAuthID)
	if authSnapshot != nil {
		nowRefreshDisabled := authRefreshDisabled(authSnapshot)
		nowTOSSkipped := m.shouldSkipAntigravityTOSRefresh(authSnapshot)
		shouldReschedule := (!result.Success && (nowRefreshDisabled || nowTOSSkipped)) ||
			nowRefreshDisabled != wasRefreshDisabled ||
			(!nowRefreshDisabled && nowTOSSkipped != wasTOSSkipped)
		if shouldReschedule {
			m.queueRefreshReschedule(authSnapshot.ID)
		}
	}
	resultStatus := statusCodeFromResult(result.Error)
	if authSnapshot != nil && isCodexOverload(result) {
		if s := authSnapshot.ModelStates[resultModel]; s != nil && s.OverloadLevel > 0 {
			log.WithField("model", resultModel).Infof("Codex overload level=%d retry_ms=%d", s.OverloadLevel, s.NextRetryAfter.Sub(now).Milliseconds())
		}
	}
	if resultStatus == http.StatusTooManyRequests || isRequestErrorCooldownStatus(resultStatus) || isForceCooldownResultError(result.Error) {
		m.reconcileCoveredCooldownAfterResult(ctx, resultAuthID)
		return nil
	}
	if transition.clearModelQuota || transition.setModelQuota || transition.shouldResumeModel || transition.shouldSuspendModel {
		m.ReconcileRegistryModelStates(ctx, resultAuthID)
	}
	return nil
}

// applyResultTransition applies the result state machine to the provided auth
// and reports the derived registry side effects. The auth may be the manager's
// in-memory copy or a persisted copy loaded by a StateMutator; the function
// uses the caller's captured cooling policy and does not read manager state.
func (m *Manager) applyResultTransition(auth *Auth, result Result, resultModel string, now time.Time, disableCooling bool) markResultTransition {
	transition := markResultTransition{}
	if auth == nil {
		return transition
	}
	if s := auth.ModelStates[resultModel]; s.ownsProbe(result.SelectionID) {
		// Clear after computing the episode, including authoritative fence exits.
		defer s.clearProbe()
	} else if result.Success && s != nil && !s.ProbeUntil.IsZero() {
		// Only the authoritative owner can demonstrate recovery.
		return transition
	}
	if isTokenVersionFencedResult(result) && AuthIsNewerThanObserved(auth, result.AccessTokenSHA256) {
		return transition
	}
	if result.RequestScoped() ||
		resultObservationStale(auth, result, resultModel) ||
		successPredatesActiveCooldown(auth, result, resultModel, now) {
		return transition
	}
	preserveRefreshAcquisition := RefreshBlocksDispatch(auth)
	refreshStatus := auth.Status
	refreshStatusMessage := auth.StatusMessage
	refreshLastError := cloneError(auth.LastError)
	refreshNextRetryAfter := auth.NextRetryAfter
	refreshRuntimeBlocked := auth.RuntimeRefreshBlocked
	credentialQuota := auth.Quota
	preserveCredentialQuota := credentialQuotaActive(auth, now)
	credentialStatus := auth.Status
	credentialStatusMessage := auth.StatusMessage
	credentialLastError := cloneError(auth.LastError)

	if result.Success {
		if auth.Disabled || auth.Status == StatusDisabled {
			// A disabled credential stays disabled until explicitly re-enabled;
			// a late in-flight success must not clear TOS metadata or revive it.
			auth.Unavailable = true
			return transition
		}
		// A successful request is evidence that the transient generic-429
		// observation window recovered. Keep any active credential cooldown
		// intact, but do not carry stale evidence into a later window.
		auth.GenericCodex429 = nil
		state := ensureModelState(auth, resultModel)
		resetModelState(state, now)
		markModelObserved(state, result)
		updateAggregatedAvailability(auth, now)
		if preserveRefreshAcquisition {
			auth.Status = refreshStatus
			auth.StatusMessage = refreshStatusMessage
			auth.LastError = refreshLastError
			auth.Unavailable = true
			auth.NextRetryAfter = refreshNextRetryAfter
			auth.RuntimeRefreshBlocked = refreshRuntimeBlocked
		} else if !hasModelError(auth, now) {
			clearTOSViolationMetadata(auth)
			auth.LastError = nil
			auth.StatusMessage = ""
			auth.Status = StatusActive
		}
		if preserveCredentialQuota {
			auth.Quota = credentialQuota
			auth.Unavailable = true
			auth.NextRetryAfter = credentialQuota.NextRecoverAt
			auth.Status = credentialStatus
			auth.StatusMessage = credentialStatusMessage
			auth.LastError = credentialLastError
		}
		auth.UpdatedAt = now
		transition.shouldResumeModel = true
		transition.clearModelQuota = true
		return transition
	}

	state := ensureModelState(auth, resultModel)
	if disableCooling {
		state.clearProbe()
		state.OverloadLevel = 0
	}
	if isStreamTruncatedResultError(result.Error) {
		// A truncated accepted stream already submitted its generation
		// upstream; record the failure without cooling the credential/model.
		markModelObserved(state, result)
		state.Status = StatusError
		state.UpdatedAt = now
		if result.Error != nil {
			state.LastError = cloneError(result.Error)
			state.StatusMessage = result.Error.Message
			auth.LastError = cloneError(result.Error)
			auth.StatusMessage = result.Error.Message
		}
		auth.UpdatedAt = now
		return transition
	}
	markModelObserved(state, result)
	escalateCredential := !disableCooling && isGenericCodex429Result(result) && recordGenericCodex429(auth, resultModel, now)
	state.Unavailable = true
	state.Status = StatusError
	state.UpdatedAt = now
	if result.Error != nil {
		state.LastError = cloneError(result.Error)
		state.StatusMessage = result.Error.Message
		auth.LastError = cloneError(result.Error)
		auth.StatusMessage = result.Error.Message
	}

	statusCode := statusCodeFromResult(result.Error)
	if isModelSupportResultError(result.Error) {
		next := now.Add(12 * time.Hour)
		state.NextRetryAfter = next
		transition.suspendReason = "model_not_supported"
		transition.shouldSuspendModel = true
	} else {
		switch statusCode {
		case http.StatusUnauthorized:
			state.NextRetryAfter = now.Add(unauthorizedRetryBackoff)
		case http.StatusPaymentRequired, http.StatusForbidden:
			if disableCooling {
				state.NextRetryAfter = time.Time{}
			} else {
				next := now.Add(30 * time.Minute)
				state.NextRetryAfter = next
				transition.suspendReason = "payment_required"
				transition.shouldSuspendModel = true
			}
		case http.StatusNotFound:
			if disableCooling {
				state.NextRetryAfter = time.Time{}
			} else {
				next := now.Add(12 * time.Hour)
				state.NextRetryAfter = next
				transition.suspendReason = "not_found"
				transition.shouldSuspendModel = true
			}
		case http.StatusTooManyRequests:
			backoffLevel := state.Quota.BackoffLevel
			if disableCooling {
				state.Unavailable = false
				state.NextRetryAfter = time.Time{}
				state.QuotaResetAt = time.Time{}
				state.Quota = QuotaState{Scope: quotaScopeModel, Reason: "quota", BackoffLevel: backoffLevel}
				transition.clearModelQuota = true
				transition.shouldResumeModel = true
			} else {
				next, nextBackoffLevel := quotaCooldownAfterFailure(state.Quota, now, result)
				state.NextRetryAfter = next
				state.QuotaResetAt = time.Time{}
				state.Quota = QuotaState{
					Exceeded:      true,
					Scope:         quotaScopeModel,
					Reason:        "quota",
					NextRecoverAt: next,
					BackoffLevel:  nextBackoffLevel,
				}
				transition.suspendReason = "quota"
				transition.shouldSuspendModel = true
				transition.setModelQuota = true
			}
		case http.StatusRequestTimeout, http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			if disableCooling {
				state.NextRetryAfter = time.Time{}
			} else {
				state.applyTransientFailure(now, result)
			}
		default:
			state.NextRetryAfter = time.Time{}
		}
	}
	if isForceCooldownResultError(result.Error) && state.NextRetryAfter.IsZero() {
		state.NextRetryAfter = now.Add(time.Minute)
		state.Unavailable = true
		transition.shouldSuspendModel = true
		if transition.suspendReason == "" {
			transition.suspendReason = "force_cooldown"
		}
	}
	auth.Status = StatusError
	auth.UpdatedAt = now
	updateAggregatedAvailability(auth, now)
	if escalateCredential {
		applyGenericCodex429CredentialCooldown(auth, now)
	}
	if preserveRefreshAcquisition {
		auth.Status = refreshStatus
		auth.StatusMessage = refreshStatusMessage
		auth.LastError = refreshLastError
		auth.Unavailable = true
		auth.NextRetryAfter = refreshNextRetryAfter
		auth.RuntimeRefreshBlocked = refreshRuntimeBlocked
	}
	return transition
}

// RequestScoped reports failures which must not participate in credential feedback.
func (r Result) RequestScoped() bool {
	if r.Success || isForceCooldownResultError(r.Error) {
		return false
	}
	return (r.Error != nil && r.Error.Code == ErrorCodeRequestScoped) || isRequestScopedNotFoundResultError(r.Error)
}

// resultObservationStale reports whether a timestamped result is older than, or
// a replay of, the newest result already applied to the model. Results without
// an event time are never fenced.
func resultObservationStale(auth *Auth, result Result, resultModel string) bool {
	if auth == nil || result.ObservedAt.IsZero() {
		return false
	}
	state := auth.ModelStates[resultModel]
	return state != nil && !state.LastObservedAt.IsZero() && !result.ObservedAt.After(state.LastObservedAt)
}

// modelStateHasActiveCooldown reports whether the model state currently
// enforces an unexpired cooldown or quota recovery window.
func modelStateHasActiveCooldown(state *ModelState, now time.Time) bool {
	if state == nil {
		return false
	}
	if state.Unavailable && !state.NextRetryAfter.IsZero() && state.NextRetryAfter.After(now) {
		return true
	}
	if state.Quota.Exceeded && (state.Quota.NextRecoverAt.IsZero() || state.Quota.NextRecoverAt.After(now)) {
		return true
	}
	return false
}

// successPredatesActiveCooldown reports whether a successful execution started
// at or before the failure that established an active cooldown on the model.
// An already-in-flight request finishing with 200 OK proves upstream accepted
// it before the failure occurred, not that the cooldown has recovered.
func successPredatesActiveCooldown(auth *Auth, result Result, resultModel string, now time.Time) bool {
	if auth == nil || !result.Success || result.StartedAt.IsZero() {
		return false
	}
	state := auth.ModelStates[resultModel]
	if state == nil || state.LastObservedAt.IsZero() || !modelStateHasActiveCooldown(state, now) {
		return false
	}
	return !result.StartedAt.After(state.LastObservedAt)
}

// markModelObserved advances the model's observation fence to the result event time.
func markModelObserved(state *ModelState, result Result) {
	if state == nil || result.ObservedAt.IsZero() {
		return
	}
	if result.ObservedAt.After(state.LastObservedAt) {
		state.LastObservedAt = result.ObservedAt.UTC()
	}
}

// resultNeedsGlobalTransition reports whether the result must be applied to
// the persisted auth through the store's StateMutator so the transition stays
// atomic across Home nodes. Unauthorized transitions must preserve credentials
// that may be refreshed concurrently, while quota (429) and clearing successes
// need shared availability state, as do Codex overloads and recovery probes.
// Clean successes stay database-free; in-window quota failures persist only
// their observation fence so a redelivery cannot reopen an expired window.
func (m *Manager) resultNeedsGlobalTransition(auth *Auth, result Result, resultModel string, now time.Time, disableCooling bool) bool {
	if auth == nil {
		return false
	}
	if strings.HasPrefix(result.SelectionID, "probe:") {
		return true
	}
	if result.Success {
		return credentialQuotaActive(auth, now) || auth.GenericCodex429 != nil || authHasClearableAvailabilityState(auth, resultModel, now)
	}
	statusCode := statusCodeFromResult(result.Error)
	if isCodexOverload(result) || (auth.ModelStates[resultModel] != nil && auth.ModelStates[resultModel].OverloadLevel > 0) {
		return true
	}
	if statusCode == http.StatusUnauthorized {
		return true
	}
	if isForceCooldownResultError(result.Error) && statusCode != http.StatusTooManyRequests {
		return true
	}
	if statusCode != http.StatusTooManyRequests {
		return false
	}
	if !disableCooling && isGenericCodex429Result(result) {
		return true
	}
	if isModelSupportResultError(result.Error) {
		return false
	}
	if disableCooling {
		// Apply disabled 429 transitions to the persisted full auth. Minimal
		// projections intentionally omit provider credentials and must never be
		// written back as complete auth snapshots.
		return !disabledQuotaStateAlreadyApplied(auth, resultModel)
	}
	state := auth.ModelStates[resultModel]
	quota := QuotaState{}
	if state != nil {
		quota = state.Quota
	}
	next, nextBackoffLevel := quotaCooldownAfterFailure(quota, now, result)
	if !authQuotaWindowOpen(auth, resultModel, now) {
		return true
	}
	return state == nil ||
		!state.NextRetryAfter.Equal(next) ||
		!state.Quota.NextRecoverAt.Equal(next) ||
		state.Quota.BackoffLevel != nextBackoffLevel ||
		result.ObservedAt.After(state.LastObservedAt)
}

// disabledQuotaStateAlreadyApplied reports whether a disabled-cooling 429 can
// update local diagnostics without changing persisted scheduling state.
func disabledQuotaStateAlreadyApplied(auth *Auth, resultModel string) bool {
	if auth == nil || resultModel == "" || auth.Status != StatusError ||
		auth.Unavailable || !auth.NextRetryAfter.IsZero() ||
		fingerprintQuota(auth.Quota) != fingerprintQuota(aggregateModelQuota(auth.ModelStates)) {
		return false
	}
	state := auth.ModelStates[resultModel]
	if state == nil {
		return false
	}
	return state.Status == StatusError &&
		!state.Unavailable &&
		state.NextRetryAfter.IsZero() &&
		state.QuotaResetAt.IsZero() &&
		!state.Quota.Exceeded &&
		state.Quota.Scope == quotaScopeModel &&
		state.Quota.Reason == "quota" &&
		state.Quota.NextRecoverAt.IsZero()
}

// reconcileCoveredCooldownAfterResult derives registry state from the current
// manager view after a covered result. This closes the race where an older
// result finishes after a config reload has already disabled and cleared cooling.
func (m *Manager) reconcileCoveredCooldownAfterResult(ctx context.Context, authID string) {
	if m == nil || strings.TrimSpace(authID) == "" {
		return
	}
	auth, ok := m.GetByID(authID)
	if !ok || auth == nil {
		return
	}
	if m.quotaCooldownDisabledForAuth(auth) && hasDisabledCooldownState(auth) {
		if errClear := m.ClearDisabledCooldownStates(ctx); errClear != nil {
			log.WithError(errClear).WithField("auth_id", authID).Warn("auth manager: failed to reconcile disabled cooldown after result")
		}
	}
	// Registry state is derived even when the local auth is already clean: an
	// older transition may have reached the registry after config reconciliation.
	m.ReconcileRegistryModelStates(ctx, authID)
}

// authQuotaWindowOpen reports whether the auth (or the given model state)
// already tracks an unexpired quota cooldown window within the maximum horizon.
func authQuotaWindowOpen(auth *Auth, resultModel string, now time.Time) bool {
	if auth == nil || resultModel == "" {
		return false
	}
	state := auth.ModelStates[resultModel]
	return state != nil && state.Quota.Exceeded && state.Quota.NextRecoverAt.After(now) && state.Quota.NextRecoverAt.Sub(now) <= providerQuotaHintMaxHorizon
}

// credentialQuotaActive reports whether a new credential-wide quota owns
// dispatch availability. Legacy credential quota records intentionally use a
// different reason and retain their historical selector behavior.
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
	if result.Success || result.Error == nil || strings.ToLower(strings.TrimSpace(result.Provider)) != "codex" ||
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
	state := auth.GenericCodex429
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

// applyGenericCodex429CredentialCooldown applies the bounded cross-model
// escalation without shortening an existing credential-wide cooldown.
func applyGenericCodex429CredentialCooldown(auth *Auth, now time.Time) {
	if auth == nil || auth.GenericCodex429 == nil || len(auth.GenericCodex429.Models) < genericCodex429ModelLimit {
		return
	}
	next := now.Add(genericCodex429Cooldown)
	if credentialQuotaActive(auth, now) && auth.Quota.NextRecoverAt.After(next) {
		next = auth.Quota.NextRecoverAt
	}
	backoffLevel := 1
	if strings.EqualFold(strings.TrimSpace(auth.Quota.Scope), quotaScopeCredential) && auth.Quota.BackoffLevel > 0 {
		backoffLevel = auth.Quota.BackoffLevel
	}
	auth.Quota = QuotaState{
		Exceeded:      true,
		Scope:         quotaScopeCredential,
		Reason:        quotaReasonCredential,
		NextRecoverAt: next,
		BackoffLevel:  backoffLevel,
	}
	auth.Unavailable = true
	auth.NextRetryAfter = next
}

// authHasClearableAvailabilityState reports whether a success outcome would
// clear availability state that other Home nodes can observe.
func authHasClearableAvailabilityState(auth *Auth, resultModel string, now time.Time) bool {
	if auth == nil || resultModel == "" || auth.Disabled || auth.Status == StatusDisabled {
		return false
	}
	if state := auth.ModelStates[resultModel]; state != nil {
		if state.OverloadLevel > 0 || state.Unavailable || state.Quota.Exceeded || !state.NextRetryAfter.IsZero() || state.Status == StatusError || !state.QuotaResetAt.IsZero() {
			return true
		}
	}
	return auth.Status == StatusError && !hasModelError(auth, now)
}

// quotaFingerprint condenses the scheduling-relevant fields of a QuotaState.
type quotaFingerprint struct {
	exceeded    bool
	scope       string
	reason      string
	recoverUnix int64
	level       int
}

// availabilityFingerprintValue condenses the fields of an auth (and one model
// state) that determine scheduling availability, so state mutations can
// cheaply detect whether a transition changed anything worth persisting.
// Observation fences are included because they must survive cross-node replays.
// Volatile diagnostics such as LastError, StatusMessage, and UpdatedAt are excluded.
type availabilityFingerprintValue struct {
	status          Status
	disabled        bool
	unavailable     bool
	nextRetryUnix   int64
	quota           quotaFingerprint
	modelPresent    bool
	modelStatus     Status
	modelUnavail    bool
	modelRetryUnix  int64
	overloadLevel   int
	probeUntil      time.Time
	modelResetUnix  int64
	modelObservedAt time.Time
	modelQuota      quotaFingerprint
	genericCodex429 genericCodex429Fingerprint
}

type genericCodex429Fingerprint struct {
	windowUnix int64
	models     string
}

// fingerprintUnix normalizes a time for fingerprint comparison.
func fingerprintUnix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

// fingerprintQuota builds a quota fingerprint.
func fingerprintQuota(quota QuotaState) quotaFingerprint {
	return quotaFingerprint{
		exceeded:    quota.Exceeded,
		scope:       quota.Scope,
		reason:      quota.Reason,
		recoverUnix: fingerprintUnix(quota.NextRecoverAt),
		level:       quota.BackoffLevel,
	}
}

// availabilityFingerprint builds the comparable availability view of an auth.
func availabilityFingerprint(auth *Auth, resultModel string) availabilityFingerprintValue {
	fp := availabilityFingerprintValue{}
	if auth == nil {
		return fp
	}
	fp.status = auth.Status
	fp.disabled = auth.Disabled
	fp.unavailable = auth.Unavailable
	fp.nextRetryUnix = fingerprintUnix(auth.NextRetryAfter)
	fp.quota = fingerprintQuota(auth.Quota)
	if resultModel != "" {
		if state := auth.ModelStates[resultModel]; state != nil {
			fp.modelPresent = true
			fp.modelStatus = state.Status
			fp.modelUnavail = state.Unavailable
			fp.modelRetryUnix = fingerprintUnix(state.NextRetryAfter)
			fp.overloadLevel = state.OverloadLevel
			fp.probeUntil = state.ProbeUntil
			fp.modelResetUnix = fingerprintUnix(state.QuotaResetAt)
			fp.modelObservedAt = state.LastObservedAt
			fp.modelQuota = fingerprintQuota(state.Quota)
		}
	}
	if generic := auth.GenericCodex429; generic != nil {
		fp.genericCodex429 = genericCodex429Fingerprint{
			windowUnix: fingerprintUnix(generic.WindowStartedAt),
			models:     strings.Join(generic.Models, "\x00"),
		}
	}
	return fp
}

// adoptPersistedCredentialLocked replaces persisted credential fields while
// retaining state that only exists in the local runtime. The caller must hold m.mu.
func (m *Manager) adoptPersistedCredentialLocked(local, persisted *Auth) {
	if m == nil || local == nil || persisted == nil {
		return
	}

	previousIndex := strings.TrimSpace(local.Index)
	localModelStates := local.ModelStates
	localStorage := local.Storage
	localRuntime := local.Runtime
	localFileName := local.FileName
	localSuccess := local.Success
	localFailed := local.Failed
	localRecentRequests := local.recentRequests
	localIndexAssigned := local.indexAssigned

	replacement := persisted.Clone()
	if strings.TrimSpace(replacement.Index) == "" {
		replacement.Index = local.Index
	}
	if strings.TrimSpace(replacement.FileName) == "" {
		replacement.FileName = localFileName
	}
	if replacement.Storage == nil {
		replacement.Storage = localStorage
	}
	if replacement.Runtime == nil {
		replacement.Runtime = localRuntime
	}
	replacement.ModelStates = localModelStates
	replacement.Success = localSuccess
	replacement.Failed = localFailed
	replacement.recentRequests = localRecentRequests
	replacement.indexAssigned = localIndexAssigned
	*local = *replacement

	nextIndex := strings.TrimSpace(local.Index)
	if previousIndex != "" && previousIndex != nextIndex {
		if indexed := m.indexAuth[previousIndex]; indexed == local {
			delete(m.indexAuth, previousIndex)
		}
	}
	if nextIndex != "" {
		if m.indexAuth == nil {
			m.indexAuth = make(map[string]*Auth)
		}
		m.indexAuth[nextIndex] = local
	}
}

// adoptPersistedResultState merges the authoritative persisted state produced
// by a StateMutator back into the manager's in-memory auth. The boolean reports
// whether that snapshot remained current enough to apply its registry effects.
func (m *Manager) adoptPersistedResultState(result Result, resultModel string, persisted *Auth, now time.Time) (*Auth, bool) {
	if persisted == nil {
		return nil, false
	}
	resultModel = publishedResultModelKey(registry.GetGlobalRegistry(), persisted, resultModel)
	migratePublishedModelState(persisted, resultModel)
	unlockUpdate := m.updateLocks.lock(persisted.ID)
	defer unlockUpdate()
	m.mu.Lock()
	defer m.mu.Unlock()
	local := m.auths[persisted.ID]
	if local == nil {
		return nil, false
	}
	if local.StateVersion > 0 && persisted.StateVersion > 0 && local.StateVersion > persisted.StateVersion {
		return local.Clone(), false
	}
	localRefreshBlocked := local.RuntimeRefreshBlocked ||
		(local.LastError != nil && strings.EqualFold(strings.TrimSpace(local.LastError.Code), refreshTransientErrorCode))
	adoptPersistedCredential := persisted.StateVersion > 0 && persisted.StateVersion > local.StateVersion
	if isTokenVersionFencedResult(result) {
		if AuthIsNewerThanObserved(local, result.AccessTokenSHA256) {
			return local.Clone(), false
		}
		if AuthIsNewerThanObserved(persisted, result.AccessTokenSHA256) {
			adoptPersistedCredential = true
		}
	}
	if adoptPersistedCredential {
		m.adoptPersistedCredentialLocked(local, persisted)
		local.ModelStates = mergePersistedCooldownModelStates(persisted.ModelStates, local.ModelStates)
	}
	local.Disabled = persisted.Disabled
	local.UpdatedAt = persisted.UpdatedAt
	local.StateVersion = persisted.StateVersion
	local.LastRefreshError = cloneError(persisted.LastRefreshError)
	local.NextRefreshAfter = persisted.NextRefreshAfter
	local.GenericCodex429 = persisted.GenericCodex429.Clone()
	migratePublishedModelState(local, resultModel)
	if state := persisted.ModelStates[resultModel]; state != nil {
		if local.ModelStates == nil {
			local.ModelStates = make(map[string]*ModelState)
		}
		local.ModelStates[resultModel] = state.Clone()
	} else if local.ModelStates != nil {
		delete(local.ModelStates, resultModel)
	}
	updateAggregatedAvailability(local, now)
	persistedRefreshBlocked := RefreshBlocksDispatch(persisted)
	local.RuntimeRefreshBlocked = persistedRefreshBlocked
	if localRefreshBlocked && !persistedRefreshBlocked {
		local.StatusMessage = ""
		local.LastError = nil
		var latestModelError *ModelState
		for _, state := range local.ModelStates {
			if state == nil {
				continue
			}
			activeError := state.LastError != nil ||
				(state.Status == StatusError && state.Unavailable && (state.NextRetryAfter.IsZero() || state.NextRetryAfter.After(now)))
			if !activeError {
				continue
			}
			if latestModelError == nil || state.UpdatedAt.After(latestModelError.UpdatedAt) {
				latestModelError = state
			}
		}
		if latestModelError != nil {
			local.Status = StatusError
			local.StatusMessage = latestModelError.StatusMessage
			local.LastError = cloneError(latestModelError.LastError)
			if local.StatusMessage == "" && local.LastError != nil {
				local.StatusMessage = local.LastError.Message
			}
		}
	}
	// The persisted copy can report a clean active state even though this
	// node still tracks a model error that was never persisted (for example a
	// transient 5xx). Keep the local error view in that case.
	if persisted.Status != StatusActive || !hasModelError(local, now) {
		local.Status = persisted.Status
		local.StatusMessage = persisted.StatusMessage
		local.LastError = cloneError(persisted.LastError)
	}
	if persisted.Disabled || persisted.Status == StatusDisabled {
		local.Unavailable = true
	}
	if persistedRefreshBlocked {
		local.Unavailable = true
		local.NextRetryAfter = persisted.NextRetryAfter
	}
	return local.Clone(), true
}

// resultAuthLocked handles a result auth locked.
func isTokenVersionedSuccessResult(result Result) bool {
	_, validHash := normalizeSHA256Hex(result.AccessTokenSHA256)
	return validHash && result.Success
}

func isTokenVersionFencedResult(result Result) bool {
	_, validHash := normalizeSHA256Hex(result.AccessTokenSHA256)
	return validHash && (result.Success || statusCodeFromResult(result.Error) == http.StatusUnauthorized)
}

func (m *Manager) resultAuthLocked(result Result) *Auth {
	if m == nil {
		return nil
	}
	if id := strings.TrimSpace(result.AuthID); id != "" {
		return m.auths[id]
	}
	if index := strings.TrimSpace(result.AuthIndex); index != "" {
		return m.indexAuth[index]
	}
	return nil
}

func (m *Manager) resultAuthID(result Result) string {
	if m == nil {
		return ""
	}
	if id := strings.TrimSpace(result.AuthID); id != "" {
		return id
	}
	index := strings.TrimSpace(result.AuthIndex)
	if index == "" {
		return ""
	}
	m.mu.RLock()
	auth := m.indexAuth[index]
	authID := ""
	if auth != nil {
		authID = strings.TrimSpace(auth.ID)
	}
	m.mu.RUnlock()
	return authID
}

// quotaCooldownDisabledForAuth reports whether cooldown scheduling is disabled
// for this auth.
func (m *Manager) quotaCooldownDisabledForAuth(auth *Auth) bool {
	if auth != nil {
		if disabled := auth.DisableCoolingOverride(); disabled != nil {
			return *disabled
		}
	}
	cfg, _ := m.runtimeConfig.Load().(*config.Config)
	return cfg != nil && cfg.DisableCooling
}

// ensureModelState ensures a model state.
func ensureModelState(auth *Auth, model string) *ModelState {
	if auth == nil || model == "" {
		return nil
	}
	if auth.ModelStates == nil {
		auth.ModelStates = make(map[string]*ModelState)
	}
	if state, ok := auth.ModelStates[model]; ok && state != nil {
		return state
	}
	state := &ModelState{Status: StatusActive}
	auth.ModelStates[model] = state
	return state
}

// resetModelState resets a model state.
func resetModelState(state *ModelState, now time.Time) {
	if state == nil {
		return
	}
	state.Unavailable = false
	state.Status = StatusActive
	state.StatusMessage = ""
	state.NextRetryAfter = time.Time{}
	state.OverloadLevel = 0
	state.clearProbe()
	state.LastError = nil
	state.Quota = QuotaState{}
	state.UpdatedAt = now
	state.QuotaResetAt = time.Time{}
}

// updateAggregatedAvailability updates an aggregated availability.
func updateAggregatedAvailability(auth *Auth, now time.Time) {
	// Keep validation before state changes so failures leave existing data intact.
	if auth == nil {
		return
	}
	var preservedCredentialQuota QuotaState
	preserveCredentialQuota := credentialQuotaActive(auth, now)
	if preserveCredentialQuota {
		preservedCredentialQuota = auth.Quota
	}
	if len(auth.ModelStates) == 0 {
		clearAggregatedAvailability(auth)
		if preserveCredentialQuota {
			auth.Quota = preservedCredentialQuota
			auth.Unavailable = true
			auth.NextRetryAfter = preservedCredentialQuota.NextRecoverAt
		}
		return
	}
	allUnavailable := true
	earliestRetry := time.Time{}
	hasState := false
	for _, state := range auth.ModelStates {
		if state == nil {
			continue
		}
		hasState = true
		stateUnavailable := false
		if state.Status == StatusDisabled {
			stateUnavailable = true
		} else if state.Unavailable {
			if state.NextRetryAfter.IsZero() {
				stateUnavailable = false
			} else if state.NextRetryAfter.After(now) {
				stateUnavailable = true
				if earliestRetry.IsZero() || state.NextRetryAfter.Before(earliestRetry) {
					earliestRetry = state.NextRetryAfter
				}
			} else {
				state.Unavailable = false
				state.NextRetryAfter = time.Time{}
			}
		}
		if !stateUnavailable {
			allUnavailable = false
		}
	}
	if !hasState {
		clearAggregatedAvailability(auth)
		return
	}
	auth.Unavailable = allUnavailable
	if allUnavailable {
		auth.NextRetryAfter = earliestRetry
	} else {
		auth.NextRetryAfter = time.Time{}
	}
	auth.Quota = aggregateModelQuota(auth.ModelStates)
	if preserveCredentialQuota {
		auth.Quota = preservedCredentialQuota
		auth.Unavailable = true
		auth.NextRetryAfter = preservedCredentialQuota.NextRecoverAt
	}
}

// aggregateModelQuota builds the credential-level quota view derived from all
// model states.
func aggregateModelQuota(states map[string]*ModelState) QuotaState {
	quotaExceeded := false
	quotaRecover := time.Time{}
	maxBackoffLevel := 0
	for _, state := range states {
		if state == nil || !state.Quota.Exceeded {
			continue
		}
		quotaExceeded = true
		if quotaRecover.IsZero() || (!state.Quota.NextRecoverAt.IsZero() && state.Quota.NextRecoverAt.Before(quotaRecover)) {
			quotaRecover = state.Quota.NextRecoverAt
		}
		if state.Quota.BackoffLevel > maxBackoffLevel {
			maxBackoffLevel = state.Quota.BackoffLevel
		}
	}
	if !quotaExceeded {
		return QuotaState{}
	}
	return QuotaState{
		Exceeded:      true,
		Scope:         quotaScopeModel,
		Reason:        "quota",
		NextRecoverAt: quotaRecover,
		BackoffLevel:  maxBackoffLevel,
	}
}

// clearAggregatedAvailability clears an aggregated availability.
func clearAggregatedAvailability(auth *Auth) {
	if auth == nil {
		return
	}
	auth.Unavailable = false
	auth.NextRetryAfter = time.Time{}
	auth.Quota = QuotaState{}
}

// hasModelError reports whether a model error still keeps the credential in
// error. Only errors inside their cooldown count; once the model can be
// requested again, its LastError remains model diagnostic history only.
func hasModelError(auth *Auth, now time.Time) bool {
	if auth == nil {
		return false
	}
	for _, state := range auth.ModelStates {
		if state != nil && state.Status == StatusError && state.NextRetryAfter.After(now) {
			return true
		}
	}
	return false
}

// cloneError clones an error.
func cloneError(err *Error) *Error {
	if err == nil {
		return nil
	}
	cloned := &Error{
		Code:       err.Code,
		Message:    err.Message,
		Diagnostic: err.Diagnostic,
		Retryable:  err.Retryable,
		HTTPStatus: err.HTTPStatus,
	}
	if err.Upstream != nil {
		cloned.Upstream = &UpstreamResponse{
			Status: err.Upstream.Status,
			Body:   append([]byte(nil), err.Upstream.Body...),
		}
	}
	return cloned
}

// statusCodeFromResult derives status code from result.
func statusCodeFromResult(err *Error) int {
	if err == nil {
		return 0
	}
	return err.StatusCode()
}

// isModelSupportErrorMessage reports whether model support error message.
func isModelSupportErrorMessage(message string) bool {
	// Normalize source data before building the derived payload.
	lower := strings.ToLower(strings.TrimSpace(message))
	if lower == "" {
		return false
	}
	patterns := [...]string{
		"model_not_supported",
		"requested model is not supported",
		"requested model is unsupported",
		"requested model is unavailable",
		"model is not supported",
		"model not supported",
		"unsupported model",
		"model unavailable",
		"not available for your plan",
		"not available for your account",
	}
	for _, pattern := range patterns {
		if strings.Contains(lower, pattern) {
			return true
		}
	}
	return false
}

// isModelSupportResultError reports whether model support result error.
func isModelSupportResultError(err *Error) bool {
	if err == nil {
		return false
	}
	status := statusCodeFromResult(err)
	if status != http.StatusBadRequest && status != http.StatusUnprocessableEntity {
		return false
	}
	return isModelSupportErrorMessage(err.Message)
}

// isRequestScopedNotFoundMessage reports whether request scoped not found message.
func isRequestScopedNotFoundMessage(message string) bool {
	if message == "" {
		return false
	}
	lower := strings.ToLower(message)
	return strings.Contains(lower, "item with id") &&
		strings.Contains(lower, "not found") &&
		strings.Contains(lower, "items are not persisted when `store` is set to false")
}

// isRequestScopedNotFoundResultError reports whether request scoped not found result error.
func isRequestScopedNotFoundResultError(err *Error) bool {
	if err == nil || statusCodeFromResult(err) != http.StatusNotFound {
		return false
	}
	return isRequestScopedNotFoundMessage(err.Message)
}

// disableAuthAfterUnauthorized permanently disables a credential after a terminal refresh failure.
func disableAuthAfterUnauthorized(auth *Auth, state *ModelState, resultErr *Error, now time.Time) {
	if auth == nil {
		return
	}
	auth.Disabled = true
	auth.Unavailable = true
	auth.RuntimeRefreshBlocked = false
	auth.Status = StatusDisabled
	auth.StatusMessage = "unauthorized"
	auth.NextRetryAfter = time.Time{}
	auth.NextRefreshAfter = time.Time{}
	auth.LastRefreshError = nil
	auth.Quota = QuotaState{}
	auth.UpdatedAt = now
	if resultErr != nil {
		auth.LastError = cloneError(resultErr)
	} else if auth.LastError == nil {
		auth.LastError = &Error{Message: http.StatusText(http.StatusUnauthorized), HTTPStatus: http.StatusUnauthorized}
	}
	if state == nil {
		return
	}
	state.Unavailable = true
	state.Status = StatusDisabled
	state.StatusMessage = "unauthorized"
	state.NextRetryAfter = time.Time{}
	state.Quota = QuotaState{}
	state.UpdatedAt = now
	if resultErr != nil {
		state.LastError = cloneError(resultErr)
	} else if state.LastError == nil {
		state.LastError = &Error{Message: http.StatusText(http.StatusUnauthorized), HTTPStatus: http.StatusUnauthorized}
	}
}

// nextQuotaCooldown returns a next quota cooldown.
func nextQuotaCooldown(prevLevel int, disableCooling bool) (time.Duration, int) {
	if prevLevel < 0 {
		prevLevel = 0
	}
	if disableCooling {
		return 0, prevLevel
	}
	if prevLevel >= 11 {
		return quotaBackoffMax, prevLevel
	}
	cooldown := quotaBackoffBase * time.Duration(1<<prevLevel)
	if cooldown < quotaBackoffBase {
		cooldown = quotaBackoffBase
	}
	if cooldown >= quotaBackoffMax {
		return quotaBackoffMax, prevLevel
	}
	return cooldown, prevLevel + 1
}

// quotaCooldownAfterFailure returns the recovery deadline and backoff level for
// a quota failure observed at now. Failures that land while a previous quota
// window is still open reuse that window instead of escalating, so a burst of
// concurrent failures advances the backoff ladder at most once per window.
// Future provider reset timestamps are authoritative and suppress relative
// retry delays. Without one, the later of exponential backoff and RetryAfter
// is used. Open windows keep their backoff level and are never shortened.
func quotaCooldownAfterFailure(quota QuotaState, now time.Time, result Result) (time.Time, int) {
	windowOpen := quota.NextRecoverAt.After(now) && quota.NextRecoverAt.Sub(now) <= providerQuotaHintMaxHorizon
	deadline := quota.NextRecoverAt
	nextLevel := quota.BackoffLevel
	if !windowOpen {
		cooldown, level := nextQuotaCooldown(quota.BackoffLevel, false)
		deadline = now.Add(cooldown)
		nextLevel = level
	}

	// Anchor relative provider hints to the event time so a redelivered 429
	// does not restart the provider reset window.
	hintAnchor := now
	if !result.ObservedAt.IsZero() && result.ObservedAt.Before(now) {
		hintAnchor = result.ObservedAt
	}
	if resetAt := result.quotaResetTime(hintAnchor); resetAt.After(deadline) {
		deadline = resetAt
	}
	return deadline, nextLevel
}

func (state *ModelState) applyTransientFailure(now time.Time, result Result) {
	start := result.StartedAt
	if start.IsZero() {
		start = now
	}
	// Concurrent failures may extend a provider hint but count as one episode.
	advance := state.OverloadLevel == 0 || state.ownsProbe(result.SelectionID) ||
		(state.ProbeUntil.IsZero() && !start.Before(state.NextRetryAfter))
	state.NextRetryAfter = transientCooldownAfterFailure(state.NextRetryAfter, now, result)
	if !advance || !isCodexOverload(result) {
		return
	}
	state.OverloadLevel = min(state.OverloadLevel+1, 4)
	floor := now.Add(time.Duration(state.OverloadLevel-1) * 10 * time.Minute)
	if floor.After(state.NextRetryAfter) {
		state.NextRetryAfter = floor
	}
}

func isCodexOverload(result Result) bool {
	return strings.EqualFold(result.Provider, "codex") && result.Error != nil &&
		(result.Error.HTTPStatus == http.StatusBadGateway || result.Error.HTTPStatus == http.StatusServiceUnavailable) &&
		(gjson.Get(result.Error.Message, "error.code").String() == "server_is_overloaded" ||
			gjson.Get(result.Error.Message, "response.error.code").String() == "server_is_overloaded")
}

// Honor bounded Retry-After hints without shortening an open cooldown.
func transientCooldownAfterFailure(currentNextRetry time.Time, now time.Time, result Result) time.Time {
	deadline := now.Add(time.Minute)
	if isCodexOverload(result) {
		deadline = now.Add(10 * time.Second)
	}

	hintAnchor := now
	if !result.ObservedAt.IsZero() && result.ObservedAt.Before(now) {
		hintAnchor = result.ObservedAt
	}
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

// quotaResetTime normalizes a bounded provider/header retry hint to an absolute deadline.
func (r Result) quotaResetTime(now time.Time) time.Time {
	if r.ResetAt != nil && r.ResetAt.After(now) && r.ResetAt.Sub(now) <= providerQuotaHintMaxHorizon {
		return r.ResetAt.UTC()
	}
	if r.RetryAfter != nil && *r.RetryAfter > 0 && *r.RetryAfter <= providerQuotaHintMaxHorizon {
		return now.Add(*r.RetryAfter).UTC()
	}
	return time.Time{}
}

// NewUsageResult creates a new usage result.
func NewUsageResult(authIndex, provider, model string, statusCode int, body string) Result {
	return newUsageResultWithCode(authIndex, provider, model, statusCode, body, "")
}

// NewUsageResultWithCode creates a usage result carrying a structured failure
// classification (e.g. ErrorCodeStreamTruncated) reported by the downstream.
func NewUsageResultWithCode(authIndex, provider, model string, statusCode int, body string, code string) Result {
	return newUsageResultWithCode(authIndex, provider, model, statusCode, body, code)
}

func newUsageResultWithCode(authIndex, provider, model string, statusCode int, body string, code string) Result {
	// Keep validation before state changes so failures leave existing data intact.
	authIndex = strings.TrimSpace(authIndex)
	provider = strings.TrimSpace(provider)
	model = strings.TrimSpace(model)
	body = strings.TrimSpace(body)
	if statusCode <= 0 {
		statusCode = http.StatusOK
	}
	if statusCode == http.StatusOK {
		return Result{
			AuthIndex: authIndex,
			Provider:  provider,
			Model:     model,
			Success:   true,
		}
	}
	message := body
	if message == "" {
		message = http.StatusText(statusCode)
	}
	if message == "" {
		message = fmt.Sprintf("request failed with status %d", statusCode)
	}
	retryAfter, resetAt := parseUsageRetryHints(provider, body, statusCode)
	return Result{
		AuthIndex:  authIndex,
		Provider:   provider,
		Model:      model,
		Success:    false,
		RetryAfter: retryAfter,
		ResetAt:    resetAt,
		Error: &Error{
			Code:       strings.TrimSpace(code),
			Message:    message,
			HTTPStatus: statusCode,
		},
	}
}

// isStreamTruncatedResultError reports locally synthesized stream-truncation
// failures that must not mark the credential/model unavailable.
func isStreamTruncatedResultError(err *Error) bool {
	return err != nil && err.Code == ErrorCodeStreamTruncated
}

func isForceCooldownResultError(err *Error) bool {
	return err != nil && err.Code == ErrorCodeForceCooldown
}

func extractRequestScopedErrorRulesForAuth(auth *Auth, cfg *config.Config) []config.RequestScopedErrorRule {
	if auth != nil && auth.Metadata != nil {
		raw, ok := auth.Metadata["request_scoped_errors"]
		if !ok {
			raw, ok = auth.Metadata["request-scoped-errors"]
		}
		if ok && raw != nil {
			switch typed := raw.(type) {
			case []config.RequestScopedErrorRule:
				if len(typed) > 0 {
					return typed
				}
			case []any:
				var rules []config.RequestScopedErrorRule
				if data, errMarshal := json.Marshal(typed); errMarshal == nil {
					if errUnmarshal := json.Unmarshal(data, &rules); errUnmarshal == nil && len(rules) > 0 {
						return rules
					}
				}
			}
		}
	}
	if cfg == nil || auth == nil {
		return nil
	}
	if auth.AuthKind() == AuthKindOAuth {
		if len(cfg.OAuthRequestScopedErrors) > 0 {
			provider := strings.ToLower(strings.TrimSpace(auth.Provider))
			if rules, ok := cfg.OAuthRequestScopedErrors[provider]; ok && len(rules) > 0 {
				return rules
			}
		}
		return nil
	}
	return nil
}

func matchRequestScopedErrorActionForResult(auth *Auth, err *Error, cfg *config.Config) (string, bool) {
	if err == nil {
		return "", false
	}
	rules := extractRequestScopedErrorRulesForAuth(auth, cfg)
	if len(rules) == 0 {
		return "", false
	}
	statusCode := statusCodeFromResult(err)
	body := err.Message
	for _, rule := range rules {
		if rule.Status <= 0 || rule.Status != statusCode {
			continue
		}
		if len(rule.Match) == 0 && len(rule.MatchRegexr) == 0 {
			continue
		}
		matched := false
		for _, substr := range rule.Match {
			if substr != "" && strings.Contains(body, substr) {
				matched = true
				break
			}
		}
		if !matched {
			for _, pattern := range rule.MatchRegexr {
				if pattern != "" {
					if re, errCompile := regexp.Compile(pattern); errCompile == nil && re.MatchString(body) {
						matched = true
						break
					}
				}
			}
		}
		if !matched {
			continue
		}
		action := strings.ToLower(strings.TrimSpace(rule.Action))
		switch action {
		case "stop", "stop-and-cooldown", "continue", "continue-and-cooldown":
			return action, true
		}
	}
	return "", false
}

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
