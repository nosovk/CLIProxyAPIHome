package auth

import (
	"context"
	"strings"
	"time"

	"github.com/google/uuid"
	log "github.com/sirupsen/logrus"
)

// Bound recovery if a worker disconnects without reporting usage. This is
// separate from NextRetryAfter: a lease must never extend a provider hint.
const overloadProbeTTL = 5 * time.Minute

// reserveOverloadProbe fences concurrent picks after selection, before handing
// out credentials. Healthy models never enter the database transaction.
func (m *Manager) reserveOverloadProbe(ctx context.Context, candidate dispatchCandidate, selection *SessionAffinitySelection, selectionID *string) (bool, error) {
	auth := candidate.availabilityAuth
	model := candidate.upstreamKey
	state := auth.ModelStates[publishedModelStateKey(auth, model)]
	if state == nil || state.OverloadLevel == 0 {
		return true, nil
	}
	id := auth.ID
	// Preserve plugin-issued selection IDs; built-in picks need an ID only for probes.
	owner := *selectionID
	if owner == "" {
		owner = "probe:" + uuid.NewString()
	}
	var until time.Time
	allowed := false
	err := m.mutateOverloadProbe(ctx, id, model, func(current *Auth, s *ModelState) StateMutation {
		now := time.Now().UTC()
		if blocked, _, _ := isAuthBlockedForModel(current, publishedModelStateKey(current, model), now); blocked {
			return StateMutationUnchanged
		}
		allowed = true
		if s == nil || s.OverloadLevel == 0 {
			return StateMutationUnchanged
		}
		until = now.Add(overloadProbeTTL)
		s.ProbeUntil = until
		s.ProbeID = owner
		return StateMutationChanged
	})
	if err != nil || !allowed {
		return false, err
	}
	if until.IsZero() {
		return true, nil
	}
	*selectionID = owner
	if selection != nil {
		// Admission can fail after selection. Never release a replacement lease.
		selection.releaseProbe = func() {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			defer cancel()
			for attempt := 0; ; attempt++ {
				errRelease := m.releaseOverloadProbe(cleanup, id, model, owner, until)
				if errRelease == nil {
					return
				}
				if attempt == 2 || cleanup.Err() != nil {
					log.WithError(errRelease).Warn("failed to release Codex recovery probe")
					return
				}
				select {
				case <-cleanup.Done():
					return
				case <-time.After(25 * time.Millisecond << attempt):
				}
			}
		}
	}
	return true, nil
}

func (s *ModelState) ownsProbe(selectionID string) bool {
	return s != nil && selectionID != "" && s.ProbeID == selectionID && !s.ProbeUntil.IsZero()
}

func (s *ModelState) clearProbe() {
	s.ProbeID = ""
	s.ProbeUntil = time.Time{}
}

func (m *Manager) releaseOverloadProbe(ctx context.Context, id, model, owner string, until time.Time) error {
	return m.mutateOverloadProbe(ctx, id, model, func(_ *Auth, s *ModelState) StateMutation {
		if !s.ownsProbe(owner) || (!until.IsZero() && !s.ProbeUntil.Equal(until)) {
			return StateMutationUnchanged
		}
		s.clearProbe()
		return StateMutationChanged
	})
}

func (m *Manager) mutateOverloadProbe(ctx context.Context, id, model string, change func(*Auth, *ModelState) StateMutation) error {
	mutate := func(auth *Auth) StateMutation {
		return change(auth, auth.ModelStates[publishedModelStateKey(auth, model)])
	}
	if store, ok := m.store.(StateMutator); ok {
		persisted, err := store.MutateAuthState(ctx, id, mutate)
		if err != nil {
			return err
		}
		if persisted == nil {
			return ErrAuthNotFound
		}
		m.adoptPersistedResultState(Result{}, model, persisted, time.Now())
	} else {
		m.mu.Lock()
		if auth := m.auths[id]; auth != nil {
			mutate(auth)
		}
		m.mu.Unlock()
	}
	m.RefreshSchedulerEntry(id)
	return nil
}

// overloadProbeFingerprint captures the Home-only overload fields of one model.
// The SDK does not see them, so Home publishes their changes itself.
type overloadProbeFingerprint struct {
	level int
	until time.Time
	id    string
}

func overloadProbeFingerprintOf(auth *Auth, model string) overloadProbeFingerprint {
	if auth == nil {
		return overloadProbeFingerprint{}
	}
	state := auth.ModelStates[model]
	if state == nil {
		return overloadProbeFingerprint{}
	}
	return overloadProbeFingerprint{level: state.OverloadLevel, until: state.ProbeUntil, id: state.ProbeID}
}

// beginOverloadResult applies probe ownership before the SDK transition. It
// reports whether the result must be ignored: while a recovery probe is
// leased, only its owner can demonstrate recovery. The returned function
// completes the owner's lease after the transition, including fenced exits.
func beginOverloadResult(auth *Auth, result Result, resultModel string) (ignore bool, finish func()) {
	state := auth.ModelStates[resultModel]
	if state.ownsProbe(result.SelectionID) {
		return false, state.clearProbe
	}
	if result.Success && state != nil && !state.ProbeUntil.IsZero() {
		return true, func() {}
	}
	return false, func() {}
}

// finishOverloadResult records the Codex overload episode after the SDK applied
// the result. A success that the SDK accepted, or disabled cooling, ends it.
func finishOverloadResult(auth *Auth, result Result, resultModel string, disableCooling bool) {
	state := auth.ModelStates[resultModel]
	if state == nil {
		return
	}
	switch {
	case disableCooling:
		state.OverloadLevel = 0
		state.clearProbe()
	case result.Success:
		if !state.Unavailable {
			state.OverloadLevel = 0
			state.clearProbe()
		}
	case isCodexOverload(result) && state.Unavailable:
		state.OverloadLevel = 1
	}
}

// overloadResultNeedsAuthority reports whether the result changes overload
// state that other Home nodes must observe.
func overloadResultNeedsAuthority(auth *Auth, result Result, resultModel string) bool {
	if strings.HasPrefix(result.SelectionID, "probe:") || isCodexOverload(result) {
		return true
	}
	state := auth.ModelStates[resultModel]
	return state != nil && (state.OverloadLevel > 0 || !state.ProbeUntil.IsZero())
}

// modelOverloadProbeBlocked reports an active recovery lease for the model.
func modelOverloadProbeBlocked(auth *Auth, model string, now time.Time) (time.Time, bool) {
	if auth == nil || model == "" || auth.Disabled || auth.Status == StatusDisabled {
		return time.Time{}, false
	}
	state := auth.ModelStates[model]
	if state == nil {
		state = auth.ModelStates[canonicalModelKey(model)]
	}
	if state == nil || state.Status == StatusDisabled || !state.ProbeUntil.After(now) {
		return time.Time{}, false
	}
	return state.ProbeUntil, true
}
