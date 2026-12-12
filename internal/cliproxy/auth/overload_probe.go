package auth

import (
	"context"
	"time"

	log "github.com/sirupsen/logrus"
)

// Bound recovery if a worker disconnects without reporting usage. This is
// separate from NextRetryAfter: a lease must never extend a provider hint.
const overloadProbeTTL = 5 * time.Minute

// reserveOverloadProbe fences concurrent picks after selection, before handing
// out credentials. Healthy models never enter the database transaction.
func (m *Manager) reserveOverloadProbe(ctx context.Context, candidate dispatchCandidate, selection *SessionAffinitySelection) (bool, error) {
	auth := candidate.availabilityAuth
	model := candidate.upstreamKey
	state := auth.ModelStates[publishedModelStateKey(auth, model)]
	if state == nil || state.OverloadLevel == 0 {
		return true, nil
	}
	id := auth.ID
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
		return StateMutationChanged
	})
	if err != nil || !allowed {
		return false, err
	}
	if !until.IsZero() && selection != nil {
		// Admission can fail after selection. Never release a replacement lease.
		selection.releaseProbe = func() {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			defer cancel()
			errRelease := m.releaseOverloadProbe(cleanup, id, model, until)
			if errRelease != nil {
				log.WithError(errRelease).Warn("failed to release Codex recovery probe")
			}
		}
	}
	return true, nil
}

func (m *Manager) releaseOverloadProbe(ctx context.Context, id, model string, until time.Time) error {
	return m.mutateOverloadProbe(ctx, id, model, func(_ *Auth, s *ModelState) StateMutation {
		if s == nil || !s.ProbeUntil.Equal(until) {
			return StateMutationUnchanged
		}
		s.ProbeUntil = time.Time{}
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
