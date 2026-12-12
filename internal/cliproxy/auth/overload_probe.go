package auth

import (
	"context"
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
