package cluster

import (
	"context"
	"strings"
	"sync"
	"time"

	coreauth "github.com/router-for-me/CLIProxyAPIHome/internal/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

const (
	defaultQuotaResetCacheTTL          = 30 * time.Second
	defaultQuotaResetCacheErrorBackoff = 5 * time.Second
	defaultQuotaResetQueryTimeout      = 2 * time.Second
)

type quotaResetTimeCache struct {
	mu        sync.RWMutex
	refreshMu sync.Mutex
	entries   map[string]time.Time
	loadedAt  time.Time
	retryAt   time.Time
	ttl       time.Duration
	gen       uint64
}

type quotaResetWindowRow struct {
	CredentialID  string     `gorm:"column:credential_id"`
	Mode          string     `gorm:"column:mode"`
	Status        string     `gorm:"column:status"`
	Remaining     *float64   `gorm:"column:remaining"`
	ResetAt       *time.Time `gorm:"column:reset_at"`
	WindowSeconds *int64     `gorm:"column:window_seconds"`
}

// QuotaResetProvider exposes cached upcoming quota reset timestamps for selector ordering.
func (a *RuntimeAdapter) QuotaResetProvider() coreauth.QuotaResetProvider {
	if a == nil || a.repo == nil {
		return nil
	}
	return a.repo
}

// InvalidateQuotaResetCache clears the cached quota reset timestamps so the
// next selector lookup observes recently persisted quota windows immediately.
func (r *Repository) InvalidateQuotaResetCache() {
	if r == nil {
		return
	}
	r.quotaResetCache.mu.Lock()
	r.quotaResetCache.gen++
	r.quotaResetCache.loadedAt = time.Time{}
	r.quotaResetCache.retryAt = time.Time{}
	r.quotaResetCache.mu.Unlock()
}

// QuotaResetTimes returns a read-only map of credential ID -> upcoming reset time
// for the governing (longest rolling) non-exhausted quota window of each credential.
func (r *Repository) QuotaResetTimes(ctx context.Context, now time.Time) map[string]time.Time {
	if r == nil {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	cacheNow := time.Now()
	if cached, _, fresh := r.quotaResetCache.read(cacheNow); fresh {
		return cached
	}
	if ctx != nil && ctx.Err() != nil {
		stale, _, _ := r.quotaResetCache.read(cacheNow)
		return stale
	}

	r.quotaResetCache.refreshMu.Lock()
	defer r.quotaResetCache.refreshMu.Unlock()

	cacheNow = time.Now()
	cached, observedGen, fresh := r.quotaResetCache.read(cacheNow)
	if fresh {
		return cached
	}

	resets, errLoad := r.loadQuotaResetTimes(ctx, now)
	if errLoad != nil {
		log.WithError(errLoad).Warn("cluster: failed to refresh quota reset cache; using last known values")
		return r.quotaResetCache.recordError(cacheNow, observedGen)
	}
	return r.quotaResetCache.store(resets, cacheNow, observedGen)
}

func (c *quotaResetTimeCache) effectiveTTL() time.Duration {
	if c.ttl > 0 {
		return c.ttl
	}
	return defaultQuotaResetCacheTTL
}

func (c *quotaResetTimeCache) read(now time.Time) (map[string]time.Time, uint64, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.loadedAt.IsZero() && now.Sub(c.loadedAt) < c.effectiveTTL() {
		return c.entries, c.gen, true
	}
	if !c.retryAt.IsZero() && now.Before(c.retryAt) {
		return c.entries, c.gen, true
	}
	return c.entries, c.gen, false
}

func (c *quotaResetTimeCache) store(entries map[string]time.Time, now time.Time, expectedGen uint64) map[string]time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen != expectedGen {
		// An invalidation raced with this in-flight DB read; return the read
		// snapshot to the caller without marking the cache fresh.
		return entries
	}
	c.entries = entries
	c.loadedAt = now
	c.retryAt = time.Time{}
	return entries
}

func (c *quotaResetTimeCache) recordError(now time.Time, expectedGen uint64) map[string]time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen == expectedGen {
		c.retryAt = now.Add(defaultQuotaResetCacheErrorBackoff)
	}
	return c.entries
}

func (r *Repository) loadQuotaResetTimes(ctx context.Context, now time.Time) (map[string]time.Time, error) {
	db, errDB := r.database()
	if errDB != nil {
		return nil, errDB
	}
	queryCtx := context.WithoutCancel(contextOrBackground(ctx))
	queryCtx, cancel := context.WithTimeout(queryCtx, defaultQuotaResetQueryTimeout)
	defer cancel()

	var rows []quotaResetWindowRow
	errQuery := db.WithContext(queryCtx).
		Table(QuotaWindowRecord{}.TableName()).
		Select("credential_id, mode, status, remaining, reset_at, window_seconds").
		Where("reset_at IS NOT NULL AND is_unlimited = ? AND mode = ?", false, "rolling").
		Find(&rows).Error
	if errQuery != nil {
		return nil, errQuery
	}
	return selectGoverningQuotaResets(rows, now), nil
}

// selectGoverningQuotaResets computes, per credential, the earliest upcoming
// reset_at among non-exhausted windows belonging to that credential's longest
// rolling window duration (e.g. weekly/monthly over 5h burst windows). If all
// windows at the credential's longest duration are exhausted, the credential is
// omitted rather than falling back to a shorter burst window.
func selectGoverningQuotaResets(rows []quotaResetWindowRow, now time.Time) map[string]time.Time {
	if len(rows) == 0 {
		return nil
	}
	type credentialWindowState struct {
		maxWindowSeconds int64
		hasCandidate     bool
		earliestReset    time.Time
	}
	states := make(map[string]*credentialWindowState)

	for _, row := range rows {
		credID := strings.TrimSpace(row.CredentialID)
		if credID == "" || row.ResetAt == nil {
			continue
		}
		if mode := strings.TrimSpace(row.Mode); mode != "" && !strings.EqualFold(mode, "rolling") {
			continue
		}
		resetAt := row.ResetAt.UTC()
		if !resetAt.After(now) {
			continue
		}
		windowSec := int64(0)
		if row.WindowSeconds != nil && *row.WindowSeconds > 0 {
			windowSec = *row.WindowSeconds
		}
		exhausted := isQuotaWindowExhausted(row.Status, row.Remaining)

		state, ok := states[credID]
		if !ok {
			state = &credentialWindowState{maxWindowSeconds: windowSec}
			if !exhausted {
				state.hasCandidate = true
				state.earliestReset = resetAt
			}
			states[credID] = state
			continue
		}
		if windowSec > state.maxWindowSeconds {
			state.maxWindowSeconds = windowSec
			state.hasCandidate = !exhausted
			if !exhausted {
				state.earliestReset = resetAt
			} else {
				state.earliestReset = time.Time{}
			}
			continue
		}
		if windowSec == state.maxWindowSeconds && !exhausted {
			if !state.hasCandidate || resetAt.Before(state.earliestReset) {
				state.hasCandidate = true
				state.earliestReset = resetAt
			}
		}
	}

	if len(states) == 0 {
		return nil
	}
	out := make(map[string]time.Time, len(states))
	for credID, state := range states {
		if state.hasCandidate && !state.earliestReset.IsZero() {
			out[credID] = state.earliestReset
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func isQuotaWindowExhausted(status string, remaining *float64) bool {
	if strings.EqualFold(strings.TrimSpace(status), "exhausted") {
		return true
	}
	if remaining != nil && *remaining <= 0 {
		return true
	}
	return false
}
