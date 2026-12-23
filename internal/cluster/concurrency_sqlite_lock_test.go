package cluster

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	coreauth "github.com/router-for-me/CLIProxyAPIHome/internal/cliproxy/auth"
	"gorm.io/gorm"
)

// SQLite never runs its busy handler when a transaction that already reads
// upgrades to a write, so a concurrency transaction must own the write lock
// before its first read or any other writer fails it immediately.
func TestConcurrencyTransactionWaitsForSQLiteWriter(t *testing.T) {
	for name, run := range map[string]func(context.Context, *Repository) error{
		"session affinity": func(ctx context.Context, repo *Repository) error {
			swapped, errSwap := repo.CompareAndSwapSessionBinding(ctx, coreauth.SessionAffinityCommit{
				Key: strings.Repeat("a", 64), AuthID: "auth-a", TTL: time.Minute,
				SessionKey: strings.Repeat("b", 64), Provider: "antigravity", EnforceSessionAuth: true,
			})
			if errSwap == nil && !swapped {
				t.Error("session binding was not committed")
			}
			return errSwap
		},
		"read before write": func(ctx context.Context, repo *Repository) error {
			return withConcurrencyTransaction(ctx, repo.db, func(tx *gorm.DB) error {
				var count int64
				if errCount := tx.Model(&SessionAffinityRecord{}).Count(&count).Error; errCount != nil {
					return errCount
				}
				return tx.Exec("UPDATE session_affinity SET revision = revision").Error
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			path := filepath.Join(t.TempDir(), "home.db")
			repo := openRefreshTestRepositoryAt(t, path, true)

			other, errOpen := sql.Open("sqlite", path)
			if errOpen != nil {
				t.Fatal(errOpen)
			}
			t.Cleanup(func() { _ = other.Close() })
			conn, errConn := other.Conn(ctx)
			if errConn != nil {
				t.Fatal(errConn)
			}
			defer conn.Close()
			if _, errBegin := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); errBegin != nil {
				t.Fatal(errBegin)
			}

			done := make(chan error, 1)
			go func() { done <- run(ctx, repo) }()
			select {
			case errRun := <-done:
				t.Fatalf("transaction finished while another writer held the lock: %v", errRun)
			case <-time.After(200 * time.Millisecond):
			}
			if _, errCommit := conn.ExecContext(ctx, "COMMIT"); errCommit != nil {
				t.Fatal(errCommit)
			}
			if errRun := <-done; errRun != nil {
				t.Fatalf("transaction after the writer finished: %v", errRun)
			}
		})
	}
}
