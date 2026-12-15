// Command auditverify recomputes the audit log hash chain and exits non-zero on
// any divergence. Run it daily (cron / scheduled job) and alert on failure.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/google/uuid"

	"github.com/osted/osted/server/internal/store"
)

func main() {
	url := os.Getenv("OSTED_DATABASE_URL")
	if url == "" {
		fmt.Fprintln(os.Stderr, "OSTED_DATABASE_URL is required")
		os.Exit(2)
	}
	ctx := context.Background()
	db, err := store.Open(ctx, url)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	defer db.Close()
	n, err := verify(ctx, db)
	if err != nil {
		fmt.Fprintln(os.Stderr, "AUDIT CHAIN BROKEN:", err)
		os.Exit(1)
	}
	fmt.Printf("audit chain ok: %d entries\n", n)
}

func verify(ctx context.Context, db *sql.DB) (int, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, ts, guild_id, actor_id, actor_sid, action, target_kind, target_id, reason, data, prev_hash, hash
		FROM audit_log ORDER BY id`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	prev := make([]byte, 32)
	n := 0
	for rows.Next() {
		var (
			id                      int64
			ts                      time.Time
			guild, actor, sid       uuid.NullUUID
			action, tk, tid, reason string
			data, prevHash, hash    []byte
		)
		if err := rows.Scan(&id, &ts, &guild, &actor, &sid, &action, &tk, &tid, &reason, &data, &prevHash, &hash); err != nil {
			return n, err
		}
		if !bytes.Equal(prevHash, prev) {
			return n, fmt.Errorf("entry %d: prev_hash does not match previous entry", id)
		}
		// jsonb normalises key order and spacing; re-marshal the same way the writer did.
		var obj map[string]any
		if err := json.Unmarshal(data, &obj); err != nil {
			return n, err
		}
		norm, _ := json.Marshal(obj)
		canon, _ := json.Marshal([]any{ts.UTC().Format(time.RFC3339Nano), s(guild), s(actor), s(sid),
			action, tk, tid, reason, json.RawMessage(norm)})
		h := sha256.New()
		h.Write(prev)
		h.Write(canon)
		if sum := h.Sum(nil); !bytes.Equal(sum, hash) {
			return n, fmt.Errorf("entry %d: content was modified", id)
		}
		prev = hash
		n++
	}
	return n, rows.Err()
}

func s(u uuid.NullUUID) string {
	if !u.Valid {
		return ""
	}
	return u.UUID.String()
}
