package api

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/google/uuid"
)

type auditEntry struct {
	Guild      *uuid.UUID
	Actor      *uuid.UUID
	ActorSID   *uuid.UUID
	Action     string
	TargetKind string
	TargetID   string
	Reason     string
	Data       map[string]any
}

// audit appends one event to the hash chain:
//
//	hash_n = SHA-256(hash_{n-1} || canonical(event_n))
//
// A transaction-scoped advisory lock serialises writers so the chain never forks.
// The runtime DB role cannot UPDATE or DELETE this table, and a trigger blocks it too.
func (s *Server) audit(ctx context.Context, e auditEntry) {
	if err := s.writeAudit(context.WithoutCancel(ctx), e); err != nil {
		s.log.Error("audit write failed", "action", e.Action, "err", err)
	}
}

func (s *Server) writeAudit(ctx context.Context, e auditEntry) error {
	if e.Data == nil {
		e.Data = map[string]any{}
	}
	data, err := json.Marshal(e.Data) // encoding/json sorts map keys: canonical
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(7331)`); err != nil {
		return err
	}
	prev := make([]byte, 32)
	err = tx.QueryRowContext(ctx, `SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1`).Scan(&prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	ts := time.Now().UTC().Truncate(time.Microsecond)
	canon, _ := json.Marshal([]any{ts.Format(time.RFC3339Nano), str(e.Guild), str(e.Actor), str(e.ActorSID),
		e.Action, e.TargetKind, e.TargetID, e.Reason, json.RawMessage(data)})
	hsh := sha256.New()
	hsh.Write(prev)
	hsh.Write(canon)
	sum := hsh.Sum(nil)
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_log(ts, guild_id, actor_id, actor_sid, action, target_kind, target_id, reason, data, prev_hash, hash)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		ts, e.Guild, e.Actor, e.ActorSID, e.Action, e.TargetKind, e.TargetID, e.Reason, data, prev, sum); err != nil {
		return err
	}
	return tx.Commit()
}

func str(u *uuid.UUID) string {
	if u == nil {
		return ""
	}
	return u.String()
}

func (s *Server) auditLog(r *Req) error {
	limit := 50
	before := int64(1 << 62)
	if v := r.R.URL.Query().Get("before"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			before = n
		}
	}
	rows, err := s.db.QueryContext(r.Ctx(), `SELECT a.id, a.ts, a.actor_id, coalesce(u.username, ''), a.action, a.target_kind, a.target_id, a.reason, a.data
		FROM audit_log a LEFT JOIN users u ON u.id = a.actor_id
		WHERE a.guild_id = $1 AND a.id < $2 ORDER BY a.id DESC LIMIT $3`, r.Member.GuildID, before, limit)
	if err != nil {
		return err
	}
	defer rows.Close()
	type item struct {
		ID         int64           `json:"id"`
		TS         time.Time       `json:"ts"`
		Actor      uuid.NullUUID   `json:"actor_id"`
		ActorName  string          `json:"actor_name"`
		Action     string          `json:"action"`
		TargetKind string          `json:"target_kind"`
		TargetID   string          `json:"target_id"`
		Reason     string          `json:"reason"`
		Data       json.RawMessage `json:"data"`
	}
	out := []item{}
	for rows.Next() {
		var it item
		var data []byte
		if err := rows.Scan(&it.ID, &it.TS, &it.Actor, &it.ActorName, &it.Action, &it.TargetKind, &it.TargetID, &it.Reason, &data); err != nil {
			return err
		}
		it.Data = data
		out = append(out, it)
	}
	return r.JSON(200, out)
}
