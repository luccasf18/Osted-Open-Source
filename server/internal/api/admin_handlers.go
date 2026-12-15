package api

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"
)

// Account approval. Only owners (OSTED_GUILD_CREATORS) see these routes; to
// everyone else they do not exist (404).

const pendingTTL = 14 * 24 * time.Hour // unanswered sign-ups are dropped after this

var errOwnerNeeds2FA = &apiError{http.StatusForbidden, "owner_2fa_required",
	"Ative a verificação em duas etapas (Configurações → Segurança) para aprovar contas e criar servidores.", 0}

// ownerHas2FA: owners approve accounts and create servers, so their password
// alone must never be enough. These actions need two-step sign-in turned on;
// a stolen owner password without the phone gets nothing.
func (s *Server) ownerHas2FA(ctx context.Context, uid uuid.UUID) error {
	var on bool
	if err := s.db.QueryRowContext(ctx, `SELECT totp_enabled_at IS NOT NULL FROM users WHERE id=$1`, uid).Scan(&on); err != nil {
		return err
	}
	if !on {
		return errOwnerNeeds2FA
	}
	return nil
}

func (s *Server) requireOwner(r *Req) error {
	ok, err := s.canCreateGuilds(r.Ctx(), r.UserID)
	if err != nil {
		return err
	}
	if !ok {
		return errNotFound
	}
	if err := s.ownerHas2FA(r.Ctx(), r.UserID); err != nil {
		return err
	}
	return nil
}

// GET /v1/admin/accounts/pending
func (s *Server) listPending(r *Req) error {
	if err := s.requireOwner(r); err != nil {
		return err
	}
	rows, err := s.db.QueryContext(r.Ctx(), `
		SELECT id, username, email, created_at FROM users
		WHERE approved_at IS NULL AND disabled_at IS NULL ORDER BY created_at LIMIT 200`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type pending struct {
		ID        uuid.UUID `json:"id"`
		Username  string    `json:"username"`
		Email     string    `json:"email"`
		CreatedAt time.Time `json:"created_at"`
	}
	out := []pending{}
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.ID, &p.Username, &p.Email, &p.CreatedAt); err != nil {
			return err
		}
		out = append(out, p)
	}
	return r.JSON(200, out)
}

// POST /v1/admin/accounts/{userID}/approve
func (s *Server) approveAccount(r *Req) error {
	if err := s.requireOwner(r); err != nil {
		return err
	}
	uid, err := r.PathUUID("userID")
	if err != nil {
		return err
	}
	var name string
	err = s.db.QueryRowContext(r.Ctx(), `UPDATE users SET approved_at=now() WHERE id=$1 AND approved_at IS NULL RETURNING username`, uid).Scan(&name)
	if err == sql.ErrNoRows {
		return errNotFound
	}
	if err != nil {
		return err
	}
	s.audit(r.Ctx(), auditEntry{Actor: &r.UserID, ActorSID: &r.SID, Action: "account.approve", TargetKind: "user",
		TargetID: uid.String(), Data: map[string]any{"username": name}})
	r.W.WriteHeader(http.StatusNoContent)
	return nil
}

// DELETE /v1/admin/accounts/{userID}: refuse a sign-up (only pending accounts).
func (s *Server) rejectAccount(r *Req) error {
	if err := s.requireOwner(r); err != nil {
		return err
	}
	uid, err := r.PathUUID("userID")
	if err != nil {
		return err
	}
	var name string
	err = s.db.QueryRowContext(r.Ctx(), `DELETE FROM users WHERE id=$1 AND approved_at IS NULL RETURNING username`, uid).Scan(&name)
	if err == sql.ErrNoRows {
		return errNotFound
	}
	if err != nil {
		return err
	}
	s.audit(r.Ctx(), auditEntry{Actor: &r.UserID, ActorSID: &r.SID, Action: "account.reject", TargetKind: "user",
		TargetID: uid.String(), Data: map[string]any{"username": name}})
	r.W.WriteHeader(http.StatusNoContent)
	return nil
}

// dropStalePending removes sign-ups nobody answered, so they do not pile up.
func (s *Server) dropStalePending(ctx context.Context) {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM users WHERE approved_at IS NULL AND created_at < now() - $1::interval`,
		fmt.Sprintf("%d hours", int(pendingTTL.Hours()))); err != nil {
		s.log.Error("janitor pending", "err", err)
	}
}
