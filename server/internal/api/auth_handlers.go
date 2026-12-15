package api

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/osted/osted/server/internal/auth"
	"github.com/osted/osted/server/internal/bus"
	"github.com/osted/osted/server/internal/ratelimit"
	"github.com/osted/osted/server/internal/text"
)

type tokenPair struct {
	AccessToken      string    `json:"access_token"`
	AccessExpiresAt  time.Time `json:"access_expires_at"`
	RefreshToken     string    `json:"refresh_token"`
	RefreshExpiresAt time.Time `json:"refresh_expires_at"`
	SessionID        uuid.UUID `json:"session_id"`
	UserID           uuid.UUID `json:"user_id"`
}

// ---------------------------------------------------------------- register

func (s *Server) register(r *Req) error {
	if ok, wait, _ := s.rl.Allow(r.Ctx(), ratelimit.RegisterIP, r.IP); !ok {
		return tooMany(wait)
	}
	var in struct {
		Username  string `json:"username"`
		Email     string `json:"email"`
		Password  string `json:"password"`
		PasswordV int    `json:"password_v"`
	}
	if err := r.Decode(&in); err != nil {
		return err
	}
	name, ok := text.Username(in.Username)
	if !ok {
		return badRequest("nome de usuário deve ter 2 a 32 letras (sem letras de outros alfabetos), números, '_', '.' ou '-'")
	}
	email := strings.TrimSpace(strings.ToLower(in.Email))
	if len(email) > 254 || !strings.Contains(email, "@") || strings.ContainsAny(email, " \t\r\n<>") {
		return badRequest("e-mail inválido")
	}
	// The app checks the password rules and sends only the prehash (see auth.Prehash).
	if in.PasswordV != 2 {
		return errUpdateApp
	}
	if !auth.ValidPrehash(in.Password) {
		return badRequest("senha inválida")
	}
	hash, err := s.hasher.Hash(in.Password)
	if err != nil {
		return err
	}
	id, _ := uuid.NewV7()
	_, err = s.db.ExecContext(r.Ctx(), `INSERT INTO users(id, username, email, password_hash) VALUES ($1,$2,$3,$4)`,
		id, name, email, hash)
	var pqe *pq.Error
	if errors.As(err, &pqe) && pqe.Code == "23505" {
		if pqe.Constraint == "users_email_uq" {
			// Answer exactly like a new sign-up waiting for approval, so this form
			// cannot be used to find out who has an account. Nothing is created.
			// (The password was already hashed above, so the timing matches too.)
			fake, _ := uuid.NewV7()
			return r.JSON(http.StatusCreated, map[string]any{"user_id": fake, "pending": !s.isOwner(r.Ctx(), in.Email)})
		}
		// Usernames are public anyway (they show in every server).
		return conflict("unavailable", "esse nome de usuário já está em uso")
	}
	if err != nil {
		return err
	}
	s.audit(r.Ctx(), auditEntry{Actor: &id, Action: "user.register", TargetKind: "user", TargetID: id.String()})
	return r.JSON(http.StatusCreated, map[string]any{"user_id": id, "pending": !s.isOwner(r.Ctx(), in.Email)})
}

// ---------------------------------------------------------------- login

func (s *Server) login(r *Req) error {
	ctx := r.Ctx()
	var in struct {
		Email      string `json:"email"`
		Password   string `json:"password"`
		PasswordV  int    `json:"password_v"`
		DeviceName string `json:"device_name"`
		// Second step: a code from the authenticator app, or a recovery code.
		TOTP string `json:"totp"`
	}
	if err := r.Decode(&in); err != nil {
		return err
	}
	email := strings.TrimSpace(strings.ToLower(in.Email))
	if ok, wait, _ := s.rl.Allow(ctx, ratelimit.LoginIP, r.IP); !ok {
		return tooMany(wait)
	}
	if ok, wait, _ := s.rl.Allow(ctx, ratelimit.LoginAccount, email); !ok {
		return tooMany(wait)
	}
	proof, err := auth.VerifyDPoP(ctx, bus.RedisReplay{RDB: s.rdb}, r.R.Header.Get("DPoP"), r.R.Method, s.htu(r.R), "")
	if err != nil {
		s.log.Warn("dpop rejected", "path", r.R.URL.Path, "reason", err.Error())
		return badRequest("prova DPoP ausente ou inválida")
	}
	if in.PasswordV != 2 {
		return errUpdateApp
	}

	var uid uuid.UUID
	var hash string
	var disabled, approved, totpOn sql.NullTime
	var totpSecret []byte
	err = s.db.QueryRowContext(ctx, `SELECT id, password_hash, disabled_at, approved_at, totp_enabled_at, totp_secret
		FROM users WHERE lower(email) = $1`, email).
		Scan(&uid, &hash, &disabled, &approved, &totpOn, &totpSecret)
	if errors.Is(err, sql.ErrNoRows) {
		s.hasher.BurnTime(in.Password)
		return &apiError{401, "invalid_credentials", "e-mail ou senha incorretos", 0}
	}
	if err != nil {
		return err
	}
	check := s.matchPassword(hash, in.Password)
	if !check.ok || disabled.Valid {
		return &apiError{401, "invalid_credentials", "e-mail ou senha incorretos", 0}
	}
	// Checked only after the password, so this answer reveals nothing to a guesser.
	if !approved.Valid {
		if !s.isOwner(ctx, email) {
			return &apiError{http.StatusForbidden, "pending_approval",
				"Sua conta foi criada e está esperando o dono do Osted aprovar. Tente entrar de novo depois.", 0}
		}
		s.db.ExecContext(ctx, `UPDATE users SET approved_at=now() WHERE id=$1`, uid)
	}
	// Asked only after the right password, so this reveals nothing to a guesser.
	// Every attempt already counted against the per-account login limit above.
	if totpOn.Valid {
		if strings.TrimSpace(in.TOTP) == "" {
			return errTOTPRequired
		}
		ok, err := s.checkSecondFactor(ctx, uid, totpSecret, in.TOTP)
		if err != nil {
			return err
		}
		if !ok {
			s.audit(ctx, auditEntry{Actor: &uid, Action: "auth.totp_failed", TargetKind: "user", TargetID: uid.String(),
				Data: map[string]any{"ip_hash": s.ipHash(r.IP)}})
			return errTOTPInvalid
		}
	}
	s.saveNewHash(ctx, uid, check)

	sid, _ := uuid.NewV7()
	device, _ := text.DisplayName(in.DeviceName, 64)
	now := time.Now()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO sessions(id, user_id, device_jkt, device_name, ip_hash, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6)`, sid, uid, proof.JKT, device, s.ipHash(r.IP), now.Add(s.cfg.SessionMaxAge)); err != nil {
		return err
	}
	pair, err := s.issuePair(ctx, tx, uid, sid, proof.JKT, now.Add(s.cfg.SessionMaxAge))
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.audit(ctx, auditEntry{Actor: &uid, ActorSID: &sid, Action: "auth.login", TargetKind: "session", TargetID: sid.String(),
		Data: map[string]any{"ip_hash": s.ipHash(r.IP), "device": device}})
	return r.JSON(http.StatusOK, pair)
}

type execer interface {
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
}

func (s *Server) issuePair(ctx context.Context, tx execer, uid, sid uuid.UUID, jkt string, sessionExp time.Time) (*tokenPair, error) {
	refresh := auth.RandomToken()
	rexp := time.Now().Add(s.cfg.RefreshTTL)
	if rexp.After(sessionExp) {
		rexp = sessionExp
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO refresh_tokens(token_hash, session_id, expires_at) VALUES ($1,$2,$3)`,
		auth.HashToken(refresh), sid, rexp); err != nil {
		return nil, err
	}
	access, aexp, err := s.signer.Issue(uid, sid, jkt)
	if err != nil {
		return nil, err
	}
	return &tokenPair{AccessToken: access, AccessExpiresAt: aexp, RefreshToken: refresh, RefreshExpiresAt: rexp,
		SessionID: sid, UserID: uid}, nil
}

// ---------------------------------------------------------------- refresh (rotation + reuse detection)

func (s *Server) refresh(r *Req) error {
	ctx := r.Ctx()
	var in struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := r.Decode(&in); err != nil {
		return err
	}
	if len(in.RefreshToken) < 32 || len(in.RefreshToken) > 64 {
		return errUnauthorized
	}
	h := auth.HashToken(in.RefreshToken)
	if ok, wait, _ := s.rl.Allow(ctx, ratelimit.RefreshSess, hex.EncodeToString(h[:8])); !ok {
		return tooMany(wait)
	}
	proof, err := auth.VerifyDPoP(ctx, bus.RedisReplay{RDB: s.rdb}, r.R.Header.Get("DPoP"), r.R.Method, s.htu(r.R), "")
	if err != nil {
		s.log.Warn("dpop rejected", "path", r.R.URL.Path, "reason", err.Error())
		return errUnauthorized
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var (
		sid, uid          uuid.UUID
		jkt               string
		consumed, revoked sql.NullTime
		rexp, sexp        time.Time
	)
	err = tx.QueryRowContext(ctx, `
		SELECT rt.session_id, s.user_id, s.device_jkt, rt.consumed_at, rt.expires_at, s.revoked_at, s.expires_at
		FROM refresh_tokens rt JOIN sessions s ON s.id = rt.session_id
		WHERE rt.token_hash = $1 FOR UPDATE OF rt, s`, h).Scan(&sid, &uid, &jkt, &consumed, &rexp, &revoked, &sexp)
	if errors.Is(err, sql.ErrNoRows) {
		return errUnauthorized
	}
	if err != nil {
		return err
	}
	now := time.Now()
	if revoked.Valid || now.After(sexp) || now.After(rexp) {
		return errUnauthorized
	}
	if proof.JKT != jkt {
		// Valid refresh token presented with a different device key: it was stolen.
		tx.Rollback()
		s.revokeSession(context.WithoutCancel(ctx), sid, uid, "refresh_wrong_device")
		return errUnauthorized
	}
	if consumed.Valid {
		if now.Sub(consumed.Time) <= s.cfg.RefreshGrace {
			// Same device retried within the grace window (network race): do not punish.
			return conflict("refresh_race", "use o token mais recente recebido")
		}
		// Was the token that replaced this one ever used? If not, the answer to the
		// last refresh never arrived (the PC slept, the connection dropped, the app
		// closed) and this is the same device asking again: the device key matched
		// above, which a thief would not have. Replace the lost token instead of
		// logging the person out. If a newer token was already used, or the old one
		// comes back too late, this is a real reuse: end the session.
		var newerUsed bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM refresh_tokens
			WHERE session_id = $1 AND token_hash <> $2 AND consumed_at IS NOT NULL AND consumed_at > $3)`,
			sid, h, consumed.Time).Scan(&newerUsed); err != nil {
			return err
		}
		// A lost answer is retried within seconds, so the leniency is short: an old
		// token turning up minutes later is treated as copied, even if its
		// replacement was never used (a thief holding this PC's vault would otherwise
		// keep the session and push the owner out without any alarm).
		if newerUsed || now.Sub(consumed.Time) > s.cfg.RefreshLostWindow {
			tx.Rollback()
			s.revokeSession(context.WithoutCancel(ctx), sid, uid, "refresh_reuse")
			return errUnauthorized
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM refresh_tokens WHERE session_id = $1 AND consumed_at IS NULL`, sid); err != nil {
			return err
		}
		s.log.Info("refresh answer lost, token replaced", "session", sid)
	} else if _, err := tx.ExecContext(ctx, `UPDATE refresh_tokens SET consumed_at = now() WHERE token_hash = $1`, h); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE sessions SET last_seen_at = now() WHERE id = $1`, sid); err != nil {
		return err
	}
	pair, err := s.issuePair(ctx, tx, uid, sid, jkt, sexp)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return r.JSON(http.StatusOK, pair)
}

// ---------------------------------------------------------------- revocation

// revokeSession marks the session revoked, blocks its access tokens at once via
// the Redis denylist, tells every gateway to drop its sockets and removes it
// from any voice room. Target: < 1 s end to end.
func (s *Server) revokeSession(ctx context.Context, sid, uid uuid.UUID, reason string) {
	if _, err := s.db.ExecContext(ctx, `UPDATE sessions SET revoked_at = now(), revoke_reason = $2
		WHERE id = $1 AND revoked_at IS NULL`, sid, reason); err != nil {
		s.log.Error("revoke session", "err", err)
	}
	s.db.ExecContext(ctx, `DELETE FROM refresh_tokens WHERE session_id = $1`, sid)
	s.forgetReaders(ctx) // the device stops being a reader of its channels
	if err := s.rdb.Set(ctx, revokedKey(sid), reason, s.cfg.AccessTTL+2*time.Minute).Err(); err != nil {
		s.log.Error("revoke denylist", "err", err)
	}
	if err := s.bus.Publish(ctx, bus.Event{Type: bus.SessionRevoked, SID: sid.String(), UserID: uid.String(), Reason: reason}); err != nil {
		s.log.Error("revoke publish", "err", err)
	}
	s.kickFromVoice(ctx, sid)
	s.audit(ctx, auditEntry{Actor: &uid, ActorSID: &sid, Action: "session.revoke", TargetKind: "session",
		TargetID: sid.String(), Reason: reason})
}

func (s *Server) revokeAllSessions(ctx context.Context, uid uuid.UUID, except uuid.UUID, reason string) error {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM sessions WHERE user_id = $1 AND revoked_at IS NULL AND id <> $2`, uid, except)
	if err != nil {
		return err
	}
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	for _, id := range ids {
		s.revokeSession(ctx, id, uid, reason)
	}
	return nil
}

func (s *Server) logout(r *Req) error {
	s.revokeSession(r.Ctx(), r.SID, r.UserID, "logout")
	r.W.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) logoutAll(r *Req) error {
	if err := s.revokeAllSessions(r.Ctx(), r.UserID, uuid.Nil, "logout_all"); err != nil {
		return err
	}
	r.W.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) changePassword(r *Req) error {
	ctx := r.Ctx()
	var in struct {
		Current   string `json:"current_password"`
		CurrentV  int    `json:"current_password_v"`
		New       string `json:"new_password"`
		PasswordV int    `json:"password_v"` // both passwords are prehashes: must be 2
	}
	if err := r.Decode(&in); err != nil {
		return err
	}
	if ok, wait, _ := s.rl.Allow(ctx, ratelimit.LoginAccount, "pw:"+r.UserID.String()); !ok {
		return tooMany(wait)
	}
	if in.PasswordV != 2 || in.CurrentV != 2 {
		return errUpdateApp
	}
	var hash string
	if err := s.db.QueryRowContext(ctx, `SELECT password_hash FROM users WHERE id=$1`, r.UserID).Scan(&hash); err != nil {
		return err
	}
	check := s.matchPassword(hash, in.Current)
	if !check.ok {
		return &apiError{403, "reauth_failed", "senha atual incorreta", 0}
	}
	if !auth.ValidPrehash(in.New) {
		return badRequest("senha inválida")
	}
	nh, err := s.hasher.Hash(in.New)
	if err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE users SET password_hash=$1 WHERE id=$2`, nh, r.UserID); err != nil {
		return err
	}
	s.audit(ctx, auditEntry{Actor: &r.UserID, ActorSID: &r.SID, Action: "user.password_change", TargetKind: "user", TargetID: r.UserID.String()})
	if err := s.revokeAllSessions(ctx, r.UserID, r.SID, "password_change"); err != nil {
		return err
	}
	r.W.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) listSessions(r *Req) error {
	rows, err := s.db.QueryContext(r.Ctx(), `SELECT id, device_name, created_at, last_seen_at FROM sessions
		WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now() ORDER BY last_seen_at DESC`, r.UserID)
	if err != nil {
		return err
	}
	defer rows.Close()
	type sess struct {
		ID       uuid.UUID `json:"id"`
		Device   string    `json:"device_name"`
		Created  time.Time `json:"created_at"`
		LastSeen time.Time `json:"last_seen_at"`
		Current  bool      `json:"current"`
	}
	out := []sess{}
	for rows.Next() {
		var x sess
		if err := rows.Scan(&x.ID, &x.Device, &x.Created, &x.LastSeen); err != nil {
			return err
		}
		x.Current = x.ID == r.SID
		out = append(out, x)
	}
	return r.JSON(200, out)
}

func (s *Server) revokeOwnSession(r *Req) error {
	id, err := r.PathUUID("sessionID")
	if err != nil {
		return err
	}
	var exists bool
	// Scoped to the caller: another user's session ID is simply "not found".
	if err := s.db.QueryRowContext(r.Ctx(), `SELECT EXISTS(SELECT 1 FROM sessions WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL)`,
		id, r.UserID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return errNotFound
	}
	s.revokeSession(r.Ctx(), id, r.UserID, "user_revoked")
	r.W.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) me(r *Req) error {
	p, err := s.loadProfile(r.Ctx(), r.UserID)
	if err != nil {
		return err
	}
	var email string
	if err := s.db.QueryRowContext(r.Ctx(), `SELECT email FROM users WHERE id=$1`, r.UserID).Scan(&email); err != nil {
		return err
	}
	var totpOn sql.NullTime
	if err := s.db.QueryRowContext(r.Ctx(), `SELECT totp_enabled_at FROM users WHERE id=$1`, r.UserID).Scan(&totpOn); err != nil {
		return err
	}
	creator := s.isOwner(r.Ctx(), email)
	return r.JSON(200, map[string]any{"id": p.ID, "username": p.Username, "avatar": p.Avatar, "accent": p.Accent,
		"bio": p.Bio, "status": p.Status, "email": email, "session_id": r.SID, "can_create_guilds": creator, "is_admin": creator,
		"totp_enabled": totpOn.Valid, "owner_needs_2fa": creator && !totpOn.Valid})
}

// ---------------------------------------------------------------- gateway ticket

func (s *Server) gatewayTicket(r *Req) error {
	if ok, wait, _ := s.rl.Allow(r.Ctx(), ratelimit.TicketUser, r.UserID.String()); !ok {
		return tooMany(wait)
	}
	t := auth.RandomToken()
	data, _ := json.Marshal(auth.TicketData{UserID: r.UserID, SID: r.SID})
	if err := s.rdb.Set(r.Ctx(), auth.TicketKey(t), data, s.cfg.TicketTTL).Err(); err != nil {
		return err
	}
	return r.JSON(200, map[string]any{"ticket": t, "expires_in": int(s.cfg.TicketTTL.Seconds())})
}
