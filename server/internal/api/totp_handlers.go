package api

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/osted/osted/server/internal/auth"
	"github.com/osted/osted/server/internal/ratelimit"
)

// Two-step sign-in. After the password, the login asks for a 6-digit code from
// an authenticator app on the phone, or one of ten single-use recovery codes.
// Without the phone (or a recovery code) a stolen password is not enough.

var (
	errTOTPRequired = &apiError{http.StatusUnauthorized, "totp_required", "Digite o código de 6 dígitos do seu app autenticador.", 0}
	errTOTPInvalid  = &apiError{http.StatusUnauthorized, "totp_invalid", "Código incorreto. Confira o app autenticador e tente de novo.", 0}
)

const recoveryCodeCount = 10

func (s *Server) derived(label string) []byte {
	m := hmac.New(sha256.New, s.cfg.PasswordPepper)
	m.Write([]byte(label))
	return m.Sum(nil)
}

func (s *Server) sealTOTP(secret []byte, uid uuid.UUID) ([]byte, error) {
	block, err := aes.NewCipher(s.derived("osted-totp-secret-v1"))
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, secret, uid[:]), nil
}

func (s *Server) openTOTP(sealed []byte, uid uuid.UUID) ([]byte, error) {
	block, err := aes.NewCipher(s.derived("osted-totp-secret-v1"))
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(sealed) < gcm.NonceSize() {
		return nil, errors.New("totp secret too short")
	}
	return gcm.Open(nil, sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():], uid[:])
}

func (s *Server) recoveryHash(uid uuid.UUID, code string) []byte {
	m := hmac.New(sha256.New, s.derived("osted-recovery-code-v1"))
	m.Write(uid[:])
	m.Write([]byte(code))
	return m.Sum(nil)
}

// checkSecondFactor accepts a current TOTP code (each one only once) or an
// unused recovery code (which is then spent).
func (s *Server) checkSecondFactor(ctx context.Context, uid uuid.UUID, sealed []byte, code string) (bool, error) {
	if code == "" {
		return false, nil
	}
	if secret, err := s.openTOTP(sealed, uid); err == nil {
		if step, ok := auth.VerifyTOTP(secret, code, time.Now()); ok {
			// The same code must not work twice (someone watching the screen).
			fresh, err := s.rdb.SetNX(ctx, "totp:used:"+uid.String()+":"+strconv.FormatInt(step, 10), 1, 3*time.Minute).Result()
			if err != nil {
				return false, err
			}
			return fresh, nil
		}
	} else {
		return false, err
	}
	if rc := auth.NormalizeRecoveryCode(code); rc != "" {
		res, err := s.db.ExecContext(ctx, `UPDATE recovery_codes SET used_at=now()
			WHERE user_id=$1 AND code_hash=$2 AND used_at IS NULL`, uid, s.recoveryHash(uid, rc))
		if err != nil {
			return false, err
		}
		if n, _ := res.RowsAffected(); n == 1 {
			s.audit(ctx, auditEntry{Actor: &uid, Action: "auth.recovery_code_used", TargetKind: "user", TargetID: uid.String()})
			return true, nil
		}
	}
	return false, nil
}

func totpPendingKey(uid uuid.UUID) string { return "totp:pending:" + uid.String() }

// POST /v1/users/@me/2fa/setup -> a new secret to scan (not active until confirmed).
func (s *Server) totpSetup(r *Req) error {
	ctx := r.Ctx()
	var email string
	var enabled sql.NullTime
	if err := s.db.QueryRowContext(ctx, `SELECT email, totp_enabled_at FROM users WHERE id=$1`, r.UserID).Scan(&email, &enabled); err != nil {
		return err
	}
	if enabled.Valid {
		return conflict("totp_enabled", "A verificação em duas etapas já está ativada.")
	}
	secret := auth.NewTOTPSecret()
	sealed, err := s.sealTOTP(secret, r.UserID)
	if err != nil {
		return err
	}
	if err := s.rdb.Set(ctx, totpPendingKey(r.UserID), sealed, 15*time.Minute).Err(); err != nil {
		return err
	}
	return r.JSON(http.StatusOK, map[string]any{"secret": auth.TOTPSecretText(secret), "uri": auth.TOTPURI(secret, email)})
}

// POST /v1/users/@me/2fa/enable {password, code} -> recovery codes, shown once.
func (s *Server) totpEnable(r *Req) error {
	ctx := r.Ctx()
	var in struct {
		Password  string `json:"password"`
		PasswordV int    `json:"password_v"`
		Code      string `json:"code"`
	}
	if err := r.Decode(&in); err != nil {
		return err
	}
	if ok, wait, _ := s.rl.Allow(ctx, ratelimit.TOTPUser, r.UserID.String()); !ok {
		return tooMany(wait)
	}
	if err := s.checkPassword(ctx, r.UserID, in.Password, in.PasswordV); err != nil {
		return err
	}
	sealed, err := s.rdb.Get(ctx, totpPendingKey(r.UserID)).Bytes()
	if err != nil {
		return badRequest("O código para escanear expirou. Comece de novo.")
	}
	secret, err := s.openTOTP(sealed, r.UserID)
	if err != nil {
		return err
	}
	step, ok := auth.VerifyTOTP(secret, in.Code, time.Now())
	if !ok {
		return errTOTPInvalid
	}
	s.rdb.SetNX(ctx, "totp:used:"+r.UserID.String()+":"+strconv.FormatInt(step, 10), 1, 3*time.Minute)

	codes := make([]string, recoveryCodeCount)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE users SET totp_secret=$1, totp_enabled_at=now() WHERE id=$2 AND totp_enabled_at IS NULL`, sealed, r.UserID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return conflict("totp_enabled", "A verificação em duas etapas já está ativada.")
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes WHERE user_id=$1`, r.UserID); err != nil {
		return err
	}
	for i := range codes {
		codes[i] = auth.NewRecoveryCode()
		if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_codes(user_id, code_hash) VALUES ($1,$2)`, r.UserID, s.recoveryHash(r.UserID, codes[i])); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.rdb.Del(ctx, totpPendingKey(r.UserID))
	uid, sid := r.UserID, r.SID
	s.audit(ctx, auditEntry{Actor: &uid, ActorSID: &sid, Action: "auth.totp_enabled", TargetKind: "user", TargetID: uid.String()})
	return r.JSON(http.StatusOK, map[string]any{"recovery_codes": codes})
}

// POST /v1/users/@me/2fa/disable {password, code}
func (s *Server) totpDisable(r *Req) error {
	ctx := r.Ctx()
	var in struct {
		Password  string `json:"password"`
		PasswordV int    `json:"password_v"`
		Code      string `json:"code"`
	}
	if err := r.Decode(&in); err != nil {
		return err
	}
	if ok, wait, _ := s.rl.Allow(ctx, ratelimit.TOTPUser, r.UserID.String()); !ok {
		return tooMany(wait)
	}
	if err := s.checkPassword(ctx, r.UserID, in.Password, in.PasswordV); err != nil {
		return err
	}
	var sealed []byte
	if err := s.db.QueryRowContext(ctx, `SELECT totp_secret FROM users WHERE id=$1 AND totp_enabled_at IS NOT NULL`, r.UserID).Scan(&sealed); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return conflict("totp_disabled", "A verificação em duas etapas não está ativada.")
		}
		return err
	}
	ok, err := s.checkSecondFactor(ctx, r.UserID, sealed, in.Code)
	if err != nil {
		return err
	}
	if !ok {
		return errTOTPInvalid
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE users SET totp_secret=NULL, totp_enabled_at=NULL WHERE id=$1`, r.UserID); err != nil {
		return err
	}
	s.db.ExecContext(ctx, `DELETE FROM recovery_codes WHERE user_id=$1`, r.UserID)
	uid, sid := r.UserID, r.SID
	s.audit(ctx, auditEntry{Actor: &uid, ActorSID: &sid, Action: "auth.totp_disabled", TargetKind: "user", TargetID: uid.String()})
	r.W.WriteHeader(http.StatusNoContent)
	return nil
}
