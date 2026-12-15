package api

import (
	"context"
	"net/http"

	"github.com/google/uuid"
)

// The apps never send the password itself: they send
// PBKDF2-SHA256(password, "osted-login|"+email, 600000) with password_v 2
// (desktop/src/password.ts), and the server stores Argon2id of that.

var errUpdateApp = &apiError{http.StatusUpgradeRequired, "update_required", "Atualize o Osted para continuar.", 0}

type pwCheck struct {
	ok      bool
	newHash string // set when the stored hash uses weaker Argon2 settings than today's
}

// matchPassword compares the prehash the app sent with what is stored.
func (s *Server) matchPassword(stored, given string) pwCheck {
	ok, rehash := s.hasher.Verify(given, stored)
	if ok && rehash {
		if nh, err := s.hasher.Hash(given); err == nil {
			return pwCheck{ok: true, newHash: nh}
		}
	}
	return pwCheck{ok: ok}
}

func (s *Server) saveNewHash(ctx context.Context, uid uuid.UUID, c pwCheck) {
	if c.newHash != "" {
		if _, err := s.db.ExecContext(ctx, `UPDATE users SET password_hash=$1 WHERE id=$2`, c.newHash, uid); err != nil {
			s.log.Error("password rehash", "err", err)
		}
	}
}

// checkPassword is used where a logged-in user confirms an important action.
func (s *Server) checkPassword(ctx context.Context, uid uuid.UUID, password string, v int) error {
	if v != 2 {
		return errUpdateApp
	}
	var hash string
	if err := s.db.QueryRowContext(ctx, `SELECT password_hash FROM users WHERE id=$1`, uid).Scan(&hash); err != nil {
		return err
	}
	c := s.matchPassword(hash, password)
	if !c.ok {
		return &apiError{http.StatusForbidden, "wrong_password", "Senha incorreta.", 0}
	}
	s.saveNewHash(ctx, uid, c)
	return nil
}
