package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/osted/osted/server/internal/bus"
	"github.com/osted/osted/server/internal/imgsafe"
	"github.com/osted/osted/server/internal/ratelimit"
	"github.com/osted/osted/server/internal/text"
)

const avatarPath = "/v1/users/@me/avatar"

var (
	avatarLimit  = ratelimit.Limit{Name: "avatar", Burst: 5, Period: 10 * time.Minute}
	profileLimit = ratelimit.Limit{Name: "profile", Burst: 20, Period: 10 * time.Minute}
	hashRe       = regexp.MustCompile(`^[0-9a-f]{20}$`)
)

type profile struct {
	ID       uuid.UUID `json:"id"`
	Username string    `json:"username"`
	Avatar   *string   `json:"avatar"`
	Accent   int       `json:"accent"`
	Bio      string    `json:"bio"`
	Status   string    `json:"status"`
}

func (s *Server) loadProfile(ctx context.Context, id uuid.UUID) (*profile, error) {
	p := &profile{ID: id}
	var avatar sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT username, avatar_hash, accent, bio, status FROM users WHERE id=$1`, id).
		Scan(&p.Username, &avatar, &p.Accent, &p.Bio, &p.Status)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errNotFound
	}
	if avatar.Valid {
		p.Avatar = &avatar.String
	}
	return p, err
}

// announce tells everyone who shares a server with the user that their profile changed.
func (s *Server) announceProfile(ctx context.Context, id uuid.UUID) {
	p, err := s.loadProfile(ctx, id)
	if err != nil {
		return
	}
	payload, _ := json.Marshal(map[string]any{"op": "USER_UPDATE", "d": p})
	if err := s.bus.Publish(ctx, bus.Event{Type: bus.UserUpdated, UserID: id.String(), Payload: payload}); err != nil {
		s.log.Error("publish user.updated", "err", err)
	}
}

// GET /v1/users/{userID}: only yourself or someone you share a server with.
// Anyone else is "not found", so profiles cannot be enumerated by ID.
func (s *Server) getUser(r *Req) error {
	id, err := r.PathUUID("userID")
	if err != nil {
		return err
	}
	if id != r.UserID {
		var shared bool
		if err := s.db.QueryRowContext(r.Ctx(), `SELECT EXISTS(SELECT 1 FROM members a JOIN members b ON a.guild_id = b.guild_id
			WHERE a.user_id = $1 AND b.user_id = $2)`, r.UserID, id).Scan(&shared); err != nil {
			return err
		}
		if !shared {
			return errNotFound
		}
	}
	p, err := s.loadProfile(r.Ctx(), id)
	if err != nil {
		return err
	}
	return r.JSON(200, p)
}

func (s *Server) updateProfile(r *Req) error {
	ctx := r.Ctx()
	if ok, wait, _ := s.rl.Allow(ctx, profileLimit, r.UserID.String()); !ok {
		return tooMany(wait)
	}
	var in struct {
		Accent *int    `json:"accent"`
		Bio    *string `json:"bio"`
		Status *string `json:"status"`
	}
	if err := r.Decode(&in); err != nil {
		return err
	}
	if in.Accent != nil {
		if *in.Accent < 0 || *in.Accent > 7 {
			return badRequest("cor inválida")
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE users SET accent=$1 WHERE id=$2`, *in.Accent, r.UserID); err != nil {
			return err
		}
	}
	if in.Bio != nil {
		bio := text.Clean(*in.Bio, true)
		if utf8.RuneCountInString(bio) > 190 {
			return badRequest("a bio pode ter até 190 caracteres")
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE users SET bio=$1 WHERE id=$2`, bio, r.UserID); err != nil {
			return err
		}
	}
	if in.Status != nil {
		st := text.Clean(*in.Status, false)
		if utf8.RuneCountInString(st) > 60 {
			return badRequest("o status pode ter até 60 caracteres")
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE users SET status=$1 WHERE id=$2`, st, r.UserID); err != nil {
			return err
		}
	}
	s.announceProfile(ctx, r.UserID)
	p, err := s.loadProfile(ctx, r.UserID)
	if err != nil {
		return err
	}
	return r.JSON(200, p)
}

// PUT /v1/users/@me/avatar with the raw image as the body.
func (s *Server) uploadAvatar(r *Req) error {
	ctx := r.Ctx()
	if ok, wait, _ := s.rl.Allow(ctx, avatarLimit, r.UserID.String()); !ok {
		return tooMany(wait)
	}
	data, err := io.ReadAll(io.LimitReader(r.R.Body, imgsafe.MaxBytes+1))
	if err != nil {
		return err
	}
	if len(data) > imgsafe.MaxBytes {
		return &apiError{http.StatusRequestEntityTooLarge, "too_large", "a imagem pode ter no máximo 5 MB", 0}
	}
	out, hash, err := imgsafe.Avatar(data, 256)
	if err != nil {
		if errors.Is(err, imgsafe.ErrType) || errors.Is(err, imgsafe.ErrSize) || errors.Is(err, imgsafe.ErrSmall) || errors.Is(err, imgsafe.ErrBad) {
			return badRequest(err.Error())
		}
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO avatars(user_id, hash, data) VALUES ($1,$2,$3)
		ON CONFLICT (user_id) DO UPDATE SET hash=$2, data=$3, updated_at=now()`, r.UserID, hash, out); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET avatar_hash=$1 WHERE id=$2`, hash, r.UserID); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.announceProfile(ctx, r.UserID)
	return r.JSON(200, map[string]any{"avatar": hash})
}

func (s *Server) deleteAvatar(r *Req) error {
	ctx := r.Ctx()
	if _, err := s.db.ExecContext(ctx, `DELETE FROM avatars WHERE user_id=$1`, r.UserID); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE users SET avatar_hash=NULL WHERE id=$1`, r.UserID); err != nil {
		return err
	}
	s.announceProfile(ctx, r.UserID)
	r.W.WriteHeader(http.StatusNoContent)
	return nil
}

// GET /v1/avatars/{userID}/{hash}: public, like a CDN. The URL carries the
// content hash, so it is immutable and cannot be guessed from the user ID alone.
// Served bytes are always our re-encoded PNG, with headers that forbid any
// interpretation other than an image.
func (s *Server) getAvatar(r *Req) error {
	id, err := r.PathUUID("userID")
	if err != nil {
		return err
	}
	hash := r.R.PathValue("hash")
	if !hashRe.MatchString(hash) {
		return errNotFound
	}
	var data []byte
	err = s.db.QueryRowContext(r.Ctx(), `SELECT data FROM avatars WHERE user_id=$1 AND hash=$2`, id, hash).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return errNotFound
	}
	if err != nil {
		return err
	}
	h := r.W.Header()
	h.Set("Content-Type", "image/png")
	h.Set("Cache-Control", "public, max-age=31536000, immutable")
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	h.Set("Content-Disposition", "inline; filename=\"avatar.png\"")
	h.Set("Cross-Origin-Resource-Policy", "cross-origin")
	r.W.WriteHeader(200)
	r.W.Write(data)
	return nil
}
