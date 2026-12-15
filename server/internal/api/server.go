// Package api is the HTTP API. Every route is registered together with a
// Policy; there is no way to add a handler without stating who may call it.
package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/osted/osted/server/internal/auth"
	"github.com/osted/osted/server/internal/bus"
	"github.com/osted/osted/server/internal/config"
	"github.com/osted/osted/server/internal/files"
	"github.com/osted/osted/server/internal/livekit"
	"github.com/osted/osted/server/internal/perm"
	"github.com/osted/osted/server/internal/ratelimit"
)

type Server struct {
	cfg     *config.Config
	db      *sql.DB
	rdb     *redis.Client
	rl      *ratelimit.Limiter
	bus     *bus.Bus
	signer  *auth.Signer
	hasher  *auth.Hasher
	lk      *livekit.Client
	log     *slog.Logger
	mux     *http.ServeMux
	files   *files.Store
	fileKey []byte // signs download links
}

func New(cfg *config.Config, db *sql.DB, rdb *redis.Client, log *slog.Logger) *Server {
	s := &Server{
		cfg: cfg, db: db, rdb: rdb, log: log,
		rl:     ratelimit.New(rdb),
		bus:    bus.New(rdb),
		signer: auth.NewSigner(cfg.JWTKey, cfg.JWTPrevPub, cfg.JWTIssuer, cfg.AccessTTL),
		hasher: auth.NewHasher(cfg.PasswordPepper),
		lk:     livekit.New(cfg.LiveKitKey, cfg.LiveKitSecret, cfg.LiveKitAPIURL),
		mux:    http.NewServeMux(),
		files:  &files.Store{Root: cfg.UploadDir},
	}
	if err := s.files.Init(); err != nil {
		log.Error("upload folder unusable; attachments will fail", "dir", cfg.UploadDir, "err", err)
	}
	k := hmac.New(sha256.New, cfg.PasswordPepper)
	k.Write([]byte("osted-files-v1"))
	s.fileKey = k.Sum(nil)
	s.registerRoutes()
	return s
}

// ---------------------------------------------------------------- policy

type Scope int

const (
	Public  Scope = iota + 1 // no session; must apply its own rate limits
	Authed                   // any valid session
	Guild                    // member of {guildID}; Need checked at guild level
	Channel                  // can view {channelID}; Need checked in the channel
)

type Policy struct {
	Scope Scope
	Need  perm.Bits
}

// Req is what a handler receives: identity and resources already loaded and
// authorised. Handlers never look up the guild from client-supplied fields.
type Req struct {
	W       http.ResponseWriter
	R       *http.Request
	IP      string
	UserID  uuid.UUID
	SID     uuid.UUID
	JKT     string
	Member  *perm.Member  // Guild and Channel scopes
	Channel *perm.Channel // Channel scope
	Perms   perm.Bits     // guild-level (Guild) or channel-level (Channel)
}

func (r *Req) Ctx() context.Context { return r.R.Context() }

type handler func(*Req) error

func (s *Server) route(pattern string, pol Policy, h handler) {
	if pol.Scope == 0 {
		panic("route without policy: " + pattern)
	}
	s.mux.Handle(pattern, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req := &Req{W: w, R: r, IP: s.clientIP(r)}
		if err := s.authorize(req, pol); err != nil {
			s.writeErr(w, r, err)
			return
		}
		if err := h(req); err != nil {
			s.writeErr(w, r, err)
		}
	}))
}

func (s *Server) authorize(req *Req, pol Policy) error {
	ctx := req.Ctx()
	if ok, wait, err := s.rl.Allow(ctx, ratelimit.APIIP, req.IP); err != nil {
		s.log.Warn("ratelimit", "err", err)
	} else if !ok {
		return tooMany(wait)
	}
	if pol.Scope == Public {
		return nil
	}
	if err := s.authenticate(req); err != nil {
		return err
	}
	if ok, wait, _ := s.rl.Allow(ctx, ratelimit.APIUser, req.UserID.String()); !ok {
		return tooMany(wait)
	}
	switch pol.Scope {
	case Authed:
		return nil
	case Guild:
		gid, err := uuid.Parse(req.R.PathValue("guildID"))
		if err != nil {
			return errNotFound
		}
		m, err := perm.LoadMember(ctx, s.db, gid, req.UserID)
		if err != nil {
			return mapPermErr(err)
		}
		req.Member, req.Perms = m, m.Guild()
	case Channel:
		cid, err := uuid.Parse(req.R.PathValue("channelID"))
		if err != nil {
			return errNotFound
		}
		c, m, p, err := perm.ForChannel(ctx, s.db, req.UserID, cid)
		if err != nil {
			return mapPermErr(err)
		}
		req.Channel, req.Member, req.Perms = c, m, p
	default:
		return errForbidden
	}
	if !req.Perms.Has(pol.Need) {
		return errForbidden
	}
	return nil
}

func mapPermErr(err error) error {
	if errors.Is(err, perm.ErrNotFound) {
		return errNotFound
	}
	return err
}

// authenticate checks "Authorization: DPoP <jwt>" plus the DPoP proof header.
func (s *Server) authenticate(req *Req) error {
	r := req.R
	h := r.Header.Get("Authorization")
	tok, ok := strings.CutPrefix(h, "DPoP ")
	if !ok || tok == "" {
		return errUnauthorized
	}
	claims, err := s.signer.Parse(tok)
	if err != nil {
		return errUnauthorized
	}
	proof, err := auth.VerifyDPoP(r.Context(), bus.RedisReplay{RDB: s.rdb}, r.Header.Get("DPoP"), r.Method, s.htu(r), tok)
	if err != nil {
		if !errors.Is(err, auth.ErrDPoP) {
			return err
		}
		s.log.Warn("dpop rejected", "path", r.URL.Path, "reason", err.Error())
		return errUnauthorized
	}
	if !hmac.Equal([]byte(proof.JKT), []byte(claims.Cnf.JKT)) {
		return errUnauthorized
	}
	uid, err1 := uuid.Parse(claims.Subject)
	sid, err2 := uuid.Parse(claims.SID)
	if err1 != nil || err2 != nil {
		return errUnauthorized
	}
	revoked, err := s.rdb.Exists(r.Context(), revokedKey(sid)).Result()
	if err != nil {
		return err // fail closed: cannot confirm the session is alive
	}
	if revoked > 0 {
		return errUnauthorized
	}
	req.UserID, req.SID, req.JKT = uid, sid, proof.JKT
	return nil
}

func (s *Server) htu(r *http.Request) string { return s.cfg.PublicAPIURL + r.URL.Path }

func revokedKey(sid uuid.UUID) string { return "revoked:sid:" + sid.String() }

// ---------------------------------------------------------------- HTTP plumbing

func (s *Server) Handler() http.Handler {
	var h http.Handler = s.mux
	h = s.recoverer(h)
	h = securityHeaders(h)
	return h
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Cache-Control", "no-store")
		hd.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		hd.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		// Cap request bodies; JSON endpoints never need more. The avatar upload
		// has its own 5 MiB cap and is then fully decoded and re-encoded.
		limit := int64(64 << 10)
		if r.URL.Path == avatarPath {
			limit = 6 << 20
		}
		if isAttachmentUpload(r) {
			limit = files.MaxUpload + 1<<20
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				s.log.Error("panic", "path", r.URL.Path, "err", v, "stack", string(debug.Stack()))
				s.writeErr(w, r, fmt.Errorf("panic"))
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// clientIP uses RemoteAddr, or the right-most X-Forwarded-For entry (the one
// our own reverse proxy appended) when explicitly configured to trust it.
func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxyHdr {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			if ip := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); ip != nil {
				return ip.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) ipHash(ip string) string {
	m := hmac.New(sha256.New, s.cfg.IPHashKey)
	m.Write([]byte(ip))
	return hex.EncodeToString(m.Sum(nil))[:32]
}

// ---------------------------------------------------------------- errors

type apiError struct {
	Status int
	Code   string
	Msg    string
	Retry  time.Duration
}

func (e *apiError) Error() string { return e.Code }

var (
	errUnauthorized = &apiError{http.StatusUnauthorized, "unauthorized", "sessão inválida ou expirada", 0}
	errForbidden    = &apiError{http.StatusForbidden, "forbidden", "você não tem permissão para isso", 0}
	errNotFound     = &apiError{http.StatusNotFound, "not_found", "não encontrado", 0}
)

func badRequest(msg string) error { return &apiError{http.StatusBadRequest, "bad_request", msg, 0} }
func conflict(code, msg string) error {
	return &apiError{http.StatusConflict, code, msg, 0}
}
func tooMany(wait time.Duration) error {
	return &apiError{http.StatusTooManyRequests, "rate_limited", "muitas requisições, tente de novo em instantes", wait}
}

func (s *Server) writeErr(w http.ResponseWriter, r *http.Request, err error) {
	var ae *apiError
	if !errors.As(err, &ae) {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			ae = &apiError{http.StatusRequestEntityTooLarge, "too_large", "requisição grande demais", 0}
		} else {
			s.log.Error("internal error", "path", r.URL.Path, "err", err)
			ae = &apiError{http.StatusInternalServerError, "internal", "erro interno", 0}
		}
	}
	body := map[string]any{"error": ae.Code, "message": ae.Msg}
	if ae.Retry > 0 {
		secs := ae.Retry.Seconds()
		body["retry_after"] = secs
		w.Header().Set("Retry-After", strconv.Itoa(int(secs)+1))
	}
	if ae.Status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `DPoP algs="EdDSA"`)
	}
	writeJSON(w, ae.Status, body)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (r *Req) JSON(status int, v any) error { writeJSON(r.W, status, v); return nil }

// Decode reads a strict JSON body: unknown fields and trailing data are rejected.
func (r *Req) Decode(v any) error {
	dec := json.NewDecoder(r.R.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return err
		}
		return badRequest("corpo JSON inválido")
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		return badRequest("corpo JSON inválido")
	}
	return nil
}

func (r *Req) PathUUID(name string) (uuid.UUID, error) {
	id, err := uuid.Parse(r.R.PathValue(name))
	if err != nil {
		return uuid.Nil, errNotFound
	}
	return id, nil
}
