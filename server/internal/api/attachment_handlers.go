package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/osted/osted/server/internal/files"
	"github.com/osted/osted/server/internal/perm"
	"github.com/osted/osted/server/internal/ratelimit"
)

const (
	maxAttachments   = 10
	dailyUploadBytes = 1 << 30 // per user
	unsentTTL        = time.Hour
)

type attachmentOut struct {
	ID     uuid.UUID `json:"id"`
	Kind   string    `json:"kind"`
	Mime   string    `json:"mime"`
	Name   string    `json:"name"`
	Size   int64     `json:"size"`
	Width  *int      `json:"width,omitempty"`
	Height *int      `json:"height,omitempty"`
	URL    string    `json:"url"`
}

func isAttachmentUpload(r *http.Request) bool {
	return r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/channels/") && strings.HasSuffix(r.URL.Path, "/attachments")
}

// ---------------------------------------------------------------- signed links

// Files are fetched by <img>/<video> tags, which cannot send our DPoP proof, so
// each link carries an HMAC signature and an expiry instead. Links are handed
// out only to people who can read the channel, last 1-2 days (the same link
// all day, so it caches), and stop working at once when the message is deleted.
func (s *Server) fileSig(id uuid.UUID, exp int64) string {
	m := hmac.New(sha256.New, s.fileKey)
	m.Write([]byte(id.String() + "." + strconv.FormatInt(exp, 10)))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))[:32]
}

func (s *Server) fileURL(id uuid.UUID, name string) string {
	exp := (time.Now().Unix()/86400 + 2) * 86400
	return fmt.Sprintf("/v1/files/%s/%s?e=%d&s=%s", id, url.PathEscape(name), exp, s.fileSig(id, exp))
}

// ---------------------------------------------------------------- upload

// POST /v1/channels/{channelID}/attachments?name=<file name>; body = raw bytes.
// Returns an attachment that can be sent in a message within the next hour.
func (s *Server) uploadAttachment(r *Req) error {
	if err := requireText(r.Channel); err != nil {
		return err
	}
	ctx := r.Ctx()
	if ok, wait, _ := s.rl.Allow(ctx, ratelimit.UploadUser, r.UserID.String()); !ok {
		return tooMany(wait)
	}
	if free, err := files.FreeBytes(s.files.Root); err == nil && free >= 0 && free < int64(s.cfg.DiskReserveGB)<<30 {
		s.log.Warn("uploads paused: low disk", "free_bytes", free)
		return &apiError{http.StatusInsufficientStorage, "disk_full", "o servidor está sem espaço para arquivos agora", 0}
	}
	// Big files on slow connections need longer than the server-wide read timeout.
	http.NewResponseController(r.W).SetReadDeadline(time.Now().Add(5 * time.Minute))

	qpath, size, err := s.files.Quarantine(r.R.Body, files.MaxUpload)
	if err != nil {
		var mbe *http.MaxBytesError
		switch {
		case errors.Is(err, files.ErrLarge), errors.As(err, &mbe):
			return &apiError{http.StatusRequestEntityTooLarge, "too_large", files.ErrLarge.Error(), 0}
		case errors.Is(err, files.ErrEmpty):
			return badRequest(err.Error())
		}
		return err
	}
	released := false
	defer func() {
		if !released {
			os.Remove(qpath)
		}
	}()

	quotaKey := "upq:" + r.UserID.String() + ":" + time.Now().UTC().Format("20060102")
	used, err := s.rdb.IncrBy(ctx, quotaKey, size).Result()
	if err != nil {
		return err
	}
	s.rdb.Expire(ctx, quotaKey, 25*time.Hour)
	if used > dailyUploadBytes {
		s.rdb.DecrBy(ctx, quotaKey, size)
		return &apiError{http.StatusTooManyRequests, "quota", "você já enviou 1 GB de arquivos hoje; amanhã libera de novo", 0}
	}

	// Files are encrypted on the sender's PC before they leave it (the key travels
	// inside the encrypted message), so the server cannot look inside: it keeps
	// opaque bytes. Type checks, image cleaning and previews happen in the apps.
	st, err := os.Stat(qpath)
	if err != nil {
		return err
	}
	det := files.Detected{Kind: files.File, Mime: "application/octet-stream"}
	var w, h int

	id, _ := uuid.NewV7()
	name := "arquivo-criptografado"
	if err := s.files.Release(qpath, id.String()); err != nil {
		return err
	}
	released = true
	var width, height *int
	if w > 0 {
		width, height = &w, &h
	}
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO attachments(id, channel_id, uploader_id, kind, mime, filename, size, width, height)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		id, r.Channel.ID, r.UserID, string(det.Kind), det.Mime, name, st.Size(), width, height); err != nil {
		s.files.Remove(id.String())
		return err
	}
	return r.JSON(http.StatusCreated, attachmentOut{ID: id, Kind: string(det.Kind), Mime: det.Mime, Name: name, Size: st.Size(),
		Width: width, Height: height, URL: s.fileURL(id, name)})
}

// claimAttachments links the caller's fresh uploads to a new message, inside tx.
func (s *Server) claimAttachments(ctx context.Context, tx *sql.Tx, r *Req, msgID uuid.UUID, ids []uuid.UUID) ([]attachmentOut, error) {
	if len(ids) == 0 {
		return []attachmentOut{}, nil
	}
	if len(ids) > maxAttachments {
		return nil, badRequest("no máximo 10 anexos por mensagem")
	}
	if !r.Perms.Has(perm.AttachFiles) {
		return nil, errForbidden
	}
	seen := map[uuid.UUID]bool{}
	for _, id := range ids {
		if seen[id] {
			return nil, badRequest("anexo repetido")
		}
		seen[id] = true
	}
	rows, err := tx.QueryContext(ctx, `
		UPDATE attachments SET message_id = $1
		WHERE id = ANY($2::uuid[]) AND uploader_id = $3 AND channel_id = $4
		  AND message_id IS NULL AND created_at > now() - $5::interval
		RETURNING id, kind, mime, filename, size, width, height`,
		msgID, pq.Array(toStrings(ids)), r.UserID, r.Channel.ID, fmt.Sprintf("%d seconds", int(unsentTTL.Seconds())))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byID := map[uuid.UUID]attachmentOut{}
	for rows.Next() {
		a, err := s.scanAttachment(rows)
		if err != nil {
			return nil, err
		}
		byID[a.ID] = a
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(byID) != len(ids) {
		// Someone else's file, another channel, already sent or expired: all look the same.
		return nil, badRequest("um dos anexos não está mais disponível; envie o arquivo de novo")
	}
	out := make([]attachmentOut, 0, len(ids))
	for _, id := range ids { // keep the order the sender chose
		out = append(out, byID[id])
	}
	return out, nil
}

type rowScanner interface{ Scan(...any) error }

func (s *Server) scanAttachment(row rowScanner) (attachmentOut, error) {
	var a attachmentOut
	var w, h sql.NullInt64
	if err := row.Scan(&a.ID, &a.Kind, &a.Mime, &a.Name, &a.Size, &w, &h); err != nil {
		return a, err
	}
	if w.Valid && h.Valid {
		wi, hi := int(w.Int64), int(h.Int64)
		a.Width, a.Height = &wi, &hi
	}
	a.URL = s.fileURL(a.ID, a.Name)
	return a, nil
}

// attachmentsFor loads the attachments of several messages at once.
func (s *Server) attachmentsFor(ctx context.Context, msgIDs []uuid.UUID) (map[uuid.UUID][]attachmentOut, error) {
	out := map[uuid.UUID][]attachmentOut{}
	if len(msgIDs) == 0 {
		return out, nil
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT message_id, id, kind, mime, filename, size, width, height
		FROM attachments WHERE message_id = ANY($1::uuid[]) ORDER BY created_at, id`, pq.Array(toStrings(msgIDs)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var mid uuid.UUID
		var a attachmentOut
		var w, h sql.NullInt64
		if err := rows.Scan(&mid, &a.ID, &a.Kind, &a.Mime, &a.Name, &a.Size, &w, &h); err != nil {
			return nil, err
		}
		if w.Valid && h.Valid {
			wi, hi := int(w.Int64), int(h.Int64)
			a.Width, a.Height = &wi, &hi
		}
		a.URL = s.fileURL(a.ID, a.Name)
		out[mid] = append(out[mid], a)
	}
	return out, rows.Err()
}

// dropAttachments deletes a message's files (used when the message is deleted).
func (s *Server) dropAttachments(ctx context.Context, msgID uuid.UUID) {
	rows, err := s.db.QueryContext(ctx, `DELETE FROM attachments WHERE message_id = $1 RETURNING id`, msgID)
	if err != nil {
		s.log.Error("drop attachments", "err", err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		if rows.Scan(&id) == nil {
			s.files.Remove(id.String())
		}
	}
}

// ---------------------------------------------------------------- download

// GET /v1/files/{fileID}/{name}?e=<expiry>&s=<signature>
func (s *Server) getFile(r *Req) error {
	ctx := r.Ctx()
	if ok, wait, _ := s.rl.Allow(ctx, ratelimit.FileIP, r.IP); !ok {
		return tooMany(wait)
	}
	id, err := r.PathUUID("fileID")
	if err != nil {
		return errNotFound
	}
	q := r.R.URL.Query()
	exp, err := strconv.ParseInt(q.Get("e"), 10, 64)
	now := time.Now().Unix()
	if err != nil || exp < now || exp > now+3*86400 ||
		!hmac.Equal([]byte(q.Get("s")), []byte(s.fileSig(id, exp))) {
		return errNotFound
	}
	var kind, mime, name string
	err = s.db.QueryRowContext(ctx, `
		SELECT a.kind, a.mime, a.filename FROM attachments a
		JOIN messages m ON m.id = a.message_id
		WHERE a.id = $1 AND m.deleted_at IS NULL`, id).Scan(&kind, &mime, &name)
	if errors.Is(err, sql.ErrNoRows) {
		return errNotFound
	}
	if err != nil {
		return err
	}
	f, err := os.Open(s.files.Path(id.String()))
	if err != nil {
		return errNotFound
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	disposition := "inline"
	if kind == string(files.File) {
		disposition = "attachment" // documents are never rendered by the app or the browser
		mime = "application/octet-stream"
	}
	hd := r.W.Header()
	hd.Set("Content-Type", mime)
	hd.Set("Content-Disposition", fmt.Sprintf("%s; filename*=UTF-8''%s", disposition, url.PathEscape(name)))
	hd.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	hd.Set("Cross-Origin-Resource-Policy", "cross-origin")
	// The apps download the encrypted bytes with fetch() and decrypt them; the
	// signed link is the only access check, so any origin may read it.
	hd.Set("Access-Control-Allow-Origin", "*")
	hd.Set("Cache-Control", "private, max-age=86400")
	// Videos are watched in pieces (Range), possibly slowly.
	http.NewResponseController(r.W).SetWriteDeadline(time.Now().Add(15 * time.Minute))
	http.ServeContent(r.W, r.R, "", st.ModTime(), f)
	return nil
}

// ---------------------------------------------------------------- cleanup

// RunJanitor deletes uploads never sent within an hour and, every few hours,
// files left on disk with no row (channel or server deleted).
func (s *Server) RunJanitor(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for round := 0; ; round++ {
		s.dropUnsent(ctx)
		if round%36 == 0 {
			s.sweepOrphans(ctx)
			s.dropStalePending(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) dropUnsent(ctx context.Context) {
	rows, err := s.db.QueryContext(ctx, `DELETE FROM attachments WHERE message_id IS NULL AND created_at < now() - $1::interval RETURNING id`,
		fmt.Sprintf("%d seconds", int(unsentTTL.Seconds())))
	if err != nil {
		s.log.Error("janitor", "err", err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		if rows.Scan(&id) == nil {
			s.files.Remove(id.String())
		}
	}
}

func (s *Server) sweepOrphans(ctx context.Context) {
	var batch []string
	flush := func() {
		if len(batch) == 0 {
			return
		}
		known := map[string]bool{}
		rows, err := s.db.QueryContext(ctx, `SELECT id::text FROM attachments WHERE id = ANY($1::uuid[])`, pq.Array(batch))
		if err != nil {
			batch = batch[:0]
			return
		}
		for rows.Next() {
			var id string
			if rows.Scan(&id) == nil {
				known[id] = true
			}
		}
		rows.Close()
		for _, id := range batch {
			if known[id] {
				continue
			}
			// Skip very recent files: an upload may be between disk and database.
			if st, err := os.Stat(s.files.Path(id)); err == nil && time.Since(st.ModTime()) > time.Hour {
				s.files.Remove(id)
			}
		}
		batch = batch[:0]
	}
	s.files.Walk(func(id string) {
		if _, err := uuid.Parse(id); err != nil {
			return
		}
		batch = append(batch, id)
		if len(batch) == 500 {
			flush()
		}
	})
	flush()
}
