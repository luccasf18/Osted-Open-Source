package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/osted/osted/server/internal/bus"
	"github.com/osted/osted/server/internal/perm"
	"github.com/osted/osted/server/internal/ratelimit"
	"github.com/osted/osted/server/internal/text"
)

const (
	maxMessageRunes = 4000
	maxMentions     = 20
)

type messageOut struct {
	ID              uuid.UUID       `json:"id"`
	ChannelID       uuid.UUID       `json:"channel_id"`
	AuthorID        uuid.UUID       `json:"author_id"`
	AuthorName      string          `json:"author_name"`
	AuthorAvatar    *string         `json:"author_avatar"`
	AuthorAccent    int             `json:"author_accent"`
	Content         string          `json:"content"` // ciphertext (base64), see e2ee_handlers.go
	Epoch           int             `json:"epoch"`
	MentionEveryone bool            `json:"mention_everyone"`
	Mentions        []uuid.UUID     `json:"mentions"`
	CreatedAt       time.Time       `json:"created_at"`
	EditedAt        *time.Time      `json:"edited_at"`
	Attachments     []attachmentOut `json:"attachments"`
}

func (s *Server) dispatch(ctx context.Context, channelID uuid.UUID, op string, d any) {
	payload, _ := json.Marshal(map[string]any{"op": op, "d": d})
	if err := s.bus.Publish(ctx, bus.Event{Type: bus.Dispatch, ChannelID: channelID.String(), Payload: payload}); err != nil {
		s.log.Error("dispatch", "err", err)
	}
}

func requireText(c *perm.Channel) error {
	if c.Kind != 1 {
		return badRequest("este canal não aceita mensagens de texto")
	}
	return nil
}

func (s *Server) listMessages(r *Req) error {
	if err := requireText(r.Channel); err != nil {
		return err
	}
	q := r.R.URL.Query()
	limit := 50
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 && n <= 100 {
		limit = n
	}
	before := uuid.Max
	if v := q.Get("before"); v != "" {
		if id, err := uuid.Parse(v); err == nil {
			before = id
		}
	}
	rows, err := s.db.QueryContext(r.Ctx(), `
		SELECT m.id, m.author_id, u.username, u.avatar_hash, u.accent, m.content, m.epoch, m.mention_everyone, m.mentions, m.created_at, m.edited_at
		FROM messages m JOIN users u ON u.id = m.author_id
		WHERE m.channel_id = $1 AND m.id < $2 AND m.deleted_at IS NULL
		ORDER BY m.id DESC LIMIT $3`, r.Channel.ID, before, limit)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []messageOut{}
	for rows.Next() {
		var m messageOut
		var mentions pq.StringArray
		var edited sql.NullTime
		var av sql.NullString
		if err := rows.Scan(&m.ID, &m.AuthorID, &m.AuthorName, &av, &m.AuthorAccent, &m.Content, &m.Epoch, &m.MentionEveryone, &mentions, &m.CreatedAt, &edited); err != nil {
			return err
		}
		if av.Valid {
			m.AuthorAvatar = &av.String
		}
		m.ChannelID = r.Channel.ID
		m.Mentions = parseUUIDs(mentions)
		if edited.Valid {
			m.EditedAt = &edited.Time
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	ids := make([]uuid.UUID, len(out))
	for i := range out {
		ids[i] = out[i].ID
	}
	att, err := s.attachmentsFor(r.Ctx(), ids)
	if err != nil {
		return err
	}
	for i := range out {
		out[i].Attachments = att[out[i].ID]
		if out[i].Attachments == nil {
			out[i].Attachments = []attachmentOut{}
		}
	}
	return r.JSON(200, out)
}

func dedupe(ids []uuid.UUID) []uuid.UUID {
	seen := map[uuid.UUID]bool{}
	out := make([]uuid.UUID, 0, len(ids))
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func parseUUIDs(in []string) []uuid.UUID {
	out := make([]uuid.UUID, 0, len(in))
	for _, s := range in {
		if id, err := uuid.Parse(s); err == nil {
			out = append(out, id)
		}
	}
	return out
}

func toStrings(ids []uuid.UUID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id.String()
	}
	return out
}

// cleanContent applies server-side limits. HTML is never produced from it:
// the client renders a restricted Markdown AST into native components.
func cleanContent(raw string) (string, error) {
	c := text.Clean(raw, true)
	n := utf8.RuneCountInString(c)
	if n == 0 {
		return "", badRequest("mensagem vazia")
	}
	if n > maxMessageRunes {
		return "", badRequest("mensagem passa de 4000 caracteres")
	}
	return c, nil
}

func (s *Server) createMessage(r *Req) error {
	if err := requireText(r.Channel); err != nil {
		return err
	}
	ctx := r.Ctx()
	if ok, wait, _ := s.rl.Allow(ctx, ratelimit.MessageChan, r.UserID.String()+":"+r.Channel.ID.String()); !ok {
		return tooMany(wait)
	}
	// The text is encrypted on the sender's PC (see e2ee_handlers.go), so the
	// app also says, in the clear, whom it mentions: the server can only notify
	// real members of this server, and @everyone needs the permission.
	var in struct {
		Content         string      `json:"content"`
		Epoch           int         `json:"epoch"`
		Mentions        []uuid.UUID `json:"mentions"`
		MentionEveryone bool        `json:"mention_everyone"`
		Nonce           string      `json:"nonce"`
		Attachments     []uuid.UUID `json:"attachments"`
	}
	if err := r.Decode(&in); err != nil {
		return err
	}
	if in.Epoch <= 0 {
		return errUpdateRequired
	}
	if !validCiphertext(in.Content) {
		return badRequest("mensagem inválida ou grande demais")
	}
	if _, err := s.requireApprovedDevice(ctx, r.UserID, r.SID); err != nil {
		return err
	}
	if err := s.checkEpoch(ctx, r.Channel, in.Epoch); err != nil {
		return err
	}
	content := in.Content
	users, everyone := dedupe(in.Mentions), in.MentionEveryone
	if len(users) > maxMentions {
		return badRequest("no máximo 20 menções por mensagem")
	}
	// @everyone/@here only notify with the permission AND within the per-guild cooldown.
	if everyone {
		everyone = r.Perms.Has(perm.MentionEveryone)
		if everyone {
			if ok, _, _ := s.rl.Allow(ctx, ratelimit.EveryoneGuild, r.Channel.GuildID.String()+":"+r.UserID.String()); !ok {
				everyone = false
			}
		}
	}
	// Keep only mentions of real members of this guild.
	if len(users) > 0 {
		rows, err := s.db.QueryContext(ctx, `SELECT user_id FROM members WHERE guild_id=$1 AND user_id = ANY($2::uuid[])`,
			r.Channel.GuildID, pq.Array(toStrings(users)))
		if err != nil {
			return err
		}
		users = users[:0]
		for rows.Next() {
			var id uuid.UUID
			if rows.Scan(&id) == nil {
				users = append(users, id)
			}
		}
		rows.Close()
	}
	id, _ := uuid.NewV7()
	var avatar sql.NullString
	m := messageOut{ID: id, ChannelID: r.Channel.ID, AuthorID: r.UserID, Content: content, Epoch: in.Epoch, MentionEveryone: everyone, Mentions: users}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := tx.QueryRowContext(ctx, `
		WITH ins AS (INSERT INTO messages(id, channel_id, author_id, content, mention_everyone, mentions, epoch)
		             VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING created_at)
		SELECT ins.created_at, u.username, u.avatar_hash, u.accent FROM ins, users u WHERE u.id = $3`,
		id, r.Channel.ID, r.UserID, content, everyone, pq.Array(toStrings(users)), in.Epoch).Scan(&m.CreatedAt, &m.AuthorName, &avatar, &m.AuthorAccent); err != nil {
		return err
	}
	if m.Attachments, err = s.claimAttachments(ctx, tx, r, id, in.Attachments); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if avatar.Valid {
		m.AuthorAvatar = &avatar.String
	}
	// Always lists, never null: apps read them without checking.
	if m.Mentions == nil {
		m.Mentions = []uuid.UUID{}
	}
	if m.Attachments == nil {
		m.Attachments = []attachmentOut{}
	}
	nonce := in.Nonce
	if len(nonce) > 64 {
		nonce = ""
	}
	s.dispatch(ctx, r.Channel.ID, "MESSAGE_CREATE", map[string]any{"message": m, "nonce": nonce, "guild_id": r.Channel.GuildID})
	return r.JSON(http.StatusCreated, m)
}

func (s *Server) loadMessage(r *Req) (uuid.UUID, uuid.UUID, error) {
	mid, err := r.PathUUID("messageID")
	if err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	var author uuid.UUID
	// Scoped by channel: a message ID from another channel is "not found".
	err = s.db.QueryRowContext(r.Ctx(), `SELECT author_id FROM messages WHERE id=$1 AND channel_id=$2 AND deleted_at IS NULL`,
		mid, r.Channel.ID).Scan(&author)
	if errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, uuid.Nil, errNotFound
	}
	return mid, author, err
}

func (s *Server) editMessage(r *Req) error {
	mid, author, err := s.loadMessage(r)
	if err != nil {
		return err
	}
	if author != r.UserID {
		return errForbidden
	}
	var in struct {
		Content string `json:"content"`
		Epoch   int    `json:"epoch"`
	}
	if err := r.Decode(&in); err != nil {
		return err
	}
	if in.Epoch <= 0 {
		return errUpdateRequired
	}
	if !validCiphertext(in.Content) {
		return badRequest("mensagem inválida ou grande demais")
	}
	if _, err := s.requireApprovedDevice(r.Ctx(), r.UserID, r.SID); err != nil {
		return err
	}
	if err := s.checkEpoch(r.Ctx(), r.Channel, in.Epoch); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(r.Ctx(), `UPDATE messages SET content=$1, epoch=$2, edited_at=now() WHERE id=$3 AND channel_id=$4`,
		in.Content, in.Epoch, mid, r.Channel.ID); err != nil {
		return err
	}
	s.dispatch(r.Ctx(), r.Channel.ID, "MESSAGE_UPDATE", map[string]any{"id": mid, "channel_id": r.Channel.ID, "content": in.Content, "epoch": in.Epoch})
	r.W.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) deleteMessage(r *Req) error {
	mid, author, err := s.loadMessage(r)
	if err != nil {
		return err
	}
	moderator := author != r.UserID
	if moderator && !r.Perms.Has(perm.ManageMessages) {
		return errForbidden
	}
	if _, err := s.db.ExecContext(r.Ctx(), `UPDATE messages SET deleted_at=now(), content='' WHERE id=$1 AND channel_id=$2`,
		mid, r.Channel.ID); err != nil {
		return err
	}
	s.dropAttachments(r.Ctx(), mid)
	if moderator {
		gid := r.Channel.GuildID
		s.audit(r.Ctx(), auditEntry{Guild: &gid, Actor: &r.UserID, ActorSID: &r.SID, Action: "message.delete", TargetKind: "message",
			TargetID: mid.String(), Data: map[string]any{"author_id": author, "channel_id": r.Channel.ID}})
	}
	s.dispatch(r.Ctx(), r.Channel.ID, "MESSAGE_DELETE", map[string]any{"id": mid, "channel_id": r.Channel.ID})
	r.W.WriteHeader(http.StatusNoContent)
	return nil
}

// ---------------------------------------------------------------- voice

// voiceToken issues a short LiveKit token. The SFU enforces per-track rights:
// SPEAK -> microphone; STREAM -> may ask for the call's single screen slot.
// Media always flows client <-> SFU, so participants never learn each other's IP.
//
// Calls are end-to-end encrypted: every client encrypts its audio and video
// with its own key and hands that key to the others over the data channel,
// wrapped for each of them, so the SFU (this server) relays only ciphertext.
// The data channel carries nothing else. A client that cannot encrypt would
// hear only noise and be heard by no one, so apps without it are told to update.
func (s *Server) voiceToken(r *Req) error {
	if r.Channel.Kind != 2 {
		return badRequest("este não é um canal de voz")
	}
	var body struct {
		E2EE int `json:"e2ee"`
	}
	// Version 2: call keys are signed by an approved device.
	if r.R.ContentLength == 0 || r.Decode(&body) != nil || body.E2EE < 2 {
		return &apiError{http.StatusUpgradeRequired, "update_required",
			"Atualize o Osted para entrar nas calls: agora elas são criptografadas de ponta a ponta.", 0}
	}
	ctx := r.Ctx()
	if ok, wait, _ := s.rl.Allow(ctx, ratelimit.VoiceToken, r.UserID.String()); !ok {
		return tooMany(wait)
	}
	if _, err := s.requireApprovedDevice(ctx, r.UserID, r.SID); err != nil {
		return err
	}
	// Screen sharing is not in the token: only one person per call may share at a
	// time, so the right to publish a screen is handed out live by claimScreen.
	sources := baseSources(r.Perms.Has(perm.Speak), r.Perms.Has(perm.Stream))
	var name string
	if err := s.db.QueryRowContext(ctx, `SELECT username FROM users WHERE id=$1`, r.UserID).Scan(&name); err != nil {
		return err
	}
	identity := r.UserID.String() + "." + r.SID.String()[:8]
	room := r.Channel.ID.String()
	tok, err := s.lk.JoinToken(identity, name, room, sources, 2*time.Minute)
	if err != nil {
		return err
	}
	// Remember where this session is, so revocation/kick can remove it from the SFU.
	s.rdb.Set(ctx, "voice:sid:"+r.SID.String(), room+"|"+identity, 24*time.Hour)
	s.rdb.SAdd(ctx, "voice:user:"+r.UserID.String(), r.SID.String())
	s.rdb.Expire(ctx, "voice:user:"+r.UserID.String(), 24*time.Hour)
	return r.JSON(200, map[string]any{"url": s.cfg.LiveKitURL, "token": tok, "identity": identity, "room": room,
		"can_speak": r.Perms.Has(perm.Speak), "can_stream": r.Perms.Has(perm.Stream)})
}

func (s *Server) kickFromVoice(ctx context.Context, sid uuid.UUID) {
	v, err := s.rdb.Get(ctx, "voice:sid:"+sid.String()).Result()
	if err != nil {
		return
	}
	room, identity, ok := strings.Cut(v, "|")
	if !ok {
		return
	}
	if err := s.lk.RemoveParticipant(ctx, room, identity); err != nil {
		s.log.Warn("livekit remove", "err", err)
	}
	s.rdb.Del(ctx, "voice:sid:"+sid.String())
}

// kickUserFromGuildVoice removes every session of uid from voice rooms of guild gid.
func (s *Server) kickUserFromGuildVoice(ctx context.Context, gid, uid uuid.UUID) {
	sids, err := s.rdb.SMembers(ctx, "voice:user:"+uid.String()).Result()
	if err != nil {
		return
	}
	for _, sidStr := range sids {
		v, err := s.rdb.Get(ctx, "voice:sid:"+sidStr).Result()
		if err != nil {
			continue
		}
		room, _, _ := strings.Cut(v, "|")
		cid, err := uuid.Parse(room)
		if err != nil {
			continue
		}
		var inGuild bool
		s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM channels WHERE id=$1 AND guild_id=$2)`, cid, gid).Scan(&inGuild)
		if sid, err := uuid.Parse(sidStr); err == nil && inGuild {
			s.kickFromVoice(ctx, sid)
		}
	}
}
