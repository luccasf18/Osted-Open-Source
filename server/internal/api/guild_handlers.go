package api

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/osted/osted/server/internal/bus"
	"github.com/osted/osted/server/internal/perm"
	"github.com/osted/osted/server/internal/ratelimit"
	"github.com/osted/osted/server/internal/text"
)

type channelOut struct {
	ID       uuid.UUID  `json:"id"`
	ParentID *uuid.UUID `json:"parent_id"`
	Kind     int        `json:"kind"`
	Name     string     `json:"name"`
	Position int        `json:"position"`
	Perms    perm.Bits  `json:"permissions"`
}

type roleOut struct {
	ID          uuid.UUID `json:"id"`
	Name        string    `json:"name"`
	Position    int       `json:"position"`
	Permissions perm.Bits `json:"permissions"`
	IsEveryone  bool      `json:"is_everyone"`
}

func (s *Server) permChanged(ctx context.Context, guild uuid.UUID, user *uuid.UUID) {
	s.db.ExecContext(ctx, `UPDATE guilds SET perm_epoch = perm_epoch + 1 WHERE id = $1`, guild)
	s.forgetReaders(ctx) // who can read a channel may have changed
	e := bus.Event{Type: bus.PermChanged, GuildID: guild.String()}
	if user != nil {
		e.UserID = user.String()
	}
	if err := s.bus.Publish(ctx, e); err != nil {
		s.log.Error("publish perm.changed", "err", err)
	}
}

// ---------------------------------------------------------------- guilds

// canCreateGuilds says whether this account is an owner of this Osted.
func (s *Server) canCreateGuilds(ctx context.Context, uid uuid.UUID) (bool, error) {
	var email string
	if err := s.db.QueryRowContext(ctx, `SELECT email FROM users WHERE id=$1`, uid).Scan(&email); err != nil {
		return false, err
	}
	return s.isOwner(ctx, email), nil
}

// isOwner says whether this e-mail belongs to an owner of this Osted: the people
// who create servers and approve new accounts.
//
// Owners come from OSTED_GUILD_CREATORS (e-mails, or "@domain" for a whole
// domain). When that list is empty, the first account ever created is the owner,
// so create yours right after the server goes up.
func (s *Server) isOwner(ctx context.Context, email string) bool {
	email = strings.ToLower(strings.TrimSpace(email))
	if len(s.cfg.GuildCreators) == 0 {
		var first string
		err := s.db.QueryRowContext(ctx, `SELECT lower(email) FROM users ORDER BY created_at, id LIMIT 1`).Scan(&first)
		return err == nil && first == email
	}
	for _, c := range s.cfg.GuildCreators {
		if email == c || (strings.HasPrefix(c, "@") && strings.HasSuffix(email, c)) {
			return true
		}
	}
	return false
}

func (s *Server) createGuild(r *Req) error {
	ctx := r.Ctx()
	if ok, err := s.canCreateGuilds(ctx, r.UserID); err != nil {
		return err
	} else if !ok {
		return &apiError{http.StatusForbidden, "forbidden", "Só o dono do Osted pode criar servidores. Peça um convite para entrar em um.", 0}
	}
	if err := s.ownerHas2FA(ctx, r.UserID); err != nil {
		return err
	}
	if ok, wait, _ := s.rl.Allow(ctx, ratelimit.GuildCreate, r.UserID.String()); !ok {
		return tooMany(wait)
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := r.Decode(&in); err != nil {
		return err
	}
	name, ok := text.DisplayName(in.Name, 100)
	if !ok {
		return badRequest("nome do servidor deve ter de 1 a 100 caracteres")
	}
	gid, _ := uuid.NewV7()
	everyone, _ := uuid.NewV7()
	cat, _ := uuid.NewV7()
	txt, _ := uuid.NewV7()
	voice, _ := uuid.NewV7()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmts := []struct {
		q    string
		args []any
	}{
		{`INSERT INTO guilds(id, name, owner_id) VALUES ($1,$2,$3)`, []any{gid, name, r.UserID}},
		{`INSERT INTO roles(id, guild_id, name, position, permissions, is_everyone) VALUES ($1,$2,'@everyone',0,$3,true)`,
			[]any{everyone, gid, int64(perm.DefaultEveryone)}},
		{`INSERT INTO members(guild_id, user_id) VALUES ($1,$2)`, []any{gid, r.UserID}},
		{`INSERT INTO channels(id, guild_id, kind, name, position, synced) VALUES ($1,$2,0,'Canais',0,false)`, []any{cat, gid}},
		{`INSERT INTO channels(id, guild_id, parent_id, kind, name, position) VALUES ($1,$2,$3,1,'geral',0)`, []any{txt, gid, cat}},
		{`INSERT INTO channels(id, guild_id, parent_id, kind, name, position) VALUES ($1,$2,$3,2,'Voz',1)`, []any{voice, gid, cat}},
	}
	for _, st := range stmts {
		if _, err := tx.ExecContext(ctx, st.q, st.args...); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.audit(ctx, auditEntry{Guild: &gid, Actor: &r.UserID, ActorSID: &r.SID, Action: "guild.create", TargetKind: "guild", TargetID: gid.String()})
	s.permChanged(ctx, gid, &r.UserID)
	return r.JSON(http.StatusCreated, map[string]any{"id": gid, "name": name})
}

func (s *Server) listGuilds(r *Req) error {
	rows, err := s.db.QueryContext(r.Ctx(), `SELECT g.id, g.name, g.owner_id FROM guilds g
		JOIN members m ON m.guild_id = g.id WHERE m.user_id = $1 ORDER BY m.joined_at`, r.UserID)
	if err != nil {
		return err
	}
	defer rows.Close()
	type g struct {
		ID    uuid.UUID `json:"id"`
		Name  string    `json:"name"`
		Owner uuid.UUID `json:"owner_id"`
	}
	out := []g{}
	for rows.Next() {
		var x g
		if err := rows.Scan(&x.ID, &x.Name, &x.Owner); err != nil {
			return err
		}
		out = append(out, x)
	}
	return r.JSON(200, out)
}

func (s *Server) getGuild(r *Req) error {
	ctx := r.Ctx()
	gid := r.Member.GuildID
	var name string
	if err := s.db.QueryRowContext(ctx, `SELECT name FROM guilds WHERE id=$1`, gid).Scan(&name); err != nil {
		return err
	}
	visible, err := perm.VisibleInGuild(ctx, s.db, gid, r.UserID)
	if err != nil {
		return mapPermErr(err)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, parent_id, kind, name, position FROM channels WHERE guild_id=$1 ORDER BY position, id`, gid)
	if err != nil {
		return err
	}
	chans := []channelOut{}
	for rows.Next() {
		var c channelOut
		var parent uuid.NullUUID
		if err := rows.Scan(&c.ID, &parent, &c.Kind, &c.Name, &c.Position); err != nil {
			rows.Close()
			return err
		}
		p, ok := visible[c.ID]
		if !ok {
			continue // channels the user cannot see are not even listed
		}
		if parent.Valid {
			c.ParentID = &parent.UUID
		}
		c.Perms = p
		chans = append(chans, c)
	}
	rows.Close()
	roles, err := s.loadRoles(ctx, gid)
	if err != nil {
		return err
	}
	return r.JSON(200, map[string]any{
		"id": gid, "name": name, "owner_id": r.Member.OwnerID, "permissions": r.Perms,
		"channels": chans, "roles": roles, "my_top_position": r.Member.Top, "permission_names": perm.Names,
	})
}

func (s *Server) loadRoles(ctx context.Context, gid uuid.UUID) ([]roleOut, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, position, permissions, is_everyone FROM roles WHERE guild_id=$1 ORDER BY position DESC`, gid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []roleOut{}
	for rows.Next() {
		var x roleOut
		var p int64
		if err := rows.Scan(&x.ID, &x.Name, &x.Position, &p, &x.IsEveryone); err != nil {
			return nil, err
		}
		x.Permissions = perm.Bits(p)
		out = append(out, x)
	}
	return out, rows.Err()
}

func (s *Server) deleteGuild(r *Req) error {
	if !r.Member.IsOwner() {
		return errForbidden
	}
	gid := r.Member.GuildID
	s.audit(r.Ctx(), auditEntry{Guild: &gid, Actor: &r.UserID, ActorSID: &r.SID, Action: "guild.delete", TargetKind: "guild", TargetID: gid.String()})
	if _, err := s.db.ExecContext(r.Ctx(), `DELETE FROM guilds WHERE id=$1`, gid); err != nil {
		return err
	}
	s.bus.Publish(r.Ctx(), bus.Event{Type: bus.MemberRemoved, GuildID: gid.String()})
	r.W.WriteHeader(http.StatusNoContent)
	return nil
}

// ---------------------------------------------------------------- members

func (s *Server) listMembers(r *Req) error {
	rows, err := s.db.QueryContext(r.Ctx(), `
		SELECT u.id, u.username, u.avatar_hash, u.accent, u.status, m.timeout_until,
		       coalesce(array_agg(mr.role_id) FILTER (WHERE mr.role_id IS NOT NULL), '{}')
		FROM members m JOIN users u ON u.id = m.user_id
		LEFT JOIN member_roles mr ON mr.guild_id = m.guild_id AND mr.user_id = m.user_id
		WHERE m.guild_id = $1 GROUP BY u.id, u.username, u.avatar_hash, u.accent, u.status, m.timeout_until, m.joined_at
		ORDER BY m.joined_at LIMIT 1000`, r.Member.GuildID)
	if err != nil {
		return err
	}
	defer rows.Close()
	type mo struct {
		ID       uuid.UUID  `json:"id"`
		Username string     `json:"username"`
		Avatar   *string    `json:"avatar"`
		Accent   int        `json:"accent"`
		Status   string     `json:"status"`
		Timeout  *time.Time `json:"timeout_until"`
		Roles    []string   `json:"roles"`
	}
	out := []mo{}
	for rows.Next() {
		var x mo
		var t sql.NullTime
		var roles stringArray
		var av sql.NullString
		if err := rows.Scan(&x.ID, &x.Username, &av, &x.Accent, &x.Status, &t, &roles); err != nil {
			return err
		}
		if av.Valid {
			x.Avatar = &av.String
		}
		if t.Valid {
			x.Timeout = &t.Time
		}
		x.Roles = roles
		if x.Roles == nil {
			x.Roles = []string{}
		}
		out = append(out, x)
	}
	return r.JSON(200, out)
}

// target loads the member being acted upon and enforces the role hierarchy:
// nobody acts on the owner, on themselves, or on someone at or above their top role.
func (s *Server) target(r *Req) (*perm.Member, error) {
	uid, err := r.PathUUID("userID")
	if err != nil {
		return nil, err
	}
	t, err := perm.LoadMember(r.Ctx(), s.db, r.Member.GuildID, uid)
	if err != nil {
		return nil, mapPermErr(err)
	}
	if t.IsOwner() || uid == r.UserID {
		return nil, errForbidden
	}
	if !r.Member.IsOwner() && r.Member.Top <= t.Top {
		return nil, &apiError{403, "hierarchy", "o cargo mais alto do alvo é igual ou superior ao seu", 0}
	}
	return t, nil
}

func (s *Server) removeMember(ctx context.Context, gid, uid uuid.UUID) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM members WHERE guild_id=$1 AND user_id=$2`, gid, uid); err != nil {
		return err
	}
	s.bus.Publish(ctx, bus.Event{Type: bus.MemberRemoved, GuildID: gid.String(), UserID: uid.String()})
	s.forgetReaders(ctx)
	s.kickUserFromGuildVoice(ctx, gid, uid)
	return nil
}

type reasonIn struct {
	Reason string `json:"reason"`
}

func (r *Req) reason() (string, error) {
	var in reasonIn
	if r.R.ContentLength == 0 {
		return "", nil
	}
	if err := r.Decode(&in); err != nil {
		return "", err
	}
	s, _ := text.DisplayName(in.Reason, 512)
	return s, nil
}

func (s *Server) kickMember(r *Req) error {
	t, err := s.target(r)
	if err != nil {
		return err
	}
	reason, err := r.reason()
	if err != nil {
		return err
	}
	gid := r.Member.GuildID
	if err := s.removeMember(r.Ctx(), gid, t.UserID); err != nil {
		return err
	}
	s.audit(r.Ctx(), auditEntry{Guild: &gid, Actor: &r.UserID, ActorSID: &r.SID, Action: "member.kick", TargetKind: "user", TargetID: t.UserID.String(), Reason: reason})
	r.W.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) banMember(r *Req) error {
	t, err := s.target(r)
	if err != nil {
		return err
	}
	reason, err := r.reason()
	if err != nil {
		return err
	}
	gid := r.Member.GuildID
	if _, err := s.db.ExecContext(r.Ctx(), `INSERT INTO bans(guild_id, user_id, reason) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, gid, t.UserID, reason); err != nil {
		return err
	}
	if err := s.removeMember(r.Ctx(), gid, t.UserID); err != nil {
		return err
	}
	s.audit(r.Ctx(), auditEntry{Guild: &gid, Actor: &r.UserID, ActorSID: &r.SID, Action: "member.ban", TargetKind: "user", TargetID: t.UserID.String(), Reason: reason})
	r.W.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) unbanMember(r *Req) error {
	uid, err := r.PathUUID("userID")
	if err != nil {
		return err
	}
	gid := r.Member.GuildID
	res, err := s.db.ExecContext(r.Ctx(), `DELETE FROM bans WHERE guild_id=$1 AND user_id=$2`, gid, uid)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errNotFound
	}
	s.audit(r.Ctx(), auditEntry{Guild: &gid, Actor: &r.UserID, ActorSID: &r.SID, Action: "member.unban", TargetKind: "user", TargetID: uid.String()})
	r.W.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) timeoutMember(r *Req) error {
	t, err := s.target(r)
	if err != nil {
		return err
	}
	var in struct {
		Seconds int    `json:"seconds"`
		Reason  string `json:"reason"`
	}
	if err := r.Decode(&in); err != nil {
		return err
	}
	if in.Seconds < 0 || in.Seconds > 28*24*3600 {
		return badRequest("duração entre 0 e 28 dias")
	}
	var until *time.Time
	if in.Seconds > 0 {
		u := time.Now().Add(time.Duration(in.Seconds) * time.Second)
		until = &u
	}
	gid := r.Member.GuildID
	if _, err := s.db.ExecContext(r.Ctx(), `UPDATE members SET timeout_until=$3 WHERE guild_id=$1 AND user_id=$2`, gid, t.UserID, until); err != nil {
		return err
	}
	reason, _ := text.DisplayName(in.Reason, 512)
	s.audit(r.Ctx(), auditEntry{Guild: &gid, Actor: &r.UserID, ActorSID: &r.SID, Action: "member.timeout", TargetKind: "user",
		TargetID: t.UserID.String(), Reason: reason, Data: map[string]any{"seconds": in.Seconds}})
	s.permChanged(r.Ctx(), gid, &t.UserID)
	if until != nil {
		s.kickUserFromGuildVoice(r.Ctx(), gid, t.UserID)
	}
	r.W.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) leaveGuild(r *Req) error {
	if r.Member.IsOwner() {
		return badRequest("o dono precisa transferir ou excluir o servidor antes de sair")
	}
	if err := s.removeMember(r.Ctx(), r.Member.GuildID, r.UserID); err != nil {
		return err
	}
	r.W.WriteHeader(http.StatusNoContent)
	return nil
}

// ---------------------------------------------------------------- invites

func (s *Server) createInvite(r *Req) error {
	if ok, wait, _ := s.rl.Allow(r.Ctx(), ratelimit.InviteCreate, r.UserID.String()); !ok {
		return tooMany(wait)
	}
	var in struct {
		MaxUses  int `json:"max_uses"`
		TTLHours int `json:"ttl_hours"`
	}
	if err := r.Decode(&in); err != nil {
		return err
	}
	if in.TTLHours <= 0 || in.TTLHours > 168 {
		in.TTLHours = 24
	}
	if in.MaxUses < 0 || in.MaxUses > 1000 {
		return badRequest("max_uses entre 0 e 1000")
	}
	code := inviteCode()
	exp := time.Now().Add(time.Duration(in.TTLHours) * time.Hour)
	gid := r.Member.GuildID
	if _, err := s.db.ExecContext(r.Ctx(), `INSERT INTO invites(code, guild_id, created_by, max_uses, expires_at) VALUES ($1,$2,$3,$4,$5)`,
		code, gid, r.UserID, in.MaxUses, exp); err != nil {
		return err
	}
	s.audit(r.Ctx(), auditEntry{Guild: &gid, Actor: &r.UserID, ActorSID: &r.SID, Action: "invite.create", TargetKind: "invite", TargetID: code})
	return r.JSON(201, map[string]any{"code": code, "expires_at": exp, "max_uses": in.MaxUses})
}

func (s *Server) joinInvite(r *Req) error {
	ctx := r.Ctx()
	if ok, wait, _ := s.rl.Allow(ctx, ratelimit.InviteJoin, r.UserID.String()); !ok {
		return tooMany(wait)
	}
	code := r.R.PathValue("code")
	if len(code) != 10 {
		return errNotFound
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var gid uuid.UUID
	var maxUses, uses int
	var exp time.Time
	err = tx.QueryRowContext(ctx, `SELECT guild_id, max_uses, uses, expires_at FROM invites WHERE code=$1 FOR UPDATE`, code).
		Scan(&gid, &maxUses, &uses, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return errNotFound
	}
	if err != nil {
		return err
	}
	if time.Now().After(exp) || (maxUses > 0 && uses >= maxUses) {
		return errNotFound
	}
	var banned bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM bans WHERE guild_id=$1 AND user_id=$2)`, gid, r.UserID).Scan(&banned); err != nil {
		return err
	}
	if banned {
		return errNotFound
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO members(guild_id, user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, gid, r.UserID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		if _, err := tx.ExecContext(ctx, `UPDATE invites SET uses = uses + 1 WHERE code=$1`, code); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.audit(ctx, auditEntry{Guild: &gid, Actor: &r.UserID, ActorSID: &r.SID, Action: "member.join", TargetKind: "invite", TargetID: code})
	s.permChanged(ctx, gid, &r.UserID)
	return r.JSON(200, map[string]any{"guild_id": gid})
}
