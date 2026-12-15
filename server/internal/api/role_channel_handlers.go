package api

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"math/big"
	"net/http"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/osted/osted/server/internal/perm"
	"github.com/osted/osted/server/internal/text"
)

type stringArray = pq.StringArray

func inviteCode() string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	b := make([]byte, 10)
	for i := range b {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			panic(err)
		}
		b[i] = alphabet[n.Int64()]
	}
	return string(b)
}

// grantable: an actor may only touch bits they hold. Owner and admins hold all.
func grantable(r *Req, bits perm.Bits) error {
	if bits&^perm.All != 0 {
		return badRequest("permissões desconhecidas")
	}
	if !perm.CanGrant(r.Perms, bits) {
		return &apiError{403, "escalation", "você não pode conceder permissões que não possui", 0}
	}
	return nil
}

type dbRole struct {
	ID         uuid.UUID
	Position   int
	Perms      perm.Bits
	IsEveryone bool
}

// loadRole is scoped to the guild from the authorised context, never the body.
func (s *Server) loadRole(r *Req) (*dbRole, error) {
	rid, err := r.PathUUID("roleID")
	if err != nil {
		return nil, err
	}
	x := &dbRole{ID: rid}
	var p int64
	err = s.db.QueryRowContext(r.Ctx(), `SELECT position, permissions, is_everyone FROM roles WHERE id=$1 AND guild_id=$2`,
		rid, r.Member.GuildID).Scan(&x.Position, &p, &x.IsEveryone)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errNotFound
	}
	x.Perms = perm.Bits(p)
	return x, err
}

func below(r *Req, position int) error {
	if r.Member.IsOwner() || position < r.Member.Top {
		return nil
	}
	return &apiError{403, "hierarchy", "só é possível gerenciar cargos abaixo do seu cargo mais alto", 0}
}

// ---------------------------------------------------------------- roles

func (s *Server) createRole(r *Req) error {
	var in struct {
		Name        string    `json:"name"`
		Permissions perm.Bits `json:"permissions"`
	}
	if err := r.Decode(&in); err != nil {
		return err
	}
	name, ok := text.DisplayName(in.Name, 100)
	if !ok {
		return badRequest("nome do cargo deve ter de 1 a 100 caracteres")
	}
	if err := grantable(r, in.Permissions); err != nil {
		return err
	}
	ctx := r.Ctx()
	gid := r.Member.GuildID
	id, _ := uuid.NewV7()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM roles WHERE guild_id=$1`, gid).Scan(&count); err != nil {
		return err
	}
	if count >= 250 {
		return badRequest("limite de 250 cargos")
	}
	// New roles enter right above @everyone, therefore always below the creator.
	if _, err := tx.ExecContext(ctx, `UPDATE roles SET position = position + 1 WHERE guild_id=$1 AND position >= 1`, gid); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO roles(id, guild_id, name, position, permissions) VALUES ($1,$2,$3,1,$4)`,
		id, gid, name, int64(in.Permissions)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.audit(ctx, auditEntry{Guild: &gid, Actor: &r.UserID, ActorSID: &r.SID, Action: "role.create", TargetKind: "role", TargetID: id.String(),
		Data: map[string]any{"name": name, "permissions": in.Permissions}})
	s.permChanged(ctx, gid, nil)
	return r.JSON(201, map[string]any{"id": id})
}

func (s *Server) updateRole(r *Req) error {
	role, err := s.loadRole(r)
	if err != nil {
		return err
	}
	if !role.IsEveryone {
		if err := below(r, role.Position); err != nil {
			return err
		}
	}
	var in struct {
		Name        *string    `json:"name"`
		Permissions *perm.Bits `json:"permissions"`
	}
	if err := r.Decode(&in); err != nil {
		return err
	}
	ctx := r.Ctx()
	gid := r.Member.GuildID
	data := map[string]any{}
	if in.Permissions != nil {
		changed := role.Perms ^ *in.Permissions // only the bits being flipped must be held
		if err := grantable(r, changed); err != nil {
			return err
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE roles SET permissions=$1 WHERE id=$2 AND guild_id=$3`, int64(*in.Permissions), role.ID, gid); err != nil {
			return err
		}
		data["before"], data["after"] = role.Perms, *in.Permissions
	}
	if in.Name != nil && !role.IsEveryone {
		name, ok := text.DisplayName(*in.Name, 100)
		if !ok {
			return badRequest("nome do cargo deve ter de 1 a 100 caracteres")
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE roles SET name=$1 WHERE id=$2 AND guild_id=$3`, name, role.ID, gid); err != nil {
			return err
		}
		data["name"] = name
	}
	s.audit(ctx, auditEntry{Guild: &gid, Actor: &r.UserID, ActorSID: &r.SID, Action: "role.update", TargetKind: "role", TargetID: role.ID.String(), Data: data})
	s.permChanged(ctx, gid, nil)
	r.W.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) deleteRole(r *Req) error {
	role, err := s.loadRole(r)
	if err != nil {
		return err
	}
	if role.IsEveryone {
		return badRequest("@everyone não pode ser excluído")
	}
	if err := below(r, role.Position); err != nil {
		return err
	}
	gid := r.Member.GuildID
	if _, err := s.db.ExecContext(r.Ctx(), `DELETE FROM roles WHERE id=$1 AND guild_id=$2`, role.ID, gid); err != nil {
		return err
	}
	s.audit(r.Ctx(), auditEntry{Guild: &gid, Actor: &r.UserID, ActorSID: &r.SID, Action: "role.delete", TargetKind: "role", TargetID: role.ID.String()})
	s.permChanged(r.Ctx(), gid, nil)
	r.W.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) memberRole(r *Req, add bool) error {
	role, err := s.loadRole(r)
	if err != nil {
		return err
	}
	if role.IsEveryone {
		return badRequest("@everyone é implícito")
	}
	if err := below(r, role.Position); err != nil {
		return err
	}
	uid, err := r.PathUUID("userID")
	if err != nil {
		return err
	}
	gid := r.Member.GuildID
	if _, err := perm.LoadMember(r.Ctx(), s.db, gid, uid); err != nil {
		return mapPermErr(err)
	}
	q := `INSERT INTO member_roles(guild_id, user_id, role_id) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`
	action := "member.role_add"
	if !add {
		q = `DELETE FROM member_roles WHERE guild_id=$1 AND user_id=$2 AND role_id=$3`
		action = "member.role_remove"
	}
	if _, err := s.db.ExecContext(r.Ctx(), q, gid, uid, role.ID); err != nil {
		return err
	}
	s.audit(r.Ctx(), auditEntry{Guild: &gid, Actor: &r.UserID, ActorSID: &r.SID, Action: action, TargetKind: "user", TargetID: uid.String(),
		Data: map[string]any{"role_id": role.ID}})
	s.permChanged(r.Ctx(), gid, &uid)
	r.W.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) addMemberRole(r *Req) error    { return s.memberRole(r, true) }
func (s *Server) removeMemberRole(r *Req) error { return s.memberRole(r, false) }

// ---------------------------------------------------------------- channels

func (s *Server) createChannel(r *Req) error {
	var in struct {
		Name     string     `json:"name"`
		Kind     int        `json:"kind"`
		ParentID *uuid.UUID `json:"parent_id"`
	}
	if err := r.Decode(&in); err != nil {
		return err
	}
	if in.Kind < 0 || in.Kind > 2 {
		return badRequest("tipo de canal inválido")
	}
	name, ok := text.DisplayName(in.Name, 100)
	if !ok {
		return badRequest("nome do canal deve ter de 1 a 100 caracteres")
	}
	ctx := r.Ctx()
	gid := r.Member.GuildID
	if in.ParentID != nil {
		if in.Kind == 0 {
			return badRequest("categorias não ficam dentro de categorias")
		}
		var ok bool
		// The parent must be a category of THIS guild.
		if err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM channels WHERE id=$1 AND guild_id=$2 AND kind=0)`,
			*in.ParentID, gid).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return badRequest("categoria inválida")
		}
	}
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM channels WHERE guild_id=$1`, gid).Scan(&count); err != nil {
		return err
	}
	if count >= 500 {
		return badRequest("limite de 500 canais")
	}
	id, _ := uuid.NewV7()
	if _, err := s.db.ExecContext(ctx, `INSERT INTO channels(id, guild_id, parent_id, kind, name, position, synced) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		id, gid, in.ParentID, in.Kind, name, count, in.ParentID != nil); err != nil {
		return err
	}
	s.audit(ctx, auditEntry{Guild: &gid, Actor: &r.UserID, ActorSID: &r.SID, Action: "channel.create", TargetKind: "channel", TargetID: id.String(),
		Data: map[string]any{"name": name, "kind": in.Kind}})
	s.permChanged(ctx, gid, nil)
	return r.JSON(201, map[string]any{"id": id})
}

func (s *Server) deleteChannel(r *Req) error {
	c := r.Channel
	if _, err := s.db.ExecContext(r.Ctx(), `DELETE FROM channels WHERE id=$1 AND guild_id=$2`, c.ID, c.GuildID); err != nil {
		return err
	}
	gid := c.GuildID
	s.audit(r.Ctx(), auditEntry{Guild: &gid, Actor: &r.UserID, ActorSID: &r.SID, Action: "channel.delete", TargetKind: "channel", TargetID: c.ID.String(),
		Data: map[string]any{"name": c.Name}})
	s.permChanged(r.Ctx(), gid, nil)
	r.W.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) overwriteTarget(r *Req) (int, uuid.UUID, error) {
	var kind int
	switch r.R.PathValue("kind") {
	case "role":
		kind = 0
	case "member":
		kind = 1
	default:
		return 0, uuid.Nil, errNotFound
	}
	tid, err := r.PathUUID("targetID")
	if err != nil {
		return 0, uuid.Nil, err
	}
	var ok bool
	q := `SELECT EXISTS(SELECT 1 FROM roles WHERE id=$1 AND guild_id=$2)`
	if kind == 1 {
		q = `SELECT EXISTS(SELECT 1 FROM members WHERE user_id=$1 AND guild_id=$2)`
	}
	if err := s.db.QueryRowContext(r.Ctx(), q, tid, r.Channel.GuildID).Scan(&ok); err != nil {
		return 0, uuid.Nil, err
	}
	if !ok {
		return 0, uuid.Nil, errNotFound
	}
	// Hierarchy: overwrites may only target roles/members below the actor.
	if kind == 0 {
		var pos int
		var everyone bool
		if err := s.db.QueryRowContext(r.Ctx(), `SELECT position, is_everyone FROM roles WHERE id=$1`, tid).Scan(&pos, &everyone); err != nil {
			return 0, uuid.Nil, err
		}
		if !everyone {
			if err := below(r, pos); err != nil {
				return 0, uuid.Nil, err
			}
		}
	} else if tid != r.UserID {
		t, err := perm.LoadMember(r.Ctx(), s.db, r.Channel.GuildID, tid)
		if err != nil {
			return 0, uuid.Nil, mapPermErr(err)
		}
		if t.IsOwner() {
			return 0, uuid.Nil, errForbidden
		}
		if err := below(r, t.Top); err != nil {
			return 0, uuid.Nil, err
		}
	}
	return kind, tid, nil
}

// detach copies the category's overwrites into a synced channel before its
// first own edit, so editing one channel never silently changes its siblings.
func (s *Server) detach(r *Req) error {
	c := r.Channel
	if !c.Synced || c.ParentID == nil {
		return nil
	}
	tx, err := s.db.BeginTx(r.Ctx(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(r.Ctx(), `INSERT INTO overwrites(channel_id, target_kind, target_id, allow_bits, deny_bits)
		SELECT $1, target_kind, target_id, allow_bits, deny_bits FROM overwrites WHERE channel_id=$2
		ON CONFLICT DO NOTHING`, c.ID, *c.ParentID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(r.Ctx(), `UPDATE channels SET synced=false WHERE id=$1`, c.ID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Server) putOverwrite(r *Req) error {
	kind, tid, err := s.overwriteTarget(r)
	if err != nil {
		return err
	}
	var in struct {
		Allow perm.Bits `json:"allow"`
		Deny  perm.Bits `json:"deny"`
	}
	if err := r.Decode(&in); err != nil {
		return err
	}
	if in.Allow&in.Deny != 0 {
		return badRequest("um bit não pode estar em allow e deny ao mesmo tempo")
	}
	if err := grantable(r, in.Allow|in.Deny); err != nil {
		return err
	}
	if err := s.detach(r); err != nil {
		return err
	}
	c := r.Channel
	if _, err := s.db.ExecContext(r.Ctx(), `INSERT INTO overwrites(channel_id, target_kind, target_id, allow_bits, deny_bits)
		VALUES ($1,$2,$3,$4,$5) ON CONFLICT (channel_id, target_kind, target_id) DO UPDATE SET allow_bits=$4, deny_bits=$5`,
		c.ID, kind, tid, int64(in.Allow), int64(in.Deny)); err != nil {
		return err
	}
	gid := c.GuildID
	s.audit(r.Ctx(), auditEntry{Guild: &gid, Actor: &r.UserID, ActorSID: &r.SID, Action: "channel.overwrite_set", TargetKind: "channel", TargetID: c.ID.String(),
		Data: map[string]any{"target_kind": kind, "target_id": tid, "allow": in.Allow, "deny": in.Deny}})
	s.permChanged(r.Ctx(), gid, nil)
	r.W.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) deleteOverwrite(r *Req) error {
	kind, tid, err := s.overwriteTarget(r)
	if err != nil {
		return err
	}
	if err := s.detach(r); err != nil {
		return err
	}
	c := r.Channel
	if _, err := s.db.ExecContext(r.Ctx(), `DELETE FROM overwrites WHERE channel_id=$1 AND target_kind=$2 AND target_id=$3`, c.ID, kind, tid); err != nil {
		return err
	}
	gid := c.GuildID
	s.audit(r.Ctx(), auditEntry{Guild: &gid, Actor: &r.UserID, ActorSID: &r.SID, Action: "channel.overwrite_delete", TargetKind: "channel", TargetID: c.ID.String(),
		Data: map[string]any{"target_kind": kind, "target_id": tid}})
	s.permChanged(r.Ctx(), gid, nil)
	r.W.WriteHeader(http.StatusNoContent)
	return nil
}
