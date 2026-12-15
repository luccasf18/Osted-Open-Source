package perm

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// ErrNotFound is returned for missing resources AND for resources the caller
// may not see, so that private channels and servers cannot be enumerated.
var ErrNotFound = errors.New("not found")

type Channel struct {
	ID       uuid.UUID
	GuildID  uuid.UUID
	ParentID *uuid.UUID
	Kind     int
	Name     string
	Position int
	Synced   bool
}

// Member is the guild-level context of one user in one guild.
type Member struct {
	Input
	GuildID uuid.UUID
	Top     int // highest role position
}

func (m *Member) IsOwner() bool { return m.UserID == m.OwnerID }

// LoadMember returns ErrNotFound when the user is not a member of the guild.
func LoadMember(ctx context.Context, db *sql.DB, guildID, userID uuid.UUID) (*Member, error) {
	m := &Member{GuildID: guildID}
	m.UserID = userID
	m.Now = time.Now()
	var timeout sql.NullTime
	err := db.QueryRowContext(ctx, `
		SELECT g.owner_id, m.timeout_until
		FROM members m JOIN guilds g ON g.id = m.guild_id
		WHERE m.guild_id = $1 AND m.user_id = $2`, guildID, userID).Scan(&m.OwnerID, &timeout)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if timeout.Valid {
		m.TimeoutUntil = &timeout.Time
	}
	rows, err := db.QueryContext(ctx, `
		SELECT r.id, r.position, r.permissions, r.is_everyone
		FROM roles r
		WHERE r.guild_id = $1 AND (r.is_everyone OR r.id IN (
			SELECT role_id FROM member_roles WHERE guild_id = $1 AND user_id = $2))`, guildID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r Role
		var bits int64
		if err := rows.Scan(&r.ID, &r.Position, &bits, &r.IsEveryone); err != nil {
			return nil, err
		}
		r.Permissions = Bits(bits)
		if r.IsEveryone {
			m.Everyone = r
		} else {
			m.MemberRoles = append(m.MemberRoles, r)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	m.Top = TopPosition(m.MemberRoles)
	if m.IsOwner() {
		m.Top = 1 << 30
	}
	return m, nil
}

// Guild returns guild-level permissions.
func (m *Member) Guild() Bits {
	return applyTimeout(m.Input, Base(m.Input), m.IsOwner() || Base(m.Input).Has(Administrator))
}

// LoadChannel loads a channel by ID (no permission check).
func LoadChannel(ctx context.Context, db *sql.DB, channelID uuid.UUID) (*Channel, error) {
	c := &Channel{}
	var parent uuid.NullUUID
	err := db.QueryRowContext(ctx, `SELECT id, guild_id, parent_id, kind, name, position, synced FROM channels WHERE id = $1`,
		channelID).Scan(&c.ID, &c.GuildID, &parent, &c.Kind, &c.Name, &c.Position, &c.Synced)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if parent.Valid {
		c.ParentID = &parent.UUID
	}
	return c, nil
}

// EffectiveOverwrites returns the channel's own overwrites, or its category's
// when the channel is synced with it.
func EffectiveOverwrites(ctx context.Context, db *sql.DB, c *Channel) ([]Overwrite, error) {
	src := c.ID
	if c.Synced && c.ParentID != nil {
		src = *c.ParentID
	}
	rows, err := db.QueryContext(ctx, `SELECT target_kind, target_id, allow_bits, deny_bits FROM overwrites WHERE channel_id = $1`, src)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Overwrite{}
	for rows.Next() {
		var o Overwrite
		var a, d int64
		if err := rows.Scan(&o.TargetKind, &o.TargetID, &a, &d); err != nil {
			return nil, err
		}
		o.Allow, o.Deny = Bits(a), Bits(d)
		out = append(out, o)
	}
	return out, rows.Err()
}

// InChannel resolves channel permissions for a member.
func InChannel(ctx context.Context, db *sql.DB, m *Member, c *Channel) (Bits, error) {
	ow, err := EffectiveOverwrites(ctx, db, c)
	if err != nil {
		return 0, err
	}
	in := m.Input
	in.Overwrites = ow
	return Compute(in), nil
}

// ForChannel is the one-call check used by handlers and the gateway: it loads
// the channel, derives the guild FROM THE DATABASE, loads the membership and
// resolves permissions. Not a member or no VIEW_CHANNEL => ErrNotFound.
func ForChannel(ctx context.Context, db *sql.DB, userID, channelID uuid.UUID) (*Channel, *Member, Bits, error) {
	c, err := LoadChannel(ctx, db, channelID)
	if err != nil {
		return nil, nil, 0, err
	}
	m, err := LoadMember(ctx, db, c.GuildID, userID)
	if err != nil {
		return nil, nil, 0, err
	}
	p, err := InChannel(ctx, db, m, c)
	if err != nil {
		return nil, nil, 0, err
	}
	if !p.Has(ViewChannel) {
		return nil, nil, 0, ErrNotFound
	}
	return c, m, p, nil
}

// VisibleChannels returns every channel the user can view across all guilds,
// with its permissions. Used by the gateway to compute subscriptions.
func VisibleChannels(ctx context.Context, db *sql.DB, userID uuid.UUID) (map[uuid.UUID]Bits, map[uuid.UUID]uuid.UUID, error) {
	rows, err := db.QueryContext(ctx, `SELECT guild_id FROM members WHERE user_id = $1`, userID)
	if err != nil {
		return nil, nil, err
	}
	var guilds []uuid.UUID
	for rows.Next() {
		var g uuid.UUID
		if err := rows.Scan(&g); err != nil {
			rows.Close()
			return nil, nil, err
		}
		guilds = append(guilds, g)
	}
	rows.Close()
	perms := map[uuid.UUID]Bits{}
	guildOf := map[uuid.UUID]uuid.UUID{}
	for _, g := range guilds {
		vis, err := VisibleInGuild(ctx, db, g, userID)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		for c, p := range vis {
			perms[c] = p
			guildOf[c] = g
		}
	}
	return perms, guildOf, nil
}

// VisibleInGuild resolves all channels of one guild for one user in 3 queries.
func VisibleInGuild(ctx context.Context, db *sql.DB, guildID, userID uuid.UUID) (map[uuid.UUID]Bits, error) {
	m, err := LoadMember(ctx, db, guildID, userID)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, `SELECT id, parent_id, synced FROM channels WHERE guild_id = $1`, guildID)
	if err != nil {
		return nil, err
	}
	type ch struct {
		id     uuid.UUID
		parent uuid.NullUUID
		synced bool
	}
	var chans []ch
	var ids []uuid.UUID
	for rows.Next() {
		var c ch
		if err := rows.Scan(&c.id, &c.parent, &c.synced); err != nil {
			rows.Close()
			return nil, err
		}
		chans = append(chans, c)
		ids = append(ids, c.id)
	}
	rows.Close()
	ows := map[uuid.UUID][]Overwrite{}
	strIDs := make([]string, len(ids))
	for i, id := range ids {
		strIDs[i] = id.String()
	}
	orows, err := db.QueryContext(ctx, `SELECT channel_id, target_kind, target_id, allow_bits, deny_bits
		FROM overwrites WHERE channel_id = ANY($1::uuid[])`, pq.Array(strIDs))
	if err != nil {
		return nil, err
	}
	for orows.Next() {
		var cid uuid.UUID
		var o Overwrite
		var a, d int64
		if err := orows.Scan(&cid, &o.TargetKind, &o.TargetID, &a, &d); err != nil {
			orows.Close()
			return nil, err
		}
		o.Allow, o.Deny = Bits(a), Bits(d)
		ows[cid] = append(ows[cid], o)
	}
	orows.Close()
	out := map[uuid.UUID]Bits{}
	for _, c := range chans {
		src := c.id
		if c.synced && c.parent.Valid {
			src = c.parent.UUID
		}
		in := m.Input
		in.Overwrites = ows[src]
		if in.Overwrites == nil {
			in.Overwrites = []Overwrite{}
		}
		if p := Compute(in); p.Has(ViewChannel) {
			out[c.id] = p
		}
	}
	return out, nil
}
