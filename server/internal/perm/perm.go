// Package perm implements the permission model:
// Server -> Category -> Channel -> Role/Member, resolved server-side only.
package perm

import (
	"time"

	"github.com/google/uuid"
)

type Bits uint64

const (
	ViewChannel Bits = 1 << iota
	SendMessages
	AttachFiles
	MentionEveryone
	ManageMessages
	Connect
	Speak
	Stream // camera and screen share
	CreateInvite
	ManageChannels
	ManageRoles
	KickMembers
	BanMembers
	ModerateMembers // timeouts
	ViewAuditLog
	ManageGuild
	Administrator

	// All is every defined bit.
	All Bits = (Administrator << 1) - 1
)

// OwnerOnly actions are never granted through roles, not even Administrator.
// (Deleting the server and transferring ownership are handled as owner checks.)

// DefaultEveryone is what @everyone gets in a new server.
const DefaultEveryone = ViewChannel | SendMessages | AttachFiles | Connect | Speak | Stream | CreateInvite

// Names lets clients render permissions without hard-coding bit positions.
var Names = map[string]Bits{
	"VIEW_CHANNEL": ViewChannel, "SEND_MESSAGES": SendMessages, "ATTACH_FILES": AttachFiles,
	"MENTION_EVERYONE": MentionEveryone, "MANAGE_MESSAGES": ManageMessages, "CONNECT": Connect,
	"SPEAK": Speak, "STREAM": Stream, "CREATE_INVITE": CreateInvite, "MANAGE_CHANNELS": ManageChannels,
	"MANAGE_ROLES": ManageRoles, "KICK_MEMBERS": KickMembers, "BAN_MEMBERS": BanMembers,
	"MODERATE_MEMBERS": ModerateMembers, "VIEW_AUDIT_LOG": ViewAuditLog, "MANAGE_GUILD": ManageGuild,
	"ADMINISTRATOR": Administrator,
}

func (b Bits) Has(p Bits) bool { return b&p == p }

type Role struct {
	ID          uuid.UUID
	Position    int
	Permissions Bits
	IsEveryone  bool
}

type Overwrite struct {
	TargetKind int // 0 = role, 1 = member
	TargetID   uuid.UUID
	Allow      Bits
	Deny       Bits
}

// Input is everything needed to resolve a member's permissions in one place.
type Input struct {
	UserID       uuid.UUID
	OwnerID      uuid.UUID
	Everyone     Role
	MemberRoles  []Role      // excluding @everyone
	Overwrites   []Overwrite // effective overwrites for the channel (own or inherited); nil for guild-level
	TimeoutUntil *time.Time
	Now          time.Time
}

// Base returns guild-level permissions (no channel overwrites).
func Base(in Input) Bits {
	if in.UserID == in.OwnerID {
		return All
	}
	p := in.Everyone.Permissions
	for _, r := range in.MemberRoles {
		p |= r.Permissions
	}
	if p.Has(Administrator) {
		return All
	}
	return p
}

// Compute resolves the effective permissions in a channel. Order matters and
// is fixed: @everyone overwrite, then all role overwrites together, then the
// member overwrite; implicit dependencies and timeout are applied last.
func Compute(in Input) Bits {
	base := Base(in)
	if base == All && (in.UserID == in.OwnerID || base.Has(Administrator)) {
		return applyTimeout(in, All, true)
	}
	p := base
	if in.Overwrites != nil {
		roleSet := make(map[uuid.UUID]bool, len(in.MemberRoles))
		for _, r := range in.MemberRoles {
			roleSet[r.ID] = true
		}
		// 1. @everyone
		for _, o := range in.Overwrites {
			if o.TargetKind == 0 && o.TargetID == in.Everyone.ID {
				p = (p &^ o.Deny) | o.Allow
			}
		}
		// 2. roles, aggregated
		var allow, deny Bits
		for _, o := range in.Overwrites {
			if o.TargetKind == 0 && roleSet[o.TargetID] {
				allow |= o.Allow
				deny |= o.Deny
			}
		}
		p = (p &^ deny) | allow
		// 3. member
		for _, o := range in.Overwrites {
			if o.TargetKind == 1 && o.TargetID == in.UserID {
				p = (p &^ o.Deny) | o.Allow
			}
		}
	}
	// Implicit dependencies.
	if !p.Has(ViewChannel) {
		return 0
	}
	if !p.Has(SendMessages) {
		p &^= AttachFiles | MentionEveryone
	}
	if !p.Has(Connect) {
		p &^= Speak | Stream
	}
	return applyTimeout(in, p, false)
}

func applyTimeout(in Input, p Bits, privileged bool) Bits {
	if privileged || in.TimeoutUntil == nil || !in.TimeoutUntil.After(in.Now) {
		return p
	}
	return p & ViewChannel
}

// TopPosition is the highest role position the member holds (0 = only @everyone).
func TopPosition(roles []Role) int {
	top := 0
	for _, r := range roles {
		if r.Position > top {
			top = r.Position
		}
	}
	return top
}

// CanGrant reports whether an actor holding `have` may set bits in `want`.
// Nobody can grant a permission they do not hold themselves.
func CanGrant(have, want Bits) bool { return want&^have == 0 }
