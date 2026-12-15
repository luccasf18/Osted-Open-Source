// Package bus carries internal events between API and gateway instances over
// Redis pub/sub. Clients never publish here: only server code does.
package bus

import (
	"context"
	"encoding/json"
	"time"

	"github.com/redis/go-redis/v9"
)

const channel = "osted:events"

const (
	SessionRevoked = "session.revoked" // SID or UserID set (UserID = all sessions)
	PermChanged    = "perm.changed"    // GuildID set; UserID set when only one member changed
	MemberRemoved  = "member.removed"  // GuildID + UserID (kick/ban/leave)
	Dispatch       = "dispatch"        // ChannelID + Payload delivered to subscribers
	UserUpdated    = "user.updated"    // UserID + Payload delivered to everyone sharing a guild
	UserPrivate    = "user.private"    // UserID + Payload delivered only to that user's own apps (SID: just that one)
)

type Event struct {
	Type      string          `json:"type"`
	SID       string          `json:"sid,omitempty"`
	UserID    string          `json:"uid,omitempty"`
	GuildID   string          `json:"gid,omitempty"`
	ChannelID string          `json:"cid,omitempty"`
	Reason    string          `json:"reason,omitempty"`
	Payload   json.RawMessage `json:"payload,omitempty"`
}

type Bus struct{ rdb *redis.Client }

func New(rdb *redis.Client) *Bus { return &Bus{rdb: rdb} }

func (b *Bus) Publish(ctx context.Context, e Event) error {
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return b.rdb.Publish(ctx, channel, data).Err()
}

// Subscribe calls fn for every event until ctx is cancelled.
func (b *Bus) Subscribe(ctx context.Context, fn func(Event)) error {
	sub := b.rdb.Subscribe(ctx, channel)
	defer sub.Close()
	if _, err := sub.Receive(ctx); err != nil {
		return err
	}
	ch := sub.Channel(redis.WithChannelSize(1024))
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case m, ok := <-ch:
			if !ok {
				return nil
			}
			var e Event
			if json.Unmarshal([]byte(m.Payload), &e) == nil {
				fn(e)
			}
		}
	}
}

// RedisReplay implements auth.ReplayCache.
type RedisReplay struct{ RDB *redis.Client }

func (r RedisReplay) FirstUse(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	return r.RDB.SetNX(ctx, key, 1, ttl).Result()
}
