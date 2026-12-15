// Package ratelimit implements GCRA (generic cell rate algorithm) in Redis,
// shared by every API and gateway instance.
package ratelimit

import (
	"context"
	"time"

	"github.com/redis/go-redis/v9"
)

// Limit allows Burst events at once and refills at Burst per Period.
type Limit struct {
	Name   string
	Burst  int
	Period time.Duration
}

var (
	LoginIP       = Limit{"login-ip", 10, time.Minute}
	LoginAccount  = Limit{"login-acct", 5, time.Minute}
	TOTPUser      = Limit{"totp", 10, 15 * time.Minute}
	RegisterIP    = Limit{"register-ip", 5, time.Hour}
	RefreshSess   = Limit{"refresh", 10, time.Minute}
	APIUser       = Limit{"api-user", 60, 10 * time.Second}
	APIIP         = Limit{"api-ip", 300, 10 * time.Second}
	MessageChan   = Limit{"msg", 5, 5 * time.Second}
	EpochChan     = Limit{"epoch", 60, time.Hour}
	TicketUser    = Limit{"ticket", 10, time.Minute}
	GuildCreate   = Limit{"guild-create", 10, 24 * time.Hour}
	InviteCreate  = Limit{"invite-create", 20, time.Hour}
	InviteJoin    = Limit{"invite-join", 10, time.Hour}
	EveryoneGuild = Limit{"everyone", 1, 10 * time.Minute}
	VoiceToken    = Limit{"voice", 20, time.Minute}
	VoiceWatch    = Limit{"voice-watch", 20, time.Minute}
	UploadUser    = Limit{"upload", 30, 10 * time.Minute}
	FileIP        = Limit{"file-ip", 600, time.Minute}
	RecoveryUser  = Limit{"recovery", 10, time.Hour}
	ApprovalAsk   = Limit{"approval-ask", 10, time.Hour}
	IdentityReset = Limit{"identity-reset", 3, 24 * time.Hour}
)

// GCRA: stores only the "theoretical arrival time" per key.
var script = redis.NewScript(`
local key = KEYS[1]
local now = tonumber(ARGV[1])
local interval = tonumber(ARGV[2])   -- ms per token
local burst = tonumber(ARGV[3])
local tat = tonumber(redis.call('GET', key) or now)
if tat < now then tat = now end
local allow_at = tat - (burst - 1) * interval
if now < allow_at then
  return {0, allow_at - now}
end
local new_tat = tat + interval
redis.call('SET', key, new_tat, 'PX', math.ceil(new_tat - now + interval))
return {1, 0}
`)

type Limiter struct{ rdb *redis.Client }

func New(rdb *redis.Client) *Limiter { return &Limiter{rdb: rdb} }

// Allow reports whether one event is allowed for (limit, key); if not, how long to wait.
// On Redis failure it fails open (allowed) and returns the error for the caller to
// log: a limiter outage must not lock every user out. Volumetric DDoS protection lives at the edge.
func (l *Limiter) Allow(ctx context.Context, lim Limit, key string) (bool, time.Duration, error) {
	interval := lim.Period.Milliseconds() / int64(lim.Burst)
	res, err := script.Run(ctx, l.rdb, []string{"rl:" + lim.Name + ":" + key},
		time.Now().UnixMilli(), interval, lim.Burst).Int64Slice()
	if err != nil {
		return true, 0, err
	}
	if res[0] == 1 {
		return true, 0, nil
	}
	return false, time.Duration(res[1]) * time.Millisecond, nil
}

// Local is an in-process token bucket for per-connection limits in the gateway.
type Local struct {
	tokens float64
	burst  float64
	perSec float64
	last   time.Time
}

func NewLocal(burst int, per time.Duration) *Local {
	return &Local{tokens: float64(burst), burst: float64(burst), perSec: float64(burst) / per.Seconds(), last: time.Now()}
}

func (b *Local) Allow() bool {
	now := time.Now()
	b.tokens += now.Sub(b.last).Seconds() * b.perSec
	if b.tokens > b.burst {
		b.tokens = b.burst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
