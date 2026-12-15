package api

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/osted/osted/server/internal/ratelimit"
)

// Screen viewer limit. Every viewer of a screen costs the server one full copy of
// the video, so each screen has a fixed number of seats: 4, whatever codec the
// sharer's GPU uses (one simple limit for everyone).
//
// Seats live in a Redis sorted set per screen (member = viewer identity, score =
// when the seat expires). Viewers renew every 20 s; a seat that is not renewed
// (app closed, crash, lost connection) frees itself after 45 s.
const (
	maxViewers = 4
	seatTTL    = 45 * time.Second
)

var identityRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.[0-9a-f]{8}$`)

// Returns 1 when the viewer holds a seat (new or renewed), 0 when the screen is full.
// Second value: seats taken after the call.
var seatScript = redis.NewScript(`
local key = KEYS[1]
local now = tonumber(ARGV[1])
local expires = tonumber(ARGV[2])
local member = ARGV[3]
local limit = tonumber(ARGV[4])
redis.call('ZREMRANGEBYSCORE', key, '-inf', now)
if redis.call('ZSCORE', key, member) then
  redis.call('ZADD', key, expires, member)
  redis.call('PEXPIRE', key, ARGV[5])
  return {1, redis.call('ZCARD', key)}
end
if redis.call('ZCARD', key) >= limit then
  return {0, redis.call('ZCARD', key)}
end
redis.call('ZADD', key, expires, member)
redis.call('PEXPIRE', key, ARGV[5])
return {1, redis.call('ZCARD', key)}
`)

func seatKey(room, sharer string) string { return "watch:" + room + ":" + sharer }

// viewerIdentity returns the caller's identity in this channel's voice room, or
// an error when this session is not in it.
func (s *Server) viewerIdentity(r *Req) (room, identity string, err error) {
	v, err := s.rdb.Get(r.Ctx(), "voice:sid:"+r.SID.String()).Result()
	if err != nil {
		return "", "", conflict("not_in_voice", "entre no canal de voz para assistir")
	}
	room, identity, ok := strings.Cut(v, "|")
	if !ok || room != r.Channel.ID.String() {
		return "", "", conflict("not_in_voice", "entre no canal de voz para assistir")
	}
	return room, identity, nil
}

// seatsFor returns how many viewers a screen may have. The codec is kept as a
// parameter so the limit can depend on it again later; today it does not.
func seatsFor(mime string) int {
	_ = mime
	return maxViewers
}

// screenSeats asks the SFU whether sharer is sharing right now and how many seats its codec allows.
func (s *Server) screenSeats(ctx context.Context, room, sharer string) (int, error) {
	ps, err := s.lk.ListParticipants(ctx, room)
	if err != nil {
		return 0, err
	}
	for _, p := range ps {
		if p.Identity != sharer {
			continue
		}
		for _, t := range p.Tracks {
			if t.Source != "SCREEN_SHARE" {
				continue
			}
			return seatsFor(t.MimeType), nil
		}
	}
	return 0, nil
}

// PUT /v1/channels/{channelID}/voice/watch/{identity}: take or renew a seat.
func (s *Server) watchScreen(r *Req) error {
	sharer := r.R.PathValue("identity")
	if !identityRe.MatchString(sharer) {
		return errNotFound
	}
	ctx := r.Ctx()
	if ok, wait, _ := s.rl.Allow(ctx, ratelimit.VoiceWatch, r.UserID.String()); !ok {
		return tooMany(wait)
	}
	room, me, err := s.viewerIdentity(r)
	if err != nil {
		return err
	}
	if me == sharer {
		return badRequest("essa é a sua própria tela")
	}
	limit, err := s.screenSeats(ctx, room, sharer)
	if err != nil {
		return err
	}
	if limit == 0 {
		s.rdb.ZRem(ctx, seatKey(room, sharer), me)
		return conflict("not_sharing", "essa pessoa parou de compartilhar a tela")
	}
	now := time.Now()
	res, err := seatScript.Run(ctx, s.rdb, []string{seatKey(room, sharer)},
		now.UnixMilli(), now.Add(seatTTL).UnixMilli(), me, limit, (2 * seatTTL).Milliseconds()).Int64Slice()
	if err != nil {
		return err
	}
	if res[0] == 0 {
		return conflict("screen_full", fmt.Sprintf("Essa tela já tem %d pessoas assistindo, que é o limite dela. Tente de novo quando alguém sair.", limit))
	}
	return r.JSON(200, map[string]any{"watchers": res[1], "limit": limit})
}

// DELETE /v1/channels/{channelID}/voice/watch/{identity}: give the seat back.
func (s *Server) unwatchScreen(r *Req) error {
	sharer := r.R.PathValue("identity")
	if !identityRe.MatchString(sharer) {
		return errNotFound
	}
	room, me, err := s.viewerIdentity(r)
	if err != nil {
		return err
	}
	s.rdb.ZRem(r.Ctx(), seatKey(room, sharer), me)
	r.W.WriteHeader(204)
	return nil
}
