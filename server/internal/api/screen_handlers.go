package api

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/osted/osted/server/internal/livekit"
	"github.com/osted/osted/server/internal/perm"
)

// One screen per call. The slot is a Redis key per voice room holding
// "identity|claimedAtMs|speak". The holder renews it every 20 s; a slot not
// renewed frees itself after 45 s. Holding the slot is what makes the server
// let that participant publish a screen (SetSources); losing it takes the
// right away, and the SFU drops the screen at once.
const (
	slotTTL   = 45 * time.Second
	slotGrace = 15 * time.Second // time to start publishing after claiming
)

func slotKey(room string) string { return "screen:" + room }

// baseSources is what a participant may always publish: the microphone (Speak)
// and the camera (Stream). The screen is added only while holding the slot.
func baseSources(speak, stream bool) []string {
	var out []string
	if speak {
		out = append(out, livekit.SourceMic)
	}
	if stream {
		out = append(out, livekit.SourceCamera)
	}
	return out
}

// Only someone with Stream can hold the slot, so the camera stays allowed.
func sharingSources(speak bool) []string {
	return append(baseSources(speak, true), livekit.SourceScreen, livekit.SourceScreenAudio)
}

type slot struct {
	identity string
	claimed  time.Time
	speak    bool
}

func parseSlot(v string) (slot, bool) {
	parts := strings.Split(v, "|")
	if len(parts) != 3 {
		return slot{}, false
	}
	ms, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return slot{}, false
	}
	return slot{identity: parts[0], claimed: time.UnixMilli(ms), speak: parts[2] == "1"}, true
}

func (sl slot) String() string {
	sp := "0"
	if sl.speak {
		sp = "1"
	}
	return fmt.Sprintf("%s|%d|%s", sl.identity, sl.claimed.UnixMilli(), sp)
}

// Sets the slot only if it still holds want (empty = free). Returns 1 on success.
var slotSwap = redis.NewScript(`
local cur = redis.call('GET', KEYS[1])
if (cur == false and ARGV[1] == '') or cur == ARGV[1] then
  redis.call('SET', KEYS[1], ARGV[2], 'PX', ARGV[3])
  return 1
end
return 0
`)

// Deletes the slot only if this identity holds it.
var slotRelease = redis.NewScript(`
local cur = redis.call('GET', KEYS[1])
if cur and string.sub(cur, 1, string.len(ARGV[1]) + 1) == ARGV[1] .. '|' then
  redis.call('DEL', KEYS[1])
  return 1
end
return 0
`)

// holderActive says whether the current holder still counts: in the call and
// sharing, or claimed so recently that the share may still be starting.
func (s *Server) holderActive(ctx context.Context, room string, sl slot) (bool, string, error) {
	ps, err := s.lk.ListParticipants(ctx, room)
	if err != nil {
		return false, "", err
	}
	for _, p := range ps {
		if p.Identity != sl.identity {
			continue
		}
		for _, t := range p.Tracks {
			if t.Source == "SCREEN_SHARE" {
				return true, p.Name, nil
			}
		}
		return time.Since(sl.claimed) < slotGrace, p.Name, nil
	}
	return false, "", nil
}

// PUT /v1/channels/{channelID}/voice/screen: take (or renew) the call's screen slot.
func (s *Server) claimScreen(r *Req) error {
	ctx := r.Ctx()
	room, me, err := s.viewerIdentity(r)
	if err != nil {
		return conflict("not_in_voice", "entre no canal de voz para compartilhar a tela")
	}
	speak := r.Perms.Has(perm.Speak)
	key := slotKey(room)
	cur, err := s.rdb.Get(ctx, key).Result()
	if err != nil && err != redis.Nil {
		return err
	}
	now := time.Now()
	mine := slot{identity: me, claimed: now, speak: speak}
	if cur != "" {
		held, ok := parseSlot(cur)
		switch {
		case ok && held.identity == me:
			mine.claimed = held.claimed // renewal keeps the original claim time
		case ok:
			active, name, err := s.holderActive(ctx, room, held)
			if err != nil {
				return err
			}
			if active {
				if name == "" {
					name = "Outra pessoa"
				}
				return conflict("screen_taken", fmt.Sprintf("%s já está compartilhando a tela nesta call. Só uma tela por vez.", name))
			}
			// Stale holder: take its right to publish a screen away before reusing the slot.
			if err := s.lk.SetSources(ctx, room, held.identity, baseSources(held.speak, true)); err != nil {
				return err
			}
		}
	}
	won, err := slotSwap.Run(ctx, s.rdb, []string{key}, cur, mine.String(), slotTTL.Milliseconds()).Int()
	if err != nil {
		return err
	}
	if won != 1 {
		return conflict("screen_taken", "Outra pessoa começou a compartilhar agora. Só uma tela por vez.")
	}
	if cur == "" || !strings.HasPrefix(cur, me+"|") {
		if err := s.lk.SetSources(ctx, room, me, sharingSources(speak)); err != nil {
			s.rdb.Del(ctx, key)
			return err
		}
	}
	return r.JSON(200, map[string]any{"renew_seconds": 20})
}

// DELETE /v1/channels/{channelID}/voice/screen: give the slot back.
func (s *Server) releaseScreen(r *Req) error {
	ctx := r.Ctx()
	room, me, err := s.viewerIdentity(r)
	if err != nil {
		return err
	}
	released, err := slotRelease.Run(ctx, s.rdb, []string{slotKey(room)}, me).Int()
	if err != nil {
		return err
	}
	if released == 1 {
		if err := s.lk.SetSources(ctx, room, me, baseSources(r.Perms.Has(perm.Speak), r.Perms.Has(perm.Stream))); err != nil {
			s.log.Warn("livekit revoke screen", "err", err)
		}
	}
	r.W.WriteHeader(204)
	return nil
}
