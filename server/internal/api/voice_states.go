package api

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/osted/osted/server/internal/perm"
)

// Who is in each voice room, so people outside a call can see it before joining.
// The SFU is the source of truth; the answer is cached for a few seconds per
// room, so many open apps asking at once cost the voice server one call.

const voiceStatesTTL = 5 * time.Second

type voiceState struct {
	UserID  uuid.UUID `json:"user_id"`
	Name    string    `json:"name"`
	Sharing bool      `json:"sharing"`
	Camera  bool      `json:"camera"`
}

// GET /v1/guilds/{guildID}/voice-states: {channelID: [people]} for the voice
// rooms this user can see. Rooms nobody is in are left out.
func (s *Server) voiceStates(r *Req) error {
	ctx := r.Ctx()
	gid := r.Member.GuildID
	visible, err := perm.VisibleInGuild(ctx, s.db, gid, r.UserID)
	if err != nil {
		return mapPermErr(err)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM channels WHERE guild_id=$1 AND kind=2`, gid)
	if err != nil {
		return err
	}
	var rooms []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if rows.Scan(&id) == nil {
			if _, ok := visible[id]; ok {
				rooms = append(rooms, id)
			}
		}
	}
	rows.Close()
	out := map[string][]voiceState{}
	for _, id := range rooms {
		people, err := s.roomPeople(ctx, id.String())
		if err != nil {
			s.log.Warn("voice states", "room", id, "err", err)
			continue
		}
		if len(people) > 0 {
			out[id.String()] = people
		}
	}
	return r.JSON(200, out)
}

func (s *Server) roomPeople(ctx context.Context, room string) ([]voiceState, error) {
	key := "voicestates:" + room
	if raw, err := s.rdb.Get(ctx, key).Bytes(); err == nil {
		var cached []voiceState
		if json.Unmarshal(raw, &cached) == nil {
			return cached, nil
		}
	}
	parts, err := s.lk.ListParticipants(ctx, room)
	if err != nil {
		return nil, err
	}
	// One entry per person, even with the app open on two devices.
	byUser := map[uuid.UUID]*voiceState{}
	people := []voiceState{}
	order := []uuid.UUID{}
	for _, p := range parts {
		uid, err := uuid.Parse(strings.SplitN(p.Identity, ".", 2)[0])
		if err != nil {
			continue // not an Osted user (a test bot, for example)
		}
		st := byUser[uid]
		if st == nil {
			st = &voiceState{UserID: uid, Name: p.Name}
			byUser[uid] = st
			order = append(order, uid)
		}
		for _, t := range p.Tracks {
			switch t.Source {
			case "SCREEN_SHARE":
				st.Sharing = true
			case "CAMERA":
				st.Camera = true
			}
		}
	}
	for _, uid := range order {
		people = append(people, *byUser[uid])
	}
	if data, err := json.Marshal(people); err == nil {
		s.rdb.Set(ctx, key, data, voiceStatesTTL)
	}
	return people, nil
}
