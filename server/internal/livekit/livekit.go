// Package livekit issues SFU access tokens and calls the LiveKit RoomService.
// Implemented directly (HS256 JWT + Twirp JSON) to avoid a large dependency tree.
package livekit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type VideoGrant struct {
	RoomJoin          bool     `json:"roomJoin,omitempty"`
	RoomAdmin         bool     `json:"roomAdmin,omitempty"`
	Room              string   `json:"room,omitempty"`
	CanPublish        *bool    `json:"canPublish,omitempty"`
	CanSubscribe      *bool    `json:"canSubscribe,omitempty"`
	CanPublishData    *bool    `json:"canPublishData,omitempty"`
	CanPublishSources []string `json:"canPublishSources,omitempty"`
	CanUpdateOwnMeta  *bool    `json:"canUpdateOwnMetadata,omitempty"`
}

type claims struct {
	Video VideoGrant `json:"video"`
	Name  string     `json:"name,omitempty"`
	jwt.RegisteredClaims
}

type Client struct {
	Key, Secret, APIURL string
	HTTP                *http.Client
}

func New(key, secret, apiURL string) *Client {
	return &Client{Key: key, Secret: secret, APIURL: apiURL, HTTP: &http.Client{Timeout: 5 * time.Second}}
}

func b(v bool) *bool { return &v }

// Source names understood by LiveKit.
const (
	SourceMic         = "microphone"
	SourceCamera      = "camera"
	SourceScreen      = "screen_share"
	SourceScreenAudio = "screen_share_audio"
)

// JoinToken lets identity join room with exactly the given publish sources.
// Data channels are disabled: chat goes through the API, where it is authorised and audited.
func (c *Client) JoinToken(identity, name, room string, sources []string, ttl time.Duration) (string, error) {
	now := time.Now()
	g := VideoGrant{RoomJoin: true, Room: room, CanSubscribe: b(true), CanPublishData: b(true), // only for the call's key exchange
		CanPublish: b(len(sources) > 0), CanPublishSources: sources, CanUpdateOwnMeta: b(false)}
	return c.sign(claims{Video: g, Name: name, RegisteredClaims: jwt.RegisteredClaims{
		Issuer: c.Key, Subject: identity, NotBefore: jwt.NewNumericDate(now.Add(-5 * time.Second)),
		ExpiresAt: jwt.NewNumericDate(now.Add(ttl)), ID: fmt.Sprintf("%s-%d", identity, now.UnixNano()),
	}})
}

func (c *Client) sign(cl claims) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, cl).SignedString([]byte(c.Secret))
}

// RemoveParticipant disconnects identity from room immediately.
func (c *Client) RemoveParticipant(ctx context.Context, room, identity string) error {
	return c.twirp(ctx, room, "RemoveParticipant", map[string]string{"room": room, "identity": identity}, nil)
}

// Track is what the SFU reports about one published track.
type Track struct {
	SID      string
	Source   string // "SCREEN_SHARE", "MICROPHONE", ...
	MimeType string // e.g. "video/AV1"
}

// Participant is what the SFU reports about one connected participant.
type Participant struct {
	Identity string
	Name     string
	Tracks   []Track
}

// sources maps LiveKit's TrackSource enum numbers, in case the server sends numbers instead of names.
var sources = map[float64]string{0: "UNKNOWN", 1: "CAMERA", 2: "MICROPHONE", 3: "SCREEN_SHARE", 4: "SCREEN_SHARE_AUDIO"}

// ListParticipants returns who is in room and what they publish, straight from the SFU.
func (c *Client) ListParticipants(ctx context.Context, room string) ([]Participant, error) {
	var raw struct {
		Participants []struct {
			Identity string `json:"identity"`
			Name     string `json:"name"`
			Tracks   []struct {
				SID       string `json:"sid"`
				Source    any    `json:"source"`
				MimeSnake string `json:"mime_type"`
				MimeCamel string `json:"mimeType"`
			} `json:"tracks"`
		} `json:"participants"`
	}
	if err := c.twirp(ctx, room, "ListParticipants", map[string]string{"room": room}, &raw); err != nil {
		return nil, err
	}
	out := make([]Participant, 0, len(raw.Participants))
	for _, p := range raw.Participants {
		pp := Participant{Identity: p.Identity, Name: p.Name}
		for _, t := range p.Tracks {
			src := ""
			switch v := t.Source.(type) {
			case string:
				src = v
			case float64:
				src = sources[v]
			}
			mime := t.MimeSnake
			if mime == "" {
				mime = t.MimeCamel
			}
			pp.Tracks = append(pp.Tracks, Track{SID: t.SID, Source: src, MimeType: mime})
		}
		out = append(out, pp)
	}
	return out, nil
}

// protoSources maps our source names to LiveKit's TrackSource enum names.
var protoSources = map[string]string{SourceMic: "MICROPHONE", SourceCamera: "CAMERA", SourceScreen: "SCREEN_SHARE", SourceScreenAudio: "SCREEN_SHARE_AUDIO"}

// SetSources changes, live, what identity may publish. The SFU drops any track
// whose source is no longer allowed, so this is how a screen share is revoked.
func (c *Client) SetSources(ctx context.Context, room, identity string, sources []string) error {
	names := make([]string, 0, len(sources))
	for _, s := range sources {
		names = append(names, protoSources[s])
	}
	// Every field is sent: an omitted boolean would mean false, and an empty
	// source list with can_publish=true would mean "any source".
	perm := map[string]any{
		"can_subscribe":       true,
		"can_publish":         len(names) > 0,
		"can_publish_data":    false,
		"can_publish_sources": names,
		"can_update_metadata": false,
		"hidden":              false,
	}
	return c.twirp(ctx, room, "UpdateParticipant", map[string]any{"room": room, "identity": identity, "permission": perm}, nil)
}

func (c *Client) twirp(ctx context.Context, room, method string, body, out any) error {
	now := time.Now()
	tok, err := c.sign(claims{Video: VideoGrant{RoomAdmin: true, Room: room}, RegisteredClaims: jwt.RegisteredClaims{
		Issuer: c.Key, NotBefore: jwt.NewNumericDate(now.Add(-5 * time.Second)), ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
	}})
	if err != nil {
		return err
	}
	data, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.APIURL+"/twirp/livekit.RoomService/"+method, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil // participant already gone
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("livekit %s: %s", method, resp.Status)
	}
	if out != nil {
		return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
	}
	return nil
}
