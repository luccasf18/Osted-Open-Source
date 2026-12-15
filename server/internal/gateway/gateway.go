// Package gateway is the real-time WebSocket service.
//
// Security model:
//   - A connection authenticates with a single-use 30 s ticket sent in the first
//     frame (never in the URL). Tokens never reach the WebSocket.
//   - The SERVER decides which channels a socket receives, from permissions.
//     Clients cannot subscribe to topics, and cannot publish: writes go through the API.
//   - Subscriptions are recomputed on perm.changed; sockets are closed on session.revoked.
//   - Per-connection frame rate limit, frame size cap, slow-consumer eviction,
//     connection cap per user, and a re-auth deadline.
package gateway

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/osted/osted/server/internal/auth"
	"github.com/osted/osted/server/internal/bus"
	"github.com/osted/osted/server/internal/config"
	"github.com/osted/osted/server/internal/perm"
	"github.com/osted/osted/server/internal/ratelimit"
)

const (
	CloseRevoked      websocket.StatusCode = 4001
	CloseBadFrame     websocket.StatusCode = 4002
	CloseReauth       websocket.StatusCode = 4003
	CloseRateLimited  websocket.StatusCode = 4004
	CloseAuthFailed   websocket.StatusCode = 4005
	CloseTooManyConns websocket.StatusCode = 4006
	CloseSlow         websocket.StatusCode = 4007

	identifyTimeout = 5 * time.Second
	reauthEvery     = 15 * time.Minute
	pingEvery       = 30 * time.Second
	maxFrame        = 16 << 10
	sendBuffer      = 256
)

type Gateway struct {
	cfg *config.Config
	db  *sql.DB
	rdb *redis.Client
	bus *bus.Bus
	log *slog.Logger

	mu        sync.RWMutex
	byUser    map[uuid.UUID]map[*conn]struct{}
	byChannel map[uuid.UUID]map[*conn]struct{}
}

type conn struct {
	ws       *websocket.Conn
	uid, sid uuid.UUID
	send     chan []byte
	cancel   context.CancelFunc
	closeMu  sync.Once

	mu       sync.Mutex
	subs     map[uuid.UUID]uuid.UUID // channel -> guild
	guilds   map[uuid.UUID]bool
	deadline time.Time
}

func New(cfg *config.Config, db *sql.DB, rdb *redis.Client, log *slog.Logger) *Gateway {
	return &Gateway{cfg: cfg, db: db, rdb: rdb, bus: bus.New(rdb), log: log,
		byUser: map[uuid.UUID]map[*conn]struct{}{}, byChannel: map[uuid.UUID]map[*conn]struct{}{}}
}

type frame struct {
	Op string          `json:"op"`
	D  json.RawMessage `json:"d,omitempty"`
}

func (g *Gateway) Run(ctx context.Context) error {
	for {
		err := g.bus.Subscribe(ctx, g.onEvent)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		g.log.Error("bus subscription lost, retrying", "err", err)
		time.Sleep(time.Second)
	}
}

func (g *Gateway) originPatterns() []string {
	var out []string
	for _, o := range g.cfg.AllowedOrigins {
		// coder/websocket matches on host[:port]
		if _, host, ok := strings.Cut(o, "://"); ok {
			out = append(out, host)
		}
	}
	return out
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		w.Write([]byte("ok"))
		return
	}
	if r.URL.Path != "/ws" {
		http.NotFound(w, r)
		return
	}
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: g.originPatterns()})
	if err != nil {
		return
	}
	ws.SetReadLimit(maxFrame)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	c, err := g.identify(ctx, ws)
	if err != nil {
		var ce websocket.StatusCode = CloseAuthFailed
		if errors.Is(err, errTooMany) {
			ce = CloseTooManyConns
		}
		ws.Close(ce, "identify failed")
		return
	}
	c.cancel = cancel
	if err := g.recompute(ctx, c); err != nil {
		g.log.Error("subscriptions", "err", err)
		ws.Close(websocket.StatusInternalError, "internal")
		return
	}
	defer g.unregister(c)

	go g.writer(ctx, c)
	c.mu.Lock()
	channels := make([]uuid.UUID, 0, len(c.subs))
	for cid := range c.subs {
		channels = append(channels, cid)
	}
	c.mu.Unlock()
	g.sendJSON(c, "READY", map[string]any{"user_id": c.uid, "session_id": c.sid, "channels": channels,
		"reauth_in": int(reauthEvery.Seconds())})
	g.reader(ctx, c)
}

var errTooMany = errors.New("too many connections")

func (g *Gateway) identify(ctx context.Context, ws *websocket.Conn) (*conn, error) {
	ictx, cancel := context.WithTimeout(ctx, identifyTimeout)
	defer cancel()
	_, data, err := ws.Read(ictx)
	if err != nil {
		return nil, err
	}
	var f frame
	if json.Unmarshal(data, &f) != nil || f.Op != "identify" {
		return nil, errors.New("expected identify")
	}
	td, err := g.consumeTicket(ctx, f.D)
	if err != nil {
		return nil, err
	}
	c := &conn{ws: ws, uid: td.UserID, sid: td.SID, send: make(chan []byte, sendBuffer),
		subs: map[uuid.UUID]uuid.UUID{}, guilds: map[uuid.UUID]bool{}, deadline: time.Now().Add(reauthEvery)}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.byUser[c.uid]) >= g.cfg.MaxConnsPerUser {
		return nil, errTooMany
	}
	if g.byUser[c.uid] == nil {
		g.byUser[c.uid] = map[*conn]struct{}{}
	}
	g.byUser[c.uid][c] = struct{}{}
	return c, nil
}

// consumeTicket atomically fetches and deletes the ticket (single use) and
// checks the session was not revoked meanwhile.
func (g *Gateway) consumeTicket(ctx context.Context, raw json.RawMessage) (*auth.TicketData, error) {
	var in struct {
		Ticket string `json:"ticket"`
	}
	if json.Unmarshal(raw, &in) != nil || len(in.Ticket) < 32 || len(in.Ticket) > 64 {
		return nil, errors.New("bad ticket")
	}
	val, err := g.rdb.GetDel(ctx, auth.TicketKey(in.Ticket)).Result()
	if err != nil {
		return nil, errors.New("ticket invalid or used")
	}
	var td auth.TicketData
	if err := json.Unmarshal([]byte(val), &td); err != nil {
		return nil, err
	}
	revoked, err := g.rdb.Exists(ctx, "revoked:sid:"+td.SID.String()).Result()
	if err != nil || revoked > 0 {
		return nil, errors.New("session revoked")
	}
	return &td, nil
}

func (g *Gateway) reader(ctx context.Context, c *conn) {
	limiter := ratelimit.NewLocal(120, time.Minute)
	for {
		_, data, err := c.ws.Read(ctx)
		if err != nil {
			return
		}
		if !limiter.Allow() {
			g.close(c, CloseRateLimited, "rate limited")
			return
		}
		var f frame
		if json.Unmarshal(data, &f) != nil {
			g.close(c, CloseBadFrame, "bad frame")
			return
		}
		switch f.Op {
		case "heartbeat":
			g.sendJSON(c, "HEARTBEAT_ACK", nil)
		case "reauth":
			td, err := g.consumeTicket(ctx, f.D)
			if err != nil || td.SID != c.sid {
				g.close(c, CloseAuthFailed, "reauth failed")
				return
			}
			c.mu.Lock()
			c.deadline = time.Now().Add(reauthEvery)
			c.mu.Unlock()
			g.sendJSON(c, "REAUTH_OK", map[string]any{"reauth_in": int(reauthEvery.Seconds())})
		default:
			// Clients have nothing else to say here: all writes go through the API.
			g.close(c, CloseBadFrame, "unknown op")
			return
		}
	}
}

func (g *Gateway) writer(ctx context.Context, c *conn) {
	ping := time.NewTicker(pingEvery)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case msg := <-c.send:
			wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := c.ws.Write(wctx, websocket.MessageText, msg)
			cancel()
			if err != nil {
				g.close(c, websocket.StatusGoingAway, "write failed")
				return
			}
		case <-ping.C:
			c.mu.Lock()
			expired := time.Now().After(c.deadline)
			c.mu.Unlock()
			if expired {
				g.close(c, CloseReauth, "reauth required")
				return
			}
			pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := c.ws.Ping(pctx)
			cancel()
			if err != nil {
				g.close(c, websocket.StatusGoingAway, "ping timeout")
				return
			}
		}
	}
}

func (g *Gateway) close(c *conn, code websocket.StatusCode, reason string) {
	c.closeMu.Do(func() {
		go c.ws.Close(code, reason)
		if c.cancel != nil {
			// Give Close a moment to send the frame before tearing the context down.
			time.AfterFunc(2*time.Second, c.cancel)
		}
	})
}

func (g *Gateway) enqueue(c *conn, msg []byte) {
	select {
	case c.send <- msg:
	default:
		g.close(c, CloseSlow, "slow consumer")
	}
}

func (g *Gateway) sendJSON(c *conn, op string, d any) {
	msg, _ := json.Marshal(map[string]any{"op": op, "d": d})
	g.enqueue(c, msg)
}

func (g *Gateway) unregister(c *conn) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if set := g.byUser[c.uid]; set != nil {
		delete(set, c)
		if len(set) == 0 {
			delete(g.byUser, c.uid)
		}
	}
	c.mu.Lock()
	for cid := range c.subs {
		if set := g.byChannel[cid]; set != nil {
			delete(set, c)
			if len(set) == 0 {
				delete(g.byChannel, cid)
			}
		}
	}
	c.mu.Unlock()
}

// recompute replaces the connection's subscriptions with what its user may see now.
func (g *Gateway) recompute(ctx context.Context, c *conn) error {
	perms, guildOf, err := perm.VisibleChannels(ctx, g.db, c.uid)
	if err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	for cid := range c.subs {
		if _, keep := perms[cid]; !keep {
			if set := g.byChannel[cid]; set != nil {
				delete(set, c)
				if len(set) == 0 {
					delete(g.byChannel, cid)
				}
			}
		}
	}
	c.subs = map[uuid.UUID]uuid.UUID{}
	c.guilds = map[uuid.UUID]bool{}
	for cid := range perms {
		c.subs[cid] = guildOf[cid]
		c.guilds[guildOf[cid]] = true
		if g.byChannel[cid] == nil {
			g.byChannel[cid] = map[*conn]struct{}{}
		}
		g.byChannel[cid][c] = struct{}{}
	}
	return nil
}

func (g *Gateway) connsOfUser(uid uuid.UUID) []*conn {
	g.mu.RLock()
	defer g.mu.RUnlock()
	var out []*conn
	for c := range g.byUser[uid] {
		out = append(out, c)
	}
	return out
}

func (g *Gateway) connsInGuild(gid uuid.UUID) []*conn {
	g.mu.RLock()
	defer g.mu.RUnlock()
	var out []*conn
	for _, set := range g.byUser {
		for c := range set {
			c.mu.Lock()
			in := c.guilds[gid]
			c.mu.Unlock()
			if in {
				out = append(out, c)
			}
		}
	}
	return out
}

func (g *Gateway) onEvent(e bus.Event) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	switch e.Type {
	case bus.SessionRevoked:
		uid, _ := uuid.Parse(e.UserID)
		for _, c := range g.connsOfUser(uid) {
			if e.SID == "" || c.sid.String() == e.SID {
				g.close(c, CloseRevoked, "session_revoked")
			}
		}
	case bus.Dispatch:
		cid, err := uuid.Parse(e.ChannelID)
		if err != nil {
			return
		}
		g.mu.RLock()
		targets := make([]*conn, 0, len(g.byChannel[cid]))
		for c := range g.byChannel[cid] {
			targets = append(targets, c)
		}
		g.mu.RUnlock()
		for _, c := range targets {
			g.enqueue(c, e.Payload)
		}
	case bus.UserPrivate:
		uid, err := uuid.Parse(e.UserID)
		if err != nil {
			return
		}
		for _, c := range g.connsOfUser(uid) {
			if e.SID == "" || c.sid.String() == e.SID {
				g.enqueue(c, e.Payload)
			}
		}
	case bus.UserUpdated:
		// Deliver to every connection that shares at least one server with the user.
		uid, err := uuid.Parse(e.UserID)
		if err != nil {
			return
		}
		rows, err := g.db.QueryContext(ctx, `SELECT guild_id FROM members WHERE user_id = $1`, uid)
		if err != nil {
			return
		}
		seen := map[*conn]bool{}
		for rows.Next() {
			var gid uuid.UUID
			if rows.Scan(&gid) != nil {
				continue
			}
			for _, c := range g.connsInGuild(gid) {
				if !seen[c] {
					seen[c] = true
					g.enqueue(c, e.Payload)
				}
			}
		}
		rows.Close()
		for _, c := range g.connsOfUser(uid) {
			if !seen[c] {
				g.enqueue(c, e.Payload)
			}
		}
	case bus.PermChanged, bus.MemberRemoved:
		gid, _ := uuid.Parse(e.GuildID)
		var targets []*conn
		if uid, err := uuid.Parse(e.UserID); err == nil {
			targets = g.connsOfUser(uid)
			// Someone joined, left, was kicked or got a new role: everyone else in
			// the server refreshes the member list (their own access is unchanged).
			for _, c := range g.connsInGuild(gid) {
				if c.uid != uid {
					g.sendJSON(c, "GUILD_MEMBERS_UPDATE", map[string]any{"guild_id": gid, "user_id": uid})
				}
			}
		} else {
			targets = g.connsInGuild(gid)
		}
		op := "GUILD_UPDATE"
		if e.Type == bus.MemberRemoved {
			op = "GUILD_DELETE"
		}
		for _, c := range targets {
			if err := g.recompute(ctx, c); err != nil {
				g.log.Error("recompute", "err", err)
				g.close(c, websocket.StatusInternalError, "internal")
				continue
			}
			g.sendJSON(c, op, map[string]any{"guild_id": gid})
		}
	}
}
