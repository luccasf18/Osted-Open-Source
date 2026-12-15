package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/osted/osted/server/internal/perm"
	"github.com/osted/osted/server/internal/ratelimit"
)

// End-to-end encrypted messages: the server's part is bookkeeping. It keeps
// each device's public key, says which devices can read a channel, and stores
// the epoch keys that apps encrypt for each other. It never sees a key or a
// message in the clear. See migration 006 for the model.

const (
	maxWrappedLen     = 200       // base64 of IV + 32-byte key + tag
	maxCipherLen      = 64 * 1024 // base64 of one encrypted message
	readersCacheTTL   = 15 * time.Second
	maxEpochsReturned = 200
)

var errUpdateRequired = &apiError{http.StatusUpgradeRequired, "update_required",
	"Atualize o Osted: as mensagens agora são criptografadas de ponta a ponta.", 0}

type deviceOut struct {
	SessionID uuid.UUID `json:"session_id"`
	UserID    uuid.UUID `json:"user_id"`
	PublicKey string    `json:"public_key"`
	SignKey   string    `json:"sign_key"`
	Cert      string    `json:"cert"`     // empty: waiting for approval, gets no keys
	CertAt    int64     `json:"cert_at"`  //
	Identity  string    `json:"identity"` // the user's identity key; apps compare it with the one they remember
}

type readers struct {
	Devices []deviceOut `json:"devices"`
	Hash    []byte      `json:"hash"`
}

func validPublicKey(pk string) bool {
	raw, err := base64.StdEncoding.DecodeString(pk)
	return err == nil && len(raw) == 65 && raw[0] == 4
}

// PUT /v1/e2ee/device {public_key, sign_key, cert?, cert_at?}: this session's
// keys, set once. The cert (the identity's signature) comes now when this device
// already holds the identity, or later through an approval.
func (s *Server) putDeviceKey(r *Req) error {
	ctx := r.Ctx()
	var in struct {
		PublicKey string `json:"public_key"`
		SignKey   string `json:"sign_key"`
		Cert      string `json:"cert"`
		CertAt    int64  `json:"cert_at"`
	}
	if err := r.Decode(&in); err != nil {
		return err
	}
	if !validPublicKey(in.PublicKey) {
		return badRequest("chave pública inválida")
	}
	if in.SignKey == "" {
		return errUpdateRequired
	}
	if !validPublicKey(in.SignKey) {
		return badRequest("chave de assinatura inválida")
	}
	var current string
	var currentSign sql.NullString
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO device_keys(session_id, user_id, public_key, sign_key) VALUES ($1,$2,$3,$4)
		ON CONFLICT (session_id) DO UPDATE SET sign_key = COALESCE(device_keys.sign_key, EXCLUDED.sign_key)
		RETURNING public_key, sign_key`, r.SID, r.UserID, in.PublicKey, in.SignKey).Scan(&current, &currentSign)
	if err != nil {
		return err
	}
	// A session's keys never change: different ones mean a new login.
	if current != in.PublicKey || currentSign.String != in.SignKey {
		return conflict("device_key_set", "Este dispositivo já tem uma chave. Saia e entre de novo.")
	}
	if in.Cert != "" {
		if err := s.checkCert(ctx, r.UserID, r.SID, in.PublicKey, in.SignKey, in.Cert, in.CertAt); err != nil {
			return err
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE device_keys SET cert=$2, cert_at=$3 WHERE session_id=$1`, r.SID, in.Cert, in.CertAt); err != nil {
			return err
		}
	}
	// A new device: the next message in each of its channels must start a new epoch.
	s.forgetReaders(r.Ctx())
	r.W.WriteHeader(http.StatusNoContent)
	return nil
}

// channelReaders lists every live device of every member who can see the
// channel, and a hash of that list. Cached briefly: it is asked on every send.
func (s *Server) channelReaders(ctx context.Context, c *perm.Channel) (*readers, error) {
	key := "e2ee:readers:" + c.ID.String()
	if raw, err := s.rdb.Get(ctx, key).Bytes(); err == nil {
		var out readers
		if json.Unmarshal(raw, &out) == nil {
			return &out, nil
		}
	}
	rows, err := s.db.QueryContext(ctx, `SELECT user_id FROM members WHERE guild_id=$1`, c.GuildID)
	if err != nil {
		return nil, err
	}
	var members []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if rows.Scan(&id) == nil {
			members = append(members, id)
		}
	}
	rows.Close()
	var can []string
	for _, uid := range members {
		_, _, p, err := perm.ForChannel(ctx, s.db, uid, c.ID)
		if errors.Is(err, perm.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if p.Has(perm.ViewChannel) {
			can = append(can, uid.String())
		}
	}
	out := &readers{Devices: []deviceOut{}}
	if len(can) > 0 {
		drows, err := s.db.QueryContext(ctx, `
			SELECT dk.session_id, dk.user_id, dk.public_key, COALESCE(dk.sign_key,''), COALESCE(dk.cert,''),
				COALESCE(dk.cert_at,0), COALESCE(i.public_key,'')
			FROM device_keys dk JOIN sessions se ON se.id = dk.session_id
			LEFT JOIN identities i ON i.user_id = dk.user_id
			WHERE dk.user_id = ANY($1::uuid[]) AND se.revoked_at IS NULL AND se.expires_at > now()`, pq.Array(can))
		if err != nil {
			return nil, err
		}
		for drows.Next() {
			var d deviceOut
			if err := drows.Scan(&d.SessionID, &d.UserID, &d.PublicKey, &d.SignKey, &d.Cert, &d.CertAt, &d.Identity); err != nil {
				drows.Close()
				return nil, err
			}
			out.Devices = append(out.Devices, d)
		}
		drows.Close()
	}
	sort.Slice(out.Devices, func(i, j int) bool {
		return bytes.Compare(out.Devices[i].SessionID[:], out.Devices[j].SessionID[:]) < 0
	})
	out.Hash = membersHash(out.Devices)
	if raw, err := json.Marshal(out); err == nil {
		s.rdb.Set(ctx, key, raw, readersCacheTTL)
	}
	return out, nil
}

// forgetReaders drops the cached reader lists (a device appeared or left).
func (s *Server) forgetReaders(ctx context.Context) {
	iter := s.rdb.Scan(ctx, 0, "e2ee:readers:*", 200).Iterator()
	for iter.Next(ctx) {
		s.rdb.Del(ctx, iter.Val())
	}
}

// membersHash is what the apps compute too: SHA-256 over
// "session:key:signkey:certat:cert:identity\n", sorted by session. An approval
// or a new identity changes the hash, so the next message starts a new epoch.
func membersHash(devs []deviceOut) []byte {
	h := sha256.New()
	for _, d := range devs {
		h.Write([]byte(d.SessionID.String() + ":" + d.PublicKey + ":" + d.SignKey + ":" +
			strconv.FormatInt(d.CertAt, 10) + ":" + d.Cert + ":" + d.Identity + "\n"))
	}
	return h.Sum(nil)
}

type epochOut struct {
	Epoch       int    `json:"epoch"`
	CreatorKey  string `json:"creator_key"`
	MembersHash []byte `json:"members_hash"`
}

type myKeyOut struct {
	Epoch      int             `json:"epoch"`
	CreatorKey string          `json:"creator_key"`
	Creator    json.RawMessage `json:"creator"` // the device that made the epoch
	Wrapped    string          `json:"wrapped"`
}

func (s *Server) latestEpoch(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, channel uuid.UUID) (*epochOut, error) {
	var e epochOut
	err := q.QueryRowContext(ctx, `SELECT epoch, creator_key, members_hash FROM channel_epochs
		WHERE channel_id=$1 ORDER BY epoch DESC LIMIT 1`, channel).Scan(&e.Epoch, &e.CreatorKey, &e.MembersHash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// GET /v1/channels/{channelID}/e2ee: who can read, the latest epoch, and the
// keys of every epoch that was made for this device.
func (s *Server) channelE2EE(r *Req) error {
	if err := requireText(r.Channel); err != nil {
		return err
	}
	ctx := r.Ctx()
	rd, err := s.channelReaders(ctx, r.Channel)
	if err != nil {
		return err
	}
	latest, err := s.latestEpoch(ctx, s.db, r.Channel.ID)
	if err != nil {
		return err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT k.epoch, e.creator_key, e.creator, k.wrapped FROM epoch_keys k
		JOIN channel_epochs e ON e.channel_id = k.channel_id AND e.epoch = k.epoch
		WHERE k.channel_id=$1 AND k.session_id=$2 ORDER BY k.epoch DESC LIMIT $3`, r.Channel.ID, r.SID, maxEpochsReturned)
	if err != nil {
		return err
	}
	defer rows.Close()
	keys := []myKeyOut{}
	for rows.Next() {
		var k myKeyOut
		var creator sql.NullString
		if err := rows.Scan(&k.Epoch, &k.CreatorKey, &creator, &k.Wrapped); err != nil {
			return err
		}
		k.Creator = json.RawMessage("null")
		if creator.Valid {
			k.Creator = json.RawMessage(creator.String)
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return r.JSON(http.StatusOK, map[string]any{"devices": rd.Devices, "members_hash": rd.Hash, "latest": latest, "keys": keys})
}

// POST /v1/channels/{channelID}/e2ee/epochs {epoch, members_hash, keys:[{session_id, wrapped}]}
// A member's app starts a new epoch: a fresh key, encrypted for exactly the
// devices that can read the channel now.
func (s *Server) createEpoch(r *Req) error {
	if err := requireText(r.Channel); err != nil {
		return err
	}
	ctx := r.Ctx()
	if ok, wait, _ := s.rl.Allow(ctx, ratelimit.EpochChan, r.Channel.ID.String()); !ok {
		return tooMany(wait)
	}
	var in struct {
		Epoch       int    `json:"epoch"`
		MembersHash []byte `json:"members_hash"`
		Keys        []struct {
			SessionID uuid.UUID `json:"session_id"`
			Wrapped   string    `json:"wrapped"`
		} `json:"keys"`
	}
	if err := r.Decode(&in); err != nil {
		return err
	}
	me, err := s.requireApprovedDevice(ctx, r.UserID, r.SID)
	if err != nil {
		return err
	}
	me.Identity, _ = s.identityKey(ctx, r.UserID)
	creatorKey := me.PublicKey
	creator, _ := json.Marshal(me)
	rd, err := s.channelReaders(ctx, r.Channel)
	if err != nil {
		return err
	}
	// Keys go to approved devices only, and to all of them. A device waiting
	// for approval gets nothing until its owner approves it.
	want := map[uuid.UUID]bool{}
	for _, d := range rd.Devices {
		if d.Cert != "" {
			want[d.SessionID] = true
		}
	}
	if !bytes.Equal(in.MembersHash, rd.Hash) || len(in.Keys) != len(want) {
		return conflict("members_changed", "quem está no canal mudou; tente de novo")
	}
	for _, k := range in.Keys {
		if !want[k.SessionID] || len(k.Wrapped) == 0 || len(k.Wrapped) > maxWrappedLen {
			return conflict("members_changed", "quem está no canal mudou; tente de novo")
		}
		delete(want, k.SessionID)
	}
	if len(want) != 0 {
		return conflict("members_changed", "quem está no canal mudou; tente de novo")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	latest, err := s.latestEpoch(ctx, tx, r.Channel.ID)
	if err != nil {
		return err
	}
	next := 1
	if latest != nil {
		next = latest.Epoch + 1
	}
	if in.Epoch != next {
		return conflict("epoch_conflict", "outra pessoa acabou de trocar a chave do canal; tente de novo")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO channel_epochs(channel_id, epoch, creator_key, members_hash, creator) VALUES ($1,$2,$3,$4,$5)`,
		r.Channel.ID, next, creatorKey, rd.Hash, string(creator)); err != nil {
		var pqe *pq.Error
		if errors.As(err, &pqe) && pqe.Code == "23505" {
			return conflict("epoch_conflict", "outra pessoa acabou de trocar a chave do canal; tente de novo")
		}
		return err
	}
	for _, k := range in.Keys {
		if _, err := tx.ExecContext(ctx, `INSERT INTO epoch_keys(channel_id, epoch, session_id, wrapped) VALUES ($1,$2,$3,$4)`,
			r.Channel.ID, next, k.SessionID, k.Wrapped); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.dispatch(ctx, r.Channel.ID, "E2EE_EPOCH", map[string]any{"channel_id": r.Channel.ID, "epoch": next})
	return r.JSON(http.StatusCreated, map[string]any{"epoch": next})
}

// checkEpoch is asked before storing a message: the epoch must be the newest,
// and made for the devices that can read the channel now.
func (s *Server) checkEpoch(ctx context.Context, c *perm.Channel, epoch int) error {
	if epoch <= 0 {
		return errUpdateRequired
	}
	latest, err := s.latestEpoch(ctx, s.db, c.ID)
	if err != nil {
		return err
	}
	if latest == nil || latest.Epoch != epoch {
		return conflict("epoch_stale", "a chave do canal mudou; tente de novo")
	}
	rd, err := s.channelReaders(ctx, c)
	if err != nil {
		return err
	}
	if !bytes.Equal(latest.MembersHash, rd.Hash) {
		return conflict("epoch_stale", "quem está no canal mudou; tente de novo")
	}
	return nil
}

func validCiphertext(c string) bool {
	if len(c) < 40 || len(c) > maxCipherLen {
		return false
	}
	_, err := base64.StdEncoding.DecodeString(c)
	return err == nil
}
