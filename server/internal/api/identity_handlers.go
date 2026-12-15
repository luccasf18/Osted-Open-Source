package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/osted/osted/server/internal/bus"
	"github.com/osted/osted/server/internal/ratelimit"
)

// Identities and device approval. See migration 007.
//
// The server checks every signature it stores, so a broken app cannot
// fill the database with junk. But the apps never trust that check: they verify
// the same signatures themselves against the identity they remember.

const (
	maxBlobLen = 2048 // encrypted identity key (recovery or approval)
)

var errDeviceNotApproved = &apiError{http.StatusForbidden, "device_not_approved",
	"Este aparelho ainda não foi aprovado. Aprove por outro aparelho seu ou use o código de recuperação.", 0}

// device is the public part of one logged-in device, as apps exchange it.
type device = deviceOut

// certMessage is what an identity signs to approve a device. Apps build the same string.
func certMessage(uid, sid uuid.UUID, publicKey, signKey string, at int64) []byte {
	return []byte("osted device v1|" + uid.String() + "|" + sid.String() + "|" + publicKey + "|" + signKey + "|" + strconv.FormatInt(at, 10))
}

// parseP256 reads a base64 raw (65-byte, uncompressed) P-256 point.
func parseP256(b64 string) (*ecdsa.PublicKey, bool) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != 65 || raw[0] != 4 {
		return nil, false
	}
	x, y := elliptic.Unmarshal(elliptic.P256(), raw) //nolint:staticcheck // raw points are what browsers export
	if x == nil {
		return nil, false
	}
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, true
}

// verifyP256 checks a WebCrypto ECDSA signature (r||s, 64 bytes) over msg.
func verifyP256(pub *ecdsa.PublicKey, msg []byte, sigB64 string) bool {
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != 64 {
		return false
	}
	h := sha256.Sum256(msg)
	return ecdsa.Verify(pub, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

func validBlob(s string) bool {
	if len(s) < 16 || len(s) > maxBlobLen {
		return false
	}
	_, err := base64.StdEncoding.DecodeString(s)
	return err == nil
}

func (s *Server) identityKey(ctx context.Context, uid uuid.UUID) (string, error) {
	var pk string
	err := s.db.QueryRowContext(ctx, `SELECT public_key FROM identities WHERE user_id=$1`, uid).Scan(&pk)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return pk, err
}

// checkCert verifies that the user's identity signed this device.
func (s *Server) checkCert(ctx context.Context, uid, sid uuid.UUID, publicKey, signKey, cert string, at int64) error {
	idk, err := s.identityKey(ctx, uid)
	if err != nil {
		return err
	}
	pub, ok := parseP256(idk)
	if !ok {
		return conflict("no_identity", "Esta conta ainda não tem identidade.")
	}
	if at <= 0 || at > time.Now().Add(time.Hour).Unix() || !verifyP256(pub, certMessage(uid, sid, publicKey, signKey, at), cert) {
		return badRequest("assinatura do aparelho inválida")
	}
	return nil
}

// thisDevice loads the caller's device. Missing means the app has not sent its keys yet.
func (s *Server) thisDevice(ctx context.Context, uid, sid uuid.UUID) (*device, error) {
	d := device{SessionID: sid, UserID: uid}
	var sign, cert sql.NullString
	var at sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT public_key, sign_key, cert, cert_at FROM device_keys WHERE session_id=$1`, sid).
		Scan(&d.PublicKey, &sign, &cert, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errUpdateRequired
	}
	if err != nil {
		return nil, err
	}
	d.SignKey, d.Cert, d.CertAt = sign.String, cert.String, at.Int64
	return &d, nil
}

// requireApprovedDevice: only devices the identity signed may send, start epochs or join calls.
func (s *Server) requireApprovedDevice(ctx context.Context, uid, sid uuid.UUID) (*device, error) {
	d, err := s.thisDevice(ctx, uid, sid)
	if err != nil {
		return nil, err
	}
	if d.SignKey == "" {
		return nil, errUpdateRequired
	}
	if d.Cert == "" {
		return nil, errDeviceNotApproved
	}
	return d, nil
}

func (s *Server) toUser(ctx context.Context, uid uuid.UUID, sid string, op string, d any) {
	payload, _ := json.Marshal(map[string]any{"op": op, "d": d})
	if err := s.bus.Publish(ctx, bus.Event{Type: bus.UserPrivate, UserID: uid.String(), SID: sid, Payload: payload}); err != nil {
		s.log.Error("publish", "err", err)
	}
}

// GET /v1/e2ee/identity: this account's identity, or 404 if it has none yet.
func (s *Server) getMyIdentity(r *Req) error {
	var pk string
	var at time.Time
	err := s.db.QueryRowContext(r.Ctx(), `SELECT public_key, created_at FROM identities WHERE user_id=$1`, r.UserID).Scan(&pk, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return &apiError{http.StatusNotFound, "no_identity", "Esta conta ainda não tem identidade.", 0}
	}
	if err != nil {
		return err
	}
	return r.JSON(http.StatusOK, map[string]any{"public_key": pk, "created_at": at})
}

// GET /v1/users/{userID}/identity: someone's identity key (people who share a server).
func (s *Server) getUserIdentity(r *Req) error {
	id, err := r.PathUUID("userID")
	if err != nil {
		return err
	}
	if id != r.UserID {
		var shared bool
		if err := s.db.QueryRowContext(r.Ctx(), `SELECT EXISTS(SELECT 1 FROM members a JOIN members b ON a.guild_id = b.guild_id
			WHERE a.user_id = $1 AND b.user_id = $2)`, r.UserID, id).Scan(&shared); err != nil {
			return err
		}
		if !shared {
			return errNotFound
		}
	}
	pk, err := s.identityKey(r.Ctx(), id)
	if err != nil {
		return err
	}
	if pk == "" {
		return errNotFound
	}
	return r.JSON(http.StatusOK, map[string]any{"user_id": id, "public_key": pk})
}

type identityIn struct {
	PublicKey    string `json:"public_key"`
	RecoveryBlob string `json:"recovery_blob"`
	RecoverySalt string `json:"recovery_salt"`
	Cert         string `json:"cert"`    // this device, signed by the new identity
	CertAt       int64  `json:"cert_at"` //
}

func (in *identityIn) valid() bool {
	_, ok := parseP256(in.PublicKey)
	return ok && validBlob(in.RecoveryBlob) && validBlob(in.RecoverySalt)
}

// PUT /v1/e2ee/identity: the account's first identity, made on its first device.
func (s *Server) createIdentity(r *Req) error {
	ctx := r.Ctx()
	var in identityIn
	if err := r.Decode(&in); err != nil {
		return err
	}
	if !in.valid() {
		return badRequest("identidade inválida")
	}
	d, err := s.thisDevice(ctx, r.UserID, r.SID)
	if err != nil {
		return err
	}
	if d.SignKey == "" {
		return errUpdateRequired
	}
	pub, _ := parseP256(in.PublicKey)
	if !verifyP256(pub, certMessage(r.UserID, r.SID, d.PublicKey, d.SignKey, in.CertAt), in.Cert) {
		return badRequest("assinatura do aparelho inválida")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `INSERT INTO identities(user_id, public_key, recovery_blob, recovery_salt)
		VALUES ($1,$2,$3,$4) ON CONFLICT (user_id) DO NOTHING`, r.UserID, in.PublicKey, in.RecoveryBlob, in.RecoverySalt)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return conflict("identity_exists", "Esta conta já tem identidade. Aprove este aparelho por outro aparelho seu.")
	}
	if _, err := tx.ExecContext(ctx, `UPDATE device_keys SET cert=$2, cert_at=$3 WHERE session_id=$1`, r.SID, in.Cert, in.CertAt); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.audit(ctx, auditEntry{Actor: &r.UserID, ActorSID: &r.SID, Action: "identity.create", TargetKind: "user", TargetID: r.UserID.String()})
	s.forgetReaders(ctx)
	r.W.WriteHeader(http.StatusCreated)
	return nil
}

// GET /v1/e2ee/identity/recovery: the identity key encrypted with the recovery
// code. Useless without the code (about 125 random bits), so it is safe to hand out.
func (s *Server) getRecovery(r *Req) error {
	ctx := r.Ctx()
	if ok, wait, _ := s.rl.Allow(ctx, ratelimit.RecoveryUser, r.UserID.String()); !ok {
		return tooMany(wait)
	}
	var blob, salt string
	err := s.db.QueryRowContext(ctx, `SELECT recovery_blob, recovery_salt FROM identities WHERE user_id=$1`, r.UserID).Scan(&blob, &salt)
	if errors.Is(err, sql.ErrNoRows) {
		return errNotFound
	}
	if err != nil {
		return err
	}
	return r.JSON(http.StatusOK, map[string]any{"recovery_blob": blob, "recovery_salt": salt})
}

// POST /v1/e2ee/identity/reset {password, totp, identity...}: a new identity when
// every device and the recovery code are lost. Friends are warned that it changed,
// and every other device of the account is logged out.
func (s *Server) resetIdentity(r *Req) error {
	ctx := r.Ctx()
	var in struct {
		identityIn
		Password  string `json:"password"`
		PasswordV int    `json:"password_v"`
		TOTP      string `json:"totp"`
	}
	if err := r.Decode(&in); err != nil {
		return err
	}
	if ok, wait, _ := s.rl.Allow(ctx, ratelimit.IdentityReset, r.UserID.String()); !ok {
		return tooMany(wait)
	}
	if !in.valid() {
		return badRequest("identidade inválida")
	}
	if err := s.checkPassword(ctx, r.UserID, in.Password, in.PasswordV); err != nil {
		return err
	}
	var sealed []byte
	err := s.db.QueryRowContext(ctx, `SELECT totp_secret FROM users WHERE id=$1 AND totp_enabled_at IS NOT NULL`, r.UserID).Scan(&sealed)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil {
		ok, err := s.checkSecondFactor(ctx, r.UserID, sealed, in.TOTP)
		if err != nil {
			return err
		}
		if !ok {
			return errTOTPInvalid
		}
	}
	d, err := s.thisDevice(ctx, r.UserID, r.SID)
	if err != nil {
		return err
	}
	pub, _ := parseP256(in.PublicKey)
	if d.SignKey == "" || !verifyP256(pub, certMessage(r.UserID, r.SID, d.PublicKey, d.SignKey, in.CertAt), in.Cert) {
		return badRequest("assinatura do aparelho inválida")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO identities(user_id, public_key, recovery_blob, recovery_salt) VALUES ($1,$2,$3,$4)
		ON CONFLICT (user_id) DO UPDATE SET public_key=$2, recovery_blob=$3, recovery_salt=$4, created_at=now()`,
		r.UserID, in.PublicKey, in.RecoveryBlob, in.RecoverySalt); err != nil {
		return err
	}
	// Devices signed by the old identity cannot be checked any more.
	if _, err := tx.ExecContext(ctx, `UPDATE device_keys SET cert=NULL, cert_at=NULL WHERE user_id=$1 AND session_id<>$2`, r.UserID, r.SID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE device_keys SET cert=$2, cert_at=$3 WHERE session_id=$1`, r.SID, in.Cert, in.CertAt); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM device_approvals WHERE session_id IN (SELECT id FROM sessions WHERE user_id=$1)`, r.UserID); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.audit(ctx, auditEntry{Actor: &r.UserID, ActorSID: &r.SID, Action: "identity.reset", TargetKind: "user", TargetID: r.UserID.String()})
	if err := s.revokeAllSessions(ctx, r.UserID, r.SID, "identity_reset"); err != nil {
		return err
	}
	s.forgetReaders(ctx)
	payload, _ := json.Marshal(map[string]any{"op": "IDENTITY_CHANGED", "d": map[string]any{"user_id": r.UserID}})
	s.bus.Publish(ctx, bus.Event{Type: bus.UserUpdated, UserID: r.UserID.String(), Payload: payload})
	r.W.WriteHeader(http.StatusNoContent)
	return nil
}

// GET /v1/e2ee/devices: this account's logged-in devices and whether each is approved.
func (s *Server) listMyDevices(r *Req) error {
	rows, err := s.db.QueryContext(r.Ctx(), `
		SELECT se.id, se.device_name, se.created_at, dk.public_key, dk.sign_key, dk.cert, dk.cert_at
		FROM sessions se LEFT JOIN device_keys dk ON dk.session_id = se.id
		WHERE se.user_id=$1 AND se.revoked_at IS NULL AND se.expires_at > now()
		ORDER BY se.created_at`, r.UserID)
	if err != nil {
		return err
	}
	defer rows.Close()
	type out struct {
		SessionID uuid.UUID `json:"session_id"`
		Name      string    `json:"device_name"`
		CreatedAt time.Time `json:"created_at"`
		PublicKey *string   `json:"public_key"`
		SignKey   *string   `json:"sign_key"`
		Cert      *string   `json:"cert"`
		CertAt    *int64    `json:"cert_at"`
		Approved  bool      `json:"approved"`
		Current   bool      `json:"current"`
	}
	list := []out{}
	for rows.Next() {
		var o out
		var name sql.NullString
		if err := rows.Scan(&o.SessionID, &name, &o.CreatedAt, &o.PublicKey, &o.SignKey, &o.Cert, &o.CertAt); err != nil {
			return err
		}
		o.Name, o.Approved, o.Current = name.String, o.Cert != nil, o.SessionID == r.SID
		list = append(list, o)
	}
	return r.JSON(http.StatusOK, list)
}

// POST /v1/e2ee/device/approval-request: a new device asks the account's other
// devices to approve it. They show a code that must match the one on this screen.
func (s *Server) askApproval(r *Req) error {
	ctx := r.Ctx()
	if ok, wait, _ := s.rl.Allow(ctx, ratelimit.ApprovalAsk, r.UserID.String()); !ok {
		return tooMany(wait)
	}
	d, err := s.thisDevice(ctx, r.UserID, r.SID)
	if err != nil {
		return err
	}
	if d.SignKey == "" {
		return errUpdateRequired
	}
	if d.Cert != "" {
		return conflict("already_approved", "Este aparelho já está aprovado.")
	}
	var name sql.NullString
	s.db.QueryRowContext(ctx, `SELECT device_name FROM sessions WHERE id=$1`, r.SID).Scan(&name)
	s.toUser(ctx, r.UserID, "", "DEVICE_APPROVAL_REQUEST", map[string]any{
		"session_id": r.SID, "device_name": name.String, "public_key": d.PublicKey, "sign_key": d.SignKey,
	})
	r.W.WriteHeader(http.StatusAccepted)
	return nil
}

// POST /v1/e2ee/devices/{sessionID}/approve {cert, cert_at, wrapped}: an approved
// device signs a new one of the same account and hands it the identity key,
// encrypted so only the new device can open it.
func (s *Server) approveDevice(r *Req) error {
	ctx := r.Ctx()
	target, err := r.PathUUID("sessionID")
	if err != nil {
		return err
	}
	var in struct {
		Cert    string `json:"cert"`
		CertAt  int64  `json:"cert_at"`
		Wrapped string `json:"wrapped"`
	}
	if err := r.Decode(&in); err != nil {
		return err
	}
	if !validBlob(in.Wrapped) {
		return badRequest("chave inválida")
	}
	me, err := s.requireApprovedDevice(ctx, r.UserID, r.SID)
	if err != nil {
		return err
	}
	var t device
	var sign, cert sql.NullString
	err = s.db.QueryRowContext(ctx, `SELECT dk.user_id, dk.public_key, dk.sign_key, dk.cert FROM device_keys dk
		JOIN sessions se ON se.id = dk.session_id
		WHERE dk.session_id=$1 AND se.revoked_at IS NULL AND se.expires_at > now()`, target).Scan(&t.UserID, &t.PublicKey, &sign, &cert)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && t.UserID != r.UserID) {
		return errNotFound
	}
	if err != nil {
		return err
	}
	if !sign.Valid {
		return errUpdateRequired
	}
	if cert.Valid {
		return conflict("already_approved", "Este aparelho já está aprovado.")
	}
	if err := s.checkCert(ctx, r.UserID, target, t.PublicKey, sign.String, in.Cert, in.CertAt); err != nil {
		return err
	}
	me.Identity, _ = s.identityKey(ctx, r.UserID)
	approver, _ := json.Marshal(me)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE device_keys SET cert=$2, cert_at=$3 WHERE session_id=$1`, target, in.Cert, in.CertAt); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO device_approvals(session_id, wrapped, approver) VALUES ($1,$2,$3)
		ON CONFLICT (session_id) DO UPDATE SET wrapped=$2, approver=$3, created_at=now()`, target, in.Wrapped, string(approver)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.audit(ctx, auditEntry{Actor: &r.UserID, ActorSID: &r.SID, Action: "device.approve", TargetKind: "session", TargetID: target.String()})
	s.forgetReaders(ctx)
	s.toUser(ctx, r.UserID, target.String(), "DEVICE_APPROVED", map[string]any{"session_id": target})
	r.W.WriteHeader(http.StatusNoContent)
	return nil
}

// GET /v1/e2ee/device/approval: the approved device picks up its identity key.
func (s *Server) getApproval(r *Req) error {
	var wrapped, approver string
	err := s.db.QueryRowContext(r.Ctx(), `SELECT wrapped, approver FROM device_approvals WHERE session_id=$1`, r.SID).Scan(&wrapped, &approver)
	if errors.Is(err, sql.ErrNoRows) {
		return errNotFound
	}
	if err != nil {
		return err
	}
	return r.JSON(http.StatusOK, map[string]any{"wrapped": wrapped, "approver": json.RawMessage(approver)})
}

// DELETE /v1/e2ee/device/approval: picked up, not needed any more.
func (s *Server) doneApproval(r *Req) error {
	if _, err := s.db.ExecContext(r.Ctx(), `DELETE FROM device_approvals WHERE session_id=$1`, r.SID); err != nil {
		return err
	}
	r.W.WriteHeader(http.StatusNoContent)
	return nil
}

// PUT /v1/e2ee/identity/recovery {recovery_blob, recovery_salt, sig}: a new
// recovery code. Signed by the identity, so only someone holding it can replace
// the copy (otherwise a stolen login could quietly break recovery).
func (s *Server) replaceRecovery(r *Req) error {
	ctx := r.Ctx()
	var in struct {
		RecoveryBlob string `json:"recovery_blob"`
		RecoverySalt string `json:"recovery_salt"`
		Sig          string `json:"sig"`
	}
	if err := r.Decode(&in); err != nil {
		return err
	}
	if !validBlob(in.RecoveryBlob) || !validBlob(in.RecoverySalt) {
		return badRequest("código de recuperação inválido")
	}
	if _, err := s.requireApprovedDevice(ctx, r.UserID, r.SID); err != nil {
		return err
	}
	idk, err := s.identityKey(ctx, r.UserID)
	if err != nil {
		return err
	}
	pub, ok := parseP256(idk)
	if !ok || !verifyP256(pub, []byte("osted recovery v1|"+r.UserID.String()+"|"+in.RecoveryBlob+"|"+in.RecoverySalt), in.Sig) {
		return badRequest("assinatura inválida")
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE identities SET recovery_blob=$2, recovery_salt=$3 WHERE user_id=$1`,
		r.UserID, in.RecoveryBlob, in.RecoverySalt); err != nil {
		return err
	}
	s.audit(ctx, auditEntry{Actor: &r.UserID, ActorSID: &r.SID, Action: "identity.recovery_change", TargetKind: "user", TargetID: r.UserID.String()})
	r.W.WriteHeader(http.StatusNoContent)
	return nil
}
