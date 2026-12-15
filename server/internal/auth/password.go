package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Argon2id parameters. Tune so one hash takes ~250 ms on production hardware.
// OWASP minimum is m=19 MiB, t=2, p=1.
type Argon2Params struct {
	Memory  uint32 // KiB
	Time    uint32
	Threads uint8
	KeyLen  uint32
	SaltLen int
}

var DefaultArgon2 = Argon2Params{Memory: 64 * 1024, Time: 3, Threads: 1, KeyLen: 32, SaltLen: 16}

type Hasher struct {
	Pepper []byte
	Params Argon2Params
	dummy  string
}

func NewHasher(pepper []byte) *Hasher {
	h := &Hasher{Pepper: pepper, Params: DefaultArgon2}
	// Pre-computed hash used when the user does not exist, so both paths cost the same.
	h.dummy, _ = h.Hash("osted-dummy-password-for-timing")
	return h
}

func (h *Hasher) peppered(pw string) []byte {
	m := hmac.New(sha256.New, h.Pepper)
	m.Write([]byte(pw))
	return m.Sum(nil)
}

// Hash returns a PHC-formatted Argon2id hash of HMAC(pepper, password).
func (h *Hasher) Hash(pw string) (string, error) {
	p := h.Params
	salt := make([]byte, p.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey(h.peppered(pw), salt, p.Time, p.Memory, p.Threads, p.KeyLen)
	enc := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.Memory, p.Time, p.Threads, enc.EncodeToString(salt), enc.EncodeToString(key)), nil
}

// Verify checks pw against encoded. needsRehash reports weaker-than-current parameters.
func (h *Hasher) Verify(pw, encoded string) (ok bool, needsRehash bool) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, false
	}
	var v int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &v); err != nil || v != argon2.Version {
		return false, false
	}
	var m, t uint32
	var th uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &th); err != nil {
		return false, false
	}
	enc := base64.RawStdEncoding
	salt, err := enc.DecodeString(parts[4])
	if err != nil {
		return false, false
	}
	want, err := enc.DecodeString(parts[5])
	if err != nil {
		return false, false
	}
	got := argon2.IDKey(h.peppered(pw), salt, t, m, th, uint32(len(want)))
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return false, false
	}
	p := h.Params
	return true, m < p.Memory || t < p.Time || uint32(len(want)) < p.KeyLen
}

// BurnTime performs a full verification against a dummy hash (user-not-found path).
func (h *Hasher) BurnTime(pw string) { h.Verify(pw, h.dummy) }

// The apps never send the password itself. They send
// PBKDF2-SHA256(password, "osted-login|"+email, 600000), base64, and the server
// stores Argon2id of that, so a hacked server only ever sees a value that is
// slow to turn back into the password and useless on other sites.

// ValidPrehash: 32 bytes in standard base64.
func ValidPrehash(s string) bool {
	raw, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(raw) == 32
}
