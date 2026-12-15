package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// TOTP (RFC 6238): 6 digits, 30 s steps, HMAC-SHA1, the parameters every
// authenticator app (Google Authenticator, Aegis, 2FAS, 1Password...) uses.
const (
	totpDigits = 6
	totpStep   = 30
	// Codes from one step before or after are accepted: phones and servers drift.
	totpSkew = 1
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns 20 random bytes (160 bits, as RFC 4226 recommends).
func NewTOTPSecret() []byte {
	s := make([]byte, 20)
	if _, err := rand.Read(s); err != nil {
		panic(err)
	}
	return s
}

// TOTPSecretText is the secret as people type it into an app (base32).
func TOTPSecretText(secret []byte) string { return b32.EncodeToString(secret) }

// TOTPURI is what the QR code holds.
func TOTPURI(secret []byte, account string) string {
	label := url.PathEscape("Osted:" + account)
	q := url.Values{"secret": {TOTPSecretText(secret)}, "issuer": {"Osted"}, "digits": {"6"}, "period": {"30"}, "algorithm": {"SHA1"}}
	return "otpauth://totp/" + label + "?" + q.Encode()
}

func totpAt(secret []byte, counter uint64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, v%mod)
}

// VerifyTOTP checks a 6-digit code and returns the time step it matched, so the
// caller can refuse the same code twice. Spaces and dashes are ignored.
func VerifyTOTP(secret []byte, code string, now time.Time) (step int64, ok bool) {
	code = strings.NewReplacer(" ", "", "-", "").Replace(code)
	if len(code) != totpDigits {
		return 0, false
	}
	cur := now.Unix() / totpStep
	for d := -totpSkew; d <= totpSkew; d++ {
		s := cur + int64(d)
		if s < 0 {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(totpAt(secret, uint64(s), totpDigits)), []byte(code)) == 1 {
			return s, true
		}
	}
	return 0, false
}

// NewRecoveryCode returns a code like "k7m2-qx9d" (40 random bits).
func NewRecoveryCode() string {
	b := make([]byte, 5)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	s := strings.ToLower(b32.EncodeToString(b)) // 8 characters
	return s[:4] + "-" + s[4:]
}

// NormalizeRecoveryCode makes "K7M2 QX9D", "k7m2qx9d" and "k7m2-qx9d" the same.
func NormalizeRecoveryCode(code string) string {
	c := strings.ToLower(strings.NewReplacer(" ", "", "-", "").Replace(code))
	if len(c) != 8 {
		return ""
	}
	return c[:4] + "-" + c[4:]
}
