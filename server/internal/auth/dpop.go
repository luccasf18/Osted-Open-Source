package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// DPoP (RFC 9449) proof verification, Ed25519 only.
//
// Every request carries a short JWT signed by the device key. Its header holds
// the public key; the server checks the signature, the method and URL it was
// made for, its freshness, that its jti was never seen, and (for resource
// requests) that it is bound to the access token presented (ath).

type ReplayCache interface {
	// FirstUse records key for ttl and reports whether it was not seen before.
	FirstUse(ctx context.Context, key string, ttl time.Duration) (bool, error)
}

type DPoPProof struct {
	JKT string // RFC 7638 thumbprint of the device public key
}

type dpopClaims struct {
	HTM string `json:"htm"`
	HTU string `json:"htu"`
	ATH string `json:"ath,omitempty"`
	jwt.RegisteredClaims
}

var ErrDPoP = errors.New("invalid DPoP proof")

const dpopMaxAge = 60 * time.Second

// dpopSkew tolerates a client clock that runs a little ahead of the server's.
const dpopSkew = 30 * time.Second

// JWKThumbprint computes the RFC 7638 thumbprint of an Ed25519 OKP key.
func JWKThumbprint(x string) string {
	canon := `{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`
	s := sha256.Sum256([]byte(canon))
	return base64.RawURLEncoding.EncodeToString(s[:])
}

// VerifyDPoP validates proof for (method, url). accessToken may be empty
// (token endpoints); when present, the proof must carry its hash in "ath".
func VerifyDPoP(ctx context.Context, rc ReplayCache, proof, method, url, accessToken string) (*DPoPProof, error) {
	if proof == "" || len(proof) > 4096 {
		return nil, ErrDPoP
	}
	var jkt string
	var claims dpopClaims
	// No jwt.WithIssuedAt(): it refuses a clock even 1 s ahead. The age checks
	// below apply the real tolerance (60 s behind, 30 s ahead).
	parser := jwt.NewParser(jwt.WithValidMethods([]string{"EdDSA"}))
	_, err := parser.ParseWithClaims(proof, &claims, func(t *jwt.Token) (any, error) {
		if typ, _ := t.Header["typ"].(string); typ != "dpop+jwt" {
			return nil, errors.New("typ")
		}
		jwk, ok := t.Header["jwk"].(map[string]any)
		if !ok {
			return nil, errors.New("jwk")
		}
		if jwk["kty"] != "OKP" || jwk["crv"] != "Ed25519" {
			return nil, errors.New("jwk type")
		}
		if _, hasD := jwk["d"]; hasD {
			return nil, errors.New("private key in proof")
		}
		x, _ := jwk["x"].(string)
		pub, err := base64.RawURLEncoding.DecodeString(x)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return nil, errors.New("jwk x")
		}
		jkt = JWKThumbprint(x)
		return ed25519.PublicKey(pub), nil
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDPoP, err)
	}
	if claims.ID == "" || len(claims.ID) > 128 || claims.IssuedAt == nil {
		return nil, ErrDPoP
	}
	age := time.Since(claims.IssuedAt.Time)
	if age > dpopMaxAge {
		return nil, fmt.Errorf("%w: stale (proof %s old; is the PC clock behind?)", ErrDPoP, age.Round(time.Second))
	}
	if age < -dpopSkew {
		return nil, fmt.Errorf("%w: from the future (%s ahead; is the PC clock ahead?)", ErrDPoP, (-age).Round(time.Second))
	}
	if !strings.EqualFold(claims.HTM, method) || normalizeHTU(claims.HTU) != normalizeHTU(url) {
		return nil, fmt.Errorf("%w: htm/htu mismatch (proof %s %s, expected %s %s)", ErrDPoP, claims.HTM, normalizeHTU(claims.HTU), method, normalizeHTU(url))
	}
	if accessToken != "" {
		s := sha256.Sum256([]byte(accessToken))
		if claims.ATH != base64.RawURLEncoding.EncodeToString(s[:]) {
			return nil, fmt.Errorf("%w: ath", ErrDPoP)
		}
	}
	// Remembered long enough to cover the whole window in which the proof is accepted.
	first, err := rc.FirstUse(ctx, "dpop:"+jkt+":"+claims.ID, dpopMaxAge+dpopSkew+10*time.Second)
	if err != nil {
		return nil, err
	}
	if !first {
		return nil, fmt.Errorf("%w: replayed", ErrDPoP)
	}
	return &DPoPProof{JKT: jkt}, nil
}

// normalizeHTU drops query and fragment and lowercases scheme and host.
func normalizeHTU(u string) string {
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		u = u[:i]
	}
	scheme, rest, ok := strings.Cut(u, "://")
	if !ok {
		return u
	}
	host, path, _ := strings.Cut(rest, "/")
	return strings.ToLower(scheme) + "://" + strings.ToLower(host) + "/" + path
}
