package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// AccessClaims is the payload of an access token. Tokens are bound to the
// device key via cnf.jkt (RFC 9449), so a copied token is useless without it.
type AccessClaims struct {
	SID string `json:"sid"`
	Cnf struct {
		JKT string `json:"jkt"`
	} `json:"cnf"`
	jwt.RegisteredClaims
}

type Signer struct {
	key    ed25519.PrivateKey
	kid    string
	verify map[string]ed25519.PublicKey
	issuer string
	ttl    time.Duration
	parser *jwt.Parser
}

func KeyID(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	return base64.RawURLEncoding.EncodeToString(s[:12])
}

func NewSigner(key ed25519.PrivateKey, prev ed25519.PublicKey, issuer string, ttl time.Duration) *Signer {
	pub := key.Public().(ed25519.PublicKey)
	s := &Signer{key: key, kid: KeyID(pub), issuer: issuer, ttl: ttl,
		verify: map[string]ed25519.PublicKey{KeyID(pub): pub}}
	if prev != nil {
		s.verify[KeyID(prev)] = prev
	}
	s.parser = jwt.NewParser(
		jwt.WithValidMethods([]string{"EdDSA"}),
		jwt.WithIssuer(issuer),
		jwt.WithAudience("osted-api"),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(30*time.Second),
	)
	return s
}

func (s *Signer) Issue(userID, sessionID uuid.UUID, jkt string) (string, time.Time, error) {
	now := time.Now()
	exp := now.Add(s.ttl)
	c := AccessClaims{SID: sessionID.String()}
	c.Cnf.JKT = jkt
	c.RegisteredClaims = jwt.RegisteredClaims{
		Issuer:    s.issuer,
		Subject:   userID.String(),
		Audience:  jwt.ClaimStrings{"osted-api"},
		IssuedAt:  jwt.NewNumericDate(now),
		NotBefore: jwt.NewNumericDate(now.Add(-5 * time.Second)),
		ExpiresAt: jwt.NewNumericDate(exp),
		ID:        uuid.NewString(),
	}
	t := jwt.NewWithClaims(jwt.SigningMethodEdDSA, c)
	t.Header["kid"] = s.kid
	t.Header["typ"] = "at+jwt"
	str, err := t.SignedString(s.key)
	return str, exp, err
}

func (s *Signer) Parse(token string) (*AccessClaims, error) {
	var c AccessClaims
	_, err := s.parser.ParseWithClaims(token, &c, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if typ, _ := t.Header["typ"].(string); typ != "at+jwt" {
			return nil, errors.New("wrong token type")
		}
		pub, ok := s.verify[kid]
		if !ok {
			return nil, fmt.Errorf("unknown kid")
		}
		return pub, nil
	})
	if err != nil {
		return nil, err
	}
	if c.SID == "" || c.Cnf.JKT == "" || c.Subject == "" {
		return nil, errors.New("incomplete token")
	}
	return &c, nil
}

// RandomToken returns 256 bits of randomness, base64url without padding.
func RandomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// HashToken is how opaque tokens (refresh, tickets) are stored: never in clear.
func HashToken(t string) []byte {
	s := sha256.Sum256([]byte(t))
	return s[:]
}

// TicketData is what a single-use gateway ticket stands for (stored in Redis, 30 s).
type TicketData struct {
	UserID uuid.UUID `json:"uid"`
	SID    uuid.UUID `json:"sid"`
}

// TicketKey is the Redis key of a ticket; only its hash is stored.
func TicketKey(ticket string) string {
	return "wst:" + base64.RawURLEncoding.EncodeToString(HashToken(ticket))
}
