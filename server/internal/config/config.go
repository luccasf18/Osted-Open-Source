// Package config loads all runtime settings from environment variables.
// Secrets never live in code or in config files committed to git.
package config

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"strings"
	"time"
)

type Config struct {
	HTTPAddr    string
	GatewayAddr string

	DatabaseURL        string // limited role used at runtime (osted_app)
	MigrateDatabaseURL string // owner role, used only to run migrations

	RedisURL string

	// JWT signing (Ed25519). Current key signs; previous key (optional) still verifies during rotation.
	JWTKey     ed25519.PrivateKey
	JWTPrevPub ed25519.PublicKey
	JWTIssuer  string

	PasswordPepper []byte // HMAC key applied before Argon2id
	IPHashKey      []byte // HMAC key to pseudonymise IP addresses in logs/DB

	AccessTTL     time.Duration
	RefreshTTL    time.Duration // sliding
	SessionMaxAge time.Duration // absolute
	RefreshGrace  time.Duration
	// How long after a refresh an app may still present the token it replaced,
	// when the answer was lost on the way. Past this, it counts as theft.
	RefreshLostWindow time.Duration
	TicketTTL         time.Duration
	PublicAPIURL      string // used to validate DPoP "htu"
	TrustProxyHdr     bool   // trust X-Forwarded-For (only behind our own reverse proxy)
	AllowedOrigins    []string
	LiveKitURL        string // URL clients use to reach the SFU (wss://...)
	LiveKitAPIURL     string // URL the server uses for RoomService (http://livekit:7880)
	LiveKitKey        string
	LiveKitSecret     string
	MaxConnsPerUser   int
	// Owners: they create servers and approve new accounts (lower-case e-mails;
	// an entry starting with "@" matches a whole domain). Empty = the first
	// account created is the owner.
	GuildCreators []string
	// Where chat attachments are stored, and how much free disk to always leave
	// for everything else on the machine (uploads stop below it).
	UploadDir     string
	DiskReserveGB int
}

func Load() (*Config, error) {
	c := &Config{
		HTTPAddr:           get("OSTED_HTTP_ADDR", ":8080"),
		GatewayAddr:        get("OSTED_GATEWAY_ADDR", ":8081"),
		DatabaseURL:        os.Getenv("OSTED_DATABASE_URL"),
		MigrateDatabaseURL: os.Getenv("OSTED_MIGRATE_DATABASE_URL"),
		RedisURL:           get("OSTED_REDIS_URL", "redis://localhost:6379/0"),
		JWTIssuer:          get("OSTED_JWT_ISSUER", "osted"),
		AccessTTL:          10 * time.Minute,
		RefreshTTL:         30 * 24 * time.Hour,
		SessionMaxAge:      90 * 24 * time.Hour,
		RefreshGrace:       10 * time.Second,
		RefreshLostWindow:  2 * time.Minute,
		TicketTTL:          30 * time.Second,
		PublicAPIURL:       strings.TrimRight(get("OSTED_PUBLIC_API_URL", "http://localhost:8080"), "/"),
		TrustProxyHdr:      os.Getenv("OSTED_TRUST_PROXY") == "1",
		AllowedOrigins:     splitList(get("OSTED_ALLOWED_ORIGINS", "tauri://localhost,http://tauri.localhost,https://tauri.localhost,http://localhost:1420,app://osted")),
		LiveKitURL:         get("OSTED_LIVEKIT_URL", "ws://localhost:7880"),
		LiveKitAPIURL:      get("OSTED_LIVEKIT_API_URL", "http://localhost:7880"),
		LiveKitKey:         os.Getenv("OSTED_LIVEKIT_API_KEY"),
		LiveKitSecret:      os.Getenv("OSTED_LIVEKIT_API_SECRET"),
		MaxConnsPerUser:    5,
		UploadDir:          get("OSTED_UPLOAD_DIR", "data/uploads"),
		DiskReserveGB:      5,
		GuildCreators:      splitList(strings.ToLower(os.Getenv("OSTED_GUILD_CREATORS"))),
	}
	if c.DatabaseURL == "" {
		return nil, fmt.Errorf("OSTED_DATABASE_URL is required")
	}

	seed, err := b64("OSTED_JWT_SEED", 32)
	if err != nil {
		return nil, err
	}
	c.JWTKey = ed25519.NewKeyFromSeed(seed)
	if v := os.Getenv("OSTED_JWT_PREV_PUBLIC"); v != "" {
		pub, err := base64.StdEncoding.DecodeString(v)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("OSTED_JWT_PREV_PUBLIC must be a base64 Ed25519 public key")
		}
		c.JWTPrevPub = pub
	}
	if c.PasswordPepper, err = b64("OSTED_PASSWORD_PEPPER", 32); err != nil {
		return nil, err
	}
	if c.IPHashKey, err = b64("OSTED_IP_HASH_KEY", 32); err != nil {
		return nil, err
	}
	if len(c.LiveKitSecret) < 32 {
		return nil, fmt.Errorf("OSTED_LIVEKIT_API_SECRET must be at least 32 characters")
	}
	return c, nil
}

func get(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func b64(k string, n int) ([]byte, error) {
	v := os.Getenv(k)
	if v == "" {
		return nil, fmt.Errorf("%s is required (base64, %d bytes); generate it with deploy/gen-env", k, n)
	}
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil || len(b) != n {
		return nil, fmt.Errorf("%s must be base64 of exactly %d random bytes", k, n)
	}
	return b, nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
