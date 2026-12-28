// Package auth holds the server's credential handling: password hashes, bearer
// tokens, rate limiting and encryption of stored secrets.
package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Iterations of PBKDF2-HMAC-SHA256 for new password hashes (OWASP, 2023).
const Iterations = 600_000

const (
	minPassword = 12
	maxPassword = 256
)

// ErrWeakPassword rejects a password by length, the one rule that helps.
var ErrWeakPassword = fmt.Errorf("a password needs %d to %d characters", minPassword, maxPassword)

// HashPassword returns a self-describing hash.
func HashPassword(password string, iterations int) (string, error) {
	if n := utf8.RuneCountInString(password); n < minPassword || len(password) > maxPassword {
		return "", ErrWeakPassword
	}
	salt := make([]byte, 16)
	rand.Read(salt) // never fails
	key, err := pbkdf2.Key(sha256.New, password, salt, iterations, 32)
	if err != nil {
		return "", fmt.Errorf("auth: %w", err)
	}
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", iterations,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// CheckPassword reports whether password matches the hash.
func CheckPassword(hash, password string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" || len(password) > maxPassword {
		return false
	}
	iterations, err := strconv.Atoi(parts[1])
	salt, saltErr := base64.RawStdEncoding.DecodeString(parts[2])
	want, wantErr := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || saltErr != nil || wantErr != nil || iterations < 1 || iterations > 10_000_000 || len(want) != 32 {
		return false
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, iterations, len(want))
	return err == nil && subtle.ConstantTimeCompare(key, want) == 1
}

// Token prefixes say what a token is for, which helps secret scanners.
const (
	SessionPrefix   = "dsfs_"
	AgentPrefix     = "dsfa_"
	EnrolmentPrefix = "dsfe_"
)

// NewToken returns a random token and the hash to store.
func NewToken(prefix string) (token string, hash []byte) {
	b := make([]byte, 32)
	rand.Read(b) // never fails
	token = prefix + hex.EncodeToString(b)
	return token, HashToken(token)
}

// HashToken is how tokens are stored and looked up. The tokens are random, so
// a fast hash is enough.
func HashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// Limiter is a token bucket per key.
type Limiter struct {
	rate  float64 // per second
	burst float64
	now   func() time.Time

	mu      sync.Mutex
	buckets map[string]bucket
}

type bucket struct {
	tokens float64
	at     time.Time
}

const maxBuckets = 50_000

// NewLimiter allows perMinute requests per key, and burst at once.
func NewLimiter(perMinute, burst int) *Limiter {
	return &Limiter{rate: float64(perMinute) / 60, burst: float64(burst), now: time.Now, buckets: make(map[string]bucket)}
}

// Allow takes one token. If none is left it says when the next one comes.
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, known := l.buckets[key]
	if !known {
		if len(l.buckets) >= maxBuckets {
			l.sweep(now)
		}
		b = bucket{tokens: l.burst, at: now}
	}
	b.tokens = min(l.burst, b.tokens+now.Sub(b.at).Seconds()*l.rate)
	b.at = now
	if b.tokens < 1 {
		l.buckets[key] = b
		return false, time.Duration((1 - b.tokens) / l.rate * float64(time.Second))
	}
	b.tokens--
	l.buckets[key] = b
	return true, 0
}

// sweep forgets full buckets, and everything if that does not help. The caller
// holds mu.
func (l *Limiter) sweep(now time.Time) {
	for key, b := range l.buckets {
		if b.tokens+now.Sub(b.at).Seconds()*l.rate >= l.burst {
			delete(l.buckets, key)
		}
	}
	if len(l.buckets) >= maxBuckets {
		clear(l.buckets)
	}
}

// Sealer encrypts the secrets the server must be able to read again, such as
// webhook addresses, with AES-256-GCM.
type Sealer struct {
	aead cipher.AEAD
}

// NewSealer takes a 32-byte key.
func NewSealer(key []byte) (*Sealer, error) {
	if len(key) != 32 {
		return nil, errors.New("auth: the key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("auth: %w", err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, fmt.Errorf("auth: %w", err)
	}
	return &Sealer{aead: aead}, nil
}

// Seal encrypts; "" gives nil.
func (s *Sealer) Seal(plain string) []byte {
	if plain == "" {
		return nil
	}
	return s.aead.Seal(nil, nil, []byte(plain), nil)
}

// Open decrypts; nil gives "".
func (s *Sealer) Open(sealed []byte) (string, error) {
	if len(sealed) == 0 {
		return "", nil
	}
	plain, err := s.aead.Open(nil, nil, sealed, nil)
	if err != nil {
		return "", errors.New("auth: a stored secret cannot be decrypted with this key")
	}
	return string(plain), nil
}
