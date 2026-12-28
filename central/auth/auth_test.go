package auth

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestPasswords(t *testing.T) {
	hash, err := HashPassword("correct horse battery", 1000)
	if err != nil {
		t.Fatal(err)
	}
	if !CheckPassword(hash, "correct horse battery") || CheckPassword(hash, "correct horse batterz") {
		t.Error("check is wrong")
	}
	again, _ := HashPassword("correct horse battery", 1000)
	if again == hash {
		t.Error("no salt")
	}
	for _, bad := range []string{"", "plain", "pbkdf2-sha256$0$aa$aa", "pbkdf2-sha256$1$!$!", "md5$1$aa$aa"} {
		if CheckPassword(bad, "correct horse battery") {
			t.Errorf("accepted hash %q", bad)
		}
	}
	for _, weak := range []string{"short", strings.Repeat("x", 257)} {
		if _, err := HashPassword(weak, 1000); err != ErrWeakPassword {
			t.Errorf("%d bytes: %v", len(weak), err)
		}
	}
}

func TestTokens(t *testing.T) {
	token, hash := NewToken(AgentPrefix)
	other, _ := NewToken(AgentPrefix)
	if token == other || !strings.HasPrefix(token, AgentPrefix) || !bytes.Equal(hash, HashToken(token)) {
		t.Error(token)
	}
}

func TestLimiter(t *testing.T) {
	l := NewLimiter(60, 2)
	now := time.Unix(0, 0)
	l.now = func() time.Time { return now }
	for i := range 2 {
		if ok, _ := l.Allow("a"); !ok {
			t.Fatal("burst", i)
		}
	}
	ok, wait := l.Allow("a")
	if ok || wait <= 0 || wait > time.Second {
		t.Fatal(ok, wait)
	}
	if ok, _ := l.Allow("b"); !ok {
		t.Fatal("keys are separate")
	}
	now = now.Add(time.Second)
	if ok, _ := l.Allow("a"); !ok {
		t.Fatal("no refill")
	}
}

func TestSealer(t *testing.T) {
	s, err := NewSealer(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	sealed := s.Seal("https://hooks.example.invalid/T0/secret")
	if bytes.Contains(sealed, []byte("secret")) {
		t.Fatal("not encrypted")
	}
	if got, err := s.Open(sealed); err != nil || got != "https://hooks.example.invalid/T0/secret" {
		t.Fatal(got, err)
	}
	other, _ := NewSealer(bytes.Repeat([]byte{2}, 32))
	if _, err := other.Open(sealed); err == nil {
		t.Error("another key opened it")
	}
	if _, err := NewSealer([]byte("short")); err == nil {
		t.Error("short key accepted")
	}
}
