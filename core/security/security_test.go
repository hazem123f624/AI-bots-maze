package security

import (
	"errors"
	"strings"
	"testing"
)

func TestIsSensitiveKey(t *testing.T) {
	sensitive := []string{"password", "db_password", "apiKey", "api_key", "AccessKey",
		"private-key", "Authorization", "session.id", "client_secret", "refresh_token", "cookie"}
	for _, k := range sensitive {
		if !IsSensitiveKey(k) {
			t.Errorf("IsSensitiveKey(%q) = false, want true", k)
		}
	}
	harmless := []string{"credential_id", "decoy_type", "interaction", "key", "primary_key", "path", "session_count"}
	for _, k := range harmless {
		if IsSensitiveKey(k) {
			t.Errorf("IsSensitiveKey(%q) = true, want false", k)
		}
	}
}

func TestRedactString(t *testing.T) {
	// Assembled at run time so that secret scanners do not flag this source file.
	secrets := []string{
		"AKIA" + strings.Repeat("A", 16),
		"ghp_" + strings.Repeat("a", 36),
		"-----BEGIN RSA " + "PRIVATE KEY-----",
		"Bearer " + strings.Repeat("x", 24),
		"postgres://admin:" + "hunter2@db.internal/app",
		"connect with password" + "=hunter2",
		"eyJ" + strings.Repeat("a", 10) + "." + strings.Repeat("b", 10) + "." + strings.Repeat("c", 10),
	}
	for i, s := range secrets {
		if got := RedactString(s); got != Redacted {
			t.Errorf("secret #%d was not redacted", i)
		}
	}
	harmless := []string{"", "read", "DSF_SYNTHETIC_DB_KEY_8392", "https://example.test/path",
		"risk-assessment-of-the-whole-system", "the password field was empty"}
	for _, s := range harmless {
		if got := RedactString(s); got != s {
			t.Errorf("RedactString(%q) = %q, want unchanged", s, got)
		}
	}
}

func TestCheckJSON(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want error
	}{
		{"valid object", `{"a":1,"b":{"c":[1,2]}}`, nil},
		{"same key at different levels", `{"a":{"a":1}}`, nil},
		{"duplicate key", `{"a":1,"a":2}`, ErrJSONDuplicateKey},
		{"escaped duplicate key", `{"a":1,"\u0061":2}`, ErrJSONDuplicateKey},
		{"nested duplicate key", `{"a":{"b":1,"b":2}}`, ErrJSONDuplicateKey},
		{"trailing value", `{} {}`, ErrJSONTrailingData},
		{"trailing garbage", `{}x`, ErrJSONTrailingData},
		{"truncated", `{"a":`, ErrJSONSyntax},
		{"empty", ``, ErrJSONSyntax},
		{"too deep", `[[[[[1]]]]]`, ErrJSONTooDeep},
		{"too large", `"` + strings.Repeat("a", 100) + `"`, ErrJSONTooLarge},
		{"invalid utf-8", "\"\xff\"", ErrJSONEncoding},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := CheckJSON([]byte(tt.in), 64, 4); !errors.Is(err, tt.want) {
				t.Fatalf("CheckJSON() = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestValidateRelativePath(t *testing.T) {
	for _, p := range []string{"fake.env", ".env.production.backup", "decoys/database/dump.sql.copy", "console.log", "com10", "config/auxiliary"} {
		if err := ValidateRelativePath(p); err != nil {
			t.Errorf("ValidateRelativePath(%q) = %v, want nil", p, err)
		}
	}
	unsafe := []string{"", ".", "..", "../x", "a/../../x", "a/..", "/etc/passwd", "a//b", "a/", "./a",
		`..\x`, `C:\x`, "C:x", "a\x00b", "a\nb", "name.", "name ", strings.Repeat("a", 256),
		strings.Repeat("a/", 300) + "a", "CON", "nul.txt", "dir/Com1", "dir/lpt9.env"}
	for _, p := range unsafe {
		if err := ValidateRelativePath(p); !errors.Is(err, ErrUnsafePath) {
			t.Errorf("ValidateRelativePath(%q) = %v, want ErrUnsafePath", p, err)
		}
	}
}

func TestIdentifiers(t *testing.T) {
	a, b := NewID("evt_"), NewID("evt_")
	if a == b || !strings.HasPrefix(a, "evt_") || len(a) != 36 {
		t.Fatalf("unexpected identifiers %q and %q", a, b)
	}
	if !ValidIdentifier(a) {
		t.Errorf("generated identifier %q is not valid", a)
	}
	for _, bad := range []string{"", "-a", "a b", "a/b", "a\n", strings.Repeat("a", 65), "AKIA" + strings.Repeat("A", 16)} {
		if ValidIdentifier(bad) {
			t.Errorf("ValidIdentifier(%q) = true, want false", bad)
		}
	}
}
