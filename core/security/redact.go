// Package security holds the input-hardening primitives shared by every DSF
// component: secret redaction, strict JSON pre-checks, identifier and path
// validation, and identifier generation.
package security

import (
	"regexp"
	"strings"
	"unicode"
)

// Redacted replaces any value that looks sensitive.
const Redacted = "[REDACTED]"

var sensitiveWords = map[string]bool{
	"password": true, "passwd": true, "pwd": true, "passphrase": true,
	"secret": true, "secrets": true, "token": true, "tokens": true,
	"cookie": true, "cookies": true, "authorization": true,
	"apikey": true, "privatekey": true, "dsn": true,
}

// sensitivePairs are matched against two adjacent words of a key, so that
// "api_key" is sensitive while "key" alone is not.
var sensitivePairs = map[string]bool{
	"api_key": true, "access_key": true, "private_key": true,
	"secret_key": true, "session_id": true, "connection_string": true,
}

// secretPatterns recognise common real-world credential formats. The list is a
// safety net, not a guarantee: see docs/security/THREAT_MODEL.md.
var secretPatterns = []*regexp.Regexp{
	// DSF's own canary values: alerts and logs refer to them by ID only.
	regexp.MustCompile(`DSF_SYNTHETIC_[A-Z]+_[0-9a-f]{32}`),
	regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY`),
	regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`),
	regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,}`),
	regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{22,}`),
	regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`),
	regexp.MustCompile(`\b(sk|rk)_(live|test)_[A-Za-z0-9]{16,}`),
	regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}`),
	regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}`),
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`),
	regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{16,}`),
	regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s/:@]*:[^\s/@]+@`),
	regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|api[_-]?key)\s*[=:]\s*\S{4,}`),
}

// IsSensitiveKey reports whether a field name suggests its value is a secret.
func IsSensitiveKey(key string) bool {
	words := splitKey(key)
	for i, w := range words {
		if sensitiveWords[w] {
			return true
		}
		if i > 0 && sensitivePairs[words[i-1]+"_"+w] {
			return true
		}
	}
	return false
}

// splitKey breaks snake_case, kebab-case, dotted and camelCase names into
// lower-case words.
func splitKey(key string) []string {
	var b strings.Builder
	prevLower := false
	for _, r := range key {
		switch {
		case !unicode.IsLetter(r) && !unicode.IsDigit(r):
			b.WriteByte(' ')
			prevLower = false
		case unicode.IsUpper(r):
			if prevLower {
				b.WriteByte(' ')
			}
			b.WriteRune(unicode.ToLower(r))
			prevLower = false
		default:
			b.WriteRune(r)
			prevLower = true
		}
	}
	return strings.Fields(b.String())
}

// ContainsSecret reports whether s matches a known credential format.
func ContainsSecret(s string) bool {
	for _, p := range secretPatterns {
		if p.MatchString(s) {
			return true
		}
	}
	return false
}

// RedactString returns Redacted when s looks like it carries a secret, and s
// unchanged otherwise. The whole value is replaced: partial masking tends to
// leave usable fragments behind.
func RedactString(s string) string {
	if ContainsSecret(s) {
		return Redacted
	}
	return s
}
