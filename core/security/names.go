package security

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"path"
	"regexp"
	"strings"
	"unicode"
)

const (
	maxPathLength    = 512
	maxSegmentLength = 255
)

// identifierPattern must stay identical to the identifier definition in the
// event schema; a test in core/contracts enforces this.
var identifierPattern = regexp.MustCompile(IdentifierRegexp)

// reservedName matches names Windows treats as devices, with or without an
// extension.
var reservedName = regexp.MustCompile(`(?i)^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$`)

// IdentifierRegexp is the syntax of project, agent and resource identifiers.
const IdentifierRegexp = `^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`

// ErrUnsafePath is returned for any path that could leave its base directory or
// behave differently across operating systems.
var ErrUnsafePath = errors.New("security: unsafe relative path")

// ValidIdentifier reports whether s is a well-formed identifier that does not
// itself look like a credential.
func ValidIdentifier(s string) bool {
	return identifierPattern.MatchString(s) && !ContainsSecret(s)
}

// NewID returns prefix followed by 128 random bits in hexadecimal.
func NewID(prefix string) string {
	var b [16]byte
	// crypto/rand.Read is documented never to return an error; it crashes the
	// process if the operating system cannot supply randomness.
	_, _ = rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}

// ValidateRelativePath accepts only a canonical, slash-separated path that stays
// below whatever directory it is later joined to. It is a lexical check: code
// that touches the file system must additionally resolve through os.Root so
// that symbolic links cannot redirect the access.
func ValidateRelativePath(p string) error {
	if p == "" || len(p) > maxPathLength || path.IsAbs(p) || path.Clean(p) != p {
		return ErrUnsafePath
	}
	if strings.ContainsAny(p, `\:*?"<>|`) || strings.IndexFunc(p, unicode.IsControl) >= 0 {
		return ErrUnsafePath
	}
	for _, segment := range strings.Split(p, "/") {
		if segment == "." || segment == ".." || len(segment) > maxSegmentLength {
			return ErrUnsafePath
		}
		if strings.HasSuffix(segment, ".") || strings.HasSuffix(segment, " ") {
			return ErrUnsafePath // silently trimmed by Windows
		}
		if reservedName.MatchString(segment) {
			return ErrUnsafePath
		}
	}
	return nil
}
