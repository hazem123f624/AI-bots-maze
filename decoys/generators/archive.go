package generators

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"time"

	"dsf.local/dsf/core/credentials"
	"dsf.local/dsf/core/security"
)

// Archive limits.
const (
	MaxArchiveEntries = 32
	MaxEntryBytes     = 64 * 1024
	MaxArchiveBytes   = 256 * 1024

	archiveUsers = 20
)

// ErrArchiveLimit is returned for entries that would make an archive too large
// or unsafe to unpack.
var ErrArchiveLimit = errors.New("generators: archive limit exceeded")

// Entry is one file inside an archive decoy.
type Entry struct {
	Name string
	Data []byte
}

var archiveSuffixes = []string{".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".zst", ".7z", ".rar"}

func isArchive(entry Entry) bool {
	suffix := strings.ToLower(path.Ext(entry.Name))
	for _, s := range archiveSuffixes {
		if suffix == s {
			return true
		}
	}
	return bytes.HasPrefix(entry.Data, []byte("PK\x03\x04")) || bytes.HasPrefix(entry.Data, []byte{0x1f, 0x8b})
}

// BuildArchive writes a zip file of at most MaxArchiveBytes. Entries are stored
// uncompressed, so unpacking can never produce more than the archive holds, and
// nested archives are refused.
func BuildArchive(entries []Entry, modified time.Time) ([]byte, error) {
	if len(entries) == 0 || len(entries) > MaxArchiveEntries {
		return nil, fmt.Errorf("%w: entry count", ErrArchiveLimit)
	}
	seen := make(map[string]bool, len(entries))
	total := 0
	for _, entry := range entries {
		if err := security.ValidateRelativePath(entry.Name); err != nil {
			return nil, fmt.Errorf("generators: entry name: %w", err)
		}
		lower := strings.ToLower(entry.Name)
		total += len(entry.Data)
		switch {
		case seen[lower]:
			return nil, fmt.Errorf("%w: duplicate entry", ErrArchiveLimit)
		case len(entry.Data) > MaxEntryBytes || total > MaxArchiveBytes:
			return nil, fmt.Errorf("%w: size", ErrArchiveLimit)
		case isArchive(entry):
			return nil, fmt.Errorf("%w: nested archive", ErrArchiveLimit)
		}
		seen[lower] = true
	}

	var buf bytes.Buffer
	writer := zip.NewWriter(&buf)
	for _, entry := range entries {
		header := &zip.FileHeader{Name: entry.Name, Method: zip.Store, Modified: modified.UTC()}
		header.SetMode(fs.FileMode(0o600))
		out, err := writer.CreateHeader(header)
		if err != nil {
			return nil, fmt.Errorf("generators: archive: %w", err)
		}
		if _, err := out.Write(entry.Data); err != nil {
			return nil, fmt.Errorf("generators: archive: %w", err)
		}
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("generators: archive: %w", err)
	}
	if buf.Len() > MaxArchiveBytes {
		return nil, fmt.Errorf("%w: size", ErrArchiveLimit)
	}
	return buf.Bytes(), nil
}

// largeFile describes a file a backup claims to have. No such file is created:
// an impressive size costs a few bytes of metadata.
type largeFile struct {
	Name  string `json:"name"`
	Bytes int64  `json:"bytes"`
	Part  string `json:"stored_on"`
}

func renderArchive(data Data, canaries map[credentials.Type]string, modified time.Time) ([]byte, error) {
	data.Links = nil
	data.Users = NewUsers(data.Company, archiveUsers)
	dump, err := renderFile("database/dump.tmpl", data, canaries)
	if err != nil {
		return nil, err
	}
	environment, err := renderFile("environment/app.tmpl", data, canaries)
	if err != nil {
		return nil, err
	}
	volume := "backup-store." + data.Company.Domain
	manifest, err := json.MarshalIndent(map[string]any{
		"created": modified.UTC().Format(time.RFC3339),
		"files": []largeFile{
			{"database/full.dump", 48_318_382_080, volume},
			{"uploads/media.tar", 112_742_891_520, volume},
		},
	}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("generators: archive manifest: %w", err)
	}
	return BuildArchive([]Entry{
		{"backup-manifest.json", manifest},
		{"database/export-sample.sql", dump},
		{"config/app.env", environment},
	}, modified)
}
