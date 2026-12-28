package generators

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"dsf.local/dsf/core/credentials"
	"dsf.local/dsf/core/security"
)

var modified = time.Date(2026, 6, 1, 3, 0, 0, 0, time.UTC)

func testData() Data {
	company := NewCompany()
	return Data{
		Company: company,
		Users:   NewUsers(company, 5),
		Links:   []Link{{"next/one.json"}, {"two.copy"}},
	}
}

func testCanaries(t Template) map[credentials.Type]string {
	values := map[credentials.Type]string{}
	for i, typ := range t.Canaries {
		values[typ] = "canary-value-" + string(rune('a'+i))
	}
	return values
}

var (
	urlHost = regexp.MustCompile(`://(?:[^/@\s"]*@)?([A-Za-z0-9.-]+)`)
	ipv4    = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	testNet = regexp.MustCompile(`^(192\.0\.2|198\.51\.100|203\.0\.113)\.`)
)

// Nothing generated may point at a real host or carry a real-looking secret.
func checkSynthetic(t *testing.T, content []byte) {
	t.Helper()
	text := string(content)
	for _, match := range urlHost.FindAllStringSubmatch(text, -1) {
		if !strings.HasSuffix(match[1], ".invalid") {
			t.Errorf("real host name %q", match[1])
		}
	}
	for _, ip := range ipv4.FindAllString(text, -1) {
		if !testNet.MatchString(ip) {
			t.Errorf("address %s is outside the documentation ranges", ip)
		}
	}
	for _, forbidden := range []string{"AKIA", "PRIVATE KEY", "amazonaws", "{{", "<no value>"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("content contains %q", forbidden)
		}
	}
}

func TestEveryTemplateRenders(t *testing.T) {
	paths := map[string]bool{}
	for _, template := range Catalog() {
		t.Run(template.ID, func(t *testing.T) {
			if err := security.ValidateRelativePath(template.DefaultPath); err != nil || paths[strings.ToLower(template.DefaultPath)] {
				t.Fatalf("default path %q is invalid or repeated", template.DefaultPath)
			}
			paths[strings.ToLower(template.DefaultPath)] = true
			canaries := testCanaries(template)
			content, err := Render(template, testData(), canaries, modified)
			if err != nil {
				t.Fatal(err)
			}
			checkSynthetic(t, content)
			for typ, value := range canaries {
				if !bytes.Contains(content, []byte(value)) {
					t.Errorf("%s canary is not in the content", typ)
				}
			}
			if strings.HasSuffix(template.DefaultPath, ".json") && !json.Valid(content) {
				t.Errorf("invalid JSON:\n%s", content)
			}
			linked := bytes.Contains(content, []byte("next/one.json")) && bytes.Contains(content, []byte("two.copy"))
			if wantLinks := template.ID != ArchiveTemplate && !strings.HasPrefix(template.ID, "notice/"); linked != wantLinks {
				t.Errorf("links shown = %v, want %v:\n%s", linked, wantLinks, content)
			}
			if len(template.Canaries) > 0 {
				if _, err := Render(template, testData(), nil, modified); err == nil {
					t.Error("rendered without its canaries")
				}
			}
		})
	}
}

func TestCatalogIsACopy(t *testing.T) {
	first := Catalog()
	first[0].Canaries[0] = "changed"
	again, ok := Lookup(first[0].ID)
	if !ok || again.Canaries[0] == "changed" {
		t.Error("catalog can be modified by callers")
	}
	if _, ok := Lookup("no/such"); ok {
		t.Error("unknown template found")
	}
}

func TestArchiveContent(t *testing.T) {
	template, ok := Lookup(ArchiveTemplate)
	if !ok {
		t.Fatal("no archive template")
	}
	content, err := Render(template, testData(), testCanaries(template), modified)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
	if err != nil {
		t.Fatal(err)
	}
	var total uint64
	var names []string
	for _, file := range reader.File {
		names = append(names, file.Name)
		total += file.UncompressedSize64
		if file.Method != zip.Store || file.UncompressedSize64 != file.CompressedSize64 || !file.Mode().IsRegular() {
			t.Errorf("%s: method %d, mode %v", file.Name, file.Method, file.Mode())
		}
		rc, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(io.LimitReader(rc, MaxEntryBytes))
		if err != nil {
			t.Fatal(err)
		}
		if err := rc.Close(); err != nil {
			t.Fatal(err)
		}
		checkSynthetic(t, data)
	}
	if total > uint64(len(content)) || len(content) > MaxArchiveBytes {
		t.Errorf("archive of %d bytes unpacks to %d", len(content), total)
	}
	if !slices.Contains(names, "backup-manifest.json") {
		t.Errorf("entries %v", names)
	}
}

func TestArchiveLimits(t *testing.T) {
	many := make([]Entry, MaxArchiveEntries+1)
	for i := range many {
		many[i] = Entry{Name: strings.Repeat("a", i+1)}
	}
	big := make([]byte, MaxEntryBytes)
	full := []Entry{{"1", big}, {"2", big}, {"3", big}, {"4", big}} // headers push it over
	for name, entries := range map[string][]Entry{
		"empty":               nil,
		"too many":            many,
		"large entry":         {{"a", make([]byte, MaxEntryBytes+1)}},
		"large total":         append(slices.Clone(full), Entry{"5", []byte("x")}),
		"large with headers":  full,
		"duplicate":           {{"a", nil}, {"A", nil}},
		"nested by name":      {{"inner.ZIP", nil}},
		"nested zip content":  {{"data.txt", []byte("PK\x03\x04....")}},
		"nested gzip content": {{"data.txt", []byte{0x1f, 0x8b, 8}}},
	} {
		if _, err := BuildArchive(entries, modified); !errors.Is(err, ErrArchiveLimit) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, bad := range []string{"../evil", "/etc/passwd", `..\evil`, "a/../../b"} {
		if _, err := BuildArchive([]Entry{{bad, nil}}, modified); !errors.Is(err, security.ErrUnsafePath) {
			t.Errorf("entry %q: %v", bad, err)
		}
	}
}
