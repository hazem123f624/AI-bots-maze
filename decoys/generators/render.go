package generators

import (
	"bytes"
	"encoding/json"
	"fmt"
	"text/template"
	"time"

	"dsf.local/dsf/core/credentials"
	"dsf.local/dsf/decoys/templates"
)

// Link points from one decoy to another, by path relative to the decoy set.
type Link struct {
	Path string
}

// Data is what a template may show. All of it is synthetic.
type Data struct {
	Company Company
	Users   []User
	Links   []Link
}

// LinkPaths returns the linked paths, never nil so that it encodes as a list.
func (d Data) LinkPaths() []string {
	paths := make([]string, len(d.Links))
	for i, link := range d.Links {
		paths[i] = link.Path
	}
	return paths
}

// Render produces the content of a decoy. canaries must hold a value for every
// type the template lists. modified dates the entries of an archive.
func Render(t Template, data Data, canaries map[credentials.Type]string, modified time.Time) ([]byte, error) {
	if t.ID == ArchiveTemplate {
		return renderArchive(data, canaries, modified)
	}
	return renderFile(t.file, data, canaries)
}

func renderFile(file string, data Data, canaries map[credentials.Type]string) ([]byte, error) {
	functions := template.FuncMap{
		"canary": func(t credentials.Type) (string, error) {
			value, ok := canaries[t]
			if !ok {
				return "", fmt.Errorf("no %s canary supplied", t)
			}
			return value, nil
		},
		"json": func(v any) (string, error) {
			encoded, err := json.MarshalIndent(v, "  ", "  ")
			return string(encoded), err
		},
	}
	source, err := templates.Files.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("generators: read template: %w", err)
	}
	parsed, err := template.New(file).Funcs(functions).Option("missingkey=error").Parse(string(source))
	if err != nil {
		return nil, fmt.Errorf("generators: parse %s: %w", file, err)
	}
	var out bytes.Buffer
	if err := parsed.Execute(&out, data); err != nil {
		return nil, fmt.Errorf("generators: render %s: %w", file, err)
	}
	return out.Bytes(), nil
}
