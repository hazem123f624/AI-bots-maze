package api

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// The published description and the routes must be the same set.
func TestOpenAPICoversEveryRoute(t *testing.T) {
	data, err := os.ReadFile("../../docs/api/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Paths map[string]map[string]struct {
			Access string `json:"x-access"`
		}
	}
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	a, err := New(Options{Iterations: 1})
	if err != nil {
		t.Fatal(err)
	}
	var served, described []string
	for _, r := range a.Routes() {
		served = append(served, r.Method+" "+r.Pattern+" "+r.Access)
	}
	for path, operations := range document.Paths {
		for method, operation := range operations {
			described = append(described, strings.ToUpper(method)+" "+path+" "+operation.Access)
		}
	}
	slices.Sort(served)
	slices.Sort(described)
	if !slices.Equal(served, described) {
		t.Errorf("served:\n%s\ndescribed:\n%s", strings.Join(served, "\n"), strings.Join(described, "\n"))
	}
}
