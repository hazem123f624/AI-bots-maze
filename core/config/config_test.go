package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dsf.local/dsf/core/events"
)

const minimal = `{"project_id":"p1","agent_id":"a1"}`

func TestParseAppliesDefaults(t *testing.T) {
	c, err := Parse([]byte(`{"project_id":"p1","agent_id":"a1","events":{"batch_size":7,"flush_interval":"250ms"}}`))
	if err != nil {
		t.Fatal(err)
	}
	want := events.DefaultLimits()
	want.BatchSize = 7
	want.FlushInterval = 250 * time.Millisecond
	if c.EventLimits() != want {
		t.Errorf("limits %+v, want %+v", c.EventLimits(), want)
	}
	if c.Environment != "development" || c.Logging.Level != "info" || c.Registry.MaxResources != 10_000 {
		t.Errorf("defaults not applied: %+v", c)
	}
}

func TestParseRejects(t *testing.T) {
	for name, doc := range map[string]string{
		"no identity":      `{}`,
		"unknown field":    `{"project_id":"p","agent_id":"a","queue":1}`,
		"duplicate key":    `{"project_id":"p","project_id":"q","agent_id":"a"}`,
		"trailing data":    minimal + `{}`,
		"not json":         `project_id: p`,
		"bad level":        `{"project_id":"p","agent_id":"a","logging":{"level":"loud"}}`,
		"bad format":       `{"project_id":"p","agent_id":"a","logging":{"format":"xml"}}`,
		"numeric duration": `{"project_id":"p","agent_id":"a","events":{"flush_interval":5}}`,
		"bad duration":     `{"project_id":"p","agent_id":"a","events":{"flush_interval":"soon"}}`,
		"out of range":     `{"project_id":"p","agent_id":"a","events":{"queue_size":0}}`,
		"registry":         `{"project_id":"p","agent_id":"a","registry":{"max_resources":0}}`,
		"canaries":         `{"project_id":"p","agent_id":"a","registry":{"max_canaries":0}}`,
		"relative dir":     `{"project_id":"p","agent_id":"a","decoys":{"data_dir":"data"}}`,
		"unclean dir":      `{"project_id":"p","agent_id":"a","decoys":{"data_dir":"/var/../etc"}}`,
		"small quota":      `{"project_id":"p","agent_id":"a","decoys":{"max_bytes":1}}`,
		"set limit":        `{"project_id":"p","agent_id":"a","decoys":{"max_sets":0}}`,
		"socket":           `{"project_id":"p","agent_id":"a","agent":{"socket":"agent.sock"}}`,
		"socket mode":      `{"project_id":"p","agent_id":"a","agent":{"socket_mode":"0666"}}`,
		"group, no path":   `{"project_id":"p","agent_id":"a","agent":{"socket_mode":"0660"}}`,
		"queue limit":      `{"project_id":"p","agent_id":"a","storage":{"max_events":1}}`,
		"sent retention":   `{"project_id":"p","agent_id":"a","storage":{"retention":"1h","sent_retention":"2h"}}`,
		"plain http":       `{"project_id":"p","agent_id":"a","sync":{"server_url":"http://dsf.example.com","token_file":"/t"}}`,
		"http by name":     `{"project_id":"p","agent_id":"a","sync":{"server_url":"http://localhost","token_file":"/t"}}`,
		"url password":     `{"project_id":"p","agent_id":"a","sync":{"server_url":"https://u:p@example.com","token_file":"/t"}}`,
		"no token file":    `{"project_id":"p","agent_id":"a","sync":{"server_url":"https://dsf.example.com"}}`,
		"inline token":     `{"project_id":"p","agent_id":"a","sync":{"token":"x"}}`,
		"environment":      `{"project_id":"p","agent_id":"a","environment":"a b"}`,
		"too large":        minimal + strings.Repeat(" ", maxFileBytes),
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dsf.json")
	if err := os.WriteFile(path, []byte(minimal), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{dir, filepath.Join(dir, "absent.json"), os.DevNull} {
		if _, err := Load(bad); err == nil {
			t.Errorf("Load(%s) succeeded", bad)
		}
	}
}

func TestExampleFileIsValid(t *testing.T) {
	if _, err := Load(filepath.Join("..", "..", "configs", "dsf.example.json")); err != nil {
		t.Fatal(err)
	}
}
