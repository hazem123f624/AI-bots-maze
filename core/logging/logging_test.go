package logging

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

func TestRedaction(t *testing.T) {
	awsKey := "AKIA" + strings.Repeat("A", 16)
	for _, format := range []string{FormatJSON, FormatText} {
		t.Run(format, func(t *testing.T) {
			var out bytes.Buffer
			log, err := New(&out, "debug", format)
			if err != nil {
				t.Fatal(err)
			}
			log.Info("message with "+awsKey,
				"password", "hunter2-plain",
				"detail", awsKey,
				"error", errors.New("failed for "+awsKey),
				"payload", struct{ Hidden string }{"hunter2-struct"},
				slog.Group("authorization", "value", "hunter2-grouped"),
			)
			log.With("token", "hunter2-with").Info("second")
			got := out.String()
			if strings.Contains(got, awsKey) || strings.Contains(got, "hunter2") {
				t.Fatalf("secret in log output: %s", got)
			}
		})
	}
}

func TestOrdinaryValuesAndLevels(t *testing.T) {
	var out bytes.Buffer
	log, err := New(&out, "warn", FormatJSON)
	if err != nil {
		t.Fatal(err)
	}
	log.Info("hidden")
	log.Warn("shown", "count", 3, "name", "agent")
	var line map[string]any
	if err := json.Unmarshal(out.Bytes(), &line); err != nil {
		t.Fatalf("not one JSON line: %v: %s", err, out.String())
	}
	if line["msg"] != "shown" || line["level"] != "WARN" || line["count"] != float64(3) || line["name"] != "agent" {
		t.Errorf("line %v", line)
	}
}

func TestInvalidSettings(t *testing.T) {
	if _, err := New(&bytes.Buffer{}, "loud", FormatJSON); err == nil {
		t.Error("bad level accepted")
	}
	if _, err := New(&bytes.Buffer{}, "info", "xml"); err == nil {
		t.Error("bad format accepted")
	}
}

type brokenError struct{ detail string }

func (e *brokenError) Error() string { return e.detail }

func TestPanickingValueDoesNotEscape(t *testing.T) {
	var out bytes.Buffer
	log, err := New(&out, "info", FormatJSON)
	if err != nil {
		t.Fatal(err)
	}
	var missing *brokenError // a typed nil: calling Error panics
	log.Info("still logged", "error", error(missing))
	if !strings.Contains(out.String(), "still logged") {
		t.Errorf("output %q", out.String())
	}
}
