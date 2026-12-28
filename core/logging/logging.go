// Package logging builds the structured logger used by DSF components. Its
// handler redacts secrets so that a careless log call cannot leak them.
package logging

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"

	"dsf.local/dsf/core/security"
)

// Output formats.
const (
	FormatJSON = "json"
	FormatText = "text"
)

// ParseLevel accepts debug, info, warn and error.
func ParseLevel(level string) (slog.Level, error) {
	switch level {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return 0, errors.New("logging: level must be debug, info, warn or error")
}

// New returns a logger writing to w.
func New(w io.Writer, level, format string) (*slog.Logger, error) {
	parsed, err := ParseLevel(level)
	if err != nil {
		return nil, err
	}
	options := &slog.HandlerOptions{Level: parsed, ReplaceAttr: redact}
	switch format {
	case FormatJSON:
		return slog.New(slog.NewJSONHandler(w, options)), nil
	case FormatText:
		return slog.New(slog.NewTextHandler(w, options)), nil
	}
	return nil, errors.New("logging: format must be json or text")
}

// redact is applied by slog to every attribute, the message included. Values of
// types it cannot inspect are replaced by their type name.
func redact(groups []string, attr slog.Attr) (out slog.Attr) {
	// slog does not recover panics here, and Error or String on a typed nil
	// panics: a log call must never take the host application down.
	defer func() {
		if recover() != nil {
			out = slog.String(attr.Key, "[UNPRINTABLE]")
		}
	}()
	if security.IsSensitiveKey(attr.Key) || slices.ContainsFunc(groups, security.IsSensitiveKey) {
		return slog.String(attr.Key, security.Redacted)
	}
	switch attr.Value.Kind() {
	case slog.KindString:
		return slog.String(attr.Key, security.RedactString(attr.Value.String()))
	case slog.KindAny:
		switch value := attr.Value.Any().(type) {
		case nil:
			return attr
		case error:
			return slog.String(attr.Key, security.RedactString(value.Error()))
		case fmt.Stringer:
			return slog.String(attr.Key, security.RedactString(value.String()))
		default:
			return slog.String(attr.Key, fmt.Sprintf("[OMITTED %T]", value))
		}
	}
	return attr
}
