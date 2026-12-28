package security

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

// Errors returned by CheckJSON. None of them includes input data, so they are
// safe to log.
var (
	ErrJSONTooLarge     = errors.New("json: document exceeds size limit")
	ErrJSONTooDeep      = errors.New("json: document exceeds nesting limit")
	ErrJSONEncoding     = errors.New("json: document is not valid UTF-8")
	ErrJSONSyntax       = errors.New("json: malformed document")
	ErrJSONDuplicateKey = errors.New("json: duplicate object key")
	ErrJSONTrailingData = errors.New("json: data after the top-level value")
)

// CheckJSON rejects documents that are oversized, deeply nested or ambiguous
// before they are decoded. Duplicate keys matter because different language
// runtimes may pick different values from the same document.
func CheckJSON(data []byte, maxBytes, maxDepth int) error {
	if len(data) > maxBytes {
		return ErrJSONTooLarge
	}
	if !utf8.Valid(data) {
		return ErrJSONEncoding
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := checkValue(dec, 0, maxDepth); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return ErrJSONTrailingData
	}
	return nil
}

func checkValue(dec *json.Decoder, depth, maxDepth int) error {
	tok, err := dec.Token()
	if err != nil {
		return ErrJSONSyntax
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	if depth >= maxDepth {
		return ErrJSONTooDeep
	}
	var keys map[string]struct{}
	if delim == '{' {
		keys = make(map[string]struct{})
	}
	for dec.More() {
		if keys != nil {
			keyTok, err := dec.Token()
			if err != nil {
				return ErrJSONSyntax
			}
			key, ok := keyTok.(string)
			if !ok {
				return ErrJSONSyntax
			}
			if _, seen := keys[key]; seen {
				return ErrJSONDuplicateKey
			}
			keys[key] = struct{}{}
		}
		if err := checkValue(dec, depth+1, maxDepth); err != nil {
			return err
		}
	}
	// Consume the closing delimiter.
	if _, err := dec.Token(); err != nil {
		return ErrJSONSyntax
	}
	return nil
}
