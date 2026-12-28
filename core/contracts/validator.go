package contracts

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"dsf.local/dsf/core/security"
)

// Size limits that JSON Schema cannot express.
const (
	// MaxEventBytes is the largest encoded event a consumer accepts.
	MaxEventBytes = 16 * 1024
	// MaxMetadataBytes is the largest compact UTF-8 encoding of metadata.
	MaxMetadataBytes = 8 * 1024

	maxJSONDepth     = 8
	maxErrorsListed  = 8
	schemaURLPattern = "https://dsf.local/schemas/event-%s.schema.json"
)

// supportedVersions lists every schema version a consumer accepts. Older
// versions stay here when new ones are added.
var supportedVersions = []string{"1.0"}

//go:embed schemas/*.schema.json
var schemaFiles embed.FS

// Validation errors. Messages never contain values taken from the event.
var (
	ErrInvalidEvent       = errors.New("contracts: invalid event")
	ErrUnsupportedVersion = errors.New("contracts: unsupported schema version")
)

var safeLocationSegment = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// Validator checks events against the embedded schemas. It is safe for
// concurrent use.
type Validator struct {
	schemas map[string]*jsonschema.Schema
}

// NewValidator compiles the embedded schemas.
func NewValidator() (*Validator, error) {
	v := &Validator{schemas: make(map[string]*jsonschema.Schema, len(supportedVersions))}
	for _, version := range supportedVersions {
		raw, err := schemaFiles.ReadFile("schemas/event-" + version + ".schema.json")
		if err != nil {
			return nil, fmt.Errorf("contracts: read schema %s: %w", version, err)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("contracts: parse schema %s: %w", version, err)
		}
		url := fmt.Sprintf(schemaURLPattern, version)
		compiler := jsonschema.NewCompiler()
		if err := compiler.AddResource(url, doc); err != nil {
			return nil, fmt.Errorf("contracts: add schema %s: %w", version, err)
		}
		schema, err := compiler.Compile(url)
		if err != nil {
			return nil, fmt.Errorf("contracts: compile schema %s: %w", version, err)
		}
		v.schemas[version] = schema
	}
	return v, nil
}

// Parse validates an encoded event and decodes it. Nothing is defaulted or
// repaired: a document that does not satisfy the contract is rejected.
func (v *Validator) Parse(raw []byte) (Event, error) {
	if err := security.CheckJSON(raw, MaxEventBytes, maxJSONDepth); err != nil {
		return Event{}, fmt.Errorf("%w: %w", ErrInvalidEvent, err)
	}
	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return Event{}, fmt.Errorf("%w: %w", ErrInvalidEvent, security.ErrJSONSyntax)
	}
	object, ok := instance.(map[string]any)
	if !ok {
		return Event{}, fmt.Errorf("%w: not an object", ErrInvalidEvent)
	}
	version, ok := object["schema_version"].(string)
	if !ok {
		return Event{}, fmt.Errorf("%w: /schema_version is missing or not a string", ErrInvalidEvent)
	}
	schema, ok := v.schemas[version]
	if !ok {
		return Event{}, ErrUnsupportedVersion
	}
	if err := schema.Validate(instance); err != nil {
		return Event{}, fmt.Errorf("%w: %s", ErrInvalidEvent, describe(err))
	}
	if err := checkMetadataSize(object["metadata"]); err != nil {
		return Event{}, err
	}

	var event Event
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber() // keep large integers exact
	if err := dec.Decode(&event); err != nil {
		// Reached for well-formed but impossible dates such as 30 February.
		return Event{}, fmt.Errorf("%w: field cannot be decoded", ErrInvalidEvent)
	}
	return event, nil
}

// Validate encodes event and checks the encoding, returning the canonical form
// and an independent copy that shares no memory with the argument.
func (v *Validator) Validate(event Event) ([]byte, Event, error) {
	raw, err := encode(event)
	if err != nil {
		return nil, Event{}, fmt.Errorf("%w: event cannot be encoded", ErrInvalidEvent)
	}
	parsed, err := v.Parse(raw)
	if err != nil {
		return nil, Event{}, err
	}
	return raw, parsed, nil
}

// encode produces compact JSON without HTML escaping, so that sizes match what
// other language runtimes produce.
func encode(value any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func checkMetadataSize(metadata any) error {
	if metadata == nil {
		return nil
	}
	encoded, err := encode(metadata)
	if err != nil {
		return fmt.Errorf("%w: /metadata cannot be encoded", ErrInvalidEvent)
	}
	if len(encoded) > MaxMetadataBytes {
		return fmt.Errorf("%w: /metadata exceeds %d bytes", ErrInvalidEvent, MaxMetadataBytes)
	}
	return nil
}

// describe lists the failing locations and keywords. The library's own message
// quotes offending values, which could put secrets into logs.
func describe(err error) string {
	var validation *jsonschema.ValidationError
	if !errors.As(err, &validation) {
		return "schema validation failed"
	}
	var failures []string
	var walk func(*jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		if len(failures) >= maxErrorsListed {
			return
		}
		if len(e.Causes) == 0 {
			failures = append(failures, location(e.InstanceLocation)+" violates "+
				strings.Join(e.ErrorKind.KeywordPath(), "/"))
			return
		}
		for _, cause := range e.Causes {
			walk(cause)
		}
	}
	walk(validation)
	return strings.Join(failures, "; ")
}

func location(segments []string) string {
	safe := make([]string, len(segments))
	for i, s := range segments {
		if safeLocationSegment.MatchString(s) {
			safe[i] = s
		} else {
			safe[i] = "?"
		}
	}
	return "/" + strings.Join(safe, "/")
}
