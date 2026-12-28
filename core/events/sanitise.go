package events

import (
	"encoding/json"
	"fmt"
	"reflect"

	"dsf.local/dsf/core/contracts"
	"dsf.local/dsf/core/security"
)

// scalarMetadata copies metadata, reducing every value to a built-in scalar.
// Anything else is refused: a byte slice, for instance, would be stored as
// base64, which redaction cannot read. No custom marshaller runs afterwards.
func scalarMetadata(metadata map[string]any) (map[string]any, error) {
	if metadata == nil {
		return nil, nil
	}
	out := make(map[string]any, len(metadata))
	for key, value := range metadata {
		if number, ok := value.(json.Number); ok {
			out[key] = number
			continue
		}
		v := reflect.ValueOf(value)
		switch {
		case !v.IsValid():
			out[key] = nil
		case v.Kind() == reflect.Bool:
			out[key] = v.Bool()
		case v.Kind() == reflect.String:
			out[key] = v.String()
		case v.CanInt():
			out[key] = v.Int()
		case v.CanUint():
			out[key] = v.Uint()
		case v.CanFloat():
			out[key] = v.Float()
		default:
			return nil, fmt.Errorf("%w: metadata values must be scalars", contracts.ErrInvalidEvent)
		}
	}
	return out, nil
}

// sanitise removes likely secrets in place and reports whether it changed
// anything. Free-text values are redacted; identifiers cannot be rewritten
// without corrupting references, so the event is refused.
func sanitise(event *contracts.Event) (changed bool, err error) {
	for _, identifier := range []string{
		event.EventID, event.ProjectID, event.AgentID, event.ResourceID,
		event.Source.Integration, event.Source.Environment, event.Source.ActorRef,
	} {
		if security.ContainsSecret(identifier) {
			return false, ErrSecretInIdentifier
		}
	}
	if security.ContainsSecret(event.Source.Process) {
		event.Source.Process = security.Redacted
		changed = true
	}
	for key, value := range event.Metadata {
		if security.ContainsSecret(key) {
			return false, ErrSecretInIdentifier
		}
		text, isText := value.(string)
		if security.IsSensitiveKey(key) || (isText && security.ContainsSecret(text)) {
			event.Metadata[key] = security.Redacted
			changed = true
		}
	}
	return changed, nil
}

// Sanitise redacts likely secrets in an event received by a component that does
// not run an Engine. It reports whether it changed anything, in which case the
// event should be validated again, and fails when an identifier looks like a
// secret.
func Sanitise(event *contracts.Event) (changed bool, err error) {
	return sanitise(event)
}
