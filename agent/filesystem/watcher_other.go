//go:build !linux

package filesystem

import (
	"time"

	"dsf.local/dsf/core/interaction"
)

// New returns the best watcher for this platform: only polling, so far, outside
// Linux.
func New(root Root, pollInterval time.Duration, _ func(reason string)) (interaction.Watcher, error) {
	return NewPoller(root, pollInterval), nil
}
