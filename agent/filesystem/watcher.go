// Package filesystem holds the agent's file collectors: they watch decoys and
// report only what the mechanism can really see.
package filesystem

import (
	"context"
	"errors"
	"io/fs"
	"sync"
	"time"

	"dsf.local/dsf/core/interaction"
)

// maxTargets bounds the files one watcher follows.
const maxTargets = 40_000

// ErrTooManyTargets is returned when a watcher is full.
var ErrTooManyTargets = errors.New("filesystem: too many watched files")

// Poller notices modification and deletion by looking at file sizes and times.
// It never opens a file, so it cannot see access at all. It is the fallback
// where the platform has no better facility.
type Poller struct {
	root     Stater
	interval time.Duration

	mu      sync.Mutex
	targets map[string]state // by path
}

type state struct {
	resourceID string
	size       int64
	modified   time.Time
	missing    bool
}

// NewPoller returns a poller over files below root.
func NewPoller(root Stater, interval time.Duration) *Poller {
	return &Poller{root: root, interval: interval, targets: make(map[string]state)}
}

// Capabilities implements interaction.Watcher.
func (p *Poller) Capabilities() interaction.Capabilities {
	return interaction.Capabilities{
		Mechanism: "polling",
		Actions:   []interaction.Action{interaction.ActionModified, interaction.ActionDeleted},
	}
}

// Add implements interaction.Watcher.
func (p *Poller) Add(targets []interaction.Target) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	var failures []error
	for _, t := range targets {
		if _, ok := p.targets[t.Path]; ok {
			continue
		}
		if len(p.targets) >= maxTargets {
			return ErrTooManyTargets
		}
		info, err := p.root.Stat(t.Path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			// Already gone; its return would be a change.
			p.targets[t.Path] = state{resourceID: t.ResourceID, missing: true}
		case err != nil:
			failures = append(failures, err)
		default:
			p.targets[t.Path] = state{resourceID: t.ResourceID, size: info.Size(), modified: info.ModTime()}
		}
	}
	return errors.Join(failures...)
}

// Run implements interaction.Watcher.
func (p *Poller) Run(ctx context.Context, report func(interaction.Observation)) error {
	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			for _, o := range p.scan() {
				report(o)
			}
		}
	}
}

// scan compares every file with what was last seen.
func (p *Poller) scan() []interaction.Observation {
	p.mu.Lock()
	defer p.mu.Unlock()
	var seen []interaction.Observation
	note := func(id string, action interaction.Action) {
		seen = append(seen, interaction.Observation{Origin: origin("polling"), ResourceID: id, Action: action})
	}
	for name, last := range p.targets {
		info, err := p.root.Stat(name)
		switch {
		case err != nil:
			// Gone, or replaced by something DSF will not follow.
			if !last.missing {
				note(last.resourceID, interaction.ActionDeleted)
				last.missing = true
			}
		case last.missing || info.Size() != last.size || !info.ModTime().Equal(last.modified):
			note(last.resourceID, interaction.ActionModified)
			last.missing, last.size, last.modified = false, info.Size(), info.ModTime()
		}
		p.targets[name] = last
	}
	return seen
}

// Close implements interaction.Watcher.
func (p *Poller) Close() error { return nil }

func origin(process string) interaction.Origin {
	return interaction.Origin{Integration: "agent", Process: process}
}
