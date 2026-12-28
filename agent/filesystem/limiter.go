package filesystem

import (
	"sync"
	"time"

	"dsf.local/dsf/core/interaction"
)

// maxBursts bounds the memory of a Limiter.
const maxBursts = 10_000

// Limiter keeps a busy decoy from flooding the queue: the first observation of
// a kind passes at once, and identical ones during the window become a single
// summary when it ends.
type Limiter struct {
	window  time.Duration
	forward func(interaction.Observation)
	now     func() time.Time

	mu     sync.Mutex
	bursts map[burstKey]*burst
}

type burstKey struct {
	resourceID string
	action     interaction.Action
	actorRef   string
}

type burst struct {
	ends     time.Time
	repeated int
	latest   interaction.Observation
}

// NewLimiter returns a limiter passing observations to forward.
func NewLimiter(window time.Duration, forward func(interaction.Observation)) *Limiter {
	return &Limiter{window: window, forward: forward, now: time.Now, bursts: make(map[burstKey]*burst)}
}

// Observe takes one observation.
func (l *Limiter) Observe(o interaction.Observation) {
	now := l.now()
	if o.At.IsZero() {
		o.At = now
	}
	key := burstKey{o.ResourceID, o.Action, o.ActorRef}
	l.mu.Lock()
	b, ok := l.bursts[key]
	if ok && now.Before(b.ends) {
		b.repeated, b.latest = b.repeated+1, o
		l.mu.Unlock()
		return
	}
	var summary *interaction.Observation
	if ok {
		summary = b.summary()
	}
	// Beyond the bound, observations pass unsummarised rather than vanish.
	if ok || len(l.bursts) < maxBursts {
		l.bursts[key] = &burst{ends: now.Add(l.window)}
	}
	l.mu.Unlock()
	if summary != nil {
		l.forward(*summary)
	}
	l.forward(o)
}

func (b *burst) summary() *interaction.Observation {
	if b.repeated == 0 {
		return nil
	}
	o := b.latest
	o.Repeated = b.repeated
	return &o
}

// Flush reports the bursts whose window has ended, or all of them.
func (l *Limiter) Flush(all bool) {
	now := l.now()
	var due []interaction.Observation
	l.mu.Lock()
	for key, b := range l.bursts {
		if !all && now.Before(b.ends) {
			continue
		}
		if s := b.summary(); s != nil {
			due = append(due, *s)
		}
		delete(l.bursts, key)
	}
	l.mu.Unlock()
	for _, o := range due {
		l.forward(o)
	}
}
