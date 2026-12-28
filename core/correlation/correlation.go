// Package correlation scores a group of related events. It does not decide what
// is related: the caller groups events, and must never do so merely because
// they happened close together.
//
// A score is an aid to investigation, not proof of malicious intent.
package correlation

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"dsf.local/dsf/core/contracts"
)

// Indicator is a behaviour the rules look for.
type Indicator string

// Indicators.
const (
	DecoyAccess     Indicator = "decoy_access"
	MultipleDecoys  Indicator = "multiple_decoys"
	CanaryUse       Indicator = "canary_use"
	PathTraversal   Indicator = "path_traversal"
	Enumeration     Indicator = "enumeration"
	RepeatedProbing Indicator = "repeated_probing"
	maxEvidence               = 20
	maxRules                  = 32
	maxWindow                 = 7 * 24 * time.Hour
)

var indicators = []Indicator{DecoyAccess, MultipleDecoys, CanaryUse, PathTraversal, Enumeration, RepeatedProbing}

// Priority of an incident.
type Priority string

// Priorities, lowest first.
const (
	PriorityLow      Priority = "low"
	PriorityMedium   Priority = "medium"
	PriorityHigh     Priority = "high"
	PriorityCritical Priority = "critical"
)

// Rank orders priorities; an unknown one ranks below all.
func (p Priority) Rank() int {
	return slices.Index([]Priority{PriorityLow, PriorityMedium, PriorityHigh, PriorityCritical}, p) + 1
}

// Rule raises the priority when all its indicators are present.
type Rule struct {
	Name     string      `json:"name"`
	All      []Indicator `json:"all"`
	Priority Priority    `json:"priority"`
}

// Policy is a project's correlation configuration.
type Policy struct {
	// WindowSeconds is how long after its latest event a group stays open.
	WindowSeconds int               `json:"window_seconds"`
	Weights       map[Indicator]int `json:"weights"`
	// EnumerationCount distinct decoys within EnumerationSeconds.
	EnumerationCount   int `json:"enumeration_count"`
	EnumerationSeconds int `json:"enumeration_seconds"`
	// ProbingCount interactions with one decoy.
	ProbingCount int `json:"probing_count"`
	// IncidentThreshold is the score at which an incident is opened.
	IncidentThreshold int    `json:"incident_threshold"`
	MediumScore       int    `json:"medium_score"`
	HighScore         int    `json:"high_score"`
	CriticalScore     int    `json:"critical_score"`
	Rules             []Rule `json:"rules"`
}

// Default returns the policy of a project that has not set one.
func Default() Policy {
	return Policy{
		WindowSeconds: 1800,
		Weights: map[Indicator]int{DecoyAccess: 20, MultipleDecoys: 15, CanaryUse: 35, PathTraversal: 25,
			Enumeration: 10, RepeatedProbing: 10},
		EnumerationCount: 4, EnumerationSeconds: 60, ProbingCount: 20,
		IncidentThreshold: 35, MediumScore: 35, HighScore: 50, CriticalScore: 85,
		Rules: []Rule{{Name: "decoys explored and a canary used", All: []Indicator{MultipleDecoys, CanaryUse},
			Priority: PriorityHigh}},
	}
}

// Window returns how long a group stays open.
func (p Policy) Window() time.Duration {
	return time.Duration(p.WindowSeconds) * time.Second
}

// Validate reports the first setting that is out of range.
func (p Policy) Validate() error {
	switch {
	case p.WindowSeconds < 60 || p.Window() > maxWindow:
		return errors.New("window_seconds must be between 60 and 604800")
	case p.EnumerationCount < 2 || p.EnumerationCount > 1000:
		return errors.New("enumeration_count must be between 2 and 1000")
	case p.EnumerationSeconds < 1 || p.EnumerationSeconds > p.WindowSeconds:
		return errors.New("enumeration_seconds must be between 1 and window_seconds")
	case p.ProbingCount < 2 || p.ProbingCount > 100_000:
		return errors.New("probing_count must be between 2 and 100000")
	case p.IncidentThreshold < 1 || p.IncidentThreshold > 100:
		return errors.New("incident_threshold must be between 1 and 100")
	case p.MediumScore < 0 || p.HighScore < p.MediumScore || p.CriticalScore < p.HighScore || p.CriticalScore > 101:
		return errors.New("scores must satisfy 0 <= medium <= high <= critical <= 101")
	case len(p.Rules) > maxRules:
		return errors.New("at most 32 rules")
	}
	for indicator, weight := range p.Weights {
		if !slices.Contains(indicators, indicator) {
			return errors.New("weights: unknown indicator")
		}
		if weight < 0 || weight > 100 {
			return errors.New("weights must be between 0 and 100")
		}
	}
	for _, rule := range p.Rules {
		if rule.Name == "" || len(rule.Name) > 100 || len(rule.All) == 0 || len(rule.All) > len(indicators) {
			return errors.New("each rule needs a name of at most 100 bytes and at least one indicator")
		}
		for _, indicator := range rule.All {
			if !slices.Contains(indicators, indicator) {
				return errors.New("rules: unknown indicator")
			}
		}
		if rule.Priority.Rank() == 0 {
			return errors.New("rules: unknown priority")
		}
	}
	return nil
}

// Signal is what correlation needs of one event.
type Signal struct {
	EventID    string
	Type       contracts.EventType
	ResourceID string
	Kind       string // decoy kind, if known
	At         time.Time
	Repeated   int // further identical observations the event stands for
}

// Contribution is one indicator's share of a score, with its evidence.
type Contribution struct {
	Indicator   Indicator `json:"indicator"`
	Points      int       `json:"points"`
	Explanation string    `json:"explanation"`
	EventIDs    []string  `json:"event_ids"`
}

// Assessment is the result of evaluating one group.
type Assessment struct {
	Score         int            `json:"score"` // 0 to 100
	Priority      Priority       `json:"priority"`
	Contributions []Contribution `json:"contributions"`
	Rules         []string       `json:"rules,omitempty"` // names of rules that matched
	// Incident says the group deserves one.
	Incident bool `json:"incident"`
}

func isDecoy(s Signal) bool {
	return s.ResourceID != "" && s.Kind != "notice" && strings.HasPrefix(string(s.Type), "decoy.")
}

// Evaluate scores a group of events. Each indicator counts once, however many
// events show it, and an event ID given twice counts once.
func Evaluate(signals []Signal, p Policy) Assessment {
	signals = slices.Clone(signals)
	slices.SortStableFunc(signals, func(a, b Signal) int {
		return cmp.Or(a.At.Compare(b.At), cmp.Compare(a.EventID, b.EventID))
	})
	seen := make(map[string]bool, len(signals))
	signals = slices.DeleteFunc(signals, func(s Signal) bool {
		duplicate := seen[s.EventID]
		seen[s.EventID] = true
		return duplicate
	})

	var decoys, canaries, traversals []string
	var decoySignals []Signal
	distinct := make(map[string]bool)
	perResource := make(map[string]int)
	probed := make(map[string][]string)
	for _, s := range signals {
		switch {
		case isDecoy(s):
			decoys = append(decoys, s.EventID)
			decoySignals = append(decoySignals, s)
			distinct[s.ResourceID] = true
			perResource[s.ResourceID] += 1 + s.Repeated
			probed[s.ResourceID] = append(probed[s.ResourceID], s.EventID)
		case s.Type == contracts.CredentialUsageAttempted || s.Type == contracts.CredentialUsageConfirmed:
			canaries = append(canaries, s.EventID)
		case s.Type == contracts.FilesystemPathTraversal:
			traversals = append(traversals, s.EventID)
		}
	}

	out := Assessment{Contributions: []Contribution{}}
	present := make(map[Indicator]bool)
	add := func(indicator Indicator, explanation string, evidence []string) {
		present[indicator] = true
		points := p.Weights[indicator]
		out.Score += points
		out.Contributions = append(out.Contributions, Contribution{indicator, points, explanation,
			slices.Clone(evidence[:min(len(evidence), maxEvidence)])})
	}
	if len(decoys) > 0 {
		add(DecoyAccess, "a decoy was touched", decoys)
	}
	if len(distinct) > 1 {
		add(MultipleDecoys, fmt.Sprintf("%d different decoys were touched", len(distinct)), decoys)
	}
	if len(canaries) > 0 {
		add(CanaryUse, "a canary credential was submitted", canaries)
	}
	if len(traversals) > 0 {
		add(PathTraversal, "a path traversal attempt was reported", traversals)
	}
	if count, evidence := burst(decoySignals, time.Duration(p.EnumerationSeconds)*time.Second); count >= p.EnumerationCount {
		add(Enumeration, fmt.Sprintf("%d different decoys within %d seconds", count, p.EnumerationSeconds), evidence)
	}
	busiest := ""
	for id, n := range perResource {
		if n >= p.ProbingCount && (busiest == "" || n > perResource[busiest] || n == perResource[busiest] && id < busiest) {
			busiest = id
		}
	}
	if busiest != "" {
		add(RepeatedProbing, fmt.Sprintf("one decoy was touched %d times", perResource[busiest]), probed[busiest])
	}
	out.Score = min(out.Score, 100)

	switch {
	case out.Score >= p.CriticalScore:
		out.Priority = PriorityCritical
	case out.Score >= p.HighScore:
		out.Priority = PriorityHigh
	case out.Score >= p.MediumScore:
		out.Priority = PriorityMedium
	default:
		out.Priority = PriorityLow
	}
	for _, rule := range p.Rules {
		matched := !slices.ContainsFunc(rule.All, func(i Indicator) bool { return !present[i] })
		if !matched {
			continue
		}
		out.Rules = append(out.Rules, rule.Name)
		if rule.Priority.Rank() > out.Priority.Rank() {
			out.Priority = rule.Priority
		}
	}
	out.Incident = len(signals) > 0 && (out.Score >= p.IncidentThreshold || len(out.Rules) > 0)
	return out
}

// burst returns the most distinct resources seen within any window of the
// time-ordered signals, and the events of that window.
func burst(signals []Signal, window time.Duration) (int, []string) {
	best, from, to := 0, 0, 0
	counts := make(map[string]int)
	start := 0
	for end, s := range signals {
		counts[s.ResourceID]++
		for s.At.Sub(signals[start].At) > window {
			old := signals[start].ResourceID
			if counts[old]--; counts[old] == 0 {
				delete(counts, old)
			}
			start++
		}
		if len(counts) > best {
			best, from, to = len(counts), start, end+1
		}
	}
	var ids []string
	for _, s := range signals[from:to] {
		ids = append(ids, s.EventID)
	}
	return best, ids
}
