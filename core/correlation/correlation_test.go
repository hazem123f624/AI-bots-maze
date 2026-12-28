package correlation

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"dsf.local/dsf/core/contracts"
)

var t0 = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

func read(id, resource string, after time.Duration) Signal {
	return Signal{EventID: id, Type: contracts.DecoyFileRead, ResourceID: resource, At: t0.Add(after)}
}

func canary(id string) Signal {
	return Signal{EventID: id, Type: contracts.CredentialUsageAttempted, ResourceID: "c", At: t0}
}

func found(a Assessment) []Indicator {
	var out []Indicator
	for _, c := range a.Contributions {
		out = append(out, c.Indicator)
	}
	return out
}

func TestScores(t *testing.T) {
	many := func(n int, step time.Duration) []Signal {
		var out []Signal
		for i := range n {
			out = append(out, read(fmt.Sprint("e", i), fmt.Sprint("r", i), time.Duration(i)*step))
		}
		return out
	}
	cases := map[string]struct {
		signals  []Signal
		score    int
		priority Priority
		incident bool
	}{
		"nothing":            {nil, 0, PriorityLow, false},
		"one read":           {[]Signal{read("a", "r1", 0)}, 20, PriorityLow, false},
		"same decoy twice":   {[]Signal{read("a", "r1", 0), read("b", "r1", time.Second)}, 20, PriorityLow, false},
		"duplicate event":    {[]Signal{canary("a"), canary("a")}, 35, PriorityMedium, true},
		"two decoys":         {[]Signal{read("a", "r1", 0), read("b", "r2", 0)}, 35, PriorityMedium, true},
		"canary alone":       {[]Signal{canary("a")}, 35, PriorityMedium, true},
		"explored then used": {[]Signal{read("a", "r1", 0), read("b", "r2", 0), canary("c")}, 70, PriorityHigh, true},
		"enumeration":        {many(5, time.Second), 45, PriorityMedium, true},
		"slow exploration":   {many(5, time.Hour), 35, PriorityMedium, true},
		"a notice": {[]Signal{{EventID: "n", Type: contracts.DecoyFileRead, ResourceID: "r", Kind: "notice"}},
			0, PriorityLow, false},
		"capped": {append(many(5, 0), canary("c"),
			Signal{EventID: "p", Type: contracts.FilesystemPathTraversal},
			Signal{EventID: "q", Type: contracts.DecoyFileRead, ResourceID: "r0", Repeated: 50}),
			100, PriorityCritical, true},
	}
	for name, c := range cases {
		a := Evaluate(c.signals, Default())
		if a.Score != c.score || a.Priority != c.priority || a.Incident != c.incident {
			t.Errorf("%s: %d %s %v %v", name, a.Score, a.Priority, a.Incident, found(a))
		}
	}
}

func TestContributionsExplainTheScore(t *testing.T) {
	a := Evaluate([]Signal{read("b", "r2", time.Second), read("a", "r1", 0), canary("c")}, Default())
	if !slices.Equal(found(a), []Indicator{DecoyAccess, MultipleDecoys, CanaryUse}) {
		t.Fatal(found(a))
	}
	var sum int
	for _, c := range a.Contributions {
		sum += c.Points
		if c.Explanation == "" || len(c.EventIDs) == 0 {
			t.Errorf("unexplained: %+v", c)
		}
	}
	if sum != a.Score || !slices.Equal(a.Contributions[0].EventIDs, []string{"a", "b"}) {
		t.Errorf("sum %d of %d, %+v", sum, a.Score, a.Contributions[0])
	}
	if len(a.Rules) != 1 {
		t.Errorf("rules %v", a.Rules)
	}
}

func TestPolicyValidation(t *testing.T) {
	if err := Default().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Policy){
		"window":    func(p *Policy) { p.WindowSeconds = 1 },
		"weight":    func(p *Policy) { p.Weights = map[Indicator]int{DecoyAccess: 101} },
		"indicator": func(p *Policy) { p.Weights = map[Indicator]int{"magic": 1} },
		"order":     func(p *Policy) { p.HighScore = 10 },
		"rule":      func(p *Policy) { p.Rules = []Rule{{Name: "x", All: []Indicator{"magic"}, Priority: "high"}} },
		"priority":  func(p *Policy) { p.Rules = []Rule{{Name: "x", All: []Indicator{CanaryUse}, Priority: "urgent"}} },
		"threshold": func(p *Policy) { p.IncidentThreshold = 0 },
	} {
		p := Default()
		change(&p)
		if p.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
