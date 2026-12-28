package server_test

import (
	"bytes"
	"context"
	"net/http"
	"testing"

	"dsf.local/dsf/central/processor"
	"dsf.local/dsf/central/servertest"
)

// FuzzIngest sends arbitrary bodies as an enrolled agent. Nothing an agent
// sends may cause a server error or stop correlation.
func FuzzIngest(f *testing.F) {
	s := servertest.Start(f, nil)
	owner, _ := s.Owner("Fuzz", "owner@example.invalid")
	agent := owner.Enrol(owner.Project("fuzz").ID, "agent")
	for _, seed := range []string{
		`{}`, `{"events":[]}`, `{"events":[{}]}`, `[`,
		`{"events":[{"event_id":"evt_00000001","metadata":{"repeated":-1e30,"credential_id":{}}}]}`,
	} {
		f.Add([]byte(seed), false)
	}
	f.Add([]byte(`{"status":"ok","inventory":{"decoys":[{"resource_id":"r","kind":"k","name":"n","status":"active"}]}}`), true)
	correlate := &processor.Processor{Store: s.Store}
	f.Fuzz(func(t *testing.T, body []byte, heartbeat bool) {
		path := "/api/v1/events/batch"
		if heartbeat {
			path = "/api/v1/agents/heartbeat"
		}
		request, err := http.NewRequest("POST", s.URL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+agent.Token)
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		// The rate limit answers 429; that is its job.
		if response.StatusCode >= 500 {
			t.Fatalf("%s", response.Status)
		}
		if _, err := correlate.Once(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
}
