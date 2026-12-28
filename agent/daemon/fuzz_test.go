package daemon

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"dsf.local/dsf/core/config"
)

// Whatever an application sends, the agent answers with a client error or a
// result, never a fault of its own.
func FuzzLocalAPI(f *testing.F) {
	cfg := testConfig(f)
	cfg.Agent.Watch = false
	cfg.Storage.Retention = config.Default().Storage.Retention
	a := start(f, cfg)
	f.Cleanup(func() { stop(f, a) })
	handler := a.integrationAPI()

	f.Add("/v1/events", `{"events":[{"event_id":"evt_00000001"}]}`)
	f.Add("/v1/events", `{"events":[null,1,"x",[]]}`)
	f.Add("/v1/resources", `{"kind":"configuration","name":"../x"}`)
	f.Add("/v1/interactions", `{"resource_id":"r","action":"read","source":{"integration":"x"}}`)
	f.Add("/v1/canaries/check", `{"value":"DSF_SYNTHETIC_X","source":{"integration":"x"}}`)
	f.Add("/v1/canaries/check", `{"value":"v","used":true,"source":{"integration":"x","process":"\u0000"}}`)
	f.Fuzz(func(t *testing.T, path, body string) {
		switch path {
		case "/v1/events", "/v1/canaries/check", "/v1/resources", "/v1/interactions":
		default:
			return
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
		if w.Code != http.StatusOK && w.Code != http.StatusBadRequest && w.Code != http.StatusNotFound &&
			w.Code != http.StatusConflict {
			t.Errorf("%d: %s", w.Code, w.Body)
		}
	})
}
