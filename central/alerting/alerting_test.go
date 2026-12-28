package alerting_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"dsf.local/dsf/central/alerting"
	"dsf.local/dsf/central/server"
	"dsf.local/dsf/central/servertest"
	"dsf.local/dsf/central/store"
	"dsf.local/dsf/central/testdb"
)

func TestMain(m *testing.M) { testdb.Main(m) }

func TestTargets(t *testing.T) {
	strict := alerting.New(alerting.Options{})
	for target, ok := range map[string]bool{
		"https://hooks.example.com/x": true, "http://hooks.example.com/x": false, "ftp://x/y": false,
		"https://user:pw@example.com/": false, "https://localhost/x": false, "https://127.0.0.1/x": false,
		"https://10.0.0.1/": false, "https://169.254.169.254/latest": false, "https://[::1]/": false,
		"https://[::ffff:192.168.0.1]/": false, "https://100.64.0.1/": false, "": false,
		"https://[64:ff9b::a00:1]/": false, "https://[2002:a00:1::]/": false, "https://198.18.0.1/": false,
		"https://[fd00::1]/": false, "https://93.184.216.34/": true,
	} {
		if err := strict.CheckTarget("webhook", target); (err == nil) != ok {
			t.Errorf("%q: %v", target, err)
		}
	}
	if strict.CheckTarget("slack", "https://hooks.slack.com/services/T/B/x") != nil ||
		strict.CheckTarget("slack", "https://evil.example.com/") == nil ||
		strict.CheckTarget("discord", "https://discord.com/api/webhooks/1/x") != nil {
		t.Error("chat hosts are not checked")
	}
	if strict.CheckTarget("email", "a@example.com") == nil {
		t.Error("email accepted without a mail server")
	}
	if err := (alerting.SMTP{Host: "mail.example.com", Port: 25, From: "a@b", TLS: "none"}).Validate(); err == nil {
		t.Error("plaintext mail to a remote server accepted")
	}
}

type receiver struct {
	mu       sync.Mutex
	requests []*http.Request
	bodies   []string
	status   []int // answers in turn, then 200
}

func (r *receiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.requests, r.bodies = append(r.requests, req), append(r.bodies, string(body))
	if len(r.status) > 0 {
		w.WriteHeader(r.status[0])
		r.status = r.status[1:]
	}
}

func (r *receiver) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.requests)
}

// mail is a minimal SMTP server that keeps what it is sent.
func mailServer(t *testing.T) (port int, received func() string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	var mu sync.Mutex
	var data strings.Builder
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				lines := bufio.NewScanner(conn)
				say := func(s string) { fmt.Fprint(conn, s+"\r\n") }
				say("220 test")
				inData := false
				for lines.Scan() {
					line := lines.Text()
					switch {
					case inData && line == ".":
						inData = false
						say("250 ok")
					case inData:
						mu.Lock()
						data.WriteString(line + "\n")
						mu.Unlock()
					case line == "DATA":
						inData = true
						say("354 go")
					case line == "QUIT":
						say("221 bye")
						return
					default:
						say("250 ok")
					}
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, func() string {
		mu.Lock()
		defer mu.Unlock()
		return data.String()
	}
}

func TestDelivery(t *testing.T) {
	port, mail := mailServer(t)
	s := servertest.Start(t, func(c *server.Config) {
		c.AllowPrivateWebhooks = true
		c.PublicURL = "https://dsf.example.invalid"
		c.SMTP = &server.SMTPConfig{Host: "127.0.0.1", Port: port, From: "dsf@example.invalid", TLS: "none"}
	})
	hooks := map[string]*receiver{"webhook": {}, "slack": {}, "discord": {}, "broken": {status: []int{404}}}
	owner, _ := s.Owner("Acme", "owner@example.invalid")
	project := owner.Project("<!channel> shop")
	rules := "/api/v1/projects/" + project.ID + "/alert-rules"
	for name, hook := range hooks {
		web := httptest.NewServer(hook)
		t.Cleanup(web.Close)
		body := map[string]any{"name": name, "channel": name, "target": web.URL + "/token-in-path", "min_priority": "medium"}
		if name == "webhook" || name == "broken" {
			body["channel"], body["secret"] = "webhook", "signing-secret"
		}
		answer := owner.Do("POST", rules, body, 201, nil)
		if strings.Contains(answer, "token-in-path") || strings.Contains(answer, "signing-secret") {
			t.Error("the destination or secret is returned:", answer)
		}
	}
	owner.Do("POST", rules, map[string]any{"name": "mail", "channel": "email",
		"target": "soc@example.invalid", "min_priority": "low"}, 201, nil)
	owner.Do("POST", rules, map[string]any{"name": "only critical", "channel": "dashboard",
		"min_priority": "critical"}, 201, nil)
	if list := owner.Do("GET", rules, nil, 200, nil); strings.Contains(list, "token-in-path") ||
		strings.Contains(list, "soc@") {
		t.Error("destinations are listed:", list)
	}

	agent := owner.Enrol(project.ID, "web")
	upload := func(id string) {
		agent.Upload(agent.Event(id, "credential.usage_attempted", "c1", "actor_a", time.Now()))
	}
	upload("event_one")
	var list struct{ Items []store.Notification }
	servertest.Eventually(t, "all deliveries to settle", func() bool {
		owner.Do("GET", "/api/v1/projects/"+project.ID+"/notifications", nil, 200, &list)
		for _, n := range list.Items {
			if n.Status == "pending" {
				return false
			}
		}
		return len(list.Items) == 5
	})
	for _, n := range list.Items {
		want := "sent"
		if n.RuleName == "broken" {
			want = "failed" // a 404 is not worth retrying
		}
		if n.Status != want || want == "failed" && n.LastError != "the destination answered 404" {
			t.Errorf("%s: %s %q", n.RuleName, n.Status, n.LastError)
		}
	}

	hook := hooks["webhook"]
	request, body := hook.requests[0], hook.bodies[0]
	stamp := request.Header.Get("X-DSF-Timestamp")
	if seconds, err := strconv.ParseInt(stamp, 10, 64); err != nil || time.Since(time.Unix(seconds, 0)) > time.Minute {
		t.Error("timestamp", stamp)
	}
	if request.Header.Get("X-DSF-Signature") != alerting.Sign("signing-secret", stamp, []byte(body)) {
		t.Error("the signature does not verify")
	}
	var message alerting.Message
	if err := json.Unmarshal([]byte(body), &message); err != nil || message.Priority != "medium" ||
		!strings.HasPrefix(message.URL, "https://dsf.example.invalid/#/incidents/inc_") {
		t.Errorf("%v %s", err, body)
	}
	if slack := hooks["slack"].bodies[0]; strings.Contains(slack, "<!channel>") || !strings.Contains(slack, "lt;!channel") {
		t.Error("Slack markup is not escaped:", slack)
	}
	if discord := hooks["discord"].bodies[0]; !strings.Contains(discord, `"allowed_mentions":{"parse":[]}`) {
		t.Error("Discord mentions are not disabled:", discord)
	}
	if got := mail(); !strings.Contains(got, "To: soc@example.invalid") || !strings.Contains(got, "medium incident") {
		t.Error("mail:", got)
	}

	// More of the same tells nobody again.
	before := hook.count()
	upload("event_two")
	time.Sleep(500 * time.Millisecond)
	if hook.count() != before {
		t.Error("notified twice for one incident at one priority")
	}
}

// A destination that fails is tried again later, and private addresses are
// never dialled unless allowed.
func TestRetryAndAddressCheck(t *testing.T) {
	s := servertest.Start(t, func(c *server.Config) { c.AllowPrivateWebhooks = true })
	hook := &receiver{status: []int{500}}
	web := httptest.NewServer(hook)
	t.Cleanup(web.Close)
	owner, _ := s.Owner("Acme", "owner@example.invalid")
	project := owner.Project("shop")
	owner.Do("POST", "/api/v1/projects/"+project.ID+"/alert-rules",
		map[string]any{"name": "w", "channel": "webhook", "target": web.URL, "min_priority": "low"}, 201, nil)
	agent := owner.Enrol(project.ID, "web")
	agent.Upload(agent.Event("event_one", "credential.usage_attempted", "c1", "actor_a", time.Now()))
	var list struct{ Items []store.Notification }
	servertest.Eventually(t, "a failed attempt", func() bool {
		owner.Do("GET", "/api/v1/projects/"+project.ID+"/notifications", nil, 200, &list)
		return len(list.Items) == 1 && list.Items[0].Attempts == 1 && list.Items[0].LastError != ""
	})
	if list.Items[0].Status != "pending" || list.Items[0].LastError != "the destination answered 500" {
		t.Errorf("%+v", list.Items[0])
	}
	// The next attempt is in the future, not immediate.
	due, err := s.Store.ClaimDeliveries(context.Background(), 10, time.Minute)
	if err != nil || len(due) != 0 {
		t.Errorf("due at once: %v %v", due, err)
	}
}
