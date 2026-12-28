package compatibility

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"dsf.local/dsf/core/contracts"
)

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
}

// Every example application, run for real, records the same four things and
// answers as if nothing had happened.
func TestExampleApplications(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses Unix sockets")
	}
	examples := []struct {
		name, directory, installed string
		command                    func(port string) []string
	}{
		{"express", "../../examples/express", "node_modules/express",
			func(string) []string { return []string{"node", "server.js"} }},
		{"fastapi", "../../examples/fastapi", ".venv/bin/python",
			func(port string) []string {
				return []string{".venv/bin/python", "-B", "-m", "uvicorn", "main:app", "--port", port}
			}},
		{"laravel", "../../examples/laravel", "vendor/autoload.php",
			func(port string) []string { return []string{"php", "-S", "127.0.0.1:" + port, "public/index.php"} }},
	}
	for _, example := range examples {
		t.Run(example.name, func(t *testing.T) {
			if _, err := os.Stat(example.directory + "/" + example.installed); err != nil {
				t.Skip("dependencies are not installed: see the example's README")
			}
			s := startStack(t)
			port := freePort(t)
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			command := example.command(port)
			cmd := exec.CommandContext(ctx, command[0], command[1:]...)
			cmd.Dir = example.directory
			cmd.Env = append(os.Environ(), "PORT="+port, "DSF_AGENT_SOCKET="+s.socket, "DSF_ACTOR_KEY=test",
				"APP_ENV=local", "APP_DEBUG=false", "CACHE_STORE=array", "LOG_CHANNEL=stderr")
			var output bytes.Buffer
			cmd.Stdout, cmd.Stderr = &output, &output
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				cancel()
				_ = cmd.Wait() // killed: the error is expected
				if t.Failed() {
					t.Log(output.String())
				}
			}()
			base := "http://127.0.0.1:" + port
			for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
				if conn, err := net.Dial("tcp", "127.0.0.1:"+port); err == nil {
					conn.Close()
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("did not start")
				}
			}

			request := func(method, path, body, bearer string, want int) {
				t.Helper()
				req, err := http.NewRequest(method, base+path, strings.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Accept", "application/json")
				if bearer != "" {
					req.Header.Set("Authorization", "Bearer "+bearer)
				}
				response, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer response.Body.Close()
				answer, err := io.ReadAll(response.Body)
				if err != nil || response.StatusCode != want {
					t.Errorf("%s %s: %d %s (%v)", method, path, response.StatusCode, answer, err)
				}
				if strings.Contains(string(answer), s.canary.Value) {
					t.Errorf("%s echoes the canary", path)
				}
			}
			request("GET", "/admin/backup", "", "", 404)
			request("POST", "/login", `{"email":"a@example.invalid","password":"`+s.canary.Value+`"}`, "", 401)
			request("POST", "/login", `{"email":"a@example.invalid","password":"ordinary-password"}`, "", 401)
			request("GET", "/api/me", "", s.canary.Value, 401)
			request("GET", "/files?name=..%2F..%2Fetc%2Fpasswd", "", "", 404)
			request("GET", "/files?name=report.txt", "", "", 404)

			var types []string
			actors := map[string]bool{}
			for _, event := range s.wait(t, example.name+"-app", 4) {
				types = append(types, string(event.EventType))
				actors[event.Source.ActorRef] = true
			}
			slices.Sort(types)
			want := []string{
				string(contracts.CredentialUsageConfirmed), string(contracts.CredentialUsageConfirmed),
				string(contracts.DecoyFileAccessed), string(contracts.FilesystemPathTraversal),
			}
			if !slices.Equal(types, want) {
				t.Errorf("events %v", types)
			}
			if len(actors) != 1 {
				t.Errorf("actors %v", actors)
			}
		})
	}
}
