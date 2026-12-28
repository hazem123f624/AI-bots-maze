// Package performance measures the server and the agent under load. It is run
// on request: make load. Results describe one machine; see
// docs/development/PERFORMANCE.md.
package performance

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"dsf.local/dsf/central/servertest"
	"dsf.local/dsf/central/testdb"
)

func TestMain(m *testing.M) { testdb.Main(m) }

func enabled(t *testing.T) {
	t.Helper()
	if os.Getenv("DSF_LOAD") == "" {
		t.Skip("set DSF_LOAD=1 to run load tests")
	}
}

func percentile(samples []time.Duration, p int) time.Duration {
	slices.Sort(samples)
	return samples[min(len(samples)-1, len(samples)*p/100)].Round(time.Millisecond / 10)
}

// Eight agents upload 100,000 events; then the lists are read.
func TestServerLoad(t *testing.T) {
	enabled(t)
	const agents, batches, size = 8, 50, 250
	s := servertest.Start(t, nil)
	owner, _ := s.Owner("Load", "owner@example.invalid")
	project := owner.Project("load")
	var fleet []servertest.Agent
	for i := range agents {
		fleet = append(fleet, owner.Enrol(project.ID, fmt.Sprint("agent-", i)))
	}

	var mu sync.Mutex
	var latencies []time.Duration
	var group sync.WaitGroup
	start := time.Now()
	for i, agent := range fleet {
		group.Go(func() {
			for b := range batches {
				records := make([]map[string]any, size)
				for n := range records {
					// A few hundred actors, so correlation has real groups.
					records[n] = agent.Event(fmt.Sprintf("evt_%d_%d_%d", i, b, n), "decoy.file.read",
						fmt.Sprint("res", (b+n)%20), fmt.Sprint("actor_", (b*size+n)%500), time.Now())
				}
				began := time.Now()
				if got := agent.Upload(records...); got.Accepted != size {
					t.Errorf("%+v", got)
				}
				mu.Lock()
				latencies = append(latencies, time.Since(began))
				mu.Unlock()
			}
		})
	}
	group.Wait()
	total := agents * batches * size
	ingested := time.Since(start)
	t.Logf("ingestion: %d events in %v = %.0f events/s; batch of %d: p50 %v, p95 %v", total,
		ingested.Round(time.Millisecond), float64(total)/ingested.Seconds(), size,
		percentile(latencies, 50), percentile(latencies, 95))

	for deadline := time.Now().Add(10 * time.Minute); ; time.Sleep(200 * time.Millisecond) {
		pending, err := s.Store.PendingProjects(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(pending) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("correlation did not finish")
		}
	}
	t.Logf("correlation: all events processed %v after the first upload = %.0f events/s",
		time.Since(start).Round(time.Millisecond), float64(total)/time.Since(start).Seconds())

	base := "/api/v1/projects/" + project.ID
	var opened struct {
		Items []struct{} `json:"items"`
	}
	owner.Do("GET", base+"/incidents?limit=200", nil, 200, &opened)
	if len(opened.Items) == 0 {
		t.Error("no incidents were opened: the correlation measured is not the real one")
	}
	for _, path := range []string{base + "/events?limit=50", base + "/events?limit=50&q=actor_7",
		base + "/incidents?limit=50", "/api/v1/overview"} {
		var samples []time.Duration
		for range 20 {
			began := time.Now()
			owner.Do("GET", path, nil, 200, nil)
			samples = append(samples, time.Since(began))
		}
		t.Logf("read %-60s p50 %v, p95 %v", strings.Replace(path, project.ID, "{p}", 1),
			percentile(samples, 50), percentile(samples, 95))
	}
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	t.Logf("server and load generator together: %d MiB obtained from the system", memory.Sys>>20)
}

// cpuAndMemory reads a process's CPU time and resident size from /proc.
func cpuAndMemory(t *testing.T, pid int) (time.Duration, int) {
	t.Helper()
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
	user, _ := strconv.Atoi(fields[11])
	system, _ := strconv.Atoi(fields[12])
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatal(err)
	}
	resident := 0
	for _, line := range strings.Split(string(status), "\n") {
		if rest, found := strings.CutPrefix(line, "VmRSS:"); found {
			resident, _ = strconv.Atoi(strings.Fields(rest)[0])
		}
	}
	// Linux counts CPU time in hundredths of a second.
	return time.Duration(user+system) * 10 * time.Millisecond, resident / 1024
}

func size(dir string) (total int64) {
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if info, err := d.Info(); err == nil {
				total += info.Size()
			}
		}
		return nil
	})
	return total
}

// The real agent: idle cost, then 20,000 events from applications with the
// server slow to accept, then delivery.
func TestAgentLoad(t *testing.T) {
	enabled(t)
	if runtime.GOOS != "linux" {
		t.Skip("reads /proc")
	}
	var received sync.Map
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Events []struct {
				Event struct {
					EventID string `json:"event_id"`
				} `json:"event"`
			} `json:"events"`
		}
		if json.NewDecoder(r.Body).Decode(&body) == nil {
			for _, e := range body.Events {
				received.Store(e.Event.EventID, true)
			}
		}
		_, _ = w.Write([]byte(`{"protocol_version":"1.0"}`))
	}))
	defer web.Close()
	base, err := os.MkdirTemp("", "dsf")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(base)
	binary := filepath.Join(base, "dsf-agent")
	build := exec.Command("go", "build", "-o", binary, "../../agent/cmd/dsf-agent")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	token := filepath.Join(base, "token")
	if err := os.WriteFile(token, []byte("t"), 0o600); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(base, "dsf.json")
	data := filepath.Join(base, "data")
	content := fmt.Sprintf(`{"project_id":"p1","agent_id":"a1","decoys":{"data_dir":%q},
		"sync":{"server_url":%q,"token_file":%q,"interval":"1s","batch_size":500}}`, data, web.URL, token)
	if err := os.WriteFile(config, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	agent := exec.CommandContext(ctx, binary, "run", "-config", config)
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		_ = agent.Wait() // killed: the error is expected
	}()
	socket := filepath.Join(data, "run", "agent.sock")
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 8,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", socket)
		}}}
	servertest.Eventually(t, "the agent", func() bool {
		response, err := client.Get("http://agent/v1/health")
		if err != nil {
			return false
		}
		response.Body.Close()
		return true
	})
	if out, err := exec.Command(binary, "decoys", "create", "-config", config).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	time.Sleep(2 * time.Second)
	cpu, resident := cpuAndMemory(t, agent.Process.Pid)
	time.Sleep(10 * time.Second)
	idle, _ := cpuAndMemory(t, agent.Process.Pid)
	t.Logf("idle, watching one decoy set: %.2f%% of one CPU, %d MiB resident", (idle-cpu).Seconds()*10, resident)

	const workers, requests, batch = 4, 500, 10
	var mu sync.Mutex
	var latencies []time.Duration
	var peak int
	var group sync.WaitGroup
	cpu, _ = cpuAndMemory(t, agent.Process.Pid)
	start := time.Now()
	for w := range workers {
		group.Go(func() {
			for i := range requests {
				list := make([]map[string]any, batch)
				for n := range list {
					list[n] = map[string]any{"event_id": fmt.Sprintf("evt_%d_%d_%d", w, i, n), "schema_version": "1.0",
						"project_id": "p1", "agent_id": "a1", "event_type": "decoy.file.read", "severity": "high",
						"resource_id": "r", "timestamp": time.Now().UTC().Format(time.RFC3339Nano),
						"source": map[string]any{"integration": "load"}}
				}
				body, err := json.Marshal(map[string]any{"events": list})
				if err != nil {
					t.Error(err)
					return
				}
				began := time.Now()
				response, err := client.Post("http://agent/v1/events", "application/json", bytes.NewReader(body))
				if err != nil {
					t.Error(err)
					return
				}
				response.Body.Close()
				took := time.Since(began)
				mu.Lock()
				latencies = append(latencies, took)
				mu.Unlock()
				if response.StatusCode != http.StatusOK {
					t.Error(response.Status)
					return
				}
				if i%50 == 0 {
					_, now := cpuAndMemory(t, agent.Process.Pid)
					mu.Lock()
					peak = max(peak, now)
					mu.Unlock()
				}
			}
		})
	}
	group.Wait()
	total := workers * requests * batch
	took := time.Since(start)
	after, _ := cpuAndMemory(t, agent.Process.Pid)
	t.Logf("local API: %d events stored durably in %v = %.0f events/s; request of %d: p50 %v, p95 %v", total,
		took.Round(time.Millisecond), float64(total)/took.Seconds(), batch,
		percentile(latencies, 50), percentile(latencies, 95))
	t.Logf("under load: %.0f%% of one CPU, peak %d MiB resident, %d MiB of state on disk",
		100*(after-cpu).Seconds()/took.Seconds(), peak, size(filepath.Join(data, "state"))>>20)
	servertest.Eventually(t, "delivery", func() bool {
		count := 0
		received.Range(func(_, _ any) bool { count++; return true })
		return count >= total
	})
	t.Logf("delivery: all %d events at the server %v after the first was submitted", total,
		time.Since(start).Round(time.Millisecond))
}
