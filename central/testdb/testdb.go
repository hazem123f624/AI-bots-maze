// Package testdb runs a throwaway PostgreSQL server for tests.
//
// It uses DSF_TEST_DATABASE_URL if set (a server where the user may create
// databases). Otherwise it starts its own from the binaries in DSF_PG_BIN,
// ~/.local/pgsql-16 or /usr/lib/postgresql, listening on a Unix socket only.
package testdb

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"dsf.local/dsf/core/security"
)

var (
	server  string // URL of the maintenance database
	reason  string // why there is no server
	counter atomic.Int64
)

// Main runs the tests of a package with a server available.
func Main(m *testing.M) {
	stop := start()
	code := m.Run()
	stop()
	os.Exit(code)
}

func binaries() (string, bool) {
	candidates := []string{os.Getenv("DSF_PG_BIN")}
	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates, filepath.Join(home, ".local/pgsql-16/root/usr/lib/postgresql/16/bin"))
	}
	installed, _ := filepath.Glob("/usr/lib/postgresql/*/bin") // the pattern is valid
	for _, dir := range append(candidates, installed...) {
		if dir == "" {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, "pg_ctl")); err == nil {
			return dir, true
		}
	}
	return "", false
}

func start() (stop func()) {
	stop = func() {}
	if given := os.Getenv("DSF_TEST_DATABASE_URL"); given != "" {
		server = given
		return stop
	}
	bin, ok := binaries()
	if !ok {
		reason = "no PostgreSQL: set DSF_PG_BIN or DSF_TEST_DATABASE_URL"
		return stop
	}
	dir, err := os.MkdirTemp("", "dsfpg") // short: it holds the socket
	if err != nil {
		reason = err.Error()
		return stop
	}
	run := func(name string, args ...string) error {
		cmd := exec.Command(filepath.Join(bin, name), args...)
		// Libraries of an unpacked (not installed) PostgreSQL.
		cmd.Env = append(os.Environ(), "LD_LIBRARY_PATH="+filepath.Join(bin, "../../../x86_64-linux-gnu"))
		log, err := os.OpenFile(filepath.Join(dir, "tool.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		defer log.Close()
		cmd.Stdout, cmd.Stderr = log, log
		return cmd.Run()
	}
	data := filepath.Join(dir, "data")
	options := fmt.Sprintf("-k %s -c listen_addresses='' -c fsync=off -c jit=off -c max_connections=200", dir)
	if err := run("initdb", "-D", data, "-U", "dsf", "--auth=trust", "--no-locale", "-E", "UTF8"); err == nil {
		err = run("pg_ctl", "-D", data, "-o", options, "-l", filepath.Join(dir, "server.log"), "-w", "start")
		if err == nil {
			server = (&url.URL{Scheme: "postgres", User: url.User("dsf"), Path: "/postgres",
				RawQuery: "host=" + url.QueryEscape(dir)}).String()
			return func() {
				if err := run("pg_ctl", "-D", data, "-m", "immediate", "-w", "stop"); err != nil {
					fmt.Fprintln(os.Stderr, "testdb: stop:", err)
				}
				_ = os.RemoveAll(dir) // temporary
			}
		}
	}
	log, _ := os.ReadFile(filepath.Join(dir, "tool.log"))
	reason = "PostgreSQL did not start: " + string(log)
	_ = os.RemoveAll(dir)
	return stop
}

// New returns the URL of an empty database that is dropped after the test.
func New(t testing.TB) string {
	t.Helper()
	if server == "" {
		if os.Getenv("DSF_REQUIRE_DATABASE") != "" {
			t.Fatal(reason)
		}
		t.Skip(reason)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	name := fmt.Sprintf("test_%d_%s", counter.Add(1), security.NewID("")[:8])
	admin := func(statement string) error {
		conn, err := pgx.Connect(ctx, server)
		if err != nil {
			return err
		}
		defer conn.Close(ctx)
		_, err = conn.Exec(ctx, statement)
		return err
	}
	if err := admin("CREATE DATABASE " + name); err != nil {
		t.Fatalf("testdb: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := admin("DROP DATABASE " + name + " WITH (FORCE)"); err != nil {
			t.Error(err)
		}
	})
	u, err := url.Parse(server)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String()
}
