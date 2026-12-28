// Command dsf-agent runs the DSF Local Agent and controls a running one.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"dsf.local/dsf/agent/daemon"
	"dsf.local/dsf/core/config"
	"dsf.local/dsf/core/logging"
)

const usage = `usage: dsf-agent <command> -config dsf.json [arguments]

  run                         run the agent
  status                      show health; exits 1 when degraded
  decoys list                 list decoy sets
  decoys create [blueprint]   create a set (default: the decoy maze)
  decoys retire <set id>      retire a set
  canary issue <type>         new canary to plant; prints the value once
  canary rotate <id>          new value for a canary
  canary revoke <id>          end a canary's use
  enroll -server URL -name NAME -token-file FILE [-ca-file FILE]
                              register with a server; the enrolment token is
                              read from standard input
  version

Every command except run, enroll and version talks to the running agent.`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "dsf-agent:", err)
		os.Exit(1)
	}
}

var errDegraded = errors.New("the agent is degraded")

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	command, args := args[0], args[1:]
	if command == "version" {
		_, err := fmt.Fprintln(stdout, daemon.Version)
		return err
	}
	if command == "enroll" {
		return enroll(ctx, args, stdin, stdout, stderr)
	}
	if (command == "decoys" || command == "canary") && len(args) > 0 {
		command, args = command+" "+args[0], args[1:]
	}

	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("config", "", "configuration file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *path == "" {
		return errors.New("-config is required")
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	argument := func() (string, error) {
		if flags.NArg() != 1 {
			return "", errors.New(usage)
		}
		return flags.Arg(0), nil
	}
	call := func(method, endpoint string, body []byte) error {
		return request(ctx, cfg, method, endpoint, body, stdout)
	}

	switch command {
	case "run":
		return serve(ctx, cfg, stderr)
	case "status":
		return call(http.MethodGet, "/v1/health", nil)
	case "decoys list":
		return call(http.MethodGet, "/v1/decoys", nil)
	case "decoys create":
		var blueprint []byte
		if flags.NArg() > 0 {
			if blueprint, err = os.ReadFile(flags.Arg(0)); err != nil {
				return err
			}
		}
		return call(http.MethodPost, "/v1/decoys", blueprint)
	}

	name, err := argument()
	if err != nil {
		return err
	}
	switch command {
	case "decoys retire":
		return call(http.MethodPost, "/v1/decoys/"+url.PathEscape(name)+"/retire", nil)
	case "canary issue":
		body, err := json.Marshal(map[string]string{"type": name})
		if err != nil {
			return err
		}
		return call(http.MethodPost, "/v1/canaries", body)
	case "canary rotate":
		return call(http.MethodPost, "/v1/canaries/"+url.PathEscape(name)+"/rotate", nil)
	case "canary revoke":
		return call(http.MethodPost, "/v1/canaries/"+url.PathEscape(name)+"/revoke", nil)
	}
	return errors.New(usage)
}

func serve(ctx context.Context, cfg config.Config, stderr io.Writer) error {
	log, err := logging.New(stderr, cfg.Logging.Level, cfg.Logging.Format)
	if err != nil {
		return err
	}
	agent, err := daemon.Start(cfg, log)
	if err != nil {
		return err
	}
	<-ctx.Done()
	log.Info("agent stopping")
	return agent.Close()
}

// request calls the running agent through its admin socket.
func request(ctx context.Context, cfg config.Config, method, endpoint string, body []byte, stdout io.Writer) error {
	socket := daemon.AdminSocketPath(cfg)
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", socket)
		},
	}}
	req, err := http.NewRequestWithContext(ctx, method, "http://agent"+endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	response, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("is the agent running? %w", err)
	}
	defer response.Body.Close() // the whole body is read below
	data, err := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	if err != nil {
		return err
	}
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, data, "", "  "); err != nil {
		return fmt.Errorf("unexpected answer (%s)", response.Status)
	}
	if _, err := stdout.Write(pretty.Bytes()); err != nil {
		return err
	}
	if response.StatusCode >= 300 {
		return fmt.Errorf("request failed (%s)", response.Status)
	}
	var health struct{ Status string }
	if endpoint == "/v1/health" && json.Unmarshal(data, &health) == nil && health.Status != "ok" {
		return errDegraded
	}
	return nil
}
