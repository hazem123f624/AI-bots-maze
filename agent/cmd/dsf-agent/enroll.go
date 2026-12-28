package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// enroll exchanges an enrolment token for the agent's own token, which it
// writes to a new file only its owner can read.
func enroll(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) (err error) {
	flags := flag.NewFlagSet("enroll", flag.ContinueOnError)
	flags.SetOutput(stderr)
	server := flags.String("server", "", "server URL")
	label := flags.String("name", "", "name of this agent")
	tokenFile := flags.String("token-file", "", "file to create for the agent token")
	caFile := flags.String("ca-file", "", "CA certificate of the server, if private")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *server == "" || *label == "" || *tokenFile == "" {
		return errors.New("enroll needs -server, -name and -token-file")
	}
	u, err := url.Parse(*server)
	ip := net.IP(nil)
	if err == nil {
		ip = net.ParseIP(u.Hostname())
	}
	if err != nil || u.Host == "" || u.User != nil ||
		u.Scheme != "https" && (u.Scheme != "http" || ip == nil || !ip.IsLoopback()) {
		return errors.New("-server must be an https URL (http only to a loopback address)")
	}
	line, err := bufio.NewReader(io.LimitReader(stdin, 1024)).ReadString('\n')
	if err != nil && err != io.EOF {
		return fmt.Errorf("reading the enrolment token: %w", err)
	}
	enrolment := strings.TrimSpace(line)
	if enrolment == "" {
		return errors.New("give the enrolment token on standard input")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if *caFile != "" {
		pem, err := os.ReadFile(*caFile)
		if err != nil {
			return err
		}
		transport.TLSClientConfig.RootCAs = x509.NewCertPool()
		if !transport.TLSClientConfig.RootCAs.AppendCertsFromPEM(pem) {
			return errors.New("-ca-file holds no certificate")
		}
	}

	// Created first: a token must not be spent and then have nowhere to go.
	file, err := os.OpenFile(*tokenFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, file.Close())
		if err != nil {
			err = errors.Join(err, os.Remove(*tokenFile))
		}
	}()

	body, err := json.Marshal(map[string]string{"name": *label})
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimSuffix(*server, "/")+"/api/v1/agents/register", bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+enrolment)
	request.Header.Set("Content-Type", "application/json")
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close() // the whole body is read below
	var answer struct {
		AgentID   string `json:"agent_id"`
		ProjectID string `json:"project_id"`
		Token     string `json:"token"`
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusCreated || json.Unmarshal(data, &answer) != nil || answer.Token == "" {
		return fmt.Errorf("the server refused (%s): is the enrolment token unused and recent?", response.Status)
	}
	if _, err := fmt.Fprintln(file, answer.Token); err != nil {
		return err
	}
	snippet, err := json.MarshalIndent(map[string]any{
		"project_id": answer.ProjectID, "agent_id": answer.AgentID,
		"sync": map[string]string{"server_url": *server, "token_file": *tokenFile},
	}, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "enrolled. Put this in the agent configuration:\n%s\n", snippet)
	return err
}
