// Package server wires the central server together.
package server

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"runtime"
	"strings"

	"dsf.local/dsf/central/alerting"
)

// Version of the server.
const Version = "1.0.0-rc.1"

// DatabaseURLVariable, if set, overrides database_url_file.
const DatabaseURLVariable = "DSF_DATABASE_URL"

// Config is the server's configuration file.
type Config struct {
	Listen string `json:"listen"`
	// DatabaseURLFile holds the PostgreSQL URL, which may contain a password.
	DatabaseURLFile string `json:"database_url_file"`
	TLSCertFile     string `json:"tls_cert_file"`
	TLSKeyFile      string `json:"tls_key_file"`
	// TLSTerminatedByProxy allows plain HTTP on a non-loopback address because
	// a proxy in front speaks TLS and sets X-Forwarded-For.
	TLSTerminatedByProxy bool `json:"tls_terminated_by_proxy"`
	// SecretKeyFile holds 64 hexadecimal characters; see "dsf-server keygen".
	// It encrypts alert destinations. Losing it loses them.
	SecretKeyFile string `json:"secret_key_file"`
	PublicURL     string `json:"public_url"`
	// DashboardDir is the built dashboard; empty serves the API only.
	DashboardDir         string      `json:"dashboard_dir"`
	AllowPrivateWebhooks bool        `json:"allow_private_webhooks"`
	SMTP                 *SMTPConfig `json:"smtp"`
}

// SMTPConfig enables email alerts.
type SMTPConfig struct {
	Host         string `json:"host"`
	Port         int    `json:"port"`
	From         string `json:"from"`
	Username     string `json:"username"`
	PasswordFile string `json:"password_file"`
	TLS          string `json:"tls"`
}

// DefaultListen is used when listen is not set.
const DefaultListen = "127.0.0.1:8443"

// LoadConfig reads and checks a configuration file. Unknown settings are
// errors.
func LoadConfig(name string) (Config, error) {
	var c Config
	data, err := os.ReadFile(name)
	if err != nil {
		return c, fmt.Errorf("config: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("config: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return c, errors.New("config: more than one JSON value")
	}
	if c.Listen == "" {
		c.Listen = DefaultListen
	}
	return c, c.Validate()
}

// Validate reports the first bad setting.
func (c Config) Validate() error {
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return errors.New("config: listen must be host:port")
	}
	ip := net.ParseIP(host)
	loopback := host == "localhost" || ip != nil && ip.IsLoopback()
	switch {
	case (c.TLSCertFile == "") != (c.TLSKeyFile == ""):
		return errors.New("config: set both tls_cert_file and tls_key_file, or neither")
	case c.TLSCertFile == "" && !loopback && !c.TLSTerminatedByProxy:
		return errors.New("config: serving a non-loopback address needs TLS (or tls_terminated_by_proxy)")
	case c.SecretKeyFile == "":
		return errors.New("config: secret_key_file is required")
	}
	if c.PublicURL != "" {
		u, err := url.Parse(c.PublicURL)
		if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
			return errors.New("config: public_url must be an http or https URL")
		}
	}
	if c.SMTP != nil {
		return c.SMTP.plain("").Validate()
	}
	return nil
}

func (s SMTPConfig) plain(password string) alerting.SMTP {
	return alerting.SMTP{Host: s.Host, Port: s.Port, From: s.From, Username: s.Username, Password: password, TLS: s.TLS}
}

// readSecret reads a one-line secret that only its owner may access.
func readSecret(name string) (string, error) {
	info, err := os.Stat(name)
	if err != nil {
		return "", err
	}
	// Container secrets are often world-readable inside a container that holds
	// nothing else, but writable by others is never right.
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
		return "", fmt.Errorf("%s: others may write it", name)
	}
	if !info.Mode().IsRegular() || info.Size() > 8192 {
		return "", fmt.Errorf("%s: not a small regular file", name)
	}
	data, err := os.ReadFile(name)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

// DatabaseURL returns the database to use.
func (c Config) DatabaseURL() (string, error) {
	if url := os.Getenv(DatabaseURLVariable); url != "" {
		return url, nil
	}
	if c.DatabaseURLFile == "" {
		return "", errors.New("config: set database_url_file or " + DatabaseURLVariable)
	}
	url, err := readSecret(c.DatabaseURLFile)
	if err != nil {
		return "", fmt.Errorf("config: database_url_file: %w", err)
	}
	return url, nil
}

func (c Config) secretKey() ([]byte, error) {
	text, err := readSecret(c.SecretKeyFile)
	if err != nil {
		return nil, fmt.Errorf("config: secret_key_file: %w", err)
	}
	key, err := hex.DecodeString(text)
	if err != nil || len(key) != 32 {
		return nil, errors.New("config: secret_key_file must hold 64 hexadecimal characters")
	}
	return key, nil
}
