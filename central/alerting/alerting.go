// Package alerting delivers notifications about incidents to email, Slack,
// Discord and webhooks. Messages describe the incident; they never hold a
// credential value, an address or a secret.
package alerting

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"dsf.local/dsf/central/auth"
	"dsf.local/dsf/central/store"
)

// MaxAttempts is how often a delivery is tried before it is given up.
const MaxAttempts = 8

const (
	timeout   = 10 * time.Second
	lease     = 2 * time.Minute
	batchSize = 20
)

// Options configures delivery.
type Options struct {
	Store  *store.Store
	Sealer *auth.Sealer
	Log    *slog.Logger
	// AllowPrivate permits destinations on private and loopback addresses, and
	// plain HTTP to them. It is for self-hosted receivers: it lets whoever can
	// write alert rules reach the server's network.
	AllowPrivate bool
	// SMTP enables email.
	SMTP *SMTP
	// PublicURL of the dashboard, used for links.
	PublicURL string
	// RetryBase is the first retry delay; it doubles up to an hour.
	RetryBase time.Duration
}

// Sender delivers.
type Sender struct {
	options Options
	client  *http.Client
}

// New returns a sender.
func New(options Options) *Sender {
	if options.Log == nil {
		options.Log = slog.New(slog.DiscardHandler)
	}
	if options.RetryBase <= 0 {
		options.RetryBase = 30 * time.Second
	}
	s := &Sender{options: options}
	dialer := &net.Dialer{Timeout: timeout, Control: s.checkAddress}
	s.client = &http.Client{
		Timeout: timeout,
		// No proxy: it would resolve names itself and defeat the address check.
		Transport: &http.Transport{DialContext: dialer.DialContext, TLSHandshakeTimeout: timeout},
		// A redirect could point anywhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return s
}

var errAddress = errors.New("address not allowed")

// reserved are ranges that pass for global but lead somewhere internal: shared
// and benchmarking space, and IPv6 forms that carry an IPv4 address inside.
var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2001::/32"),
}

func publicAddress(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() &&
		!slices.ContainsFunc(reserved, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// checkAddress sees the address actually dialled, after name resolution, so a
// name cannot resolve to one thing when checked and another when used.
func (s *Sender) checkAddress(_, address string, _ syscall.RawConn) error {
	if s.options.AllowPrivate {
		return nil
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !publicAddress(ap.Addr()) {
		return errAddress
	}
	return nil
}

// CheckTarget validates a destination when a rule is created.
func (s *Sender) CheckTarget(channel, target string) error {
	if channel == "email" {
		if s.options.SMTP == nil {
			return errors.New("this server has no email configured")
		}
		address, err := mail.ParseAddress(target)
		if err != nil || address.Address != target || len(target) > 254 {
			return errors.New("target must be an email address")
		}
		return nil
	}
	u, err := url.Parse(target)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("target must be an https URL without credentials")
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && s.options.AllowPrivate:
	default:
		return errors.New("target must be an https URL")
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil && !publicAddress(ip) && !s.options.AllowPrivate {
		return errors.New("target must be a public address")
	}
	if strings.EqualFold(u.Hostname(), "localhost") && !s.options.AllowPrivate {
		return errors.New("target must be a public address")
	}
	hosts := map[string][]string{"slack": {"hooks.slack.com"}, "discord": {"discord.com", "discordapp.com"}}[channel]
	if hosts != nil && !s.options.AllowPrivate && !slices.Contains(hosts, strings.ToLower(u.Hostname())) {
		return fmt.Errorf("a %s webhook must be on %s", channel, strings.Join(hosts, " or "))
	}
	return nil
}

// Run delivers until ctx ends.
func (s *Sender) Run(ctx context.Context, interval time.Duration, wake <-chan struct{}) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if _, err := s.Once(ctx); err != nil && ctx.Err() == nil {
			s.options.Log.Error("delivering notifications", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-wake:
		}
	}
}

// Once attempts every due delivery, up to a batch, and returns how many it
// tried.
func (s *Sender) Once(ctx context.Context) (int, error) {
	due, err := s.options.Store.ClaimDeliveries(ctx, batchSize, lease)
	if err != nil {
		return 0, err
	}
	// Together, so that slow destinations cannot outlast the lease and have
	// another server send the same notification.
	failures := make([]error, len(due))
	var group sync.WaitGroup
	for i, d := range due {
		group.Go(func() { failures[i] = s.attempt(ctx, d) })
	}
	group.Wait()
	return len(due), errors.Join(failures...)
}

// attempt delivers one notification and records how it went.
func (s *Sender) attempt(ctx context.Context, d store.Delivery) error {
	reason, permanent := s.deliver(ctx, d)
	switch {
	case ctx.Err() != nil:
		return nil // the lease will expire and another try follows
	case reason == "":
		return s.options.Store.Delivered(ctx, d.ID)
	case permanent || d.Attempts >= MaxAttempts:
		s.options.Log.Warn("notification given up", "notification_id", d.ID, "channel", d.Channel, "reason", reason)
		return s.options.Store.Failed(ctx, d.ID, reason, 0)
	}
	return s.options.Store.Failed(ctx, d.ID, reason, min(s.options.RetryBase<<min(d.Attempts-1, 12), time.Hour))
}

// Message is what a webhook receives.
type Message struct {
	Type        string    `json:"type"`
	ID          string    `json:"notification_id"`
	Project     string    `json:"project"`
	ProjectID   string    `json:"project_id"`
	IncidentID  string    `json:"incident_id"`
	Title       string    `json:"title"`
	Priority    string    `json:"priority"`
	Score       int       `json:"score"`
	LastEventAt time.Time `json:"last_event_at"`
	URL         string    `json:"url,omitempty"`
}

func (s *Sender) message(d store.Delivery) Message {
	m := Message{Type: "incident", ID: d.ID, Project: d.Project, ProjectID: d.ProjectID, IncidentID: d.Incident,
		Title: d.Title, Priority: d.Priority, Score: d.Score, LastEventAt: d.LastEvent.UTC()}
	if s.options.PublicURL != "" {
		m.URL = strings.TrimSuffix(s.options.PublicURL, "/") + "/#/incidents/" + url.PathEscape(d.Incident)
	}
	return m
}

func (m Message) text() string {
	out := fmt.Sprintf("DSF %s incident in %s: %s (risk score %d of 100, an aid to investigation, not proof of intent).",
		m.Priority, m.Project, m.Title, m.Score)
	if m.URL != "" {
		out += "\n" + m.URL
	}
	return out
}

// deliver returns why it failed ("" on success) and whether trying again is
// pointless. The reason never quotes the destination.
func (s *Sender) deliver(ctx context.Context, d store.Delivery) (reason string, permanent bool) {
	target, err := s.options.Sealer.Open(d.Target)
	if err != nil {
		return "the destination cannot be decrypted", true
	}
	secret, err := s.options.Sealer.Open(d.Secret)
	if err != nil {
		return "the signing secret cannot be decrypted", true
	}
	message := s.message(d)
	if d.Channel == "email" {
		if s.options.SMTP == nil {
			return "email is not configured", true
		}
		if err := s.options.SMTP.send(ctx, target, message); err != nil {
			s.options.Log.Debug("email failed", "error", err)
			return "the mail server did not accept the message", false
		}
		return "", false
	}
	var body any = message
	switch d.Channel {
	case "slack":
		// Slack reads <...> as mentions and links.
		body = map[string]any{"text": strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(message.text())}
	case "discord":
		body = map[string]any{"content": message.text(), "allowed_mentions": map[string]any{"parse": []string{}}}
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return "the message cannot be encoded", true
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(encoded))
	if err != nil {
		return "the destination is not a valid URL", true
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "dsf-server")
	request.Header.Set("X-DSF-Notification", d.ID)
	if secret != "" {
		stamp := strconv.FormatInt(time.Now().Unix(), 10)
		request.Header.Set("X-DSF-Timestamp", stamp)
		request.Header.Set("X-DSF-Signature", Sign(secret, stamp, encoded))
	}
	response, err := s.client.Do(request)
	switch {
	case errors.Is(err, errAddress):
		return "the destination address is not allowed", true
	case err != nil:
		return "could not connect to the destination", false
	}
	_ = response.Body.Close() // only the status matters
	code := response.StatusCode
	switch {
	case code >= 200 && code < 300:
		return "", false
	case code == http.StatusRequestTimeout || code == http.StatusTooManyRequests || code >= 500:
		return fmt.Sprintf("the destination answered %d", code), false
	}
	return fmt.Sprintf("the destination answered %d", code), true
}

// Sign returns the signature of a webhook delivery: HMAC-SHA256 over the
// timestamp, a dot and the body. Receivers should also reject old timestamps.
func Sign(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}
