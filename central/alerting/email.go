package alerting

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

// SMTP is the mail server.
type SMTP struct {
	Host     string
	Port     int
	From     string
	Username string
	Password string
	// TLS is "starttls" (default), "implicit" or "none". Without TLS only a
	// loopback server is allowed.
	TLS string
}

// Validate reports the first bad setting.
func (c SMTP) Validate() error {
	ip := net.ParseIP(c.Host)
	switch {
	case c.Host == "" || c.Port < 1 || c.Port > 65535:
		return errors.New("smtp: host and port are required")
	case c.From == "" || strings.ContainsAny(c.From, "\r\n<> "):
		return errors.New("smtp: from must be a plain address")
	case c.TLS != "" && c.TLS != "starttls" && c.TLS != "implicit" && c.TLS != "none":
		return errors.New("smtp: tls must be starttls, implicit or none")
	case c.TLS == "none" && c.Host != "localhost" && (ip == nil || !ip.IsLoopback()):
		return errors.New("smtp: tls none is only for a loopback server")
	}
	return nil
}

func (c SMTP) send(ctx context.Context, to string, m Message) error {
	if strings.ContainsAny(to, "\r\n<> ") {
		return errors.New("smtp: bad recipient")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*timeout)
	defer cancel()
	address := net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	config := &tls.Config{ServerName: c.Host, MinVersion: tls.VersionTLS12}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		return fmt.Errorf("smtp: %w", err)
	}
	defer conn.Close() // Quit reports what matters
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return fmt.Errorf("smtp: %w", err)
	}
	if c.TLS == "implicit" {
		conn = tls.Client(conn, config)
	}
	client, err := smtp.NewClient(conn, c.Host)
	if err != nil {
		return fmt.Errorf("smtp: %w", err)
	}
	if c.TLS == "" || c.TLS == "starttls" {
		// Refuse to continue in the clear if the server cannot upgrade.
		if err := client.StartTLS(config); err != nil {
			return fmt.Errorf("smtp: starttls: %w", err)
		}
	}
	if c.Username != "" {
		if err := client.Auth(smtp.PlainAuth("", c.Username, c.Password, c.Host)); err != nil {
			return fmt.Errorf("smtp: auth: %w", err)
		}
	}
	if err := client.Mail(c.From); err != nil {
		return fmt.Errorf("smtp: %w", err)
	}
	if err := client.Rcpt(to); err != nil {
		return fmt.Errorf("smtp: %w", err)
	}
	body, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp: %w", err)
	}
	oneLine := strings.NewReplacer("\r", " ", "\n", " ")
	subject := oneLine.Replace(fmt.Sprintf("DSF %s incident: %s", m.Priority, m.Title))
	_, err = fmt.Fprintf(body, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@dsf>\r\n"+
		"Auto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n",
		c.From, to, mime.QEncoding.Encode("utf-8", subject), time.Now().UTC().Format(time.RFC1123Z), m.ID,
		strings.ReplaceAll(m.text(), "\n", "\r\n"))
	if err := errors.Join(err, body.Close()); err != nil {
		return fmt.Errorf("smtp: %w", err)
	}
	return client.Quit()
}
