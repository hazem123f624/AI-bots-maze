package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"dsf.local/dsf/central/alerting"
	"dsf.local/dsf/central/api"
	"dsf.local/dsf/central/auth"
	"dsf.local/dsf/central/processor"
	"dsf.local/dsf/central/store"
)

const (
	processInterval = 2 * time.Second
	pruneInterval   = time.Hour
	shutdownGrace   = 10 * time.Second
)

// Server is a running central server.
type Server struct {
	listener net.Listener
	http     *http.Server
	store    *store.Store
	config   Config
	log      *slog.Logger

	cancel context.CancelFunc
	work   sync.WaitGroup
	failed chan error
	closed sync.Once
}

// Start opens the database, applies migrations and begins serving.
func Start(ctx context.Context, c Config, log *slog.Logger) (_ *Server, err error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	key, err := c.secretKey()
	if err != nil {
		return nil, err
	}
	sealer, err := auth.NewSealer(key)
	if err != nil {
		return nil, err
	}
	options := alerting.Options{Sealer: sealer, Log: log, AllowPrivate: c.AllowPrivateWebhooks, PublicURL: c.PublicURL}
	if c.SMTP != nil {
		password := ""
		if c.SMTP.PasswordFile != "" {
			if password, err = readSecret(c.SMTP.PasswordFile); err != nil {
				return nil, fmt.Errorf("config: smtp password_file: %w", err)
			}
		}
		smtp := c.SMTP.plain(password)
		options.SMTP = &smtp
	}
	url, err := c.DatabaseURL()
	if err != nil {
		return nil, err
	}
	database, err := store.Open(ctx, url)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			database.Close()
		}
	}()
	if err := database.Migrate(ctx); err != nil {
		return nil, err
	}

	options.Store = database
	sender := alerting.New(options)
	wakeProcessor, wakeSender := make(chan struct{}, 1), make(chan struct{}, 1)
	wake := func(c chan struct{}) {
		select {
		case c <- struct{}{}:
		default:
		}
	}
	handlers, err := api.New(api.Options{
		Store: database, Sealer: sealer, Log: log, Version: Version,
		TrustProxy: c.TLSTerminatedByProxy, HSTS: c.TLSCertFile != "" || c.TLSTerminatedByProxy,
		CheckTarget:  sender.CheckTarget,
		EventsStored: func() { wake(wakeProcessor) },
	})
	if err != nil {
		return nil, err
	}
	var dashboard http.Handler
	if c.DashboardDir != "" {
		root, err := os.OpenRoot(c.DashboardDir) // stays open while serving
		if err != nil {
			return nil, fmt.Errorf("config: dashboard_dir: %w", err)
		}
		dashboard = files(root.FS())
	}

	s := &Server{store: database, config: c, log: log, failed: make(chan error, 1)}
	s.http = &http.Server{
		Handler:           handlers.Handler(dashboard),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    32 << 10,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelDebug),
	}
	if s.listener, err = net.Listen("tcp", c.Listen); err != nil {
		return nil, err
	}

	run, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	correlator := &processor.Processor{Store: database, Log: log}
	s.work.Go(func() {
		// New incidents may have notifications waiting.
		ticker := time.NewTicker(processInterval)
		defer ticker.Stop()
		for {
			n, err := correlator.Once(run)
			if err != nil && run.Err() == nil {
				log.Error("correlating events", "error", err)
			}
			if n > 0 {
				wake(wakeSender)
			}
			select {
			case <-run.Done():
				return
			case <-ticker.C:
			case <-wakeProcessor:
			}
		}
	})
	s.work.Go(func() { sender.Run(run, processInterval, wakeSender) })
	s.work.Go(func() {
		ticker := time.NewTicker(pruneInterval)
		defer ticker.Stop()
		for {
			if err := database.Prune(run); err != nil && run.Err() == nil {
				log.Error("applying retention", "error", err)
			}
			select {
			case <-run.Done():
				return
			case <-ticker.C:
			}
		}
	})
	s.work.Go(func() {
		var err error
		if c.TLSCertFile != "" {
			err = s.http.ServeTLS(s.listener, c.TLSCertFile, c.TLSKeyFile)
		} else {
			err = s.http.Serve(s.listener)
		}
		if !errors.Is(err, http.ErrServerClosed) {
			s.failed <- err
		}
	})
	if c.TLSCertFile == "" && !c.TLSTerminatedByProxy {
		log.Warn("serving plain HTTP on loopback: use TLS or a TLS proxy for anything else")
	}
	if c.AllowPrivateWebhooks {
		log.Warn("alert webhooks may reach private addresses (allow_private_webhooks)")
	}
	return s, nil
}

// Address the server listens on.
func (s *Server) Address() string { return s.listener.Addr().String() }

// Failed delivers the error if serving stops on its own.
func (s *Server) Failed() <-chan error { return s.failed }

// Close stops serving, lets requests finish, and closes the database.
func (s *Server) Close() (err error) {
	s.closed.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
		defer cancel()
		err = s.http.Shutdown(ctx)
		s.cancel()
		s.work.Wait()
		s.store.Close()
	})
	return err
}

// files serves the dashboard: regular files only, never a directory listing.
func files(root fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if name == "" {
			name = "index.html"
		}
		f, err := root.Open(name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close() // read-only
		info, err := f.Stat()
		content, seekable := f.(io.ReadSeeker)
		if err != nil || !info.Mode().IsRegular() || !seekable {
			http.NotFound(w, r)
			return
		}
		// Built assets carry a content hash in their name; the page does not.
		if strings.HasPrefix(name, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		http.ServeContent(w, r, name, info.ModTime(), content)
	})
}
