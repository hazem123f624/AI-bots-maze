// Command dsf-server is the central server.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/mail"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"dsf.local/dsf/central/auth"
	"dsf.local/dsf/central/server"
	"dsf.local/dsf/central/store"
)

const usage = `usage: dsf-server [-config file] <command>

  run            serve (default)
  migrate        apply database migrations and exit
  create-owner   -org name -email address; the password is read from standard input
  set-password   -email address; recover an account, password on standard input
  keygen         -out file; create a key for secret_key_file
  version`

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "dsf-server:", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout io.Writer) error {
	flags := flag.NewFlagSet("dsf-server", flag.ContinueOnError)
	configFile := flags.String("config", "/etc/dsf/server.json", "configuration file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	command, rest := "run", flags.Args()
	if len(rest) > 0 {
		command, rest = rest[0], rest[1:]
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	switch command {
	case "version":
		fmt.Fprintln(stdout, server.Version)
		return nil
	case "keygen":
		return keygen(rest, stdout)
	case "run", "migrate", "create-owner", "set-password":
	default:
		return errors.New(usage)
	}
	config, err := server.LoadConfig(*configFile)
	if err != nil {
		return err
	}
	if command == "run" {
		return serve(ctx, config)
	}
	url, err := config.DatabaseURL()
	if err != nil {
		return err
	}
	database, err := store.Open(ctx, url)
	if err != nil {
		return err
	}
	defer database.Close()
	if err := database.Migrate(ctx); err != nil {
		return err
	}
	if command == "migrate" {
		fmt.Fprintln(stdout, "database is up to date")
		return nil
	}
	if command == "set-password" {
		return setPassword(ctx, database, rest, stdin, stdout)
	}
	return createOwner(ctx, database, rest, stdin, stdout)
}

func serve(ctx context.Context, config server.Config) error {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	s, err := server.Start(ctx, config, log)
	if err != nil {
		return err
	}
	log.Info("serving", "address", s.Address(), "version", server.Version)
	select {
	case <-ctx.Done():
	case err = <-s.Failed():
	}
	return errors.Join(err, s.Close())
}

func createOwner(ctx context.Context, database *store.Store, args []string, stdin io.Reader, stdout io.Writer) error {
	flags := flag.NewFlagSet("create-owner", flag.ContinueOnError)
	organization := flags.String("org", "", "organisation name")
	email := flags.String("email", "", "owner's email address")
	if err := flags.Parse(args); err != nil {
		return err
	}
	address, err := mail.ParseAddress(*email)
	if *organization == "" || err != nil || address.Address != *email {
		return errors.New("create-owner needs -org and -email")
	}
	hash, err := readPassword(stdin)
	if err != nil {
		return err
	}
	user, err := database.CreateOrganizationOwner(ctx, *organization, strings.ToLower(*email), hash)
	if errors.Is(err, store.ErrConflict) {
		return errors.New("a user with that email already exists")
	} else if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "created organisation %s and its owner\n", user.OrganizationID)
	return nil
}

// readPassword hashes the first line of standard input.
func readPassword(stdin io.Reader) (string, error) {
	line, err := bufio.NewReader(io.LimitReader(stdin, 1024)).ReadString('\n')
	if err != nil && err != io.EOF {
		return "", fmt.Errorf("reading the password: %w", err)
	}
	return auth.HashPassword(strings.TrimRight(line, "\r\n"), auth.Iterations)
}

func setPassword(ctx context.Context, database *store.Store, args []string, stdin io.Reader, stdout io.Writer) error {
	flags := flag.NewFlagSet("set-password", flag.ContinueOnError)
	email := flags.String("email", "", "the account's email address")
	if err := flags.Parse(args); err != nil {
		return err
	}
	user, err := database.UserByEmail(ctx, *email)
	if errors.Is(err, store.ErrNotFound) {
		return errors.New("no active user with that email")
	} else if err != nil {
		return err
	}
	hash, err := readPassword(stdin)
	if err != nil {
		return err
	}
	if err := database.SetPassword(ctx, user.ID, hash, nil); err != nil {
		return err
	}
	entry := store.AuditEntry{OrganizationID: user.OrganizationID, Actor: "server command line",
		Action: "password.reset", Target: user.ID}
	if err := database.Audit(ctx, entry); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "password set; all sessions of that user are ended")
	return nil
}

func keygen(args []string, stdout io.Writer) (err error) {
	flags := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := flags.String("out", "", "file to create")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("keygen needs -out")
	}
	// Never replace a key: what it encrypted would be lost.
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	key := make([]byte, 32)
	rand.Read(key) // never fails
	if _, err := fmt.Fprintln(f, hex.EncodeToString(key)); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "wrote", *out, "- keep it; alert destinations cannot be read without it")
	return nil
}
