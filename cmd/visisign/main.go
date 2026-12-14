// Command visisign runs the VisiSign server.
//
//	visisign serve   [--config visisign.toml] [--addr :8080]
//	visisign migrate [--config visisign.toml]
//	visisign import --from PATH [--dry-run] [--trust-emails] [--org-map old=new]
//	visisign user create --email E --name N [--org O]
//	visisign user reset --email E | --id ID
//	visisign user list
//	visisign version
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/VisiOffice/sign/internal/config"
	"github.com/VisiOffice/sign/internal/server"
	"github.com/VisiOffice/sign/internal/store"
)

const usage = `usage: visisign <command> [flags]

commands:
  serve     run the server: migrate the database, start jobs, serve HTTP
  setup-link print a one-time link to create the first administrator
  migrate   apply pending database migrations and exit
  import    import a verified export directory or .tar.gz (see docs/import.md)
  user      manage built-in accounts:
              user create --email E --name N [--org O]   create a user, print a sign-in link
              user reset --email E | --id ID             revoke sessions and passkeys, print a link
              user list                                  list users
  version   print the version

flags (serve, setup-link, migrate, import, user):
  --config PATH   settings file (default $VISISIGN_CONFIG or ./visisign.toml; may be absent)
  --addr ADDR     listen address, overrides addr (serve only)
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stdout, os.Stderr, os.Environ())
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "visisign:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, environ []string) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return errors.New("no command")
	}
	switch args[0] {
	case "setup-link":
		return setupLink(ctx, args[1:], stdout, stderr, environ)
	case "version":
		fmt.Fprintln(stdout, server.Version)
		return nil
	case "serve":
		return serve(ctx, args[1:], stderr, environ)
	case "import":
		return importRecords(ctx, args[1:], stdout, stderr, environ)
	case "migrate":
		return migrate(ctx, args[1:], stdout, stderr, environ)
	case "user":
		return user(ctx, args[1:], stdout, stderr, environ)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return nil
	default:
		fmt.Fprint(stderr, usage)
		return fmt.Errorf("unknown command %q", args[0])
	}
}

// setup parses the common flags, loads and validates settings, and builds the logger.
func setup(name string, args []string, stderr io.Writer, environ []string, extra func(*flag.FlagSet)) (*config.Config, *slog.Logger, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", "", "settings file")
	if extra != nil {
		extra(fs)
	}
	if err := fs.Parse(args); err != nil {
		return nil, nil, err
	}
	if fs.NArg() > 0 {
		return nil, nil, fmt.Errorf("%s: unexpected argument %q", name, fs.Arg(0))
	}
	required := *path != ""
	if !required {
		if p := lookup(environ, "VISISIGN_CONFIG"); p != "" {
			*path, required = p, true
		}
	}
	cfg, warnings, err := config.Load(*path, required, environ)
	if err != nil {
		return nil, nil, err
	}
	logger := newLogger(stderr, cfg.LogLevel)
	for _, w := range warnings {
		logger.Warn(w)
	}
	return cfg, logger, nil
}

func lookup(environ []string, key string) string {
	for _, kv := range environ {
		if len(kv) > len(key) && kv[:len(key)] == key && kv[len(key)] == '=' {
			return kv[len(key)+1:]
		}
	}
	return ""
}

// newLogger logs JSON, or text when stderr is a terminal.
func newLogger(w io.Writer, level string) *slog.Logger {
	var lv slog.Level
	_ = lv.UnmarshalText([]byte(level)) // validated by config; falls back to info
	opts := &slog.HandlerOptions{Level: lv}
	if f, ok := w.(*os.File); ok {
		if fi, err := f.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
			return slog.New(slog.NewTextHandler(w, opts))
		}
	}
	return slog.New(slog.NewJSONHandler(w, opts))
}

func migrate(ctx context.Context, args []string, stdout, stderr io.Writer, environ []string) error {
	cfg, logger, err := setup("migrate", args, stderr, environ, nil)
	if err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("invalid settings:\n%w", err)
	}
	db, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer db.Close()
	applied, err := db.Migrate(ctx)
	if err != nil {
		return err
	}
	v, err := db.SchemaVersion(ctx)
	if err != nil {
		return err
	}
	logger.Info("migrations applied", "applied", applied, "schema_version", v, "database", db.Dialect().String())
	fmt.Fprintf(stdout, "schema version %d (%d applied)\n", v, len(applied))
	return nil
}
