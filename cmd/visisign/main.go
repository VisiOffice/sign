// Command visisign runs the VisiSign server.
//
//	visisign serve   [--config visisign.toml] [--addr :8080]
//	visisign migrate [--config visisign.toml]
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
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/config"
	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/server"
	"github.com/VisiOffice/sign/internal/store"
)

const usage = `usage: visisign <command> [flags]

commands:
  serve     run the server: migrate the database, start jobs, serve HTTP
  migrate   apply pending database migrations and exit
  user      manage built-in accounts:
              user create --email E --name N [--org O]   create a user, print a sign-in link
              user reset --email E | --id ID             revoke sessions and passkeys, print a link
              user list                                  list users
  version   print the version

flags (serve, migrate, user):
  --config PATH   settings file (default $VISISIGN_CONFIG or ./visisign.toml; may be absent)
  --addr ADDR     listen address, overrides addr (serve only)
`

// shutdownTimeout bounds how long serve waits for requests and jobs to finish on SIGINT/SIGTERM.
const shutdownTimeout = 30 * time.Second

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
	case "version":
		fmt.Fprintln(stdout, server.Version)
		return nil
	case "serve":
		return serve(ctx, args[1:], stderr, environ)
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

func serve(ctx context.Context, args []string, stderr io.Writer, environ []string) error {
	var addr string
	cfg, logger, err := setup("serve", args, stderr, environ, func(fs *flag.FlagSet) {
		fs.StringVar(&addr, "addr", "", "listen address (overrides addr)")
	})
	if err != nil {
		return err
	}
	if addr != "" {
		cfg.Addr = addr
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("invalid settings:\n%w", err)
	}
	slog.SetDefault(logger)
	logger.Info("starting", "version", server.Version, "config", cfg)

	db, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer db.Close()
	applied, err := db.Migrate(ctx)
	if err != nil {
		return err
	}
	logger.Info("database ready", "database", db.Dialect().String(), "migrations_applied", applied)

	files, err := openBlobs(ctx, cfg, db, logger)
	if err != nil {
		return err
	}
	_ = files // handed to the features that store files as they are built

	queue := jobs.New(db, jobs.Options{Workers: cfg.Jobs.Workers, Logger: logger})
	if err := queue.Start(context.WithoutCancel(ctx)); err != nil {
		return err
	}

	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		stopCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		_ = queue.Stop(stopCtx)
		return fmt.Errorf("listening on %s: %w", cfg.Addr, err)
	}
	srv := &http.Server{
		Handler:           server.New(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()
	logger.Info("listening", "addr", ln.Addr().String(), "base_url", cfg.BaseURL)

	var runErr error
	select {
	case <-ctx.Done():
		logger.Info("shutting down")
	case err := <-serveErr:
		runErr = fmt.Errorf("http server: %w", err)
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		logger.Error("http shutdown", "err", err)
	}
	if err := queue.Stop(shutCtx); err != nil {
		logger.Error("job queue shutdown", "err", err)
	}
	logger.Info("stopped")
	return runErr
}

// openBlobs builds the configured file store, wrapped so every object is recorded in the
// database and locks are enforced there too.
func openBlobs(ctx context.Context, cfg *config.Config, db *store.DB, logger *slog.Logger) (blob.Store, error) {
	var backend blob.Store
	switch cfg.Storage.Backend {
	case "disk":
		d, err := blob.NewDisk(cfg.Storage.Path)
		if err != nil {
			return nil, err
		}
		backend = d
		logger.Info("file storage", "backend", "disk", "path", cfg.Storage.Path)
	case "s3":
		s, err := blob.NewS3(ctx, blob.S3Config{
			Endpoint:        cfg.Storage.Endpoint,
			Bucket:          cfg.Storage.Bucket,
			Region:          cfg.Storage.Region,
			AccessKeyID:     cfg.Storage.AccessKeyID.Reveal(),
			SecretAccessKey: cfg.Storage.SecretAccessKey.Reveal(),
			PathStyle:       cfg.Storage.PathStyle,
			LockMode:        cfg.Storage.LockMode,
			LockRetention:   cfg.Storage.LockRetention,
		})
		if err != nil {
			return nil, err
		}
		backend = s
		logger.Info("file storage", "backend", "s3", "bucket", cfg.Storage.Bucket, "object_lock", s.ObjectLock())
		if !s.ObjectLock() {
			logger.Warn("s3 bucket has no Object Lock: finished files are write-once only through VisiSign (the database refuses deletes), not at the bucket")
		}
	case "drive":
		// Fail closed: the stub would accept the setting and then lose every upload.
		return nil, errors.New("storage.backend = \"drive\" is not available yet; use disk or s3")
	default:
		return nil, fmt.Errorf("unknown storage backend %q", cfg.Storage.Backend)
	}
	return blob.Tracked(backend, cfg.Storage.Backend, store.BlobRegistry{DB: db}), nil
}
