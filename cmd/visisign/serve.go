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
	"time"

	"github.com/VisiOffice/sign/internal/apikey"
	"github.com/VisiOffice/sign/internal/auth"
	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/config"
	"github.com/VisiOffice/sign/internal/drive"
	"github.com/VisiOffice/sign/internal/envelope"
	"github.com/VisiOffice/sign/internal/finalize"
	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/ltv"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/orgs"
	"github.com/VisiOffice/sign/internal/publicapi"
	"github.com/VisiOffice/sign/internal/server"
	"github.com/VisiOffice/sign/internal/signing"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/templates"
)

// shutdownTimeout bounds how long serve waits for requests and jobs to finish on SIGINT/SIGTERM.
const shutdownTimeout = 30 * time.Second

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

	backend, files, err := openBlobs(ctx, cfg, db, logger)
	if err != nil {
		return err
	}

	transport, smtpOn, err := mailTransport(cfg, logger)
	if err != nil {
		return err
	}
	from, err := mailFrom(cfg)
	if err != nil {
		return err
	}
	queue := jobs.New(db, jobs.Options{Workers: cfg.Jobs.Workers, Logger: logger})
	envelopes := envelope.New(db, files)
	signer, err := signing.New(db, files, cfg.BaseURL, transport, signing.Options{})
	if err != nil {
		return err
	}
	if err := signer.Register(queue); err != nil {
		return err
	}
	// Locked copies of finished documents in the sender's VisiOffice Drive; off unless [drive] is set.
	copier, err := drive.New(db, files, *cfg, &http.Client{Timeout: 2 * time.Minute})
	if err != nil {
		return err
	}
	if err := copier.Register(queue); err != nil {
		return err
	}
	finisher := finalize.New(db, backend, *cfg)
	// Timestamp renewal for long-term validation; off unless [ltv] is enabled with a TSA.
	renewer := ltv.New(db, backend, *cfg)
	if err := renewer.Register(queue); err != nil {
		return err
	}
	if err := finisher.Register(queue); err != nil {
		return err
	}
	// Signing-link and signer download emails sit in the outbox with a delivery reference only;
	// the token is minted as the message is handed to the transport, so no usable link is ever
	// stored.
	outbox := mail.NewOutbox(db, finisher.DeliveryTransport(signer.DeliveryTransport(transport)), mail.OutboxOptions{Blobs: files, DefaultFrom: from, Logger: logger})
	if err := server.RegisterMail(queue, db, outbox); err != nil {
		return err
	}
	if err := server.SchedulePurge(ctx, db, store.Now()); err != nil {
		return err
	}
	tmpl := templates.New(db, envelopes)
	// The public API (/v1) and its outgoing webhooks.
	api, err := publicapi.New(db, envelopes, tmpl, signer, finisher, publicapi.Options{BaseURL: cfg.BaseURL, Logger: logger})
	if err != nil {
		return err
	}
	if err := api.Webhooks().Register(queue); err != nil {
		return err
	}

	if err := api.Webhooks().RegisterPruning(ctx, queue, cfg.Webhooks.Retention); err != nil {
		return err
	}

	// Emailed sign-in links only make sense when mail really goes out: with the log transport
	// they are turned off, and invites show their link to the admin instead.
	authOpts := auth.Options{Logger: logger}
	if smtpOn {
		authOpts.Mailer = &server.LinkMailer{DB: db}
	}
	a, err := auth.New(ctx, cfg, db, authOpts)
	if err != nil {
		return err
	}
	defer a.Close()

	handler, err := server.New(server.Deps{
		Config:    cfg,
		DB:        db,
		Queue:     queue,
		Blobs:     files,
		Logger:    logger,
		Auth:      a,
		Envelopes: envelopes,
		APIKeys:   apikey.New(db),
		Signing:   signer,
		Finalize:  finisher,
		Templates: tmpl,
		Orgs:      orgs.New(db),
		Drive:     copier,
		PublicAPI: api,
	})
	if err != nil {
		return err
	}

	if err := queue.Start(context.WithoutCancel(ctx)); err != nil {
		return err
	}
	stopQueue := func(ctx context.Context) {
		if err := queue.Stop(ctx); err != nil {
			logger.Error("job queue shutdown", "err", err)
		}
	}

	if err := renewer.Start(ctx); err != nil {
		stopCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		stopQueue(stopCtx)
		return err
	}
	if err := copier.Start(ctx); err != nil {
		stopCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		stopQueue(stopCtx)
		return err
	}
	if err := signer.Start(ctx); err != nil { // reminders and expiry tick
		stopCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		stopQueue(stopCtx)
		return err
	}
	if err := api.Webhooks().Start(ctx); err != nil { // the webhook dispatcher
		stopCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		stopQueue(stopCtx)
		return err
	}
	if err := a.Start(ctx); err != nil {
		stopCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		stopQueue(stopCtx)
		return err
	}

	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		stopCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		stopQueue(stopCtx)
		return fmt.Errorf("listening on %s: %w", cfg.Addr, err)
	}
	srv := server.NewHTTPServer(handler, logger)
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
	stopQueue(shutCtx)
	logger.Info("stopped")
	return runErr
}

// mailTransport is SMTP when mail.smtp_host is set, otherwise a transport that only logs the
// recipient and subject of each email (never its body, which may hold a link).
func mailTransport(cfg *config.Config, logger *slog.Logger) (mail.Transport, bool, error) {
	if cfg.Mail.SMTPHost == "" {
		logger.Warn("mail is not configured (mail.smtp_host): emails are logged, not sent; emailed sign-in links are off")
		return mail.NewLogTransport(logger), false, nil
	}
	sc, err := mail.SMTPConfigFrom(cfg.Mail)
	if err != nil {
		return nil, false, err
	}
	t, err := mail.NewSMTP(sc)
	if err != nil {
		return nil, false, fmt.Errorf("mail: %w", err)
	}
	logger.Info("mail", "transport", "smtp", "host", cfg.Mail.SMTPHost, "port", cfg.Mail.SMTPPort)
	return t, true, nil
}

func mailFrom(cfg *config.Config) (mail.Address, error) {
	if cfg.Mail.From == "" {
		return mail.Address{}, nil
	}
	a, err := mail.ParseAddress(cfg.Mail.From)
	if err != nil {
		return mail.Address{}, fmt.Errorf("parsing mail.from: %w", err)
	}
	return a, nil
}

// openBlobs builds the configured file store, wrapped so every object is recorded in the
// database and locks are enforced there too.
// openBlobs returns the raw backend (finalize records its files in its own transaction) and the
// tracked store every other package uses.
func openBlobs(ctx context.Context, cfg *config.Config, db *store.DB, logger *slog.Logger) (blob.Store, blob.Store, error) {
	var backend blob.Store
	switch cfg.Storage.Backend {
	case "disk":
		d, err := blob.NewDisk(cfg.Storage.Path)
		if err != nil {
			return nil, nil, err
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
			Lock:            cfg.Storage.Lock,
			LockMode:        cfg.Storage.LockMode,
			LockRetention:   cfg.Storage.LockRetention,
		})
		if err != nil {
			return nil, nil, err
		}
		backend = s
		logger.Info("file storage", "backend", "s3", "bucket", cfg.Storage.Bucket, "lock", cfg.Storage.Lock)
		if cfg.Storage.Lock == "none" {
			logger.Warn("storage.lock=none: VisiSign enforces write-once access without verifying bucket retention")
		}
	case "drive":
		// Fail closed: the stub would accept the setting and then lose every upload.
		return nil, nil, errors.New("storage.backend = \"drive\" is not available yet; use disk or s3")
	default:
		return nil, nil, fmt.Errorf("unknown storage backend %q", cfg.Storage.Backend)
	}
	return backend, blob.Tracked(backend, cfg.Storage.Backend, store.BlobRegistry{DB: db}), nil
}
