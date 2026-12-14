package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/importer"
	"github.com/VisiOffice/sign/internal/store"
)

func importRecords(ctx context.Context, args []string, stdout, stderr io.Writer, environ []string) error {
	var from string
	opts := importer.Options{OrgMap: map[string]string{}}
	cfg, logger, err := setup("import", args, stderr, environ, func(fs *flag.FlagSet) {
		fs.StringVar(&from, "from", "", "export directory or .tar.gz")
		fs.BoolVar(&opts.DryRun, "dry-run", false, "verify and plan without writing")
		fs.BoolVar(&opts.TrustEmails, "trust-emails", false, "create built-in accounts for export-verified emails")
		fs.Func("org-map", "map a legacy organization to an existing organization ID (old=new, repeatable)", func(s string) error {
			old, target, ok := strings.Cut(s, "=")
			if !ok || old == "" || target == "" || strings.Contains(target, "=") || opts.OrgMap[old] != "" {
				return errors.New("expected a unique old=new mapping")
			}
			opts.OrgMap[old] = target
			return nil
		})
	})
	if err != nil {
		return err
	}
	if from == "" {
		return errors.New("import requires --from PATH")
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	export, err := importer.Read(ctx, from)
	if err != nil {
		return err
	}
	defer export.Close()
	// Opening an absent SQLite database would create it, even during preview.
	if path, ok := strings.CutPrefix(cfg.DatabaseURL, "sqlite://"); ok {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			return errors.New("destination database missing: run visisign migrate first")
		}
	}
	db, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer db.Close()
	opts.Backend = cfg.Storage.Backend
	if cfg.Mail.SMTPHost != "" {
		opts.InviteBaseURL = cfg.BaseURL
	}
	var backend blob.Store
	if !opts.DryRun {
		backend, _, err = openBlobs(ctx, cfg, db, logger)
		if err != nil {
			return err
		}
	}
	report, err := export.Apply(ctx, db, backend, opts)
	if outErr := json.NewEncoder(stdout).Encode(report); outErr != nil {
		return fmt.Errorf("writing import report: %w", outErr)
	}
	return err
}
