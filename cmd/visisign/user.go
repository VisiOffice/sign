package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/VisiOffice/sign/internal/auth"
	"github.com/VisiOffice/sign/internal/store"
)

// user runs the `visisign user` subcommands. The logic lives in internal/auth.
func user(ctx context.Context, args []string, stdout, stderr io.Writer, environ []string) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return errors.New("user: give a subcommand: create, reset or list")
	}
	sub := args[0]
	var email, name, org, id string
	extra := func(fs *flag.FlagSet) {}
	switch sub {
	case "create":
		extra = func(fs *flag.FlagSet) {
			fs.StringVar(&email, "email", "", "email address")
			fs.StringVar(&name, "name", "", "display name")
			fs.StringVar(&org, "org", "", "organisation id, slug or name (created if missing)")
		}
	case "reset":
		extra = func(fs *flag.FlagSet) {
			fs.StringVar(&email, "email", "", "email address")
			fs.StringVar(&id, "id", "", "user id (when several users share an email)")
		}
	case "list":
	default:
		fmt.Fprint(stderr, usage)
		return fmt.Errorf("user: unknown subcommand %q", sub)
	}
	return accountCommand(ctx, "user "+sub, args[1:], stderr, environ, extra, func(a *auth.Auth) error {
		switch sub {
		case "create":
			u, link, err := a.CreateUser(ctx, email, name, org)
			if err != nil {
				return err
			}
			fmt.Fprintf(stdout, "created user %s <%s> (%s)\n", u.Name, u.Email, u.ID)
			printOrgs(stdout, u)
			fmt.Fprintf(stdout, "one-time sign-in link (valid 24 hours):\n%s\n", link)
		case "reset":
			who := id
			if who == "" {
				who = email
			}
			u, link, err := a.ResetUser(ctx, who)
			if err != nil {
				return err
			}
			fmt.Fprintf(stdout, "reset user %s <%s> (%s): sessions and passkeys revoked\n", u.Name, u.Email, u.ID)
			fmt.Fprintf(stdout, "one-time sign-in link (valid 24 hours):\n%s\n", link)
		case "list":
			users, err := a.ListUsers(ctx)
			if err != nil {
				return err
			}
			tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tEMAIL\tNAME\tISSUER\tORGANISATIONS\tPASSKEYS\tSESSIONS\tSTATUS")
			for _, u := range users {
				var orgs []string
				for _, o := range u.Orgs {
					orgs = append(orgs, o.OrgName+" ("+o.Role+")")
				}
				status := "active"
				if u.Disabled {
					status = "disabled"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%d\t%s\n", u.ID, u.Email, u.Name, u.Issuer,
					strings.Join(orgs, ", "), u.Passkeys, u.Sessions, status)
			}
			return tw.Flush()
		}
		return nil
	})
}

func setupLink(ctx context.Context, args []string, stdout, stderr io.Writer, environ []string) error {
	return accountCommand(ctx, "setup-link", args, stderr, environ, nil, func(a *auth.Auth) error {
		link, err := a.SetupLink(ctx)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, link)
		return err
	})
}

func accountCommand(ctx context.Context, command string, args []string, stderr io.Writer, environ []string, extra func(*flag.FlagSet), run func(*auth.Auth) error) error {
	cfg, logger, err := setup(command, args, stderr, environ, extra)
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
	if _, err := db.Migrate(ctx); err != nil {
		return err
	}
	a, err := auth.New(ctx, cfg, db, auth.Options{Logger: logger})
	if err != nil {
		return err
	}
	defer a.Close()
	return run(a)
}

func printOrgs(w io.Writer, u auth.UserInfo) {
	for _, o := range u.Orgs {
		fmt.Fprintf(w, "  %s in %s (%s)\n", o.Role, o.OrgName, o.OrgID)
	}
}
