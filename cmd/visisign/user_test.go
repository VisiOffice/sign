package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestUserCommands(t *testing.T) {
	dir := t.TempDir()
	cfg := writeConfig(t, dir, ":0")
	ctx := context.Background()
	run1 := func(args ...string) (string, error) {
		var out, logs bytes.Buffer
		err := run(ctx, append(args, "--config", cfg), &out, &logs, nil)
		return out.String(), err
	}

	out, err := run1("user", "create", "--email", "Admin@Example.com", "--name", "Ada Admin", "--org", "Acme")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if !strings.Contains(out, "admin@example.com") || !strings.Contains(out, "owner in Acme") ||
		!strings.Contains(out, "http://localhost:8080/auth/link?token=") {
		t.Fatalf("create output:\n%s", out)
	}

	if _, err := run1("user", "create", "--email", "bob@example.com", "--name", "Bob"); err != nil {
		t.Fatalf("second create: %v", err)
	}

	out, err = run1("user", "list")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if !strings.Contains(out, "Acme (owner)") || !strings.Contains(out, "Acme (admin)") || strings.Contains(out, "token=") {
		t.Fatalf("list output:\n%s", out)
	}

	out, err = run1("user", "reset", "--email", "admin@example.com")
	if err != nil {
		t.Fatalf("reset: %v", err)
	}
	if !strings.Contains(out, "sessions and passkeys revoked") || !strings.Contains(out, "/auth/link?token=") {
		t.Fatalf("reset output:\n%s", out)
	}

	if _, err := run1("user", "reset", "--email", "nobody@example.com"); err == nil {
		t.Fatal("reset of unknown user succeeded")
	}
	if _, err := run1("user", "create", "--email", "x@example.com"); err == nil {
		t.Fatal("create without --name succeeded")
	}
	if _, err := run1("user", "frob"); err == nil {
		t.Fatal("unknown subcommand accepted")
	}
}

func TestSetupLinkCommand(t *testing.T) {
	cfg := writeConfig(t, t.TempDir(), ":0")
	var out, logs bytes.Buffer
	if err := run(t.Context(), []string{"setup-link", "--config", cfg}, &out, &logs, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "http://localhost:8080/setup?token=") || strings.Contains(logs.String(), "token=") {
		t.Fatal("setup URL must appear only on stdout")
	}
}
