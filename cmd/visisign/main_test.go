package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/store"
)

func writeConfig(t *testing.T, dir, addr string) string {
	t.Helper()
	p := filepath.Join(dir, "visisign.toml")
	body := fmt.Sprintf(`
addr = %q
database_url = "sqlite://%s"
[storage]
backend = "disk"
path = %q
`, addr, filepath.Join(dir, "db", "visisign.db"), filepath.Join(dir, "files"))
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestVersion(t *testing.T) {
	var out bytes.Buffer
	if err := run(context.Background(), []string{"version"}, &out, &out, nil); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out.String()) == "" {
		t.Fatal("no version printed")
	}
}

func TestUnknownCommand(t *testing.T) {
	var out bytes.Buffer
	if err := run(context.Background(), []string{"frobnicate"}, &out, &out, nil); err == nil {
		t.Fatal("want error")
	}
	if err := run(context.Background(), nil, &out, &out, nil); err == nil {
		t.Fatal("want error with no command")
	}
}

func TestMigrate(t *testing.T) {
	dir := t.TempDir()
	cfg := writeConfig(t, dir, ":0")
	var out, logs bytes.Buffer
	if err := run(context.Background(), []string{"migrate", "--config", cfg}, &out, &logs, nil); err != nil {
		t.Fatalf("migrate: %v\n%s", err, logs.String())
	}
	all, err := store.Migrations(store.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("schema version %d (%d applied)", len(all), len(all)); !strings.Contains(out.String(), want) {
		t.Fatalf("output %q", out.String())
	}
	out.Reset()
	if err := run(context.Background(), []string{"migrate", "--config", cfg}, &out, &logs, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "(0 applied)") {
		t.Fatalf("second run output %q", out.String())
	}
}

func TestExplicitConfigMustExist(t *testing.T) {
	var out bytes.Buffer
	err := run(context.Background(), []string{"migrate", "--config", filepath.Join(t.TempDir(), "nope.toml")}, &out, &out, nil)
	if err == nil {
		t.Fatal("missing explicit config accepted")
	}
}

func TestInvalidConfigRefused(t *testing.T) {
	var out bytes.Buffer
	env := []string{"VISISIGN_STORAGE_BACKEND=s3", "VISISIGN_DATABASE_URL=sqlite://" + filepath.Join(t.TempDir(), "x.db")}
	err := run(context.Background(), []string{"serve"}, &out, &out, env)
	if err == nil || !strings.Contains(err.Error(), "storage.bucket") {
		t.Fatalf("err = %v", err)
	}
}

func TestServeStartsAndStops(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	dir := t.TempDir()
	cfg := writeConfig(t, dir, addr)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var logs syncBuffer
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{"serve", "--config", cfg}, &logs, &logs, []string{"VISISIGN_AUTH_OIDC_CLIENT_SECRET=topsecret-value", "VISISIGN_AUTH_OIDC_ISSUER=https://id.example.com", "VISISIGN_AUTH_OIDC_CLIENT_ID=x"})
	}()

	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, err := http.Get("http://" + addr + "/up")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET /up = %d", resp.StatusCode)
			}
			break
		}
		select {
		case err := <-done:
			t.Fatalf("serve exited: %v\n%s", err, logs.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("server did not come up\n%s", logs.String())
		}
		time.Sleep(20 * time.Millisecond)
	}

	cancel() // as SIGTERM would
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve returned %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("serve did not shut down")
	}
	if _, err := os.Stat(filepath.Join(dir, "db", "visisign.db")); err != nil {
		t.Fatalf("database not created: %v", err)
	}
	out := logs.String()
	if strings.Contains(out, "topsecret-value") {
		t.Fatal("secret leaked into logs")
	}
	for _, want := range []string{`"msg":"listening"`, `"msg":"stopped"`, `"job queue started"`, `first-run setup`, `mail.purge`} {
		if !strings.Contains(out, want) {
			t.Errorf("logs missing %s:\n%s", want, out)
		}
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// A base_url with a path, query or user info passes nothing else: every route is served from
// the root and signing links are built on the origin. serve must refuse it as a settings
// problem, before it touches the database, not fail later inside a package.
func TestServeRefusesBaseURLWithPath(t *testing.T) {
	for _, base := range []string{"https://example.com/visisign", "https://example.com/?x=1", "https://user@example.com"} {
		var out bytes.Buffer
		dir := t.TempDir()
		env := []string{"VISISIGN_BASE_URL=" + base, "VISISIGN_DATABASE_URL=sqlite://" + filepath.Join(dir, "x.db")}
		err := run(context.Background(), []string{"serve", "--addr", "127.0.0.1:0"}, &out, &out, env)
		if err == nil || !strings.Contains(err.Error(), "base_url") {
			t.Errorf("base_url %s: err = %v", base, err)
		}
		if _, statErr := os.Stat(filepath.Join(dir, "x.db")); statErr == nil {
			t.Errorf("base_url %s: database created before the settings were refused", base)
		}
	}
}
