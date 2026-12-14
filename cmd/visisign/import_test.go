package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise the actual flag parser, configured stores and both sides of the preflight boundary.
func TestImportCommand(t *testing.T) {
	dir := t.TempDir()
	cfg := writeConfig(t, dir, ":0")
	from := t.TempDir()
	counts := map[string]int{}
	files := map[string]string{}
	for _, s := range strings.Fields("organizations users envelopes audit templates api_keys webhooks") {
		var data []byte
		counts[s] = 0
		if s == "organizations" {
			data = []byte(`{"id":"old","name":"Archive","slug":"archive","created_at":"2020-01-01T00:00:00Z"}` + "\n")
			counts[s] = 1
		}
		name := s + ".jsonl"
		files[name] = fmt.Sprintf("%x", sha256.Sum256(data))
		if err := os.WriteFile(filepath.Join(from, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	manifest := map[string]any{"format": "visisign-export/1", "exported_at": "2020-02-03T00:00:00Z", "source": "test", "files": files, "counts": counts}
	putManifest := func() {
		b, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(from, "manifest.json"), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	var out, logs bytes.Buffer
	invoke := func(args ...string) error { out.Reset(); return run(t.Context(), args, &out, &logs, nil) }
	original := files["users.jsonl"]
	files["users.jsonl"] = strings.Repeat("0", 64)
	putManifest()
	args := []string{"import", "--config", cfg, "--from", from}
	if err := invoke(args...); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatal(err)
	}
	for _, path := range []string{"db", "files"} {
		if _, err := os.Stat(filepath.Join(dir, path)); !os.IsNotExist(err) {
			t.Fatal("invalid export touched destination", path, err)
		}
	}
	files["users.jsonl"] = original
	putManifest()
	if err := invoke("migrate", "--config", cfg); err != nil {
		t.Fatal(err)
	}
	if err := invoke(append(args, "--dry-run", "--org-map", "old=missing")...); err == nil || !strings.Contains(err.Error(), "destination missing") {
		t.Fatal(err)
	}
	if err := invoke(append(args, "--dry-run", "--trust-emails")...); err != nil || !strings.Contains(out.String(), `"created":{}`) {
		t.Fatal(out.String(), err)
	}
	if _, err := os.Stat(filepath.Join(dir, "files")); !os.IsNotExist(err) {
		t.Fatal("dry-run initialized blob storage")
	}
	if err := invoke(args...); err != nil || !strings.Contains(out.String(), `"created":{"organization":1}`) {
		t.Fatal(out.String(), err)
	}
	if err := invoke(args...); err != nil || !strings.Contains(out.String(), `"skipped":{"organization":1}`) {
		t.Fatal(out.String(), err)
	}
}
