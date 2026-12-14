package drive

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/config"
	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
)

const signedPath = "VisiSign/2026-12-14 Sales 合同 (sr_env).pdf"

type fixture struct {
	t       *testing.T
	db      *store.DB
	drive   *fakeDrive
	service *Service
	cfg     config.Config
	mux     *http.ServeMux
}

func (f *fixture) exec(q string, args ...any) {
	f.t.Helper()
	_, err := f.db.ExecContext(f.t.Context(), q, args...)
	mustOK(f.t, err)
}
func (f *fixture) count(q string, want int, args ...any) {
	f.t.Helper()
	var n int
	mustOK(f.t, f.db.QueryRowContext(f.t.Context(), q, args...).Scan(&n))
	if n != want {
		f.t.Fatalf("%s: got %d, want %d", q, n, want)
	}
}

func newFixture(t *testing.T, db *store.DB, sub string) *fixture {
	t.Helper()
	f := &fixture{t: t, db: db, drive: newFake(t), cfg: config.Default(), mux: http.NewServeMux()}
	f.cfg.Auth.OIDC.Issuer = testIssuer
	f.cfg.Drive = f.drive.cfg
	disk, err := blob.NewDisk(t.TempDir())
	mustOK(t, err)
	blobs := blob.Tracked(disk, "disk", store.BlobRegistry{DB: db})
	f.service, err = New(db, blobs, f.cfg, f.drive.http)
	mustOK(t, err)
	f.service.Routes(f.mux)
	now := time.Date(2026, 12, 14, 0, 30, 0, 0, time.UTC)
	f.exec("INSERT INTO users(id,email,created_at) VALUES('sender','sender@example.org',?)", now)
	f.exec("INSERT INTO identities(user_id,issuer,subject,created_at) VALUES('sender','visisign','sender',?)", now)
	if sub != "" {
		f.exec("INSERT INTO identities(user_id,issuer,subject,created_at) VALUES('sender',?,?,?)", testIssuer, sub, now)
	}
	f.exec("INSERT INTO organizations(id,name,slug,created_at) VALUES('org','Org','org',?)", now)
	f.exec("INSERT INTO documents(id,org_id,title,source_kind,created_by,created_at) VALUES('doc','org','doc','pdf','sender',?)", now)
	f.exec(`INSERT INTO document_versions(id,document_id,blob_key,sha256,page_count,page_sizes,created_at)
		VALUES('v','doc','original',?,1,'[]',?)`, digest(nil), now)
	f.exec(`INSERT INTO envelopes(id,org_id,document_id,document_version_id,created_by,title,status,created_at,updated_at,completed_at)
		VALUES('env','org','doc','v','sender',?,'completed',?,?,?)`, "Sales/\\\n合同", now, now, now)
	return f
}

func (f *fixture) addFile(kind string, corrupt bool) []byte {
	f.t.Helper()
	body := []byte("%PDF-1.7\n" + kind + "\n%%EOF\n")
	name := kind + ".pdf"
	info, err := f.service.blobs.Put(f.t.Context(), name, bytes.NewReader(body), "application/pdf")
	mustOK(f.t, err)
	mustOK(f.t, f.service.blobs.Lock(f.t.Context(), name))
	sha := info.SHA256
	if corrupt {
		sha = digest([]byte("different evidence"))
	}
	f.exec("INSERT INTO finished_files(envelope_id,filename,blob_key,sha256) VALUES('env',?,?,?)", name, name, sha)
	return body
}

func (f *fixture) tick() {
	f.t.Helper()
	mustOK(f.t, f.service.exportDue(f.t.Context(), store.Now().Add(time.Minute)))
}

func (f *fixture) status(org, id string, want int) []fileStatus {
	f.t.Helper()
	req := httptest.NewRequest("GET", "/api/envelopes/sr_"+id+"/drive", nil)
	if org != "" {
		req = req.WithContext(actor.With(f.t.Context(), actor.Actor{OrgID: org, UserID: "member", Via: actor.ViaSession}))
	}
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, req)
	if w.Code != want {
		f.t.Fatalf("status endpoint: got %d, want %d: %s", w.Code, want, w.Body.String())
	}
	if want != 200 {
		return nil
	}
	var body struct{ Files []fileStatus }
	mustOK(f.t, json.Unmarshal(w.Body.Bytes(), &body))
	return body.Files
}

func (f *fixture) wantState(status, reason string, attempt int) fileStatus {
	f.t.Helper()
	files := f.status("org", "env", 200)
	if len(files) != 1 || files[0].Status != status || files[0].LastError != reason || files[0].Attempts != attempt {
		f.t.Fatalf("got %+v, want %s %s after %d attempts", files, status, reason, attempt)
	}
	return files[0]
}

func TestExportAfterCompletion(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := newFixture(t, db, testSub)
		ctx := t.Context()
		signed := f.addFile("signed", false)
		cert := f.addFile("certificate", false)
		f.exec("UPDATE envelopes SET status='sent',completed_at=NULL WHERE id='env'")
		f.tick()
		f.count("SELECT count(*) FROM drive_exports", 0)
		f.exec("UPDATE envelopes SET status='completed',completed_at=? WHERE id='env'", time.Date(2026, 12, 14, 2, 0, 0, 0, time.UTC))
		for _, v := range f.status("org", "env", 200) {
			if v.Status != "pending" || v.Attempts != 0 {
				t.Fatal(v)
			}
		}

		q := jobs.New(db, jobs.Options{PollInterval: time.Millisecond * 10})
		mustOK(t, f.service.Register(q))
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				if err := f.service.Start(ctx); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		f.count("SELECT count(*) FROM jobs WHERE kind=?", 1, tickKind)
		var originalID string
		mustOK(t, db.QueryRowContext(ctx, "SELECT job_id FROM drive_schedule").Scan(&originalID))
		start := store.Now()
		mustOK(t, q.Start(ctx))
		defer func() { mustOK(t, q.Stop(context.Background())) }()
		deadline := time.Now().Add(10 * time.Second)
		for {
			j, err := jobs.Get(ctx, db, originalID)
			mustOK(t, err)
			if j.DoneAt != nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("tick did not finish: %+v", j)
			}
			time.Sleep(10 * time.Millisecond)
		}
		mustOK(t, f.service.Start(ctx))
		mustOK(t, f.service.tick(ctx, jobs.Job{ID: originalID}))
		f.count("SELECT count(*) FROM jobs WHERE kind=? AND done_at IS NULL", 1, tickKind)
		var next time.Time
		mustOK(t, db.QueryRowContext(ctx, "SELECT run_at FROM jobs JOIN drive_schedule ON job_id=jobs.id").Scan(&next))
		if next.Before(start.Add(time.Minute)) || next.After(store.Now().Add(time.Minute)) {
			t.Fatalf("next tick at %s", next)
		}

		f.tick()
		files := f.status("org", "env", 200)
		if len(files) != 2 {
			t.Fatalf("got %d exports", len(files))
		}
		for _, v := range files {
			path, body := signedPath, signed
			if v.Kind == "certificate" {
				path, body = strings.TrimSuffix(signedPath, ".pdf")+" certificate.pdf", cert
			}
			if v.Status != "done" || v.Attempts != 1 || v.LastError != "" || v.Path != path || v.FileID == "" {
				t.Fatal(v)
			}
			got, err := f.service.client.Get(ctx, testSub, v.FileID)
			mustOK(t, err)
			meta, err := f.service.client.Meta(ctx, testSub, v.FileID)
			mustOK(t, err)
			if !bytes.Equal(body, got) || meta.SHA256 != digest(body) || meta.Path != path || !meta.Locked {
				t.Fatal("wrong exported evidence")
			}
		}
		f.drive.mu.Lock()
		puts := f.drive.puts
		f.drive.mu.Unlock()
		if puts != 2 {
			t.Fatalf("rerun made extra PUTs: %d", puts)
		}
		f.status("elsewhere", "env", 404)
		f.status("org", "missing", 404)
		f.status("", "env", 401)
	})
}

func TestTerminalResults(t *testing.T) {
	for _, tt := range []struct{ name, sub, status, reason string }{
		{"builtin only", "", "skipped", "no_identity"},
		{"missing account", "absent", "skipped", "no_account"},
		{"conflict", testSub, "failed", "exists"},
		{"corrupt evidence", testSub, "failed", "source_hash_mismatch"},
		{"bad credentials", testSub, "failed", "unauthorized"},
		{"multiple identities", testSub, "failed", "ambiguous_identity"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			storetest.Each(t, func(t *testing.T, db *store.DB) {
				f := newFixture(t, db, tt.sub)
				f.addFile("signed", tt.name == "corrupt evidence")
				switch tt.name {
				case "conflict":
					_, err := f.service.client.Put(t.Context(), testSub, signedPath, digest(nil), nil)
					mustOK(t, err)
				case "bad credentials":
					f.service.client.cfg.ClientSecret = "wrong password"
				case "multiple identities":
					f.exec("INSERT INTO identities(user_id,issuer,subject,created_at) VALUES('sender',?,'other',?)", testIssuer, store.Now())
				}
				f.tick()
				f.tick()
				f.wantState(tt.status, tt.reason, 1)
				f.drive.mu.Lock()
				defer f.drive.mu.Unlock()
				if (tt.sub == "" || tt.name == "corrupt evidence" || tt.name == "multiple identities") && f.drive.puts != 0 {
					t.Fatalf("unexpected PUT")
				}
			})
		})
	}
}

type dropReply struct{ base http.RoundTripper }

func (d dropReply) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := d.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	resp.Body.Close()
	return nil, errors.New(testID + " " + testSecret)
}

func TestRetry(t *testing.T) {
	for _, tc := range []struct{ name, sub, reason string }{
		{"503", "busy", "http_503"},
		{"lost reply", testSub, "network_error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			storetest.Each(t, func(t *testing.T, db *store.DB) {
				f := newFixture(t, db, tc.sub)
				f.addFile("signed", false)
				if tc.name == "lost reply" {
					h := &http.Client{Transport: dropReply{f.drive.http.Transport}}
					var err error
					f.service, err = New(db, f.service.blobs, f.cfg, h)
					mustOK(t, err)
				}
				var logs bytes.Buffer
				old := slog.Default()
				slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
				defer slog.SetDefault(old)
				f.tick()
				v := f.wantState("pending", tc.reason, 1)
				for _, secret := range []string{testID, testSecret} {
					if strings.Contains(logs.String(), secret) || strings.Contains(v.LastError, secret) {
						t.Fatal("Drive credentials appeared in export logs or last_error")
					}
				}
				var updated, due time.Time
				mustOK(t, db.QueryRowContext(t.Context(), "SELECT updated_at,next_attempt_at FROM drive_exports").Scan(&updated, &due))
				if due.Sub(updated) != time.Minute {
					t.Fatalf("first retry delay: %v", due.Sub(updated))
				}
				f.tick()
				f.wantState("pending", tc.reason, 1)
				f.cfg.Drive.Folder = "VisiSign/New Folder"
				var err error
				f.service, err = New(db, f.service.blobs, f.cfg, f.drive.http)
				mustOK(t, err)
				f.exec("UPDATE drive_exports SET next_attempt_at=?", store.Now().Add(-time.Minute))
				f.tick()
				after := f.wantState("done", "", 2)
				if after.Path != v.Path || after.FileID != "1" {
					t.Fatalf("retry changed destination: %+v", after)
				}
				f.drive.mu.Lock()
				defer f.drive.mu.Unlock()
				if len(f.drive.files) != 1 || f.drive.puts != 2 {
					t.Fatalf("%d files after %d PUTs", len(f.drive.files), f.drive.puts)
				}
			})
		})
	}
}

func TestDisabled(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := newFixture(t, db, testSub)
		f.addFile("signed", false)
		s, err := New(db, nil, config.Default(), nil)
		mustOK(t, err)
		f.mux = http.NewServeMux()
		s.Routes(f.mux)
		q := jobs.New(db, jobs.Options{})
		mustOK(t, s.Register(q))
		mustOK(t, s.Start(t.Context()))
		f.count("SELECT count(*) FROM jobs WHERE kind=?", 0, tickKind)
		f.count("SELECT count(*) FROM drive_exports", 0)
		if files := f.status("org", "env", 200); len(files) != 0 {
			t.Fatal(files)
		}
	})
}

func TestSanitizeTitle(t *testing.T) {
	f := finishedFile{envelope: "example", completed: time.Date(2026, 12, 14, 0, 30, 0, 0, time.UTC), title: strings.Repeat("界", 121) + "\n", kind: "signed"}
	if path := filePath("Work/Sign", f); path != "Work/Sign/2026-12-14 "+strings.Repeat("界", 120)+" (sr_example).pdf" {
		t.Fatal(path)
	}
}
