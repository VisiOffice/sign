package blob_test

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/blob"
)

// fakeS3 is a tiny path-style S3 that implements what the backend uses, including
// If-None-Match: * and Object Lock retention. It runs on localhost only.
type fakeS3 struct {
	mu          sync.Mutex
	bucket      string
	objectLock  bool
	objects     map[string][]byte
	retainUntil map[string]time.Time
	ifNoneMatch int  // PUTs that carried If-None-Match: *
	hideOnHead  bool // HEAD says 404 for everything: simulates losing a race after the HEAD check
}

func newFakeS3(bucket string, objectLock bool) *fakeS3 {
	return &fakeS3{bucket: bucket, objectLock: objectLock, objects: map[string][]byte{}, retainUntil: map[string]time.Time{}}
}

func s3Error(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>%s</Code><Message>%s</Message></Error>`, code, code)
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/")
	bucket, key, _ := strings.Cut(path, "/")
	if bucket != f.bucket {
		s3Error(w, 404, "NoSuchBucket")
		return
	}
	q := r.URL.Query()
	switch {
	case key == "" && q.Has("object-lock") && r.Method == http.MethodGet:
		if !f.objectLock {
			s3Error(w, 404, "ObjectLockConfigurationNotFoundError")
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		fmt.Fprint(w, `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`)
	case q.Has("retention") && r.Method == http.MethodPut:
		var body struct {
			Mode            string
			RetainUntilDate time.Time
		}
		b, _ := io.ReadAll(r.Body)
		if err := xml.Unmarshal(b, &body); err != nil {
			s3Error(w, 400, "MalformedXML")
			return
		}
		if _, ok := f.objects[key]; !ok {
			s3Error(w, 404, "NoSuchKey")
			return
		}
		f.retainUntil[key] = body.RetainUntilDate
	case r.Method == http.MethodPut:
		_, exists := f.objects[key]
		if r.Header.Get("If-None-Match") == "*" {
			f.ifNoneMatch++
			if exists {
				s3Error(w, 412, "PreconditionFailed")
				return
			}
		}
		if exists && f.objectLock {
			s3Error(w, 403, "AccessDenied")
			return
		}
		b, _ := io.ReadAll(r.Body)
		f.objects[key] = b
		w.Header().Set("ETag", `"x"`)
	case r.Method == http.MethodHead:
		b, ok := f.objects[key]
		if !ok || f.hideOnHead {
			w.WriteHeader(404)
			return
		}
		if until, ok := f.retainUntil[key]; ok {
			w.Header().Set("x-amz-object-lock-mode", "GOVERNANCE")
			w.Header().Set("x-amz-object-lock-retain-until-date", until.Format(time.RFC3339))
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(b)))
	case r.Method == http.MethodGet:
		b, ok := f.objects[key]
		if !ok {
			s3Error(w, 404, "NoSuchKey")
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(b)))
		_, _ = w.Write(b)
	case r.Method == http.MethodDelete:
		if until, ok := f.retainUntil[key]; ok && until.After(time.Now()) {
			s3Error(w, 403, "AccessDenied")
			return
		}
		delete(f.objects, key)
		w.WriteHeader(204)
	default:
		s3Error(w, 405, "MethodNotAllowed")
	}
}

func TestS3Fake(t *testing.T) {
	for _, protection := range []string{"none", "object-lock"} {
		t.Run(protection, func(t *testing.T) {
			lock := protection == "object-lock"
			fake := newFakeS3("files", lock)
			srv := httptest.NewServer(fake)
			defer srv.Close()
			s, err := blob.NewS3(context.Background(), blob.S3Config{
				Endpoint: srv.URL, Bucket: "files", Region: "us-east-1",
				AccessKeyID: "test", SecretAccessKey: "test", PathStyle: true,
				Lock: protection, HTTPClient: srv.Client(),
			})
			if err != nil {
				t.Fatal(err)
			}
			if s.ObjectLock() != lock {
				t.Fatalf("ObjectLock() = %v, want %v", s.ObjectLock(), lock)
			}
			var store blob.Store = s
			if !lock {
				// Without Object Lock the S3 backend relies on Tracked; use the in-memory
				// registry so the lock part of the conformance suite applies.
				store = blob.Tracked(s, "s3", newMemRegistry())
			}
			conformance(t, store, "", func(key string, data []byte) {
				fake.mu.Lock()
				fake.objects[key] = data
				fake.mu.Unlock()
			})
			if fake.ifNoneMatch == 0 {
				t.Fatal("Put never sent If-None-Match: *")
			}
			// A writer that passes the HEAD check still cannot overwrite: the service refuses
			// the conditional PUT.
			fake.mu.Lock()
			fake.hideOnHead = true
			fake.mu.Unlock()
			if _, err := s.Put(context.Background(), "docs/original.pdf", strings.NewReader("x"), ""); !errors.Is(err, blob.ErrExists) {
				t.Fatalf("racing Put = %v, want ErrExists", err)
			}
			if lock {
				if until, ok := fake.retainUntil["docs/original.pdf"]; !ok || until.Before(time.Now().Add(365*24*time.Hour)) {
					t.Fatalf("retention = %v, %v", until, ok)
				}
			}
		})
	}
}

func TestS3MissingBucket(t *testing.T) {
	srv := httptest.NewServer(newFakeS3("files", false))
	defer srv.Close()
	_, err := blob.NewS3(context.Background(), blob.S3Config{
		Endpoint: srv.URL, Bucket: "other", Lock: "object-lock", AccessKeyID: "a", SecretAccessKey: "b", PathStyle: true, HTTPClient: srv.Client(),
	})
	if err == nil || !strings.Contains(err.Error(), "NoSuchBucket") {
		t.Fatalf("err = %v", err)
	}
}

// Exercise the signed SDK requests and XML error decoding, including the exact R2 refusal.
func TestS3StartupProtection(t *testing.T) {
	const canary = "/files/finished/_lock-canary/probe"
	type reply struct {
		method, path string
		status       int
		code         string
	}
	probe := func(status int, code string) reply { return reply{"GET", "/files?object-lock", status, code} }
	put := func(status int, code string) reply { return reply{"PUT", canary, status, code} }
	del := func(status int, code string) reply { return reply{"DELETE", canary, status, code} }
	const locked = "ObjectLockedByBucketPolicy"
	for _, tc := range []struct {
		name, mode string
		replies    []reply
		wantErr    string
	}{
		{"none skips checks", "none", nil, ""},
		{"missing expectation", "", nil, "storage.lock"},
		{"access denied", "object-lock", []reply{probe(403, "AccessDenied")}, "AccessDenied"},
		{"probe unsupported", "object-lock", []reply{probe(501, "NotImplemented")}, "NotImplemented"},
		{"probe missing enabled flag", "object-lock", []reply{probe(200, "")}, "requires Object Lock enabled"},
		{"canary deleted", "bucket-rules", []reply{put(200, ""), del(204, "")}, "allowed deletion"},
		{"rule blocks delete", "bucket-rules", []reply{put(200, ""), del(409, locked)}, ""},
		{"rule blocks overwrite on restart", "bucket-rules", []reply{put(409, locked)}, ""},
		{"missing originals rule", "bucket-rules", []reply{put(409, locked), {"PUT", "/files/documents/_lock-canary/probe", 200, ""}, {"DELETE", "/files/documents/_lock-canary/probe", 204, ""}}, "allowed deletion"},
		{"write unauthorized", "bucket-rules", []reply{put(403, "AccessDenied")}, "writing canary"},
		{"delete unauthorized", "bucket-rules", []reply{put(200, ""), del(403, "AccessDenied")}, "deleting canary"},
		{"unrelated conflict", "bucket-rules", []reply{put(200, ""), del(409, "OperationAborted")}, "OperationAborted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			remaining := tc.replies
			checkFile := tc.mode == "bucket-rules" && tc.wantErr == ""
			const file = "finished/org/envelope/digest/signed.pdf"
			if checkFile {
				for _, prefix := range []string{"documents/", "imports/"} {
					for _, step := range tc.replies {
						step.path = strings.Replace(step.path, "finished/", prefix, 1)
						remaining = append(remaining, step)
					}
				}
				// Lock checks existence. The bucket rule already protected this upload.
				remaining = append(remaining, reply{"HEAD", "/files/" + file, 200, ""})
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if len(remaining) == 0 {
					t.Errorf("unexpected %s %s", r.Method, r.URL)
					w.WriteHeader(400)
					return
				}
				want := remaining[0]
				remaining = remaining[1:]
				path := r.URL.Path
				if r.URL.Query().Has("object-lock") {
					path = strings.TrimSuffix(path, "/") + "?object-lock"
				}
				if r.Method != want.method || path != want.path || r.URL.Query().Has("retention") {
					t.Errorf("got %s %s, want %s %s", r.Method, r.URL, want.method, want.path)
				}
				if r.Method == "PUT" {
					body, err := io.ReadAll(r.Body)
					if err != nil || len(body) != 1 || r.Header.Get("If-None-Match") != "" || r.Header.Get("X-Amz-Object-Lock-Mode") != "" {
						t.Error("expected an unconditional one-byte canary write")
					}
				}
				if want.code != "" {
					s3Error(w, want.status, want.code)
				} else if r.Method == "GET" {
					fmt.Fprint(w, "<ObjectLockConfiguration/>")
				} else {
					w.WriteHeader(want.status)
				}
			}))
			cfg := blob.S3Config{Endpoint: srv.URL, Bucket: "files", PathStyle: true,
				AccessKeyID: "test", SecretAccessKey: "test", HTTPClient: srv.Client(), Lock: tc.mode}
			s, err := blob.NewS3(t.Context(), cfg)
			if checkFile && err == nil {
				err = s.Lock(t.Context(), file)
			}
			srv.Close()
			if len(remaining) != 0 {
				t.Errorf("missing requests: %v", remaining)
			}
			if tc.wantErr == "" {
				if err != nil || s == nil {
					t.Fatalf("NewS3: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) || s != nil {
				t.Fatalf("NewS3 returned store=%t, err=%v; want %q", s != nil, err, tc.wantErr)
			}
		})
	}
}

// TestS3Real runs against a real bucket when VISISIGN_TEST_S3_BUCKET is set, with
// VISISIGN_TEST_S3_ENDPOINT, _REGION, _ACCESS_KEY_ID, _SECRET_ACCESS_KEY and _PATH_STYLE=true.
// Set _LOCK to object-lock or none. Objects go under a random prefix; per-object retention lasts one minute.
func TestS3Real(t *testing.T) {
	bucket := os.Getenv("VISISIGN_TEST_S3_BUCKET")
	if bucket == "" {
		t.Skip("VISISIGN_TEST_S3_BUCKET not set")
	}
	s, err := blob.NewS3(context.Background(), blob.S3Config{
		Endpoint:        os.Getenv("VISISIGN_TEST_S3_ENDPOINT"),
		Bucket:          bucket,
		Region:          os.Getenv("VISISIGN_TEST_S3_REGION"),
		AccessKeyID:     os.Getenv("VISISIGN_TEST_S3_ACCESS_KEY_ID"),
		SecretAccessKey: os.Getenv("VISISIGN_TEST_S3_SECRET_ACCESS_KEY"),
		PathStyle:       os.Getenv("VISISIGN_TEST_S3_PATH_STYLE") == "true",
		Lock:            os.Getenv("VISISIGN_TEST_S3_LOCK"),
		LockRetention:   time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	var st blob.Store = s
	if !s.ObjectLock() {
		st = blob.Tracked(s, "s3", newMemRegistry())
	}
	conformance(t, st, fmt.Sprintf("visisign-test-%d/", time.Now().UnixNano()), nil)
}

// memRegistry is an in-memory blob.Registry.
type memRegistry struct {
	mu     sync.Mutex
	locked map[string]bool // present = recorded
}

func newMemRegistry() *memRegistry { return &memRegistry{locked: map[string]bool{}} }

func (m *memRegistry) Record(_ context.Context, _, key, _ string, _ int64, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.locked[key]; ok {
		return fmt.Errorf("duplicate %s", key)
	}
	m.locked[key] = false
	return nil
}

func (m *memRegistry) MarkLocked(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.locked[key]; !ok {
		return fmt.Errorf("no record %s", key)
	}
	m.locked[key] = true
	return nil
}

func (m *memRegistry) Locked(_ context.Context, key string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.locked[key]
	if !ok {
		return false, fmt.Errorf("no record %s", key)
	}
	return l, nil
}

func (m *memRegistry) Forget(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.locked, key)
	return nil
}
