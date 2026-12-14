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
	for _, lock := range []bool{false, true} {
		t.Run(fmt.Sprintf("object_lock=%v", lock), func(t *testing.T) {
			fake := newFakeS3("files", lock)
			srv := httptest.NewServer(fake)
			defer srv.Close()
			s, err := blob.NewS3(context.Background(), blob.S3Config{
				Endpoint: srv.URL, Bucket: "files", Region: "us-east-1",
				AccessKeyID: "test", SecretAccessKey: "test", PathStyle: true,
				HTTPClient: srv.Client(),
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
		Endpoint: srv.URL, Bucket: "other", AccessKeyID: "a", SecretAccessKey: "b", PathStyle: true, HTTPClient: srv.Client(),
	})
	if err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("err = %v", err)
	}
}

// TestS3Real runs against a real bucket when VISISIGN_TEST_S3_BUCKET is set, with
// VISISIGN_TEST_S3_ENDPOINT, _REGION, _ACCESS_KEY_ID, _SECRET_ACCESS_KEY and _PATH_STYLE=true.
// Objects go under a random prefix; locked ones are left behind (retention one minute when the
// bucket has Object Lock).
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
