package blob_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
)

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// conformance runs the behaviour every backend must have. corrupt, if non-nil, replaces the
// stored bytes of key behind the store's back.
func conformance(t *testing.T, s blob.Store, prefix string, corrupt func(key string, data []byte)) {
	ctx := context.Background()
	data := randomBytes(300_000)
	key := prefix + "docs/original.pdf"

	info, err := s.Put(ctx, key, bytes.NewReader(data), "application/pdf")
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if info.Key != key || info.Size != int64(len(data)) || info.SHA256 != sum(data) {
		t.Fatalf("Put info = %+v", info)
	}

	t.Run("write once", func(t *testing.T) {
		_, err := s.Put(ctx, key, strings.NewReader("other"), "text/plain")
		if !errors.Is(err, blob.ErrExists) {
			t.Fatalf("second Put = %v, want ErrExists", err)
		}
		got, err := blob.ReadAll(ctx, s, key, info.SHA256)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("content changed after refused overwrite: %v", err)
		}
	})

	t.Run("get verifies", func(t *testing.T) {
		got, err := blob.ReadAll(ctx, s, key, info.SHA256)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("ReadAll = %d bytes, %v", len(got), err)
		}
		_, err = blob.ReadAll(ctx, s, key, sum([]byte("something else")))
		if !errors.Is(err, blob.ErrIntegrity) {
			t.Fatalf("ReadAll with wrong hash = %v, want ErrIntegrity", err)
		}
		if _, err := s.Get(ctx, key, ""); err == nil {
			t.Fatal("Get without hash accepted")
		}
		if _, err := s.Get(ctx, key, strings.ToUpper(info.SHA256)); err == nil {
			t.Fatal("Get with upper-case hash accepted")
		}
	})

	t.Run("not found", func(t *testing.T) {
		if _, err := s.Get(ctx, prefix+"missing", info.SHA256); !errors.Is(err, blob.ErrNotFound) {
			t.Fatalf("Get missing = %v", err)
		}
		if err := s.Delete(ctx, prefix+"missing"); !errors.Is(err, blob.ErrNotFound) && err == nil {
			t.Fatalf("Delete missing = %v", err)
		}
	})

	t.Run("invalid keys", func(t *testing.T) {
		for _, k := range []string{"", "../x", "a/../../x", "/abs", "a//b", "a/./b", ".hidden", "a/.tmp-1", "sp ace", "a\\b", "ünï"} {
			if _, err := s.Put(ctx, k, strings.NewReader("x"), ""); !errors.Is(err, blob.ErrInvalidKey) {
				t.Errorf("Put(%q) = %v, want ErrInvalidKey", k, err)
			}
		}
	})

	t.Run("delete unlocked", func(t *testing.T) {
		k := prefix + "tmp/draft"
		if _, err := s.Put(ctx, k, strings.NewReader("draft"), "text/plain"); err != nil {
			t.Fatal(err)
		}
		if err := s.Delete(ctx, k); err != nil {
			t.Fatalf("Delete = %v", err)
		}
		if _, err := s.Get(ctx, k, sum([]byte("draft"))); !errors.Is(err, blob.ErrNotFound) {
			t.Fatalf("Get after delete = %v", err)
		}
	})

	t.Run("lock", func(t *testing.T) {
		if err := s.Lock(ctx, key); err != nil {
			t.Fatalf("Lock: %v", err)
		}
		if err := s.Lock(ctx, key); err != nil {
			t.Fatalf("Lock twice: %v", err)
		}
		if err := s.Delete(ctx, key); !errors.Is(err, blob.ErrLocked) {
			t.Fatalf("Delete locked = %v, want ErrLocked", err)
		}
		if _, err := s.Put(ctx, key, strings.NewReader("x"), ""); !errors.Is(err, blob.ErrExists) {
			t.Fatalf("Put over locked = %v", err)
		}
		if got, err := blob.ReadAll(ctx, s, key, info.SHA256); err != nil || !bytes.Equal(got, data) {
			t.Fatalf("read locked: %v", err)
		}
		if err := s.Lock(ctx, prefix+"missing"); err == nil {
			t.Fatal("Lock missing accepted")
		}
	})

	if corrupt != nil {
		t.Run("tampered content", func(t *testing.T) {
			k := prefix + "tamper/me"
			orig := []byte("the signed agreement")
			in, err := s.Put(ctx, k, bytes.NewReader(orig), "text/plain")
			if err != nil {
				t.Fatal(err)
			}
			corrupt(k, []byte("the signed agreemenT"))
			_, err = blob.ReadAll(ctx, s, k, in.SHA256)
			if !errors.Is(err, blob.ErrIntegrity) {
				t.Fatalf("read tampered = %v, want ErrIntegrity", err)
			}
		})
	}
}

func TestDisk(t *testing.T) {
	root := t.TempDir()
	d, err := blob.NewDisk(root)
	if err != nil {
		t.Fatal(err)
	}
	conformance(t, d, "", func(key string, data []byte) {
		p := filepath.Join(root, filepath.FromSlash(key))
		if err := os.WriteFile(p, data, 0o640); err != nil {
			t.Fatal(err)
		}
	})

	fi, err := os.Stat(filepath.Join(root, "docs", "original.pdf"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o444 {
		t.Fatalf("locked file mode %v, want 0444", fi.Mode().Perm())
	}
	// No temp files are left behind.
	_ = filepath.WalkDir(root, func(p string, e os.DirEntry, err error) error {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Errorf("temp file left: %s", p)
		}
		return nil
	})
}

func TestDiskConcurrentPutOneWins(t *testing.T) {
	d, err := blob.NewDisk(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins, exists := 0, 0
	for i := range 16 {
		wg.Go(func() {
			_, err := d.Put(context.Background(), "race/key", bytes.NewReader(randomBytes(10_000+i)), "")
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				wins++
			case errors.Is(err, blob.ErrExists):
				exists++
			default:
				t.Errorf("Put: %v", err)
			}
		})
	}
	wg.Wait()
	if wins != 1 || exists != 15 {
		t.Fatalf("wins=%d exists=%d, want 1 and 15", wins, exists)
	}
}

func TestDiskCancelledPutLeavesNothing(t *testing.T) {
	root := t.TempDir()
	d, _ := blob.NewDisk(root)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.Put(ctx, "c/k", bytes.NewReader(randomBytes(100)), ""); err == nil {
		t.Fatal("Put with cancelled context succeeded")
	}
	if _, err := os.Stat(filepath.Join(root, "c", "k")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("object exists after failed put: %v", err)
	}
}

func TestTracked(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := context.Background()
		reg := store.BlobRegistry{DB: db}
		// A backend with no lock of its own: only the registry can refuse the delete.
		mem := newMemStore()
		s := blob.Tracked(mem, "mem", reg)
		conformance(t, s, "", func(key string, data []byte) { mem.objects[key] = data })

		rec, err := reg.Get(ctx, "docs/original.pdf")
		if err != nil || rec.Backend != "mem" || rec.ContentType != "application/pdf" || rec.LockedAt == nil {
			t.Fatalf("record = %+v, %v", rec, err)
		}
		if _, err := reg.Get(ctx, "tmp/draft"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("deleted object still recorded: %v", err)
		}

		// Unrecorded objects cannot be deleted through Tracked.
		mem.objects["stray"] = []byte("x")
		if err := s.Delete(ctx, "stray"); err == nil {
			t.Fatal("deleted an unrecorded object")
		}
	})
}

func TestDriveStub(t *testing.T) {
	d := blob.NewDrive()
	ctx := context.Background()
	if _, err := d.Put(ctx, "k", strings.NewReader("x"), ""); !errors.Is(err, blob.ErrNotImplemented) {
		t.Fatal(err)
	}
	if _, err := d.Get(ctx, "k", sum(nil)); !errors.Is(err, blob.ErrNotImplemented) {
		t.Fatal(err)
	}
	if !errors.Is(d.Lock(ctx, "k"), blob.ErrNotImplemented) || !errors.Is(d.Delete(ctx, "k"), blob.ErrNotImplemented) {
		t.Fatal("want ErrNotImplemented")
	}
}

// memStore is a Store with write-once keys and no lock enforcement, for testing Tracked.
type memStore struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func newMemStore() *memStore { return &memStore{objects: map[string][]byte{}} }

func (m *memStore) Put(ctx context.Context, key string, r io.Reader, _ string) (blob.Info, error) {
	if err := blob.ValidateKey(key); err != nil {
		return blob.Info{}, err
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return blob.Info{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.objects[key]; ok {
		return blob.Info{}, blob.ErrExists
	}
	m.objects[key] = b
	return blob.Info{Key: key, SHA256: sum(b), Size: int64(len(b))}, nil
}

func (m *memStore) Get(ctx context.Context, key, want string) (io.ReadCloser, error) {
	if len(want) != 64 || strings.ToLower(want) != want {
		return nil, errors.New("bad hash")
	}
	m.mu.Lock()
	b, ok := m.objects[key]
	m.mu.Unlock()
	if !ok {
		return nil, blob.ErrNotFound
	}
	if sum(b) != want {
		return io.NopCloser(&errReader{data: b, err: blob.ErrIntegrity}), nil
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

func (m *memStore) Lock(ctx context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.objects[key]; !ok {
		return blob.ErrNotFound
	}
	return nil
}

func (m *memStore) Delete(ctx context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.objects[key]; !ok {
		return blob.ErrNotFound
	}
	delete(m.objects, key)
	return nil
}

type errReader struct {
	data []byte
	err  error
}

func (e *errReader) Read(p []byte) (int, error) {
	if len(e.data) == 0 {
		return 0, e.err
	}
	n := copy(p, e.data)
	e.data = e.data[n:]
	return n, nil
}
