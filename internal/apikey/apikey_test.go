package apikey

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/httpx"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
)

const keysPath = "/api/api-keys"

type fixture struct {
	db    *store.DB
	mux   *http.ServeMux
	now   time.Time
	admin actor.Actor
}

func setup(t *testing.T, db *store.DB) *fixture {
	t.Helper()
	f := &fixture{
		db: db, mux: http.NewServeMux(), now: time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC),
		admin: actor.Actor{OrgID: store.NewID(), UserID: store.NewID(), Role: "admin", Via: actor.ViaSession},
	}
	f.exec(t, "INSERT INTO organizations (id, name, slug, created_at) VALUES (?, 'Org', 'org', ?)", f.admin.OrgID, f.now)
	f.exec(t, "INSERT INTO users (id, created_at) VALUES (?, ?)", f.admin.UserID, f.now)
	s := New(db)
	s.now = func() time.Time { return f.now }
	s.Routes(f.mux)
	f.mux.Handle("GET /v1/whoami", s.RequireAPIKey(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a, ok := actor.From(r.Context())
		if !ok {
			t.Error("protected handler received no actor")
		}
		httpx.JSON(w, http.StatusOK, a)
	})))
	return f
}

func (f *fixture) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := f.db.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) request(a actor.Actor, method, path, body string, authorization ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if a != (actor.Actor{}) {
		r = r.WithContext(actor.With(r.Context(), a))
	}
	for _, v := range authorization {
		r.Header.Add("Authorization", v)
	}
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, r)
	return w
}

func status(t *testing.T, w *httptest.ResponseRecorder, want int) {
	t.Helper()
	if w.Code != want {
		t.Fatalf("HTTP status %d, want %d", w.Code, want)
	}
}

func decode(t *testing.T, w *httptest.ResponseRecorder, v any) {
	t.Helper()
	d := json.NewDecoder(w.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		t.Fatal("unexpected response structure")
	}
}

type issued struct {
	Metadata metadata `json:"api_key"`
	Key      string   `json:"key"`
}

func (f *fixture) create(t *testing.T, body string) issued {
	t.Helper()
	w := f.request(f.admin, "POST", keysPath, body)
	status(t, w, http.StatusCreated)
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("credential response can be cached")
	}
	var result issued
	decode(t, w, &result)
	return result
}

func (f *fixture) list(t *testing.T, a actor.Actor) []metadata {
	t.Helper()
	w := f.request(a, "GET", keysPath, "")
	return listedKeys(t, w)
}

func listedKeys(t *testing.T, w *httptest.ResponseRecorder) []metadata {
	t.Helper()
	status(t, w, http.StatusOK)
	var result struct {
		Keys []metadata `json:"api_keys"`
	}
	decode(t, w, &result)
	if result.Keys == nil {
		t.Fatal("expected an array of keys")
	}
	return result.Keys
}

func TestLifecycle(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		k := f.create(t, `{"name":" Build "}`)
		if !regexp.MustCompile(`^vsk_live_[0-9a-zA-Z]{43}$`).MatchString(k.Key) {
			t.Fatal("invalid live key format")
		}
		m := k.Metadata
		if m.ID == "" || m.Name != "Build" || m.Prefix != k.Key[:12] || m.Last4 != k.Key[len(k.Key)-4:] ||
			m.CreatedBy != f.admin.UserID || !m.CreatedAt.Equal(f.now) || m.ExpiresAt != nil || m.LastUsedAt != nil || m.RevokedAt != nil {
			t.Fatal("incorrect metadata in creation response")
		}
		var hash, kind, org string
		if err := db.QueryRowContext(t.Context(), "SELECT hash, hash_kind, org_id FROM api_keys WHERE id = ?", m.ID).
			Scan(&hash, &kind, &org); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(k.Key))
		if hash != hex.EncodeToString(sum[:]) || kind != "sha256" || org != f.admin.OrgID {
			t.Fatal("incorrect stored key digest, kind or org")
		}
		checkList := func() metadata {
			t.Helper()
			w := f.request(f.admin, "GET", keysPath, "")
			if strings.Contains(w.Body.String(), k.Key) || strings.Contains(w.Body.String(), hash) {
				t.Fatal("list revealed the key or digest")
			}
			keys := listedKeys(t, w)
			if len(keys) != 1 || keys[0].ID != m.ID {
				t.Fatal("expected one key")
			}
			return keys[0]
		}
		got := checkList()
		got.CreatedAt = got.CreatedAt.UTC()
		if got != m {
			t.Fatal("list metadata differs from creation")
		}
		f.now = f.now.Add(time.Hour)
		revoked := f.now
		for range 2 {
			status(t, f.request(f.admin, "DELETE", keysPath+"/"+m.ID, ""), http.StatusNoContent)
			got := checkList()
			if got.RevokedAt == nil || !got.RevokedAt.Equal(revoked) {
				t.Fatal("revocation time missing or changed on retry")
			}
			f.now = f.now.Add(time.Hour)
		}
	})
}

func TestManagementAccess(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		f.admin.Role = "owner"
		k := f.create(t, `{"name":"owner key"}`)
		member := f.admin
		member.Role = "member"
		program := actor.Actor{Via: actor.ViaAPIKey, OrgID: f.admin.OrgID, Role: "admin", KeyID: k.Metadata.ID}
		for _, route := range []struct{ method, path string }{
			{"GET", keysPath}, {"POST", keysPath}, {"DELETE", keysPath + "/" + k.Metadata.ID},
		} {
			for _, a := range []actor.Actor{member, program} {
				status(t, f.request(a, route.method, route.path, `{"name":"new"}`), http.StatusForbidden)
			}
			status(t, f.request(actor.Actor{}, route.method, route.path, ""), http.StatusUnauthorized)
		}
		other := f.admin
		other.OrgID = store.NewID()
		f.exec(t, "INSERT INTO organizations (id, name, slug, created_at) VALUES (?, 'Other', 'other', ?)", other.OrgID, f.now)
		if len(f.list(t, other)) != 0 {
			t.Fatal("other organization can list keys")
		}
		foreign := f.request(other, "DELETE", keysPath+"/"+k.Metadata.ID, "")
		missing := f.request(other, "DELETE", keysPath+"/"+store.NewID(), "")
		status(t, foreign, http.StatusNotFound)
		status(t, missing, http.StatusNotFound)
		if foreign.Body.String() != missing.Body.String() {
			t.Fatal("revoke revealed existence of another organization's key")
		}
		status(t, f.request(actor.Actor{}, "GET", "/v1/whoami", "", "Bearer "+k.Key), http.StatusOK)
	})
}

func TestBearer(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		var logs bytes.Buffer
		old := log.Writer()
		log.SetOutput(&logs)
		t.Cleanup(func() { log.SetOutput(old) })

		f := setup(t, db)
		k := f.create(t, `{"name":"test","test":true,"expires_at":"2026-01-02T12:03:00Z"}`)
		if !regexp.MustCompile(`^vsk_test_[0-9a-zA-Z]{43}$`).MatchString(k.Key) {
			t.Fatal("invalid test key format")
		}
		wantActor := actor.Actor{Via: actor.ViaAPIKey, OrgID: f.admin.OrgID, Role: "admin", KeyID: k.Metadata.ID}
		for _, header := range []string{"Bearer " + k.Key, "bearer " + k.Key, " BEaReR    " + k.Key + "  "} {
			w := f.request(f.admin, "GET", "/v1/whoami", "", header)
			status(t, w, http.StatusOK)
			var got actor.Actor
			decode(t, w, &got)
			if got != wantActor {
				t.Fatal("public API received the wrong actor")
			}
		}
		const path = "/v1/whoami"
		reference := f.request(actor.Actor{}, "GET", path, "")
		status(t, reference, http.StatusUnauthorized)
		var payload struct {
			Error struct{ Code, Message string } `json:"error"`
		}
		if err := json.Unmarshal(reference.Body.Bytes(), &payload); err != nil || payload.Error.Code == "" || payload.Error.Message == "" {
			t.Fatal("missing JSON authentication error")
		}
		denied := func(path string, headers ...string) {
			t.Helper()
			w := f.request(f.admin, "GET", path, "", headers...)
			status(t, w, http.StatusUnauthorized)
			if w.Body.String() != reference.Body.String() || !reflect.DeepEqual(w.Header(), reference.Header()) ||
				strings.Contains(w.Body.String(), k.Key) {
				t.Fatal("unexpected authentication failure response")
			}
		}
		for _, header := range []string{
			k.Key, "Basic " + k.Key, "Bearer", "Bearer vsk_live_", "Bearer " + generateKey(true),
			"Bearer " + k.Key + ",", "Bearer " + k.Key + " extra", "Bearer\t" + k.Key,
		} {
			denied(path, header)
		}
		denied(path, "Bearer "+k.Key, "Bearer "+k.Key)
		denied(path + "?api_key=" + k.Key + "&access_token=" + k.Key)
		// Keep both display fragments but change the credential.
		denied(path, "Bearer "+k.Key[:12]+"X"+k.Key[12:])
		revoked := f.create(t, `{"name":"revoked"}`)
		status(t, f.request(f.admin, "DELETE", keysPath+"/"+revoked.Metadata.ID, ""), http.StatusNoContent)
		denied(path, "Bearer "+revoked.Key)
		f.now = f.now.Add(3 * time.Minute)
		denied(path, "Bearer "+k.Key)
		if strings.Contains(logs.String(), k.Key) || strings.Contains(logs.String(), revoked.Key) {
			t.Fatal("credential appeared in logs")
		}
	})
}

func TestLastUsed(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		k := f.create(t, `{"name":"client"}`)
		start := f.now
		for _, step := range []struct{ elapsed, recorded time.Duration }{
			{0, 0}, {time.Minute - time.Microsecond, 0}, {time.Minute, time.Minute},
			{90 * time.Second, time.Minute}, {2 * time.Minute, 2 * time.Minute},
		} {
			f.now = start.Add(step.elapsed)
			status(t, f.request(actor.Actor{}, "GET", "/v1/whoami", "", "Bearer "+k.Key), http.StatusOK)
			keys := f.list(t, f.admin)
			if len(keys) != 1 || keys[0].LastUsedAt == nil || !keys[0].LastUsedAt.Equal(start.Add(step.recorded)) {
				t.Fatalf("wrong last_used_at after %s", step.elapsed)
			}
		}
	})
}

// Count row updates as well as checking their final value. Two writes at the
// same instant would otherwise be indistinguishable with a fixed clock.
func TestConcurrentLastUsed(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		k := f.create(t, `{"name":"shared client"}`)
		f.exec(t, "CREATE TABLE usage_writes (key_id TEXT NOT NULL)")
		if db.Dialect() == store.Postgres {
			f.exec(t, `CREATE FUNCTION record_usage() RETURNS trigger LANGUAGE plpgsql AS $$
				BEGIN INSERT INTO usage_writes VALUES (NEW.id); RETURN NEW; END; $$`)
			f.exec(t, `CREATE TRIGGER count_usage AFTER UPDATE OF last_used_at ON api_keys
				FOR EACH ROW EXECUTE FUNCTION record_usage()`)
		} else {
			f.exec(t, `CREATE TRIGGER count_usage AFTER UPDATE OF last_used_at ON api_keys
				BEGIN INSERT INTO usage_writes VALUES (NEW.id); END`)
		}
		const clients = 12
		start := make(chan struct{})
		results := make(chan int, clients)
		for range clients {
			go func() {
				<-start
				w := f.request(actor.Actor{}, "GET", "/v1/whoami", "", "Bearer "+k.Key)
				results <- w.Code
			}()
		}
		close(start)
		for range clients {
			if code := <-results; code != http.StatusOK {
				t.Errorf("concurrent request returned %d", code)
			}
		}
		var writes int
		if err := db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM usage_writes").Scan(&writes); err != nil {
			t.Fatal(err)
		}
		if writes != 1 {
			t.Errorf("%d concurrent requests updated last_used_at %d times, want once", clients, writes)
		}
	})
}

func TestImportedDigest(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		// Simulate an importer that knows only the digest and display fragments.
		key := generateKey(false)
		sum := sha256.Sum256([]byte(key))
		id := store.NewID()
		f.exec(t, `INSERT INTO api_keys (id, org_id, name, prefix, last4, hash, created_by, created_at)
			VALUES (?, ?, 'imported', ?, ?, ?, ?, ?)`, id, f.admin.OrgID, key[:12], key[len(key)-4:],
			hex.EncodeToString(sum[:]), f.admin.UserID, f.now)
		check := func(want int) {
			t.Helper()
			status(t, f.request(actor.Actor{}, "GET", "/v1/whoami", "", "Bearer "+key), want)
		}
		check(http.StatusOK)
		f.exec(t, "UPDATE api_keys SET hash_kind = 'other' WHERE id = ?", id)
		check(http.StatusUnauthorized)
	})
}

func TestInvalidCreate(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		for _, body := range []string{`{}`, `{"name":" "}`, `{"name":"bad\u0000name"}`, `{"name":"n","extra":42}`,
			`{"name":"n","expires_at":"invalid"}`, `{"name":"n","expires_at":"2026-01-02T12:00:00Z"}`} {
			status(t, f.request(f.admin, "POST", keysPath, body), http.StatusBadRequest)
		}
		if len(f.list(t, f.admin)) != 0 {
			t.Fatal("invalid request created a key")
		}
	})
}

// Keys imported from the previous system are vsk_ and 48 hex digits, stored as the SHA-256
// of the whole value. They authenticate through the same middleware and fail the same way.
func TestLegacyKey(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		const key = "vsk_0123456789abcdef0123456789abcdef0123456789abcdef"
		sum := sha256.Sum256([]byte(key))
		id := store.NewID()
		f.exec(t, `INSERT INTO api_keys (id, org_id, name, prefix, last4, hash_kind, hash, created_by, created_at)
			VALUES (?, ?, 'imported', ?, ?, 'sha256', ?, ?, ?)`, id, f.admin.OrgID, key[:12], key[len(key)-4:],
			hex.EncodeToString(sum[:]), f.admin.UserID, f.now)
		w := f.request(actor.Actor{}, "GET", "/v1/whoami", "", "Bearer "+key)
		status(t, w, http.StatusOK)
		var got actor.Actor
		decode(t, w, &got)
		if got != (actor.Actor{Via: actor.ViaAPIKey, OrgID: f.admin.OrgID, Role: "admin", KeyID: id}) {
			t.Fatalf("legacy key acted as %+v", got)
		}
		reference := f.request(actor.Actor{}, "GET", "/v1/whoami", "")
		for _, bad := range []string{
			key[:len(key)-1], key + "0", key[:len(key)-1] + "g", "vsk_" + strings.Repeat("0", 48),
			"VSK_" + key[4:], "vsk_live_" + key[4:],
		} {
			w := f.request(actor.Actor{}, "GET", "/v1/whoami", "", "Bearer "+bad)
			status(t, w, http.StatusUnauthorized)
			if w.Body.String() != reference.Body.String() || !reflect.DeepEqual(w.Header(), reference.Header()) {
				t.Fatalf("legacy failure for %q differs from the reference 401", bad)
			}
		}
		f.exec(t, "UPDATE api_keys SET revoked_at = ? WHERE id = ?", f.now, id)
		status(t, f.request(actor.Actor{}, "GET", "/v1/whoami", "", "Bearer "+key), http.StatusUnauthorized)
	})
}
