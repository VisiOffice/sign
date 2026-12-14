package webhook

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/auth"
	"github.com/VisiOffice/sign/internal/config"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
)

func TestSessionRoutes(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := t.Context()
		cfg := config.Default()
		cfg.BaseURL = "http://localhost"
		sessions, err := auth.New(ctx, &cfg, db, auth.Options{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(sessions.Close)
		resolver := newFakeResolver()
		resolver.set("hooks.example.test", []string{publicIP})
		resolver.set("mixed.example.test", []string{publicIP, "10.0.0.1"})
		service := New(db, NewClient(Options{Resolver: resolver}), nil)
		app := http.NewServeMux()
		service.Routes(app)
		handler := sessions.RequireSession(app)

		exec := func(query string, args ...any) {
			t.Helper()
			if _, err := db.ExecContext(ctx, query, args...); err != nil {
				t.Fatal(err)
			}
		}
		now := store.Now()
		for _, org := range []string{"ours", "theirs"} {
			exec("INSERT INTO organizations (id,name,slug,created_at) VALUES (?,?,?,?)", org, org, org, now)
		}
		cookies := map[string]*http.Cookie{}
		for _, u := range []struct{ id, org, role string }{
			{"owner", "ours", "owner"}, {"admin", "ours", "admin"}, {"member", "ours", "member"}, {"other", "theirs", "owner"},
		} {
			var token [32]byte
			rand.Read(token[:])
			raw := base64.RawURLEncoding.EncodeToString(token[:])
			exec("INSERT INTO users (id,created_at) VALUES (?,?)", u.id, now)
			exec("INSERT INTO memberships (org_id,user_id,role,created_at) VALUES (?,?,?,?)", u.org, u.id, u.role, now)
			exec("INSERT INTO sessions (id,user_id,created_at,last_seen_at,expires_at) VALUES (?,?,?,?,?)",
				fmt.Sprintf("%x", sha256.Sum256([]byte(raw))), u.id, now, now, now.Add(time.Hour))
			cookies[u.id] = &http.Cookie{Name: "visisign-session", Value: raw}
		}

		const path = "/api/webhooks"
		request := func(user, method, target, body, origin string, want int) *httptest.ResponseRecorder {
			t.Helper()
			r := httptest.NewRequest(method, target, strings.NewReader(body))
			if cookie := cookies[user]; cookie != nil {
				r.AddCookie(cookie)
			}
			r.Header.Set("Origin", origin)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != want {
				t.Fatalf("%s %s as %s: status %d, want %d", method, target, user, w.Code, want)
			}
			if want != http.StatusCreated && (strings.Contains(w.Body.String(), SecretPrefix) || strings.Contains(w.Body.String(), "signing_secret")) {
				t.Fatal("response disclosed a signing secret outside creation")
			}
			return w
		}
		const body = `{"url":"https://hooks.example.test/receive","events":["signature_request.completed"]}`
		created := request("owner", "POST", path+"?org_id=theirs", body, cfg.BaseURL, 201)
		var newHook struct {
			Endpoint Subscription `json:"webhook_endpoint"`
			Secret   string       `json:"signing_secret"`
		}
		if err := json.Unmarshal(created.Body.Bytes(), &newHook); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(newHook.Secret, SecretPrefix) || created.Header().Get("Cache-Control") != "no-store" || newHook.Endpoint.ID == 0 {
			t.Fatal("expected an endpoint and a one-time, non-cacheable signing secret")
		}
		endpoint := path + "/" + strconv.FormatInt(newHook.Endpoint.ID, 10)
		for _, route := range []struct{ method, target, body string }{
			{"GET", path, ""}, {"POST", path, body}, {"GET", endpoint, ""}, {"PATCH", endpoint, `{"enabled":false}`},
			{"POST", endpoint + "/test", ""}, {"DELETE", endpoint, ""},
		} {
			request("", route.method, route.target, route.body, cfg.BaseURL, 401)
			request("member", route.method, route.target, route.body, cfg.BaseURL, 403)
			if route.method != "GET" {
				for _, origin := range []string{"", "https://elsewhere.test"} {
					refused := request("admin", route.method, route.target, route.body, origin, 403)
					if !strings.Contains(refused.Body.String(), `"code":"csrf"`) {
						t.Fatal("expected CSRF refusal")
					}
				}
			}
			if route.target != path {
				request("other", route.method, route.target+"?org_id=ours", route.body, cfg.BaseURL, 404)
			}
		}
		var list struct {
			Endpoints []Subscription `json:"webhook_endpoints"`
			Events    []EventType    `json:"event_types"`
		}
		if err := json.Unmarshal(request("admin", "GET", path, "", cfg.BaseURL, 200).Body.Bytes(), &list); err != nil ||
			len(list.Endpoints) != 1 || list.Endpoints[0].ID != newHook.Endpoint.ID || !slices.Equal(list.Events, EventTypes) {
			t.Fatal("unexpected endpoint or supported event list")
		}
		if !strings.Contains(request("other", "GET", path+"?org_id=ours", "", cfg.BaseURL, 200).Body.String(), `"webhook_endpoints":[]`) {
			t.Fatal("foreign endpoint visible in list")
		}
		request("admin", "POST", path, `{"org_id":"theirs","url":"https://hooks.example.test"}`, cfg.BaseURL, 400)
		for _, invalid := range []string{
			`{"url":"http://hooks.example.test"}`, `{"url":"https://mixed.example.test"}`,
			`{"url":"https://127.0.0.1"}`, `{"url":"https://hooks.example.test","events":["test"]}`,
		} {
			request("admin", "POST", path, invalid, cfg.BaseURL, 422)
			request("admin", "PATCH", endpoint, invalid, cfg.BaseURL, 422)
		}
		updated := request("admin", "PATCH", endpoint, `{"events":["signature_request.sent"],"enabled":false}`, cfg.BaseURL, 200)
		if !strings.Contains(updated.Body.String(), `"events":["signature_request.sent"]`) || !strings.Contains(updated.Body.String(), `"enabled":false`) {
			t.Fatal("subscription edit did not take effect")
		}
		request("admin", "POST", endpoint+"/test", "", cfg.BaseURL, 422)
		request("admin", "PATCH", endpoint, `{"enabled":true}`, cfg.BaseURL, 200)
		if !strings.Contains(request("admin", "GET", endpoint, "", cfg.BaseURL, 200).Body.String(), `"deliveries":[]`) {
			t.Fatal("new endpoint already has history")
		}
		var queued struct {
			ID int64 `json:"delivery_id"`
		}
		if err := json.Unmarshal(request("admin", "POST", endpoint+"/test", "", cfg.BaseURL, 200).Body.Bytes(), &queued); err != nil || queued.ID == 0 {
			t.Fatal("test did not queue a delivery")
		}
		history := func() []deliverySummary {
			t.Helper()
			w := request("admin", "GET", endpoint, "", cfg.BaseURL, 200)
			var detail struct {
				Endpoint   Subscription      `json:"webhook_endpoint"`
				Deliveries []deliverySummary `json:"deliveries"`
			}
			decoder := json.NewDecoder(bytes.NewReader(w.Body.Bytes()))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&detail); err != nil {
				t.Fatal(err)
			}
			if len(detail.Deliveries) == 0 || detail.Endpoint.ID != newHook.Endpoint.ID {
				t.Fatal("missing delivery or endpoint metadata")
			}
			return detail.Deliveries
		}
		if d := history()[0]; d.ID != queued.ID || d.Status != "queued" || d.ResponseCode != nil || d.Attempts != 0 || d.AttemptedAt != nil || d.OccurredAt.IsZero() {
			t.Fatal("unexpected queued delivery metadata")
		}
		exec("UPDATE webhook_deliveries SET finished=TRUE, attempts=2 WHERE id=?", queued.ID)
		for attempt, status := range []int{503, 204} {
			exec("INSERT INTO webhook_attempts (delivery_id,attempt,started_at,http_status,duration_ms) VALUES (?,?,?,?,?)",
				queued.ID, attempt+1, now, status, 5)
		}
		if d := history()[0]; d.Status != "delivered" || d.Attempts != 2 || d.ResponseCode == nil || *d.ResponseCode != 204 ||
			d.AttemptedAt == nil || !d.AttemptedAt.Equal(now) || d.EventType != EventTest {
			t.Fatal("history did not use the latest attempt")
		}
		for range 20 {
			request("admin", "POST", endpoint+"/test", "", cfg.BaseURL, 200)
		}
		recent := history()
		if len(recent) != 20 || recent[19].ID <= queued.ID || recent[0].ID <= recent[19].ID {
			t.Fatal("history did not return the newest 20 deliveries")
		}
		request("owner", "DELETE", endpoint, "", cfg.BaseURL, 204)
		request("owner", "GET", endpoint, "", cfg.BaseURL, 404)
	})
}
