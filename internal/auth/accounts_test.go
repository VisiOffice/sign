package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/auth/oidc"
	"github.com/VisiOffice/sign/internal/config"
	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
)

var accountMailURL = regexp.MustCompile(`https://[^\s]+/auth/(?:link|invite)\?token=[A-Za-z0-9_-]{43}`)

func inviteLink(t *testing.T, b *browser, email, role string) string {
	t.Helper()
	rec := b.do("POST", "/api/settings/members/invite", map[string]string{"email": email, "role": role})
	wantStatus(t, rec, http.StatusCreated)
	return decode[struct {
		URL string `json:"invite_url"`
	}](t, rec).URL
}

func TestExistingAccountInvite(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		h := newHarness(t, db, harnessOpts{noMailer: true})
		h.signedIn("first@example.org", "First", "A")
		admin, _ := h.signedIn("admin@example.org", "Admin", "A")
		owner, u := h.signedIn("owner@example.org", "Owner", "B")
		path := pathOf(t, inviteLink(t, admin, u.Email, "member"))
		anon := h.browser()
		for _, method := range []string{"GET", "POST"} {
			rec := anon.do(method, path, nil)
			if anon.session() != "" || rec.Header().Get("Location") != "/signin?invite=1" {
				t.Fatalf("%s: expected sign-in redirect without session", method)
			}
		}
		rec := owner.do("GET", path, nil)
		wantStatus(t, rec, 200)
		if !strings.Contains(rec.Body.String(), u.Email) {
			t.Fatal("missing invited account")
		}
		wantStatus(t, owner.do("POST", path, nil, "Origin", "https://other.example"), 403)
		rec = owner.do("POST", path, nil)
		if rec.Header().Get("Location") != "/" {
			t.Fatal("signed-in owner could not join")
		}
		info, err := h.a.userInfo(t.Context(), u.ID)
		if err != nil || len(info.Orgs) != 2 {
			t.Fatalf("memberships %v, err %v", info.Orgs, err)
		}
	})
}

func TestInviteAdminAuthority(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		h := newHarness(t, db, harnessOpts{noMailer: true})
		owner, u := h.signedIn("owner@example.org", "Owner", "A")
		admin, _ := h.signedIn("admin@example.org", "Admin", "A")
		wantStatus(t, admin.do("POST", "/api/settings/members/invite", map[string]string{"email": "new@example.org", "role": "admin"}), 403)
		path := pathOf(t, inviteLink(t, owner, "new@example.org", "admin"))
		if _, err := db.ExecContext(t.Context(), "UPDATE memberships SET role='admin' WHERE user_id=?", u.ID); err != nil {
			t.Fatal(err)
		}
		b := h.browser()
		rec := b.do("POST", path, nil)
		if rec.Header().Get("Location") != "/signin?error=invite_invalid" || b.session() != "" {
			t.Fatal("demoted inviter granted admin")
		}
	})
}

func TestVerifiedOIDCEmailChange(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		h := newHarness(t, db, harnessOpts{})
		h.a.oidcOpen = true
		id := &oidc.Identity{Issuer: "https://issuer.example", Subject: "one", Email: "old@example.org", EmailVerified: true}
		uid, err := h.a.signInOIDC(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		h.signedIn("taken@example.org", "Other", "Other")
		for _, tc := range []struct {
			email    string
			verified bool
			want     string
		}{
			{"new@example.org", true, "new@example.org"}, {"taken@example.org", true, "new@example.org"}, {"unverified@example.org", false, "new@example.org"},
		} {
			id.Email, id.EmailVerified = tc.email, tc.verified
			got, err := h.a.signInOIDC(t.Context(), id)
			if err != nil || got != uid {
				t.Fatalf("returning identity: %v", err)
			}
			u, err := h.a.userInfo(t.Context(), uid)
			if err != nil || u.Email != tc.want || !u.EmailVerified {
				t.Fatalf("stored email %q verified %v, err %v", u.Email, u.EmailVerified, err)
			}
		}
		if logs := h.logs.String(); !strings.Contains(logs, "WARN") || strings.Contains(logs, "taken@example.org") {
			t.Fatal("expected a warning without the conflicting address")
		}
	})
}

func TestPasskeyLoginStartLimit(t *testing.T) {
	h := newHarness(t, storetest.SQLite(t), harnessOpts{})
	b := h.browser()
	for range 30 {
		wantStatus(t, b.do("POST", "/api/auth/passkey/login/begin", nil), 200)
	}
	wantStatus(t, b.do("POST", "/api/auth/passkey/login/begin", nil), 429)
	var n int
	if err := h.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM webauthn_challenges").Scan(&n); err != nil || n != 30 {
		t.Fatalf("challenges %d, err %v", n, err)
	}
	h.clock.Advance(15 * time.Minute)
	wantStatus(t, b.do("POST", "/api/auth/passkey/login/begin", nil), 200)
}

func (h *harness) setupToken() string {
	h.t.Helper()
	link, err := h.a.SetupLink(h.t.Context())
	if err != nil {
		h.t.Fatal(err)
	}
	return tokenFrom(h.t, link)
}

// Deliver using the same outbox worker and transport hook as the server.
func (h *harness) deliverQueued() []sentMail {
	h.t.Helper()
	ctx := h.t.Context()
	rows, err := h.db.QueryContext(ctx, "SELECT id FROM mail_outbox WHERE status='queued' ORDER BY created_at,id")
	if err != nil {
		h.t.Fatal(err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			h.t.Fatal(err)
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		h.t.Fatal(err)
	}
	sink := mail.NewMemoryTransport()
	worker := mail.NewOutbox(h.db, h.a.DeliveryTransport(sink), mail.OutboxOptions{})
	for _, id := range ids {
		payload, _ := json.Marshal(map[string]string{"outbox_id": id})
		if err := worker.HandleSend(ctx, jobs.Job{Payload: payload}); err != nil {
			h.t.Fatal(err)
		}
	}
	var sent []sentMail
	for _, m := range sink.Sent() {
		link := accountMailURL.FindString(m.Text)
		if link == "" {
			h.t.Fatal("missing delivered link")
		}
		sent = append(sent, sentMail{m.To.Email, link})
	}
	return sent
}

func TestProviderAccountPasskeys(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		h := newHarness(t, db, harnessOpts{})
		b, u := h.signedIn("key@example.org", "Key", "Org")
		key := newSoftAuthn(t, "sign.example.com", testBase)
		begin := b.do("POST", "/api/auth/passkey/register/begin", nil)
		wantStatus(t, b.do("POST", "/api/auth/passkey/register/finish", map[string]any{"credential": key.create(begin.Body.Bytes())}), 200)
		// An existing credential and another registration in progress both predate the provider identity.
		second := newSoftAuthn(t, "sign.example.com", testBase)
		pending := second.create(b.do("POST", "/api/auth/passkey/register/begin", nil).Body.Bytes())
		if _, err := db.ExecContext(t.Context(), "INSERT INTO identities(user_id,issuer,subject,created_at) VALUES(?,?,?,?)", u.ID, "https://id.example", "one", h.a.now()); err != nil {
			t.Fatal(err)
		}
		wantStatus(t, b.do("POST", "/api/auth/passkey/register/finish", map[string]any{"credential": pending}), 403)
		if _, err := db.ExecContext(t.Context(), "DELETE FROM identities WHERE user_id=? AND issuer=?", u.ID, BuiltinIssuer); err != nil {
			t.Fatal(err)
		}
		wantStatus(t, b.do("POST", "/api/auth/passkey/register/begin", nil), 403)
		anon := h.browser()
		start := anon.do("POST", "/api/auth/passkey/login/begin", nil)
		wantStatus(t, start, 200)
		wantStatus(t, anon.do("POST", "/api/auth/passkey/login/finish", map[string]any{"credential": key.get(start.Body.Bytes())}), 401)
		if anon.session() != "" {
			t.Fatal("provider account authenticated with passkey")
		}
		off := newHarness(t, db, harnessOpts{mutate: func(cfg *config.Config) { cfg.Auth.Builtin = false }})
		wantStatus(t, off.browser().do("POST", "/api/auth/passkey/login/begin", nil), 404)
	})
}

func TestAccountMailRetry(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := t.Context()
		h := newHarness(t, db, harnessOpts{})
		owner, _ := h.signedIn("owner@example.org", "Owner", "Org")
		owner.do("POST", "/api/auth/email-link", map[string]string{"email": "owner@example.org"})
		inviteLink(t, owner, "invitee@example.org", "member")
		h.a.Close()
		for _, kind := range []string{mail.KindInvite, mail.KindSignInLink} {
			var rowID string
			if err := db.QueryRowContext(ctx, "SELECT id FROM mail_outbox WHERE kind=?", kind).Scan(&rowID); err != nil {
				t.Fatal(err)
			}
			sink := mail.NewMemoryTransport()
			worker := mail.NewOutbox(db, h.a.DeliveryTransport(sink), mail.OutboxOptions{})
			payload, _ := json.Marshal(map[string]string{"outbox_id": rowID})
			job := jobs.Job{Payload: payload, Attempt: 1, MaxAttempts: 2}
			var first string
			sink.SetSendFunc(func(_ context.Context, m mail.Message) error {
				first = accountMailURL.FindString(m.Text)
				return errors.New("temporary transport failure " + first)
			})
			if err := worker.HandleSend(ctx, job); err == nil || first == "" {
				t.Fatal("expected failed delivery with a materialized link")
			}
			failed, err := mail.Get(ctx, db, rowID)
			if err != nil || failed.Status != mail.StatusQueued || strings.Contains(failed.LastError, tokenFrom(t, first)) {
				t.Fatal("failed attempt leaked the bearer or prevented retry", err)
			}
			job.Attempt++
			sink.SetSendFunc(nil)
			if err := worker.HandleSend(ctx, job); err != nil {
				t.Fatal(err)
			}
			sent := sink.Sent()
			if len(sent) != 1 {
				t.Fatal("retry did not deliver")
			}
			link := accountMailURL.FindString(sent[0].Text)
			if link == "" || link == first || !strings.Contains(sent[0].HTML, link) {
				t.Fatal("retry needs a fresh link in both bodies")
			}
			rec, err := mail.Get(ctx, db, rowID)
			if err != nil || rec.Attempts != 2 || strings.Contains(rec.BodyText+rec.BodyHTML+rec.LastError, "?token=") {
				t.Fatal("outbox retained a bearer or lost attempts", err)
			}
			b := h.browser()
			b.do("POST", pathOf(t, first), nil)
			if b.session() != "" {
				t.Fatal("superseded attempt authenticated")
			}
			wantStatus(t, b.do("GET", pathOf(t, link), nil), 200)
			if b.session() != "" {
				t.Fatal("GET started session")
			}
			b.do("POST", pathOf(t, link), nil)
			if b.session() == "" {
				t.Fatal("confirmed retry did not authenticate")
			}
			if kind == mail.KindInvite {
				var verified bool
				if err := db.QueryRowContext(ctx, "SELECT email_verified FROM users WHERE email='invitee@example.org'").Scan(&verified); err != nil || !verified {
					t.Fatal("emailed invite did not verify address", err)
				}
			}
			h.assertNoLeak(tokenFrom(t, first), tokenFrom(t, link))
		}
	})
}
