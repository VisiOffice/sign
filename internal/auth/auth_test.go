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
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
)

var setupURLRe = regexp.MustCompile(`https://sign\.example\.com/setup\?token=([A-Za-z0-9_-]{43})`)

func TestSetupOnceOnly(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		h := newHarness(t, db, harnessOpts{})
		ctx := context.Background()
		b := h.browser()

		opts := decode[map[string]any](t, b.do("GET", "/api/auth/options", nil))
		if opts["setup_required"] != true || opts["passkey_enabled"] != true || opts["email_link_enabled"] != true {
			t.Fatalf("options before setup: %v", opts)
		}

		if err := h.a.Start(ctx); err != nil {
			t.Fatal(err)
		}
		if setupURLRe.MatchString(h.logs.String()) || !strings.Contains(h.logs.String(), "visisign setup-link") {
			t.Fatal("startup must give the command without a token")
		}
		token := h.setupToken()

		var stored string
		if err := db.QueryRowContext(ctx, "SELECT id FROM setup_tokens").Scan(&stored); err != nil {
			t.Fatal(err)
		}
		if stored != hashToken(token) || strings.Contains(stored, token) {
			t.Fatal("setup token is not stored as its SHA-256")
		}

		body := map[string]string{"token": "x" + token[1:], "name": "Ada Admin", "email": "ada@example.com", "org_name": "Acme"}
		rec := b.do("POST", "/api/auth/setup", body)
		wantStatus(t, rec, http.StatusForbidden)
		if errCode(t, rec) != "invalid_token" {
			t.Fatalf("wrong token: %s", rec.Body)
		}

		body["token"] = token
		rec = b.do("POST", "/api/setup", body)
		wantStatus(t, rec, http.StatusOK)
		me := decode[meResponse](t, rec)
		if me.User.Email != "ada@example.com" || me.User.Role != "owner" || me.Organisation == nil ||
			me.Organisation.Name != "Acme" || me.User.Issuer != BuiltinIssuer || me.User.Subject != me.User.ID {
			t.Fatalf("setup response: %+v", me)
		}
		if b.session() == "" {
			t.Fatal("setup did not start a session")
		}
		wantStatus(t, b.do("GET", "/api/me", nil), http.StatusOK)

		// Replaying the token, or any setup at all, fails for good.
		rec = h.browser().do("POST", "/api/auth/setup", body)
		wantStatus(t, rec, http.StatusConflict)
		if errCode(t, rec) != "setup_complete" {
			t.Fatalf("replay: %s", rec.Body)
		}
		opts = decode[map[string]any](t, b.do("GET", "/api/auth/options", nil))
		if opts["setup_required"] != false {
			t.Fatalf("options after setup: %v", opts)
		}
		if _, err := h.a.SetupLink(ctx); !errors.Is(err, errSetupDone) {
			t.Fatal("issued setup link after setup")
		}
		h.assertNoLeak(token, b.session())
	})
}

func TestSetupTokenExpires(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		h := newHarness(t, db, harnessOpts{})
		if err := h.a.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		token := h.setupToken()
		h.clock.Advance(setupTTL + time.Second)
		rec := h.browser().do("POST", "/api/auth/setup", map[string]string{"token": token, "name": "A", "email": "a@example.com"})
		wantStatus(t, rec, http.StatusForbidden)

		// The operator requests a replacement.
		if err := h.a.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		fresh := h.setupToken()
		rec = h.browser().do("POST", "/api/auth/setup", map[string]string{"token": token, "name": "A", "email": "a@example.com"})
		wantStatus(t, rec, http.StatusForbidden)
		rec = h.browser().do("POST", "/api/auth/setup", map[string]string{"token": fresh, "name": "A", "email": "a@example.com"})
		wantStatus(t, rec, http.StatusOK)
	})
}

func TestOIDCOnlySetupMakesOwnerInvite(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		h := newHarness(t, db, harnessOpts{mutate: func(c *config.Config) { c.Auth.Builtin = false }})
		if err := h.a.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		token := h.setupToken()
		b := h.browser()
		rec := b.do("POST", "/api/auth/setup", map[string]string{"token": token, "name": "Ada", "email": "ada@example.com", "org_name": "Acme"})
		wantStatus(t, rec, http.StatusOK)
		if b.session() != "" {
			t.Fatal("OIDC-only setup started a built-in session")
		}
		userID, err := h.a.signInOIDC(context.Background(), &oidc.Identity{
			Issuer: "https://id.example.com", Subject: "sub-1", Email: "Ada@Example.com", EmailVerified: true, Name: "Ada",
		})
		if err != nil {
			t.Fatal(err)
		}
		u, err := h.a.userInfo(context.Background(), userID)
		if err != nil {
			t.Fatal(err)
		}
		if len(u.Orgs) != 1 || u.Orgs[0].Role != "owner" || u.Orgs[0].OrgName != "Acme" {
			t.Fatalf("orgs %+v", u.Orgs)
		}
	})
}

func TestSessionExpiry(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		h := newHarness(t, db, harnessOpts{})
		ctx := context.Background()

		t.Run("idle", func(t *testing.T) {
			b, u := h.signedIn("idle@example.com", "Idle", "")
			rec := b.do("GET", "/api/protected", nil)
			wantStatus(t, rec, http.StatusOK)
			act := decode[map[string]string](t, rec)
			if act["user_id"] != u.ID || act["role"] != "owner" || act["via"] != "session" || act["org_id"] == "" {
				t.Fatalf("actor %v", act)
			}
			h.clock.Advance(h.a.idle + time.Second)
			rec = b.do("GET", "/api/protected", nil)
			wantStatus(t, rec, http.StatusUnauthorized)
			if errCode(t, rec) != "unauthorized" {
				t.Fatalf("body %s", rec.Body)
			}
			var n int
			_ = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM sessions WHERE id = ?", hashToken(b.session())).Scan(&n)
			if n != 0 {
				t.Fatal("idle session row not deleted")
			}
			// Non-API paths redirect to sign-in.
			rec = b.do("GET", "/app/protected", nil)
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/signin" {
				t.Fatalf("non-API: %d %s", rec.Code, rec.Header().Get("Location"))
			}
		})

		t.Run("absolute", func(t *testing.T) {
			b, _ := h.signedIn("abs@example.com", "Abs", "")
			step := h.a.idle - time.Hour
			var elapsed time.Duration
			for elapsed+step < h.a.absolute {
				h.clock.Advance(step)
				elapsed += step
				wantStatus(t, b.do("GET", "/api/protected", nil), http.StatusOK)
			}
			h.clock.Advance(h.a.absolute - elapsed)
			wantStatus(t, b.do("GET", "/api/protected", nil), http.StatusUnauthorized)
		})

		t.Run("last_seen throttled", func(t *testing.T) {
			b, _ := h.signedIn("seen@example.com", "Seen", "")
			id := hashToken(b.session())
			lastSeen := func() time.Time {
				var ts time.Time
				if err := db.QueryRowContext(ctx, "SELECT last_seen_at FROM sessions WHERE id = ?", id).Scan(&ts); err != nil {
					t.Fatal(err)
				}
				return ts.UTC()
			}
			first := lastSeen()
			h.clock.Advance(30 * time.Second)
			wantStatus(t, b.do("GET", "/api/protected", nil), http.StatusOK)
			if !lastSeen().Equal(first) {
				t.Fatal("last_seen_at written within a minute")
			}
			h.clock.Advance(31 * time.Second)
			wantStatus(t, b.do("GET", "/api/protected", nil), http.StatusOK)
			if !lastSeen().After(first) {
				t.Fatal("last_seen_at not refreshed after a minute")
			}
		})

		t.Run("signout deletes the row", func(t *testing.T) {
			b, _ := h.signedIn("out@example.com", "Out", "")
			tok := b.session()
			wantStatus(t, b.do("POST", "/api/auth/signout", nil), http.StatusOK)
			var n int
			_ = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM sessions WHERE id = ?", hashToken(tok)).Scan(&n)
			if n != 0 || b.session() != "" {
				t.Fatal("sign-out left the session")
			}
			// The old cookie value is useless.
			b.cookies[h.a.sessionCookieName()] = &http.Cookie{Name: h.a.sessionCookieName(), Value: tok}
			wantStatus(t, b.do("GET", "/api/me", nil), http.StatusUnauthorized)
		})

		t.Run("disabled user", func(t *testing.T) {
			b, u := h.signedIn("dis@example.com", "Dis", "")
			if _, err := db.ExecContext(ctx, "UPDATE users SET disabled_at = ? WHERE id = ?", h.a.now(), u.ID); err != nil {
				t.Fatal(err)
			}
			wantStatus(t, b.do("GET", "/api/protected", nil), http.StatusUnauthorized)
		})
	})
}

func TestCSRF(t *testing.T) {
	h := newHarness(t, storetest.SQLite(t), harnessOpts{})
	b, _ := h.signedIn("csrf@example.com", "C", "")
	cases := []struct {
		name string
		hdr  []string
		want int
	}{
		{"foreign origin", []string{"Origin", "https://evil.example"}, http.StatusForbidden},
		{"null origin", []string{"Origin", "null"}, http.StatusForbidden},
		{"no origin, no fetch metadata", []string{"Origin", ""}, http.StatusForbidden},
		{"cross-site fetch", []string{"Origin", "", "Sec-Fetch-Site", "cross-site"}, http.StatusForbidden},
		{"same-site but other origin", []string{"Origin", "", "Sec-Fetch-Site", "same-site"}, http.StatusForbidden},
		{"same-origin fetch metadata", []string{"Origin", "", "Sec-Fetch-Site", "same-origin"}, http.StatusOK},
		{"our origin", nil, http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := b.do("POST", "/api/protected", "{}", tc.hdr...)
			wantStatus(t, rec, tc.want)
			if tc.want == http.StatusForbidden && errCode(t, rec) != "csrf" {
				t.Fatalf("body %s", rec.Body)
			}
		})
	}
	// Sign-out is state changing too.
	wantStatus(t, b.do("POST", "/api/auth/signout", nil, "Origin", "https://evil.example"), http.StatusForbidden)
	if b.session() == "" {
		t.Fatal("cross-site sign-out cleared the session")
	}
	// GET is never blocked.
	wantStatus(t, b.do("GET", "/api/protected", nil, "Origin", "https://evil.example"), http.StatusOK)
	// Without a session cookie, a foreign origin is still refused (sign-in CSRF).
	anon := h.browser()
	anon.origin = "https://evil.example"
	wantStatus(t, anon.do("POST", "/api/auth/passkey/login/begin", nil), http.StatusForbidden)
}

func TestCookieAttributes(t *testing.T) {
	db := storetest.SQLite(t)
	check := func(t *testing.T, h *harness, name string, secure bool) {
		t.Helper()
		u, link, err := h.a.CreateUser(context.Background(), "c"+name+"@example.com", "C", "")
		if err != nil {
			t.Fatal(err)
		}
		_ = u
		rec := h.browser().do("POST", pathOf(t, link), nil)
		var c *http.Cookie
		for _, x := range rec.Result().Cookies() {
			if x.Name == name {
				c = x
			}
		}
		if c == nil {
			t.Fatalf("no %s cookie in %v", name, rec.Result().Cookies())
		}
		if !c.HttpOnly || c.Secure != secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" {
			t.Fatalf("cookie attributes: %+v", c)
		}
		if c.MaxAge != int(h.a.absolute.Seconds()) {
			t.Fatalf("max-age %d", c.MaxAge)
		}
		if len(c.Value) != 43 {
			t.Fatalf("token length %d, want 43 (256 bits)", len(c.Value))
		}
		if rec.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatal("link response without Referrer-Policy: no-referrer")
		}
	}
	t.Run("https", func(t *testing.T) {
		check(t, newHarness(t, db, harnessOpts{}), "__Host-visisign-session", true)
	})
	t.Run("localhost", func(t *testing.T) {
		check(t, newHarness(t, db, harnessOpts{base: "http://localhost:8080"}), "visisign-session", false)
	})
	t.Run("127.0.0.1", func(t *testing.T) {
		check(t, newHarness(t, db, harnessOpts{base: "http://127.0.0.1:8080"}), "visisign-session", false)
	})
	t.Run("plain http elsewhere refused", func(t *testing.T) {
		cfg := config.Default()
		cfg.BaseURL = "http://sign.example.com"
		if _, err := New(context.Background(), &cfg, db, Options{}); err == nil {
			t.Fatal("http base URL on a public host accepted")
		}
	})
}

func TestPasskeys(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		h := newHarness(t, db, harnessOpts{})
		ctx := context.Background()
		b, u := h.signedIn("pk@example.com", "Pat Key", "")
		auth := newSoftAuthn(t, "sign.example.com", testBase)

		// Registration needs a session.
		wantStatus(t, h.browser().do("POST", "/api/auth/passkey/register/begin", nil), http.StatusUnauthorized)

		rec := b.do("POST", "/api/auth/passkey/register/begin", nil)
		wantStatus(t, rec, http.StatusOK)
		cred := auth.create(rec.Body.Bytes())
		if string(auth.userHandle) != u.ID {
			t.Fatalf("user handle %q, want the user id", auth.userHandle)
		}
		rec = b.do("POST", "/api/auth/passkey/register/finish", map[string]any{"credential": cred, "name": "Laptop"})
		wantStatus(t, rec, http.StatusOK)

		var (
			name, transports, aaguid string
			signCount                int64
			lastUsed                 *time.Time
		)
		if err := db.QueryRowContext(ctx, "SELECT name, transports, aaguid, sign_count, last_used_at FROM passkeys WHERE user_id = ?", u.ID).
			Scan(&name, &transports, &aaguid, &signCount, &lastUsed); err != nil {
			t.Fatal(err)
		}
		if name != "Laptop" || transports != "internal,hybrid" || aaguid != strings.Repeat("0", 32) || signCount != 0 || lastUsed != nil {
			t.Fatalf("stored passkey: %q %q %q %d %v", name, transports, aaguid, signCount, lastUsed)
		}
		// The registration challenge was single use.
		wantStatus(t, b.do("POST", "/api/auth/passkey/register/finish", map[string]any{"credential": cred}), http.StatusBadRequest)

		// Sign in with it from a fresh browser.
		anon := h.browser()
		rec = anon.do("POST", "/api/auth/passkey/login/begin", nil)
		wantStatus(t, rec, http.StatusOK)
		challengeCookie := anon.cookies[h.a.challengeCookieName()]
		assertion := auth.get(rec.Body.Bytes())
		rec = anon.do("POST", "/api/auth/passkey/login/finish", map[string]any{"credential": assertion})
		wantStatus(t, rec, http.StatusOK)
		me := decode[meResponse](t, rec)
		if me.User.ID != u.ID || !me.User.HasPasskey || anon.session() == "" {
			t.Fatalf("passkey sign-in: %+v", me)
		}
		if err := db.QueryRowContext(ctx, "SELECT sign_count, last_used_at FROM passkeys WHERE user_id = ?", u.ID).Scan(&signCount, &lastUsed); err != nil {
			t.Fatal(err)
		}
		if signCount != 1 || lastUsed == nil {
			t.Fatalf("after sign-in: count %d last used %v", signCount, lastUsed)
		}

		// Replaying the same assertion with the same challenge cookie fails: single use.
		replay := h.browser()
		replay.cookies[challengeCookie.Name] = challengeCookie
		rec = replay.do("POST", "/api/auth/passkey/login/finish", map[string]any{"credential": assertion})
		wantStatus(t, rec, http.StatusBadRequest)
		if replay.session() != "" {
			t.Fatal("replayed assertion signed in")
		}

		// An assertion for another challenge is refused.
		other := h.browser()
		wantStatus(t, other.do("POST", "/api/auth/passkey/login/begin", nil), http.StatusOK)
		rec = other.do("POST", "/api/auth/passkey/login/finish", map[string]any{"credential": assertion})
		wantStatus(t, rec, http.StatusUnauthorized)

		// An expired challenge is refused.
		late := h.browser()
		rec = late.do("POST", "/api/auth/passkey/login/begin", nil)
		a2 := auth.get(rec.Body.Bytes())
		h.clock.Advance(challengeTTL + time.Second)
		wantStatus(t, late.do("POST", "/api/auth/passkey/login/finish", map[string]any{"credential": a2}), http.StatusBadRequest)

		// A counter that goes backwards (cloned authenticator) is refused.
		fresh := h.browser()
		rec = fresh.do("POST", "/api/auth/passkey/login/begin", nil)
		auth.count = 0
		wantStatus(t, fresh.do("POST", "/api/auth/passkey/login/finish", map[string]any{"credential": auth.get(rec.Body.Bytes())}), http.StatusUnauthorized)

		// Reset removes passkeys and sessions.
		if _, _, err := h.a.ResetUser(ctx, u.Email); err != nil {
			t.Fatal(err)
		}
		wantStatus(t, anon.do("GET", "/api/me", nil), http.StatusUnauthorized)
		retry := h.browser()
		rec = retry.do("POST", "/api/auth/passkey/login/begin", nil)
		auth.count = 10
		wantStatus(t, retry.do("POST", "/api/auth/passkey/login/finish", map[string]any{"credential": auth.get(rec.Body.Bytes())}), http.StatusUnauthorized)

		h.assertNoLeak(b.session(), anon.session(), challengeCookie.Value)
	})
}

func TestEmailLinks(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := context.Background()

		t.Run("disabled without mailer", func(t *testing.T) {
			h := newHarness(t, db, harnessOpts{noMailer: true})
			rec := h.browser().do("POST", "/api/auth/email-link", map[string]string{"email": "a@example.com"})
			wantStatus(t, rec, http.StatusNotFound)
			if errCode(t, rec) != "feature_disabled" {
				t.Fatal(rec.Body.String())
			}
			opts := decode[map[string]any](t, h.browser().do("GET", "/api/auth/options", nil))
			if opts["email_link_enabled"] != false {
				t.Fatal("email links advertised without a mailer")
			}
		})

		h := newHarness(t, db, harnessOpts{})
		if _, _, err := h.a.CreateUser(ctx, "known@example.com", "Known", "Org"); err != nil {
			t.Fatal(err)
		}

		var sent []sentMail
		t.Run("no enumeration", func(t *testing.T) {
			known := h.browser().do("POST", "/api/auth/email-link", map[string]string{"email": "Known@Example.com"})
			unknown := h.browser().do("POST", "/api/auth/email-link", map[string]string{"email": "nobody@example.com"})
			wantStatus(t, known, http.StatusOK)
			wantStatus(t, unknown, http.StatusOK)
			if known.Body.String() != unknown.Body.String() || known.Header().Get("Content-Type") != unknown.Header().Get("Content-Type") {
				t.Fatalf("responses differ: %q vs %q", known.Body, unknown.Body)
			}
			h.a.Close()
			sent = append(sent, h.deliverQueued()...)
			if len(sent) != 1 || sent[0].to != "known@example.com" || !strings.HasPrefix(sent[0].url, testBase+"/auth/link?token=") {
				t.Fatalf("sent %+v", sent)
			}
		})

		t.Run("single use", func(t *testing.T) {
			link := sent[0].url
			b := h.browser()
			rec := b.do("GET", pathOf(t, link), nil)
			wantStatus(t, rec, http.StatusOK)
			if b.session() != "" || !strings.Contains(rec.Body.String(), "known@example.com") || !strings.Contains(rec.Body.String(), "Continue") {
				t.Fatal("GET did not show account confirmation")
			}
			wantStatus(t, b.do("POST", pathOf(t, link), nil, "Origin", ""), 403)
			wantStatus(t, b.do("POST", pathOf(t, link), nil, "Origin", "https://other.example"), 403)
			rec = b.do("POST", pathOf(t, link), nil)
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" || b.session() == "" {
				t.Fatalf("first use: %d %q", rec.Code, rec.Header().Get("Location"))
			}
			if rec.Header().Get("Referrer-Policy") != "no-referrer" {
				t.Fatal("no Referrer-Policy")
			}
			again := h.browser()
			rec = again.do("GET", pathOf(t, link), nil)
			if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/signin?error=") || again.session() != "" {
				t.Fatalf("second use: %d %q", rec.Code, rec.Header().Get("Location"))
			}
			var stored string
			if err := db.QueryRowContext(ctx, "SELECT token_hash FROM sign_in_links WHERE token_hash = ?", hashToken(tokenFrom(t, link))).Scan(&stored); err != nil {
				t.Fatalf("link not stored by hash: %v", err)
			}
		})

		t.Run("expiry", func(t *testing.T) {
			h.clock.Advance(16 * time.Minute) // new rate-limit window too
			wantStatus(t, h.browser().do("POST", "/api/auth/email-link", map[string]string{"email": "known@example.com"}), http.StatusOK)
			h.a.Close()
			sent = append(sent, h.deliverQueued()...)
			link := sent[len(sent)-1].url
			h.clock.Advance(emailLinkTTL + time.Second)
			b := h.browser()
			rec := b.do("GET", pathOf(t, link), nil)
			if !strings.HasPrefix(rec.Header().Get("Location"), "/signin?error=") || b.session() != "" {
				t.Fatalf("expired link: %q", rec.Header().Get("Location"))
			}
		})

		t.Run("rate limit per email", func(t *testing.T) {
			h.clock.Advance(16 * time.Minute)
			for i := 0; i < 3; i++ {
				wantStatus(t, h.browser().do("POST", "/api/auth/email-link", map[string]string{"email": "limited@example.com"}), http.StatusOK)
			}
			rec := h.browser().do("POST", "/api/auth/email-link", map[string]string{"email": "LIMITED@example.com"})
			wantStatus(t, rec, http.StatusTooManyRequests)
			// Another address from the same IP is still fine.
			wantStatus(t, h.browser().do("POST", "/api/auth/email-link", map[string]string{"email": "other@example.com"}), http.StatusOK)
			h.clock.Advance(15 * time.Minute)
			wantStatus(t, h.browser().do("POST", "/api/auth/email-link", map[string]string{"email": "limited@example.com"}), http.StatusOK)
		})

		t.Run("rate limit per IP", func(t *testing.T) {
			h.clock.Advance(16 * time.Minute)
			var last int
			for i := 0; i < 31; i++ {
				last = h.browser().do("POST", "/api/auth/email-link", map[string]string{"email": "ip" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + "@example.com"}).Code
			}
			if last != http.StatusTooManyRequests {
				t.Fatalf("31st request from one IP: %d", last)
			}
		})

		h.a.Close()
		var secrets []string
		for _, m := range sent {
			secrets = append(secrets, tokenFrom(t, m.url))
		}
		h.assertNoLeak(secrets...)
	})
}

func TestOIDCAdapter(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := context.Background()
		h := newHarness(t, db, harnessOpts{})
		const iss = "https://id.example.com"

		owner, _ := h.signedIn("owner@example.com", "Owner", "Acme")

		t.Run("refused without invite", func(t *testing.T) {
			_, err := h.a.signInOIDC(ctx, &oidc.Identity{Issuer: iss, Subject: "stranger", Email: "stranger@example.com", EmailVerified: true})
			if !errors.Is(err, errNotInvited) {
				t.Fatalf("err %v", err)
			}
		})

		t.Run("same email as a built-in user is not enough", func(t *testing.T) {
			_, err := h.a.signInOIDC(ctx, &oidc.Identity{Issuer: iss, Subject: "imposter", Email: "owner@example.com", EmailVerified: true})
			if !errors.Is(err, errNotInvited) {
				t.Fatalf("err %v", err)
			}
		})

		// Invite carol, then she signs in with OIDC.
		rec := owner.do("POST", "/api/settings/members/invite", map[string]string{"email": "carol@example.com", "role": "admin", "name": "Carol"})
		wantStatus(t, rec, http.StatusCreated)

		t.Run("unverified email does not match an invite", func(t *testing.T) {
			_, err := h.a.signInOIDC(ctx, &oidc.Identity{Issuer: iss, Subject: "carol", Email: "carol@example.com", EmailVerified: false})
			if !errors.Is(err, errNotInvited) {
				t.Fatalf("err %v", err)
			}
		})

		var carolID string
		t.Run("invite", func(t *testing.T) {
			id, err := h.a.signInOIDC(ctx, &oidc.Identity{Issuer: iss, Subject: "carol", Email: "Carol@example.com", EmailVerified: true, Name: "Carol C"})
			if err != nil {
				t.Fatal(err)
			}
			u, err := h.a.userInfo(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if u.Issuer != iss || u.Subject != "carol" || len(u.Orgs) != 1 || u.Orgs[0].Role != "admin" || u.Orgs[0].OrgName != "Acme" {
				t.Fatalf("user %+v", u)
			}
			carolID = id
			list := decode[map[string][]inviteJSON](t, owner.do("GET", "/api/settings/invites", nil))
			if len(list["invites"]) != 0 {
				t.Fatalf("invite still pending: %+v", list)
			}
		})

		t.Run("existing identity", func(t *testing.T) {
			// Email changes at the provider do not matter: (issuer, subject) is the key.
			id, err := h.a.signInOIDC(ctx, &oidc.Identity{Issuer: iss, Subject: "carol", Email: "c2@example.com", EmailVerified: true})
			if err != nil || id != carolID {
				t.Fatalf("id %q err %v", id, err)
			}
			// Same subject at another issuer is someone else.
			if _, err := h.a.signInOIDC(ctx, &oidc.Identity{Issuer: "https://other.example.com", Subject: "carol"}); !errors.Is(err, errNotInvited) {
				t.Fatalf("err %v", err)
			}
		})

		t.Run("disabled", func(t *testing.T) {
			if _, err := db.ExecContext(ctx, "UPDATE users SET disabled_at = ? WHERE id = ?", h.a.now(), carolID); err != nil {
				t.Fatal(err)
			}
			if _, err := h.a.signInOIDC(ctx, &oidc.Identity{Issuer: iss, Subject: "carol"}); !errors.Is(err, errUserDisabled) {
				t.Fatalf("err %v", err)
			}
		})

		t.Run("open sign-up", func(t *testing.T) {
			open := newHarness(t, db, harnessOpts{mutate: func(c *config.Config) {
				c.Auth.OIDC = config.OIDC{Issuer: iss, ClientID: "c", ClientSecret: "s", NewUsers: "open"}
			}})
			id, err := open.a.signInOIDC(ctx, &oidc.Identity{Issuer: iss, Subject: "newbie", Name: "Newbie"})
			if err != nil {
				t.Fatal(err)
			}
			u, _ := open.a.userInfo(ctx, id)
			if len(u.Orgs) != 1 || u.Orgs[0].Role != "owner" {
				t.Fatalf("open sign-up orgs %+v", u.Orgs)
			}
			opts := decode[map[string]any](t, open.browser().do("GET", "/api/auth/options", nil))
			if ps, _ := opts["oidc_providers"].([]any); len(ps) != 1 {
				t.Fatalf("providers %v", opts["oidc_providers"])
			}
		})
	})
}

func TestInvites(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := context.Background()
		h := newHarness(t, db, harnessOpts{noMailer: true})
		owner, _ := h.signedIn("owner@example.com", "Owner", "Acme")

		rec := owner.do("POST", "/api/settings/members/invite", map[string]string{"email": "Dan@Example.com", "name": "Dan"})
		wantStatus(t, rec, http.StatusCreated)
		res := decode[struct {
			Member    memberJSON `json:"member"`
			InviteURL string     `json:"invite_url"`
			Emailed   bool       `json:"emailed"`
		}](t, rec)
		if res.Member.Status != "invited" || res.Member.Role != "member" || res.Member.Email != "dan@example.com" || res.Emailed || res.InviteURL == "" {
			t.Fatalf("invite response %+v", res)
		}
		var th string
		if err := db.QueryRowContext(ctx, "SELECT token_hash FROM invites WHERE id = ?", res.Member.ID).Scan(&th); err != nil {
			t.Fatal(err)
		}
		if th != hashToken(tokenFrom(t, res.InviteURL)) {
			t.Fatal("invite token not stored as its SHA-256")
		}

		list := decode[map[string][]inviteJSON](t, owner.do("GET", "/api/settings/invites", nil))
		if len(list["invites"]) != 1 || list["invites"][0].Status != "pending" {
			t.Fatalf("list %+v", list)
		}

		// Dan accepts without an account: a built-in account is created and signed in.
		dan := h.browser()
		wantStatus(t, dan.do("GET", pathOf(t, res.InviteURL), nil), 200)
		if dan.session() != "" {
			t.Fatal("GET started a session")
		}
		rec = dan.do("POST", pathOf(t, res.InviteURL), nil)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" || dan.session() == "" {
			t.Fatalf("accept: %d %q", rec.Code, rec.Header().Get("Location"))
		}
		if rec.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatal("invite response without no-referrer")
		}
		act := decode[map[string]string](t, dan.do("GET", "/api/protected", nil))
		info, err := h.a.userInfo(ctx, act["user_id"])
		if err != nil || info.EmailVerified {
			t.Fatal("manual invite verified an email", err)
		}
		if act["role"] != "member" {
			t.Fatalf("dan actor %v", act)
		}
		// Single use.
		again := h.browser()
		rec = again.do("GET", pathOf(t, res.InviteURL), nil)
		if !strings.HasPrefix(rec.Header().Get("Location"), "/signin?error=") || again.session() != "" {
			t.Fatal("invite reused")
		}

		// Members cannot invite or list.
		wantStatus(t, dan.do("POST", "/api/settings/members/invite", map[string]string{"email": "x@example.com"}), http.StatusForbidden)
		wantStatus(t, dan.do("GET", "/api/settings/invites", nil), http.StatusForbidden)
		// Owners cannot be invited through the API.
		wantStatus(t, owner.do("POST", "/api/settings/members/invite", map[string]string{"email": "x@example.com", "role": "owner"}), http.StatusBadRequest)

		// Revoke.
		rec = owner.do("POST", "/api/settings/members/invite", map[string]string{"email": "eve@example.com", "role": "admin"})
		eve := decode[struct {
			Member    memberJSON `json:"member"`
			InviteURL string     `json:"invite_url"`
		}](t, rec)
		wantStatus(t, owner.do("DELETE", "/api/settings/invites/"+eve.Member.ID, nil), http.StatusNoContent)
		wantStatus(t, owner.do("DELETE", "/api/settings/invites/"+eve.Member.ID, nil), http.StatusNotFound)
		rec = h.browser().do("GET", pathOf(t, eve.InviteURL), nil)
		if !strings.HasPrefix(rec.Header().Get("Location"), "/signin?error=") {
			t.Fatal("revoked invite accepted")
		}

		// A signed-in user with a different email cannot take someone else's invite.
		rec = owner.do("POST", "/api/settings/members/invite", map[string]string{"email": "frank@example.com"})
		frank := decode[struct {
			InviteURL string `json:"invite_url"`
		}](t, rec)
		rec = dan.do("POST", pathOf(t, frank.InviteURL), nil)
		if rec.Header().Get("Location") != "/signin?error=invite_other_account" {
			t.Fatalf("other account: %q", rec.Header().Get("Location"))
		}

		// Expired invites are refused.
		h.clock.Advance(inviteTTL + time.Second)
		rec = h.browser().do("GET", pathOf(t, frank.InviteURL), nil)
		if !strings.HasPrefix(rec.Header().Get("Location"), "/signin?error=") {
			t.Fatal("expired invite accepted")
		}
		h.assertNoLeak(owner.session(), dan.session())
	})
}

func TestMeAndOptions(t *testing.T) {
	h := newHarness(t, storetest.SQLite(t), harnessOpts{})
	b, u := h.signedIn("me@example.com", "Me Myself", "Org")
	for _, p := range []string{"/api/me", "/api/auth/me"} {
		rec := b.do("GET", p, nil)
		wantStatus(t, rec, http.StatusOK)
		var raw map[string]map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{"id", "issuer", "subject", "name", "email", "role", "has_passkey", "created_at"} {
			if _, ok := raw["user"][k]; !ok {
				t.Fatalf("%s: user has no %q: %s", p, k, rec.Body)
			}
		}
		for _, k := range []string{"id", "name", "brand_color", "logo_data_url"} {
			if _, ok := raw["organisation"][k]; !ok {
				t.Fatalf("%s: organisation has no %q", p, k)
			}
		}
		if raw["user"]["id"] != u.ID {
			t.Fatal("wrong user")
		}
	}
	wantStatus(t, h.browser().do("GET", "/api/me", nil), http.StatusUnauthorized)
	wantStatus(t, b.do("POST", "/api/auth/logout", nil), http.StatusOK)
	wantStatus(t, b.do("GET", "/api/auth/me", nil), http.StatusUnauthorized)
}

func TestErrorsDoNotEchoTokens(t *testing.T) {
	h := newHarness(t, storetest.SQLite(t), harnessOpts{})
	forged := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	b := h.browser()
	b.do("POST", "/api/auth/setup", map[string]string{"token": forged, "name": "x", "email": "x@example.com"})
	b.do("GET", "/auth/link?token="+forged, nil)
	b.do("GET", "/auth/invite?token="+forged, nil)
	b.cookies[h.a.sessionCookieName()] = &http.Cookie{Name: h.a.sessionCookieName(), Value: forged}
	b.do("GET", "/api/me", nil)
	b.do("POST", "/api/auth/passkey/login/finish", `{"credential": {"id": "`+forged+`"}}`)
	h.assertNoLeak(forged)
}
