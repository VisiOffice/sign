package signing

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/envelope"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
)

// TestGoAPI drives Remind, IssueLink, SignerEnvelope and StartSession as the public API and
// MCP server do, on the fake clock from Options.
func TestGoAPI(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		ctx := envelope.WithClientIP(t.Context(), "198.51.100.7")
		key := actor.Actor{OrgID: "org", KeyID: "key", Role: "admin", Via: actor.ViaAPIKey}
		stranger := actor.Actor{OrgID: "elsewhere", UserID: "sender", Via: actor.ViaSession}
		f.exec("UPDATE envelopes SET signing_order='parallel' WHERE id='env'")
		f.exec("INSERT INTO organizations(id,name,slug,created_at) VALUES('elsewhere','Elsewhere','elsewhere',?)", f.now)

		// Nothing to remind before sending.
		if _, err := f.s.Remind(ctx, key, "env", ""); !errors.Is(err, inactive) {
			t.Fatal(err)
		}
		f.send(`{}`)

		if id, err := f.s.SignerEnvelope(ctx, key, "two"); err != nil || id != "env" {
			t.Fatal(id, err)
		}
		for _, a := range []actor.Actor{stranger, {OrgID: "org", Via: actor.ViaAPIKey}, {}} {
			if _, err := f.s.SignerEnvelope(ctx, a, "two"); !errors.Is(err, sql.ErrNoRows) && !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("%+v found the signer: %v", a, err)
			}
			if _, err := f.s.IssueLink(ctx, a, "env", "two"); !errors.Is(err, sql.ErrNoRows) && !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("%+v issued a link: %v", a, err)
			}
			if _, err := f.s.Remind(ctx, a, "env", ""); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("%+v reminded: %v", a, err)
			}
		}

		member := actor.Actor{OrgID: "org", Via: actor.ViaSession, UserID: "another", Role: "member"}
		if _, err := f.s.IssueLink(ctx, member, "env", "one"); err == nil {
			t.Error("member obtained another sender's signing link")
		}
		if _, err := f.s.Remind(ctx, member, "env", "two"); err != nil {
			t.Fatal(err)
		}
		events, err := audit.NewSQLStore(db).List(ctx, "env")
		if err != nil {
			t.Fatal(err)
		}
		last := events[len(events)-1]
		if last.Actor != (audit.Actor{Kind: audit.ActorSender, ID: member.UserID}) || last.Metadata["signer_id"] != "two" {
			t.Error("incorrect member reminder attribution")
		}
		for _, role := range []string{"owner", "admin"} {
			manager := member
			manager.Role = role
			if _, err = f.s.IssueLink(ctx, manager, "env", "one"); err != nil {
				t.Fatal(err)
			}
		}
		// Both parallel signers are reminded; the outbox holds no usable link.
		n, err := f.s.Remind(ctx, key, "env", "")
		if err != nil || n != 2 {
			t.Fatal(n, err)
		}
		f.count(3, "SELECT count(*) FROM mail_outbox WHERE kind=?", mail.KindReminder)
		emailed := f.deliver(mail.KindReminder, "one")
		if n, err := f.s.Remind(ctx, key, "env", "two"); err != nil || n != 1 {
			t.Fatal(n, err)
		}
		if _, err := f.s.Remind(ctx, key, "env", "nobody"); !errors.Is(err, turn) {
			t.Fatal(err)
		}

		// An issued link revokes the emailed one and opens a session; later it expires.
		f.now = f.now.Add(time.Hour)
		link, err := f.s.IssueLink(ctx, key, "env", "one")
		if err != nil || link.URL != origin+"/sign/"+link.Token || len(link.Token) != 43 || link.ExpiresAt.After(f.now.Add(14*24*time.Hour)) || !link.ExpiresAt.After(f.now) {
			t.Fatal(link, err)
		}
		f.tokens = append(f.tokens, link.Token)
		f.count(1, "SELECT count(*) FROM signer_links WHERE signer_id='one' AND token_hash=?", hash(link.Token))
		if _, err := f.s.IssueLink(ctx, key, "env", ""); !errors.Is(err, turn) {
			t.Fatal(err)
		}
		f.open(emailed, false)
		events, err = audit.NewSQLStore(db).List(ctx, "env")
		if err != nil || events[len(events)-1].IP != "198.51.100.7" || events[len(events)-1].Metadata["purpose"] != "copy" {
			t.Fatal("link issue not attributed to the caller's IP", err)
		}

		last = events[len(events)-1]
		if last.Actor != (audit.Actor{Kind: audit.ActorAPI, ID: key.KeyID}) || last.Metadata["signer_id"] != "one" {
			t.Error("incorrect link issuer or recipient")
		}

		// An embedded session uses a partitioned, cross-site cookie; a plain one does not.
		for _, embedded := range []bool{false, true} {
			w := httptest.NewRecorder()
			if !f.s.StartSession(w, httptest.NewRequest("GET", "/embed/sign/x", nil), link.Token, embedded) {
				t.Fatal("link did not start a session")
			}
			c := w.Result().Cookies()
			want := http.SameSiteLaxMode
			if embedded {
				want = http.SameSiteNoneMode
			}
			if len(c) != 1 || c[0].Name != cookieName || !c[0].Secure || !c[0].HttpOnly || c[0].SameSite != want || c[0].Partitioned != embedded ||
				w.Header().Get("Referrer-Policy") != "no-referrer" || w.Header().Get("Cache-Control") != "no-store" || w.Code != 200 {
				t.Fatalf("embedded=%v: cookie %+v, headers %v", embedded, c, w.Header())
			}
			f.cookie = c[0]
			if v := readView(t, f.call("GET", "/api/sign/session", "", 200)); v.Signer.ID != "sig_one" {
				t.Fatal(v.Signer)
			}
		}
		// A bad token clears the browser's signer cookie and starts nothing.
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/embed/sign/x", nil)
		r.AddCookie(f.cookie)
		if f.s.StartSession(w, r, strings.Repeat("A", 43), true) {
			t.Fatal("unknown token started a session")
		}
		if c := w.Result().Cookies(); len(c) != 1 || c[0].MaxAge >= 0 || !c[0].Partitioned {
			t.Fatal("signer cookie not cleared", c)
		}

		// The fake clock drives link expiry.
		f.now = link.ExpiresAt
		if f.s.StartSession(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil), link.Token, false) {
			t.Fatal("expired link started a session")
		}
		f.call("GET", "/api/sign/session", "", 401)
	})
}
