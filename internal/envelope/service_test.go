package envelope

import (
	"bytes"
	"encoding/base64"
	"errors"
	"image"
	"image/png"
	"strings"
	"testing"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
)

func wantErr[T error](t *testing.T, err error) {
	t.Helper()
	var target T
	if !errors.As(err, &target) {
		t.Fatalf("error %v, want a %T", err, target)
	}
}

func signatureURL(t *testing.T) string {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, image.NewRGBA(image.Rect(0, 0, 3, 2))); err != nil {
		t.Fatal(err)
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(b.Bytes())
}

// TestGoAPI drives Upload, Create, Get, List and Void as the public API and MCP server do.
func TestGoAPI(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		ctx := t.Context()
		a := f.a

		if _, err := f.s.Upload(ctx, a, Source{Title: "x"}); err == nil {
			t.Fatal("uploaded nothing")
		}
		_, err := f.s.Upload(ctx, a, Source{PDF: testPDF(t, false), Markdown: []byte("# x")})
		wantErr[ValidationError](t, err)
		_, err = f.s.Upload(ctx, a, Source{PDF: []byte("not a pdf")})
		wantErr[ValidationError](t, err)
		md, err := f.s.Upload(ctx, a, Source{Title: "Note", Markdown: []byte("# Note\n\n{{signature:Buyer:Sign}}")})
		if err != nil || md.Kind != "markdown" || md.PageCount != 1 || len(md.Suggestions) != 1 {
			t.Fatal(md, err)
		}
		doc, err := f.s.Upload(ctx, a, Source{Title: " Letter ", PDF: testPDF(t, false)})
		if err != nil || doc.Kind != "pdf" || doc.Title != "Letter" || doc.PageCount != 2 || len(doc.Sizes) != 2 {
			t.Fatal(doc, err)
		}

		var ids []string
		for i, title := range []string{"Lease", "Offer", "Lease renewal"} {
			p := Patch{Title: &title, Signers: &[]SignerInput{{ID: "s", Name: "Buyer", Email: "buyer@example.test", Order: 1}},
				Fields: &[]Placement{field("f", "s", "signature")}}
			var send *SendOptions
			if i > 0 {
				send = &SendOptions{}
			}
			e, err := f.s.Create(ctx, a, doc.ID, "", p, send)
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, strings.TrimPrefix(e.ID, "sr_"))
		}

		e, err := f.s.Get(ctx, a, ids[0])
		if err != nil || e.ID != "sr_"+ids[0] || e.Status != "draft" || len(e.Signers) != 1 || len(e.Fields) != 1 || len(e.Events) != 1 {
			t.Fatal(e, err)
		}
		if e.SignedSHA != nil || e.CertificateSHA != nil {
			t.Fatal("finished hashes before completion")
		}
		if _, err := f.s.Get(ctx, actor.Actor{OrgID: "elsewhere", UserID: "sender", Via: actor.ViaSession}, ids[0]); !missing(err) {
			t.Fatal("another organisation read the envelope", err)
		}

		all, err := f.s.List(ctx, a, ListOptions{})
		if err != nil || all.Total != 3 || len(all.Envelopes) != 3 || all.NextCursor != nil || all.Counts["draft"] != 1 || all.Counts["waiting"] != 2 {
			t.Fatal(all, err)
		}
		if all.Envelopes[0].ID != "sr_"+ids[2] {
			t.Fatal("not newest first")
		}
		first, err := f.s.List(ctx, a, ListOptions{Limit: 2})
		if err != nil || len(first.Envelopes) != 2 || first.NextCursor == nil || first.Total != 3 {
			t.Fatal(first, err)
		}
		rest, err := f.s.List(ctx, a, ListOptions{Limit: 2, Cursor: *first.NextCursor})
		if err != nil || len(rest.Envelopes) != 1 || rest.Envelopes[0].ID != "sr_"+ids[0] || rest.NextCursor != nil {
			t.Fatal(rest, err)
		}
		page2, err := f.s.List(ctx, a, ListOptions{Limit: 2, Page: 2})
		if err != nil || len(page2.Envelopes) != 1 || page2.Envelopes[0].ID != "sr_"+ids[0] || page2.NextCursor != nil || page2.Total != 3 {
			t.Fatal(page2, err)
		}
		filtered, err := f.s.List(ctx, a, ListOptions{Query: "lease", Status: "waiting"})
		if err != nil || filtered.Total != 1 || len(filtered.Envelopes) != 1 || filtered.Envelopes[0].ID != "sr_"+ids[2] || filtered.Counts["waiting"] != 2 {
			t.Fatal(filtered, err)
		}
		for _, bad := range []ListOptions{{Tab: "x"}, {Status: "x"}, {Limit: 101}, {Limit: -1}, {Page: -1}, {Page: 1, Cursor: "sr_x"}, {Cursor: "x"}} {
			_, err := f.s.List(ctx, a, bad)
			wantErr[ValidationError](t, err)
		}
		other, err := f.s.List(ctx, actor.Actor{OrgID: "elsewhere", UserID: "sender", Via: actor.ViaSession}, ListOptions{})
		if err != nil || other.Total != 0 || len(other.Envelopes) != 0 {
			t.Fatal(other, err)
		}

		// Void cancels a draft or a sent envelope, once, with a reason.
		_, err = f.s.Void(ctx, a, ids[0], " ")
		wantErr[ValidationError](t, err)
		for _, id := range ids[:2] {
			e, err := f.s.Void(ctx, a, id, "Cancelled by the sender.")
			if err != nil || e.Status != "voided" || e.VoidReason == nil || *e.VoidReason != "Cancelled by the sender." {
				t.Fatal(e, err)
			}
			if got := f.events("sr_" + id); got[len(got)-1].Action != audit.ActionEnvelopeVoided {
				t.Fatal("no void event")
			}
			_, err = f.s.Void(ctx, a, id, "again")
			wantErr[StateError](t, err)
		}
		if _, err := f.s.Void(ctx, actor.Actor{OrgID: "elsewhere", UserID: "sender", Via: actor.ViaSession}, ids[2], "x"); !missing(err) {
			t.Fatal("voided another organisation's envelope", err)
		}
	})
}

// TestAPIKeySelfSign: an API key prepares a self-sign draft for the user who created it, who
// then signs it in their own session. Nobody else, and never the key, can sign it.
func TestAPIKeySelfSign(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		ctx := t.Context()
		now := store.Now()
		f.exec("INSERT INTO users (id,display_name,email,email_verified,created_at) VALUES ('colleague','Colleague','colleague@example.test',?,?)", true, now)
		f.exec("INSERT INTO memberships (org_id,user_id,role,created_at) VALUES ('acme','sender','member',?),('acme','colleague','admin',?)", now, now)
		key := func(id, user string) actor.Actor {
			f.exec(`INSERT INTO api_keys (id,org_id,name,prefix,last4,hash,created_by,created_at) VALUES (?,'acme','Agent','vsk_live_abc','abcd',?,?,?)`,
				id, strings.Repeat(id[len(id)-1:], 64), user, now)
			return actor.Actor{OrgID: "acme", KeyID: id, Role: "admin", Via: actor.ViaAPIKey}
		}
		mine, theirs := key("key-1", "sender"), key("key-2", "colleague")
		session := func(user string) actor.Actor { return actor.Actor{OrgID: "acme", UserID: user, Via: actor.ViaSession} }

		who, err := f.s.Sender(ctx, mine)
		if err != nil || who != (Sender{UserID: "sender", Name: "me@example.test", Email: "me@example.test"}) {
			t.Fatal(who, err)
		}
		if who, err := f.s.Sender(ctx, session("colleague")); err != nil || who.Name != "Colleague" {
			t.Fatal(who, err)
		}

		doc, err := f.s.Upload(ctx, mine, Source{Title: "Consent", PDF: testPDF(t, false)})
		if err != nil {
			t.Fatal(err)
		}
		signers := func(meEmail string) Patch {
			return Patch{
				Signers: &[]SignerInput{{ID: "me", Name: "Me", Email: meEmail, Order: 1, IsMe: true}, {ID: "b", Name: "Buyer", Email: "buyer@example.test", Order: 2}},
				Fields:  &[]Placement{field("one", "me", "signature"), field("two", "b", "signature")},
			}
		}
		// The key may bind only its creator, by their verified email.
		_, err = f.s.Create(ctx, mine, doc.ID, "", signers("colleague@example.test"), nil)
		wantErr[ValidationError](t, err)
		e, err := f.s.Create(ctx, mine, doc.ID, "", signers("me@example.test"), nil)
		if err != nil || !e.Signers[0].IsMe || e.Signers[1].IsMe {
			t.Fatal(e, err)
		}
		if ev := f.events(e.ID)[0]; ev.Actor != (audit.Actor{Kind: audit.ActorAPI, ID: "key-1"}) {
			t.Fatal("draft not attributed to the key", ev.Actor)
		}
		id := strings.TrimPrefix(e.ID, "sr_")
		// The colleague's key cannot rebind it to the colleague, nor to the creator.
		_, err = f.s.Update(ctx, theirs, id, signers("colleague@example.test"))
		wantErr[ValidationError](t, err)

		sig := signatureURL(t)
		values := []Submission{{ID: "one", SignatureDataURL: &sig}}
		for _, a := range []actor.Actor{mine, theirs, session("colleague")} {
			if _, err := f.s.SelfSign(ctx, a, id, values, "I agree"); !missing(err) {
				t.Fatalf("%+v signed the sender's draft: %v", a, err)
			}
		}
		// The sender sees their signer in their own session, keeps it bound when editing, and signs.
		got, err := f.s.Get(ctx, session("sender"), id)
		if err != nil || !got.Signers[0].IsMe {
			t.Fatal(got, err)
		}
		if got, err := f.s.Get(ctx, session("colleague"), id); err != nil || got.Signers[0].IsMe {
			t.Fatal(got, err)
		}
		if _, err := f.s.Update(ctx, session("sender"), id, signers("me@example.test")); err != nil {
			t.Fatal(err)
		}
		signed, err := f.s.SelfSign(ctx, session("sender"), id, values, "I agree")
		if err != nil || signed.Signers[0].Status != "signed" {
			t.Fatal(signed, err)
		}
		last := f.events(e.ID)
		if ev := last[len(last)-1]; ev.Action != audit.ActionSignerSigned || ev.Actor != (audit.Actor{Kind: audit.ActorSender, ID: "sender"}) {
			t.Fatal(ev)
		}
		if _, err := f.s.Send(ctx, mine, id, SendOptions{}); err != nil {
			t.Fatal(err)
		}

		// A key whose creator left, was disabled, or that was revoked has no sender to bind.
		for _, c := range []struct{ change, undo string }{
			{"DELETE FROM memberships WHERE user_id='sender'", "INSERT INTO memberships (org_id,user_id,role,created_at) SELECT 'acme',id,'member',created_at FROM users WHERE id='sender'"},
			{"UPDATE users SET disabled_at=created_at WHERE id='sender'", "UPDATE users SET disabled_at=NULL WHERE id='sender'"},
			{"UPDATE api_keys SET revoked_at=created_at WHERE id='key-1'", "UPDATE api_keys SET revoked_at=NULL WHERE id='key-1'"},
		} {
			f.exec(c.change)
			if _, err := f.s.Sender(ctx, mine); !errors.Is(err, ErrNoSender) {
				t.Errorf("Sender after %q: %v", c.change, err)
			}
			if _, err := f.s.Create(ctx, mine, doc.ID, "", signers("me@example.test"), nil); err == nil {
				t.Errorf("bound the key's creator after %q", c.change)
			}
			f.exec(c.undo)
			if _, err := f.s.Sender(ctx, mine); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := f.s.Sender(ctx, actor.Actor{OrgID: "acme", Via: actor.ViaAPIKey}); !errors.Is(err, ErrNoSender) {
			t.Fatal(err)
		}
	})
}
