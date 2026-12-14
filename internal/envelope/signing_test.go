package envelope

import (
	"bytes"
	"encoding/base64"
	"errors"
	"image"
	"image/png"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
)

func TestSigningRules(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		ctx := t.Context()
		e := f.prepared("sequential")
		path := "/api/envelopes/" + e.ID
		id := strings.TrimPrefix(e.ID, "sr_")
		first := strings.TrimPrefix(e.Signers[0].ID, "sig_")
		second := strings.TrimPrefix(e.Signers[1].ID, "sig_")
		s := f.s
		if err := s.MarkViewed(ctx, id, first); err == nil {
			t.Fatal("viewed draft")
		}
		fields := []Placement{field("one", e.Signers[0].ID, "signature"), field("two", e.Signers[1].ID, "signature")}
		valid := []Submission{{ID: "one", Value: "Sender"}}
		cases := []struct{ kind, good, bad, pattern string }{
			{"email", "a@example.com", "Alice <a@example.com>", ""},
			{"phone", "+15555551212", "555-555-1212", ""},
			{"number", "-3.14e2", "NaN", ""},
			{"date", "2024-02-29", "2025-02-29", ""},
			{"text", "AB12", "xxAB12xx", "[A-Z]{2}[0-9]{2}"},
			{"checkbox", "true", "false", ""},
			{"initials", "JD", " ", ""},
		}
		for _, tc := range cases {
			p := field(tc.kind, e.Signers[0].ID, tc.kind)
			p.Pattern = tc.pattern
			fields = append(fields, p)
			valid = append(valid, Submission{ID: tc.kind, Value: tc.good})
		}
		f.json("PATCH", path, map[string]any{"fields": fields}, 200)
		f.json("POST", path+"/send", SendOptions{}, 200)
		if signers, err := s.NextSigners(ctx, id); err != nil || len(signers) != 1 || signers[0].ID != first {
			t.Fatal(signers, err)
		}
		allowed := func(signer string, want bool) {
			t.Helper()
			_, err := s.FieldsForSigner(ctx, id, signer)
			if (err == nil) != want {
				t.Fatalf("fields permission: %v", err)
			}
		}
		allowed(first, true)
		allowed(second, false)
		if err := s.MarkViewed(ctx, id, second); err == nil {
			t.Fatal("viewed out of turn")
		}
		if err := s.Decline(ctx, id, second, "out of order"); err == nil {
			t.Fatal("declined out of turn")
		}
		if err := s.FillFields(ctx, id, second, []Submission{{ID: "two", Value: "Second"}}); err == nil {
			t.Fatal("filled out of turn")
		}
		if err := s.MarkSigned(ctx, id, second, "I accept"); err == nil {
			t.Fatal("signed out of turn")
		}
		for range 2 {
			if err := s.MarkViewed(ctx, id, first); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.MarkSigned(ctx, id, first, "I accept"); err == nil {
			t.Fatal("signed without fields")
		}
		if err := s.FillFields(ctx, id, first, valid[:1]); err == nil {
			t.Fatal("accepted missing required values")
		}
		if err := s.FillFields(ctx, id, first, append(valid, Submission{ID: "two", Value: "forged"})); !errors.Is(err, store.ErrNotFound) {
			t.Fatal(err)
		}
		for i, tc := range cases {
			invalid := append([]Submission{}, valid...)
			invalid[i+1].Value = tc.bad
			if err := s.FillFields(ctx, id, first, invalid); err == nil {
				t.Errorf("accepted bad %s", tc.kind)
			}
		}
		owned, err := s.FieldsForSigner(ctx, id, first)
		if err != nil || len(owned) != len(valid) {
			t.Fatal(owned, err)
		}
		for _, v := range owned {
			if v.SignerID != first || v.Value != nil {
				t.Fatal("leaked or partially written field")
			}
		}
		if err := s.FillFields(ctx, id, first, valid); err != nil {
			t.Fatal(err)
		}
		if err := s.MarkSigned(ctx, id, first, " "); err == nil {
			t.Fatal("missing consent")
		}
		if err := s.MarkSigned(ctx, id, first, "I agree to sign."); err != nil {
			t.Fatal(err)
		}
		allowed(first, false)
		allowed(second, true)
		next, err := s.NextSigners(ctx, id)
		if err != nil || len(next) != 1 || next[0].ID != second {
			t.Fatal(next, err)
		}
		f.exec("UPDATE envelopes SET expires_at=? WHERE id=?", store.Now().Add(-time.Minute), id)
		allowed(second, false)
		for _, call := range []func() error{
			func() error { return s.MarkViewed(ctx, id, second) }, func() error { return s.FillFields(ctx, id, second, []Submission{{ID: "two", Value: "B"}}) },
			func() error { return s.MarkSigned(ctx, id, second, "yes") }, func() error { return s.Decline(ctx, id, second, "no") }, func() error { _, err := s.NextSigners(ctx, id); return err },
		} {
			if err := call(); err == nil {
				t.Fatal("expired action accepted")
			}
		}
		f.exec("UPDATE envelopes SET expires_at=? WHERE id=?", store.Now().Add(time.Hour), id)
		if err := s.Decline(ctx, id, second, "I decline"); err != nil {
			t.Fatal(err)
		}
		allowed(second, false)
		e = envResponse(t, f.json("GET", path, nil, 200))
		if e.Status != "declined" || e.Signers[1].Status != "declined" || e.Signers[1].DeclinedAt == nil || *e.Signers[1].DeclineReason != "I decline" {
			t.Fatal(e)
		}
		events := f.events(e.ID)
		if len(events) != 5 || events[2].Action != audit.ActionSignerViewed || events[3].Actor.Kind != audit.ActorSigner || events[3].Metadata["consent_sha256"] != digest([]byte("I agree to sign.")) {
			t.Fatal(events)
		}
	})
}

func TestSelfSign(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		ctx := t.Context()
		var imageData bytes.Buffer
		if err := png.Encode(&imageData, image.NewRGBA(image.Rect(0, 0, 3, 2))); err != nil {
			t.Fatal(err)
		}
		imageURL := "data:image/png;base64," + base64.StdEncoding.EncodeToString(imageData.Bytes())
		for _, when := range []string{"draft", "sent"} {
			t.Run(when, func(t *testing.T) {
				e := f.prepared("sequential")
				path := "/api/envelopes/" + e.ID
				if when == "draft" {
					f.json("PATCH", path, map[string]any{"fields": []Placement{field("one", e.Signers[0].ID, "signature")}}, 200)
				}
				if when == "sent" {
					f.json("POST", path+"/send", SendOptions{}, 200)
				}
				req := map[string]any{"fields": []Submission{{ID: "one", SignatureDataURL: &imageURL}}, "consent_text": "I agree"}
				f.a.UserID = "other-member"
				f.json("POST", path+"/self-sign", req, 404)
				f.a.UserID = "sender"
				bad := "data:image/png;base64,AA=="
				f.json("POST", path+"/self-sign", map[string]any{"fields": []Submission{{ID: "one", SignatureDataURL: &bad}}, "consent_text": "yes"}, 400)
				e = envResponse(t, f.json("POST", path+"/self-sign", req, 200))
				if e.Signers[0].Status != "signed" || e.Signers[0].SignedAt == nil {
					t.Fatal("missing signature")
				}
				if when == "draft" {
					edited := []Placement{field("one", e.Signers[0].ID, "signature"), field("two", e.Signers[1].ID, "signature")}
					f.json("PATCH", path, map[string]any{"fields": edited}, 200)
					edited[0].Width = 0.2
					f.json("PATCH", path, map[string]any{"fields": edited}, 409)
					f.json("PATCH", path, map[string]any{"signers": []SignerInput{}}, 409)
					f.json("POST", path+"/send", SendOptions{}, 200)
				}
				f.json("POST", path+"/self-sign", req, 409)
				events := f.events(e.ID)
				if len(events) != 3 {
					t.Fatal(events)
				}
				var signed audit.Event
				for _, v := range events {
					if v.Action == audit.ActionSignerSigned {
						signed = v
					}
				}
				if signed.Actor.ID != "sender" || signed.Actor.Kind != audit.ActorSender || signed.Metadata["actor_kind"] != "user" {
					t.Fatal(signed)
				}
				id := strings.TrimPrefix(e.ID, "sr_")
				next, err := f.s.NextSigners(ctx, id)
				if err != nil || len(next) != 1 || "sig_"+next[0].ID != e.Signers[1].ID {
					t.Fatal(next, err)
				}
				if err := f.s.MarkSigned(ctx, id, next[0].ID, "Accepted", Submission{ID: "two", Value: "Buyer"}); err != nil {
					t.Fatal(err)
				}
				next, err = f.s.NextSigners(ctx, id)
				if err != nil || len(next) != 0 {
					t.Fatal(next, err)
				}
			})
		}
		e := f.draft()
		f.json("PATCH", "/api/envelopes/"+e.ID, map[string]any{"signers": []SignerInput{{ID: "x", Name: "Other", Email: "someone@example.test", IsMe: true}}}, 400)
	})
}

func TestSendTransaction(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		ctx := t.Context()
		e := f.prepared("parallel")
		path := "/api/envelopes/" + e.ID
		// Induce the failure after the state transition and audit append.
		f.exec("ALTER TABLE jobs RENAME TO unavailable_jobs")
		f.json("POST", path+"/send", SendOptions{}, 500)
		if len(f.events(e.ID)) != 1 || envResponse(t, f.json("GET", path, nil, 200)).Status != "draft" {
			t.Fatal("partial send")
		}
		f.exec("ALTER TABLE unavailable_jobs RENAME TO jobs")
		var wg sync.WaitGroup
		errs := make(chan error, 2)
		for range 2 {
			wg.Go(func() {
				errs <- db.InTx(ctx, func(tx *store.Tx) error {
					locked, err := readEnvelope(ctx, tx, strings.TrimPrefix(e.ID, "sr_"), f.a.OrgID, true)
					if err != nil {
						return err
					}
					return sendDraft(ctx, tx, f.a, locked, SendOptions{})
				})
			})
		}
		wg.Wait()
		close(errs)
		ok := 0
		for err := range errs {
			var state StateError
			if err == nil {
				ok++
			} else if !errors.As(err, &state) {
				t.Fatal(err)
			}
		}
		if ok != 1 || len(f.events(e.ID)) != 2 {
			t.Fatal("duplicate send")
		}
	})
}

func TestHistoricalFieldDigest(t *testing.T) {
	// This is the JSON emitted for a field before migration 0009.
	want := digest([]byte(`[{"id":"f","signer_id":"p","type":"signature","role":"","page":1,"x":0,"y":0,"width":0,"height":0,"required":true,"label":"","validation_pattern":"","value":"Ada","filled_at":null}]`))
	value := "Ada"
	fields := []Field{{Placement: Placement{ID: "f", SignerID: "p", Type: "signature", Page: 1, Required: true}, Value: &value}}
	if ok, err := MatchFieldDigest(fields, want); !ok || err != nil {
		t.Fatalf("historical signature: %v %v", ok, err)
	}
	fields[0].DefaultValue = "Changed"
	if ok, err := MatchFieldDigest(fields, want); ok || err != nil {
		t.Fatalf("changed field: %v %v", ok, err)
	}
}
