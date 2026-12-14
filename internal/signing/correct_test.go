package signing

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/envelope"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
)

func TestCorrectDuringSigning(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := t.Context()
		f := setup(t, db)
		f.send(`{"expires_in_days":3,"add_cc":[{"name":"Records","email":"records@example.test"}],"notify_cc":true}`)
		f.job("envelope.notify_signers", "")
		old := f.deliver(mail.KindSigningRequest, "one")
		f.open(old, true)
		f.accept()
		if err := f.s.envelopes.FillFields(ctx, "env", "one", []envelope.Submission{{ID: "field-one", Value: "Previous recipient"}}); err != nil {
			t.Fatal(err)
		}
		f.count(1, "SELECT count(*) FROM mail_outbox WHERE kind='cc_notice' AND to_addr='records@example.test' AND body_text NOT LIKE '%/sign/%'")
		f.count(0, "SELECT count(*) FROM signer_links l JOIN signers s ON s.id=l.signer_id WHERE lower(s.role)='cc'")
		f.count(0, "SELECT count(*) FROM mail_outbox WHERE kind='signing_request' AND to_addr='records@example.test'")

		other := actor.Actor{OrgID: "org", UserID: "other", Via: actor.ViaSession}
		msg := "Revised instructions"
		if _, err := f.s.envelopes.Correct(ctx, other, "env", envelope.Correction{Message: &msg}); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("another member corrected the envelope: %v", err)
		}
		f.post(envPath+"/correct", `{"fields":[],"message":"invalid"}`, 400)
		f.post(envPath+"/correct", `{"expires_at":"2020-01-01T00:00:00Z"}`, 400)
		f.post(envPath+"/correct", `{"signer":{"id":"sig_one","email":"mistake@example.test"},"add_cc":[{"name":"Invalid","email":"invalid"}]}`, 400)
		f.count(1, "SELECT count(*) FROM signer_links WHERE signer_id='one' AND token_hash=?", hash(old))
		expiry := store.Now().Add(20 * 24 * time.Hour)
		body, err := json.Marshal(map[string]any{"signer": map[string]string{"id": "sig_one", "email": "right@example.test", "name": "Correct Recipient"}, "expires_at": expiry, "message": msg})
		if err != nil {
			t.Fatal(err)
		}
		f.post(envPath+"/correct", string(body), 200)
		f.call("GET", "/api/sign/session", "", 401)
		f.open(old, false)
		f.count(0, "SELECT count(*) FROM signer_sessions")
		f.count(1, "SELECT count(*) FROM fields WHERE id='field-one' AND value IS NULL AND filled_at IS NULL")
		f.count(1, "SELECT count(*) FROM envelopes WHERE id='env' AND message=? AND expires_at=?", msg, expiry)
		f.count(1, "SELECT count(*) FROM signers WHERE id='one' AND consented_at IS NULL AND consent_text=''")
		f.job("envelope.notify_signers", "")
		f.open(f.deliver(mail.KindSigningRequest, "right"), true)
		v := readView(t, f.call("GET", "/api/sign/session", "", 200))
		if v.Signer.Email != "right@example.test" || v.Signer.Name != "Correct Recipient" || v.Accepted != nil {
			t.Fatal("replacement identity did not start fresh")
		}

		f.post(envPath+"/correct", `{"signer":{"id":"sig_two","email":"later@example.test"}}`, 200)
		f.job("envelope.notify_signers", "")
		f.count(0, "SELECT count(*) FROM mail_outbox WHERE to_addr='later@example.test'")
		f.accept()
		f.complete("one", 200)
		f.post(envPath+"/correct", `{"signer":{"id":"sig_one","name":"Too late"}}`, 409)
		f.job("signing.signed", "one")
		f.open(f.deliver(mail.KindSigningRequest, "later"), true)
		f.accept()
		f.complete("two", 200)

		events, err := audit.NewSQLStore(db).List(ctx, "env")
		if err != nil {
			t.Fatal(err)
		}
		if err := audit.Verify(events); err != nil {
			t.Fatal(err)
		}
		var corrected int
		for _, e := range events {
			if e.Action != audit.ActionEnvelopeCorrected {
				continue
			}
			corrected++
			if e.Actor.ID != "sender" {
				t.Fatal("wrong correction actor")
			}
			if corrected == 1 && (e.Metadata["old_email"] != "one@example.test" || e.Metadata["new_email"] != "right@example.test" || e.Metadata["new_name"] != "Correct Recipient" || e.Metadata["new_expires_at"] == nil || e.Metadata["new_message_sha256"] == nil) {
				t.Fatal("incomplete correction record")
			}
		}
		if corrected != 2 {
			t.Fatalf("got %d correction events", corrected)
		}
	})
}
