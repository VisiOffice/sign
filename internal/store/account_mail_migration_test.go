package store_test

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/auth"
	"github.com/VisiOffice/sign/internal/config"
	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
)

func TestUpgradeQueuedAccountMail(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := t.Context()
		exec := func(q string, args ...any) {
			t.Helper()
			if _, err := db.ExecContext(ctx, q, args...); err != nil {
				t.Fatal(err)
			}
		}
		// Restore the 0019 schema in this isolated database.
		for _, q := range []string{"DROP INDEX sign_in_links_hash", "ALTER TABLE sign_in_links DROP COLUMN token_hash", "ALTER TABLE invites DROP COLUMN emailed", "ALTER TABLE invites DROP COLUMN operator_issued", "DELETE FROM schema_migrations WHERE version=20"} {
			exec(q)
		}
		cfg := config.Default()
		cfg.BaseURL = "https://sign.example.org"
		now := store.Now()
		expiry := now.Add(time.Hour)
		exec("INSERT INTO organizations(id,name,slug,created_at) VALUES('org','Org','org',?)", now)
		exec("INSERT INTO users(id,email,email_verified,created_at) VALUES('owner','owner@example.org',TRUE,?)", now)
		exec("INSERT INTO identities(user_id,issuer,subject,created_at) VALUES('owner','visisign','owner',?)", now)
		exec("INSERT INTO memberships(user_id,org_id,role,created_at) VALUES('owner','org','owner',?)", now)
		var tokens, rows []string
		for _, kind := range []string{mail.KindSignInLink, mail.KindInvite} {
			var entropy [32]byte
			rand.Read(entropy[:])
			token := base64.RawURLEncoding.EncodeToString(entropy[:])
			digest := fmt.Sprintf("%x", sha256.Sum256([]byte(token)))
			var msg mail.Message
			var err error
			if kind == mail.KindInvite {
				exec("INSERT INTO invites(id,org_id,email,role,token_hash,invited_by,created_at,expires_at) VALUES('inv','org','new@example.org','admin',?,'owner',?,?)", digest, now, expiry)
				msg, err = mail.Invite(mail.InviteData{To: mail.Address{Email: "new@example.org"}, AcceptURL: cfg.BaseURL + "/auth/invite?token=" + token, ExpiresAt: expiry})
			} else {
				exec("INSERT INTO sign_in_links(id,user_id,created_at,expires_at) VALUES(?,'owner',?,?)", digest, now, expiry)
				msg, err = mail.SignInLink(mail.SignInLinkData{To: mail.Address{Email: "owner@example.org"}, SignInURL: cfg.BaseURL + "/auth/link?token=" + token, ExpiresAt: expiry})
			}
			if err != nil {
				t.Fatal(err)
			}
			row, err := mail.Enqueue(ctx, db, msg)
			if err != nil {
				t.Fatal(err)
			}
			rows = append(rows, row)
			tokens = append(tokens, token)
		}
		if _, err := db.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		a, err := auth.New(ctx, &cfg, db, auth.Options{EmailEnabled: true})
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		sink := mail.NewMemoryTransport()
		outbox := mail.NewOutbox(db, a.DeliveryTransport(sink), mail.OutboxOptions{})
		for i, id := range rows {
			rec, err := mail.Get(ctx, db, id)
			if err != nil || strings.Contains(rec.BodyText+rec.BodyHTML, tokens[i]) {
				t.Fatal("migration retained bearer", err)
			}
			if err := outbox.HandleSend(ctx, jobs.Job{Payload: []byte(fmt.Sprintf(`{"outbox_id":%q}`, id))}); err != nil {
				t.Fatal(err)
			}
		}
		if sink.Count() != 2 {
			t.Fatal("upgrade lost a queued delivery")
		}
		for i, msg := range sink.Sent() {
			if strings.Contains(msg.Text+msg.HTML, tokens[i]) || !strings.Contains(msg.Text, "?token=") {
				t.Fatal("upgrade failed to rotate bearer")
			}
		}
	})
}
