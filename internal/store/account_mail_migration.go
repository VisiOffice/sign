package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
)

// Before 0020 the plaintext template put the complete link on its own line.
// Take the last such line: organization names can occur earlier in the body.
var oldAccountLink = regexp.MustCompile(`(?m)^https?://[^/\s]+/auth/(link|invite)\?token=([a-zA-Z0-9_-]{43})$`)

// migrateAccountMail runs inside migration 0020, while the old digests still
// identify their invites. Preserve pending deliveries and scrub retained bodies.
func migrateAccountMail(ctx context.Context, tx *sql.Tx, d Dialect) error {
	lastID := ""
	for {
		var id, kind, to, body, html string
		err := tx.QueryRowContext(ctx, Rebind(d, `SELECT id,kind,to_addr,body_text,body_html FROM mail_outbox
 WHERE id>? AND kind IN ('sign_in_link','invite') AND (body_text<>'' OR body_html<>'') ORDER BY id LIMIT 1`), lastID).Scan(&id, &kind, &to, &body, &html)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		lastID = id
		matches := oldAccountLink.FindAllStringSubmatch(body, -1)
		var newBody, newHTML string
		if len(matches) > 0 {
			m := matches[len(matches)-1]
			sum := sha256.Sum256([]byte(m[2]))
			ref := hex.EncodeToString(sum[:])
			if kind == "invite" && m[1] == "invite" {
				err = tx.QueryRowContext(ctx, Rebind(d, `UPDATE invites SET emailed=TRUE WHERE token_hash=? AND lower(email)=lower(?) RETURNING id`), ref, to).Scan(&ref)
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					return err
				}
			}
			marker := "?delivery=" + ref
			newBody = "VisiSign account delivery " + ref + "\n" + strings.ReplaceAll(body, "?token="+m[2], marker)
			newHTML = strings.ReplaceAll(html, "?token="+m[2], marker)
		}
		if _, err := tx.ExecContext(ctx, Rebind(d, `UPDATE mail_outbox SET body_text=?,body_html=? WHERE id=?`), newBody, newHTML, id); err != nil {
			return err
		}
	}
}
