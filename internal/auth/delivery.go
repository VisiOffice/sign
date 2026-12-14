package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/store"
)

// The first line identifies the generation to deliver. The URL in either body
// contains only its reference until it reaches the transport.
const deliveryPrefix = "VisiSign account delivery "

func deliveryMessage(ref string, msg mail.Message) mail.Message {
	msg.Text = deliveryPrefix + ref + "\n" + msg.Text
	return msg
}

func (a *Auth) queueSignInLink(ctx context.Context, userID, email string) error {
	_, ref := newToken()
	now := a.now()
	expires := now.Add(emailLinkTTL)
	msg, err := mail.SignInLink(mail.SignInLinkData{
		To:        mail.Address{Email: email},
		SignInURL: a.baseURL + "/auth/link?delivery=" + ref,
		ExpiresAt: expires,
		ExpiresIn: emailLinkTTL,
	})
	if err != nil {
		return err
	}
	return a.db.InTx(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO sign_in_links (id,user_id,created_at,expires_at) VALUES (?,?,?,?)", ref, userID, now, expires); err != nil {
			return err
		}
		_, err := mail.Enqueue(ctx, tx, deliveryMessage(ref, msg))
		return err
	})
}

// InviteMail prepares an invitation for the outbox. The importer also validates
// these messages during a dry run, before any rows are written.
func InviteMail(baseURL, inviteID, orgName, role string, to mail.Address, expires time.Time) (mail.Message, error) {
	msg, err := mail.Invite(mail.InviteData{
		To:        to,
		Branding:  mail.Branding{OrganizationName: orgName},
		Role:      role,
		AcceptURL: strings.TrimRight(baseURL, "/") + "/auth/invite?delivery=" + inviteID,
		ExpiresAt: expires,
	})
	if err != nil {
		return mail.Message{}, err
	}
	return deliveryMessage(inviteID, msg), nil
}

type accountDelivery struct {
	auth *Auth
	next mail.Transport
}

// DeliveryTransport prepares account mail immediately before handing it to the transport.
func (a *Auth) DeliveryTransport(next mail.Transport) mail.Transport { return accountDelivery{a, next} }

func (d accountDelivery) Send(ctx context.Context, msg mail.Message) error {
	var query, path string
	switch msg.Kind {
	case mail.KindSignInLink:
		if !d.auth.builtin {
			return nil
		}
		path = "/auth/link"
		query = `UPDATE sign_in_links SET token_hash=? WHERE id=? AND used_at IS NULL AND expires_at>?
		 AND EXISTS (SELECT 1 FROM users u JOIN identities i ON i.user_id=u.id WHERE u.id=sign_in_links.user_id
		 AND u.email_verified AND u.disabled_at IS NULL AND lower(u.email)=? AND i.issuer='visisign')`
	case mail.KindInvite:
		path = "/auth/invite"
		query = `UPDATE invites SET token_hash=?, emailed=TRUE WHERE id=? AND revoked_at IS NULL AND accepted_at IS NULL
		 AND expires_at>? AND lower(email)=? AND ` + inviteAuthority
	default:
		return d.next.Send(ctx, msg)
	}
	header, body, ok := strings.Cut(msg.Text, "\n")
	ref, marked := strings.CutPrefix(header, deliveryPrefix)
	marker := path + "?delivery=" + ref
	if !ok || !marked || ref == "" || !strings.Contains(body, marker) {
		return errors.New("auth: invalid mail delivery reference")
	}
	token, hash := newToken()
	res, err := d.auth.db.ExecContext(ctx, query, hash, ref, d.auth.now(), strings.ToLower(msg.To.Email))
	if err != nil {
		return fmt.Errorf("preparing account mail: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return err
	}
	link := path + "?token=" + token
	msg.Text = strings.ReplaceAll(body, marker, link)
	msg.HTML = strings.ReplaceAll(msg.HTML, marker, link)
	if err := d.next.Send(ctx, msg); err != nil {
		return errors.New("auth: mail delivery failed")
	}
	return nil
}
