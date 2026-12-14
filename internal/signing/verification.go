package signing

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"time"

	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/httpx"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/store"
	"golang.org/x/crypto/bcrypt"
)

type codeInput struct {
	Code *string `json:"code"`
}

func (s *Service) verify(w http.ResponseWriter, r *http.Request) {
	var req codeInput
	if !httpx.ReadJSON(w, r, &req) {
		return
	}
	if req.Code == nil {
		writeError(w, bad)
		return
	}
	s.checkCode(w, r, *req.Code, false)
}

// An empty POST requests a challenge. Posting {"code":"012345"} consumes it.
// Attempts and resend throttling belong to the link across all browser sessions.
// Only the requesting browser can redeem the emailed code.
func (s *Service) emailCode(w http.ResponseWriter, r *http.Request) {
	var req codeInput
	if r.ContentLength != 0 && !httpx.ReadJSON(w, r, &req) {
		return
	}
	if req.Code != nil {
		s.checkCode(w, r, *req.Code, true)
		return
	}
	ctx := r.Context()
	var msg mail.Message
	err := s.withSession(r, false, func(tx *store.Tx, a *session) error {
		if !a.e.emailCode || a.email {
			return bad
		}
		if a.p.code != nil && !a.access {
			return required
		}
		if a.emailFailures >= 5 {
			return locked
		}
		if s.transport == nil {
			return &problem{503, "mail_unavailable", "Email delivery is unavailable."}
		}
		now := s.now()
		if a.emailSent != nil && now.Before(a.emailSent.Add(time.Minute)) {
			return &problem{429, "rate_limited", "Wait one minute before requesting another code."}
		}
		n, err := rand.Int(rand.Reader, big.NewInt(1000000))
		if err != nil {
			return err
		}
		code := fmt.Sprintf("%06d", n.Int64())
		h, err := bcrypt.GenerateFromPassword([]byte(code), bcrypt.DefaultCost)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "UPDATE signer_sessions SET email_hash=NULL,email_expires=NULL WHERE generation=?", a.gen); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "UPDATE signer_sessions SET email_hash=?,email_expires=? WHERE id=?", string(h), now.Add(10*time.Minute), a.id); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "UPDATE signer_links SET email_sent_at=? WHERE generation=?", now, a.gen); err != nil {
			return err
		}
		msg = mail.Message{Kind: "signing_email_code", To: a.p.to, Subject: "Your VisiSign verification code", Text: "Your signing verification code is " + code + ". It expires in 10 minutes."}
		return nil
	})
	if err == nil && s.transport.Send(ctx, msg) != nil {
		err = errors.New("sending verification email failed")
	}
	if err != nil {
		writeError(w, err)
		return
	}
	httpx.JSON(w, 200, map[string]bool{"sent": true})
}

func (s *Service) checkCode(w http.ResponseWriter, r *http.Request, code string, email bool) {
	ctx := r.Context()
	var denied error
	var v view
	err := s.withSession(r, false, func(tx *store.Tx, a *session) error {
		expected, failures, method := a.p.code, a.accessFailures, "access_code"
		expired := false
		if email {
			if !a.e.emailCode || a.email {
				return bad
			}
			if a.p.code != nil && !a.access {
				return required
			}
			expected, failures, method = a.emailHash, a.emailFailures, "email_code"
			expired = a.emailExpiry == nil || !s.now().Before(*a.emailExpiry)
		} else if expected == nil || a.access {
			return bad
		}
		if failures >= 5 {
			return locked
		}
		valid := expected != nil && !expired && len(code) <= 72 && bcrypt.CompareHashAndPassword([]byte(*expected), []byte(code)) == nil
		if err := s.record(ctx, tx, a.e.id, a.p.id, audit.ActionSignerVerified, requestEvidence(r), map[string]any{"method": method, "success": valid}); err != nil {
			return err
		}
		if !valid {
			// Commit the counter and failed verification event before returning the refusal.
			q := "UPDATE signer_links SET access_failures=access_failures+1 WHERE generation=?"
			if email {
				q = "UPDATE signer_links SET email_failures=email_failures+1 WHERE generation=?"
			}
			_, err := tx.ExecContext(ctx, q, a.gen)
			denied = wrong
			if failures+1 >= 5 {
				denied = locked
			}
			return err
		}
		q := "UPDATE signer_sessions SET access_verified=TRUE WHERE id=?"
		if email {
			a.email = true
			q = "UPDATE signer_sessions SET email_verified=TRUE,email_hash=NULL,email_expires=NULL WHERE id=?"
		} else {
			a.access = true
		}
		if _, err := tx.ExecContext(ctx, q, a.id); err != nil {
			return err
		}
		if err := s.viewed(ctx, tx, a, requestEvidence(r)); err != nil {
			return err
		}
		var err error
		v, err = a.view(ctx, tx)
		return err
	})
	if err == nil {
		err = denied
	}
	respond(w, v, err)
}
