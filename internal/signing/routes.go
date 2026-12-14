package signing

import (
	"net/http"
	"strings"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/envelope"
	"github.com/VisiOffice/sign/internal/httpx"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/store"
)

// Routes installs both the public signer routes and the sender routes on one mux (tests).
// The server mounts them separately: PublicRoutes outside the session middleware,
// SenderRoutes behind it.
func (s *Service) Routes(mux *http.ServeMux) {
	s.PublicRoutes(mux)
	s.SenderRoutes(mux)
}

// PublicRoutes are reached by signers with a link or a signer session, never a user session.
func (s *Service) PublicRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /sign/{token}", s.exchange)
	handle := s.guard(mux)
	handle("GET /api/sign/session", s.getSession)
	handle("GET /api/sign/document", s.document)
	handle("POST /api/sign/consent", s.consent)
	handle("POST /api/sign/verify-access-code", s.verify)
	handle("POST /api/sign/email-code", s.emailCode)
	handle("POST /api/sign/complete", s.complete)
	handle("POST /api/sign/decline", s.decline)
}

// SenderRoutes need the app's session middleware: they read the caller with actor.From.
func (s *Service) SenderRoutes(mux *http.ServeMux) {
	handle := s.guard(mux)
	handle("PATCH /api/envelopes/{id}/signing-settings", s.settings)
	handle("POST /api/envelopes/{id}/remind", s.senderLink)
	handle("POST /api/envelopes/{id}/signers/{signer_id}/link", s.senderLink)
}

func respond(w http.ResponseWriter, v view, err error) {
	if err != nil {
		writeError(w, err)
		return
	}
	httpx.JSON(w, 200, map[string]view{"session": v})
}

func (s *Service) getSession(w http.ResponseWriter, r *http.Request) {
	var v view
	err := s.withSession(r, false, func(tx *store.Tx, a *session) error {
		if err := s.viewed(r.Context(), tx, a, requestEvidence(r)); err != nil {
			return err
		}
		var err error
		v, err = a.view(r.Context(), tx)
		return err
	})
	respond(w, v, err)
}

func (s *Service) document(w http.ResponseWriter, r *http.Request) {
	var key, sha string
	err := s.withSession(r, true, func(tx *store.Tx, a *session) error {
		if variant := r.URL.Query().Get("variant"); variant != "" && variant != "original" {
			return store.ErrNotFound
		}
		key, sha = a.e.key, a.e.sha
		return s.viewed(r.Context(), tx, a, requestEvidence(r))
	})
	if err != nil {
		writeError(w, err)
		return
	}
	data, err := blob.ReadAll(r.Context(), s.blobs, key, sha)
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(data)
}

func (s *Service) consent(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Accepted bool `json:"accepted"`
	}
	if !httpx.ReadJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	var v view
	err := s.withSession(r, true, func(tx *store.Tx, a *session) error {
		if !req.Accepted {
			return bad
		}
		if a.accepted == nil {
			now := s.now()
			if _, err := tx.ExecContext(ctx, "UPDATE signer_sessions SET consented_at=? WHERE id=?", now, a.id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "UPDATE signers SET consent_text=?,consent_version=?,consented_at=? WHERE id=?", a.consent, consentVersion, now, a.p.id); err != nil {
				return err
			}
			if err := s.record(ctx, tx, a.e.id, a.p.id, audit.ActionSignerConsent, requestEvidence(r), map[string]any{"version": consentVersion, "consent_text": a.consent, "consent_sha256": hash(a.consent)}); err != nil {
				return err
			}
			a.accepted = &now
		}
		var err error
		v, err = a.view(ctx, tx)
		return err
	})
	respond(w, v, err)
}

func (s *Service) complete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Fields []envelope.Submission `json:"fields"`
	}
	if !httpx.ReadJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	var a session
	var v view
	err := s.withSession(r, true, func(tx *store.Tx, active *session) error {
		a = *active
		if a.accepted == nil {
			return &problem{409, "consent_required", "Accept the consent text before signing."}
		}
		var err error
		v, err = a.view(ctx, tx)
		if err != nil {
			return err
		}
		if len(req.Fields) != len(v.Fields) {
			return bad
		}
		// MarkSigned atomically validates ownership, uniqueness and values. The
		// corresponding signer.signed event hashes the same accepted consent.
		return s.record(ctx, tx, a.e.id, a.p.id, audit.ActionSignerVerified, requestEvidence(r), map[string]any{"operation": "authorize_signature", "consent_sha256": hash(a.consent)})
	})
	if err == nil {
		err = s.envelopes.MarkSigned(ctx, a.e.id, a.p.id, a.consent, req.Fields...)
		if err != nil && strings.Contains(err.Error(), "signing authorization expired") {
			err = invalid
		}
	}
	if err == nil {
		// Read back the immutable values and signature time, including image-only fields.
		err = s.db.InTx(ctx, func(tx *store.Tx) error {
			var err error
			v, err = a.view(ctx, tx)
			if err != nil {
				return err
			}
			return tx.QueryRowContext(ctx, "SELECT signed_at FROM signers WHERE id=?", a.p.id).Scan(&v.Completed)
		})
		v.Status = "completed"
		v.Signer.Status = "signed"
		v.Signer.SignedAt = v.Completed
	}
	respond(w, v, err)
}

func (s *Service) decline(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Reason string `json:"reason"`
	}
	if !httpx.ReadJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	var v view
	err := s.withSession(r, true, func(tx *store.Tx, a *session) error {
		if strings.TrimSpace(req.Reason) == "" {
			return bad
		}
		var err error
		v, err = a.view(ctx, tx)
		if err != nil {
			return err
		}
		now := s.now()
		if _, err = tx.ExecContext(ctx, "UPDATE signers SET status='declined',declined_at=?,decline_reason=? WHERE id=?", now, req.Reason, a.p.id); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "UPDATE envelopes SET status='declined',updated_at=? WHERE id=?", now, a.e.id); err != nil {
			return err
		}
		if err = s.record(ctx, tx, a.e.id, a.p.id, audit.ActionSignerDeclined, requestEvidence(r), map[string]any{"reason": req.Reason}); err != nil {
			return err
		}
		if a.e.sender.Email != "" {
			msg, err := mail.Declined(mail.DeclinedData{To: a.e.sender, DocumentTitle: a.e.title, SignerName: a.p.to.Name, SignerEmail: a.p.to.Email, Reason: req.Reason, DeclinedAt: now})
			if err != nil {
				return err
			}
			if _, err = mail.Enqueue(ctx, tx, msg); err != nil {
				return err
			}
		}
		v.Status = "declined"
		v.Signer.Status = "declined"
		v.Declined = &now
		v.Signer.DeclinedAt = &now
		v.Reason = &req.Reason
		v.Signer.DeclineReason = &req.Reason
		return nil
	})
	respond(w, v, err)
}

func (s *Service) senderLink(w http.ResponseWriter, r *http.Request) {
	who, ok := sender(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	id := strings.TrimPrefix(r.PathValue("id"), "sr_")
	sid := r.PathValue("signer_id")
	kind := copyLink
	if sid == "" {
		kind = reminder
		var req struct {
			SignerID string `json:"signer_id"`
		}
		if r.ContentLength != 0 && !httpx.ReadJSON(w, r, &req) {
			return
		}
		sid = req.SignerID
	}
	filter := sid != ""
	sid = strings.TrimPrefix(sid, "sig_")
	count := 0
	var link string
	err := s.db.InTx(ctx, func(tx *store.Tx) error {
		e, err := load(ctx, tx, id)
		if err != nil {
			return err
		}
		if e.org != who.OrgID {
			return store.ErrNotFound
		}
		if !e.active(s.now()) {
			return inactive
		}
		ps, err := recipients(ctx, tx, e.id)
		if err != nil {
			return err
		}
		for _, p := range current(e, ps) {
			if filter && p.id != sid {
				continue
			}
			link, err = s.issue(ctx, tx, e, p, kind, requestEvidence(r))
			if err != nil {
				return err
			}
			count++
		}
		if count == 0 && filter {
			return turn
		}
		return nil
	})
	if err != nil {
		writeError(w, err)
		return
	}
	if kind == copyLink {
		httpx.JSON(w, 200, map[string]string{"url": link})
		return
	}
	httpx.JSON(w, 200, map[string]int{"sent": count})
}

func sender(w http.ResponseWriter, r *http.Request) (actor.Actor, bool) {
	who, ok := actor.From(r.Context())
	if !ok || who.OrgID == "" || (who.UserID == "" && who.KeyID == "") {
		httpx.Error(w, 401, "unauthenticated", "Authentication required.")
		return actor.Actor{}, false
	}
	return who, true
}

// The envelope API owns draft preparation. This companion setting is writable
// only while the draft is editable, under the same lock used when sending it.
func (s *Service) settings(w http.ResponseWriter, r *http.Request) {
	who, ok := sender(w, r)
	if !ok {
		return
	}
	var req struct {
		EmailCode *bool `json:"email_code_required"`
	}
	if !httpx.ReadJSON(w, r, &req) {
		return
	}
	if req.EmailCode == nil {
		writeError(w, bad)
		return
	}
	ctx := r.Context()
	err := s.db.InTx(ctx, func(tx *store.Tx) error {
		e, err := load(ctx, tx, strings.TrimPrefix(r.PathValue("id"), "sr_"))
		if err != nil {
			return err
		}
		if e.org != who.OrgID {
			return store.ErrNotFound
		}
		if e.status != "draft" {
			return &problem{409, "not_draft", "Signing settings can only be changed on a draft."}
		}
		_, err = tx.ExecContext(ctx, "UPDATE envelopes SET email_code_required=?,updated_at=? WHERE id=?", *req.EmailCode, s.now(), e.id)
		return err
	})
	if err != nil {
		writeError(w, err)
		return
	}
	httpx.JSON(w, 200, req)
}

// guard adds no-store, no-referrer and the CSRF origin check to every route.
func (s *Service) guard(mux *http.ServeMux) func(string, http.HandlerFunc) {
	return func(pattern string, h http.HandlerFunc) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				origin := r.Header.Get("Origin")
				if origin != s.origin && !(origin == "" && r.Header.Get("Sec-Fetch-Site") == "same-origin") {
					httpx.Error(w, 403, "csrf", "Cross-site request refused.")
					return
				}
			}
			h(w, r)
		})
	}
}
