package publicapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/envelope"
	"github.com/VisiOffice/sign/internal/httpx"
	"github.com/VisiOffice/sign/internal/store"
)

// Signer is a signer as v1 presents it.
type Signer struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Email      string     `json:"email"`
	Status     string     `json:"status"` // pending, viewed, signed or declined
	Order      int        `json:"order"`
	SignedAt   *time.Time `json:"signed_at"`
	ViewedAt   *time.Time `json:"viewed_at"`
	SigningURL string     `json:"signing_url,omitempty"`
	EmbedURL   string     `json:"embed_url,omitempty"`
}

// Request is a signature request as v1 presents it, in responses and webhook payloads.
type Request struct {
	CC        []string          `json:"cc_email_addresses"`
	ID        string            `json:"id"`
	Title     string            `json:"title"`
	Status    string            `json:"status"` // draft, sent, completed, cancelled or expired
	Complete  bool              `json:"is_complete"`
	Declined  bool              `json:"is_declined"`
	Message   string            `json:"message,omitempty"`
	Order     string            `json:"signing_order"` // everyone or one_at_a_time
	Test      bool              `json:"test_mode"`
	Metadata  json.RawMessage   `json:"metadata"`
	FilesURL  string            `json:"files_url"`
	FormData  map[string]string `json:"form_data"`
	CreatedAt time.Time         `json:"created_at"`
	ExpiresAt *time.Time        `json:"expires_at"`
	Signers   []Signer          `json:"signers"`
}

func order(internal string) string {
	if internal == "sequential" {
		return "one_at_a_time"
	}
	return "everyone"
}

func utc(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

// request reads envelope id (internal) of a's organisation through envelope.Get and presents it.
func (s *Service) request(ctx context.Context, a actor.Actor, id string) (Request, error) {
	e, err := s.envelopes.Get(ctx, a, id)
	if err != nil {
		return Request{}, err
	}
	return s.present(ctx, e)
}

func (s *Service) present(ctx context.Context, e envelope.Envelope) (Request, error) {
	id := strings.TrimPrefix(e.ID, "sr_")
	r := Request{ID: e.ID, Title: e.Title, Message: e.Message, Order: order(e.Order), CreatedAt: e.CreatedAt.UTC(),
		ExpiresAt: utc(e.ExpiresAt), FilesURL: "/v1/signature_requests/" + e.ID + "/files", FormData: map[string]string{},
		Metadata: json.RawMessage("{}"), Signers: []Signer{}, CC: []string{}}
	switch e.Status {
	case "waiting":
		r.Status = "sent"
	case "voided":
		r.Status = "cancelled"
	case "declined":
		r.Status, r.Declined = "sent", true
	default:
		r.Status = e.Status
	}
	r.Complete = r.Status == "completed"
	var metadata string
	err := s.db.QueryRowContext(ctx, "SELECT metadata,test_mode FROM api_requests WHERE envelope_id=?", id).Scan(&metadata, &r.Test)
	switch {
	case err == nil:
		r.Metadata = json.RawMessage(metadata)
	case !errors.Is(err, sql.ErrNoRows):
		return r, err
	}
	// Viewed is not kept on the signer; the audit trail records each signer's first view.
	events, err := audit.NewSQLStore(s.db).List(ctx, id)
	if err != nil {
		return r, err
	}
	viewed := map[string]*time.Time{}
	for _, ev := range events {
		if ev.Action == audit.ActionEnvelopeCorrected && ev.Metadata["new_email"] != nil {
			sid, _ := ev.Metadata["signer_id"].(string)
			delete(viewed, sid)
		}
		if ev.Action == audit.ActionSignerViewed && ev.Actor.Kind == audit.ActorSigner && viewed[ev.Actor.ID] == nil {
			viewed[ev.Actor.ID] = utc(&ev.OccurredAt)
		}
	}
	signed := map[string]bool{}
	for _, p := range e.Signers {
		if strings.EqualFold(p.Role, "cc") {
			r.CC = append(r.CC, p.Email)
			continue
		}
		v := Signer{ID: p.ID, Name: p.Name, Email: p.Email, Order: max(p.Order-1, 0), SignedAt: utc(p.SignedAt),
			ViewedAt: viewed[strings.TrimPrefix(p.ID, "sig_")], Status: "pending"}
		switch {
		case p.Status == "signed":
			v.Status = "signed"
			signed[p.ID] = true
		case p.Status == "declined":
			v.Status = "declined"
		case v.ViewedAt != nil:
			v.Status = "viewed"
		}
		r.Signers = append(r.Signers, v)
	}
	if r.Complete {
		for _, f := range e.Fields {
			if f.MappingKey == "" || !signed[f.SignerID] {
				continue
			}
			switch {
			case f.Value != nil && *f.Value != "":
				r.FormData[f.MappingKey] = *f.Value
			case f.SignatureDataURL != nil:
				r.FormData[f.MappingKey] = *f.SignatureDataURL
			case f.Value != nil:
				r.FormData[f.MappingKey] = *f.Value
			}
		}
	}
	return r, nil
}

func requestID(r *http.Request) (string, error) {
	return publicID(r, "id", "sr_", "Signature request")
}

func (s *Service) get(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	id, err := requestID(r)
	if err != nil {
		return err
	}
	v, err := s.request(r.Context(), a, id)
	if notFound(err) {
		return missing("Signature request not found.")
	}
	if err != nil {
		return err
	}
	httpx.JSON(w, 200, object{"signature_request": v})
	return nil
}

func (s *Service) list(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	p, err := page(r)
	if err != nil {
		return err
	}
	res, err := s.envelopes.List(r.Context(), a, envelope.ListOptions{Page: p.Page, Limit: p.PerPage})
	if err != nil {
		return err
	}
	p.total(res.Total)
	out := []Request{}
	for _, e := range res.Envelopes {
		v, err := s.request(r.Context(), a, strings.TrimPrefix(e.ID, "sr_"))
		if err != nil {
			return err
		}
		out = append(out, v)
	}
	httpx.JSON(w, 200, object{"signature_requests": out, "pagination": p})
	return nil
}

func copies(emails []string) []envelope.CopyRecipient {
	var cc []envelope.CopyRecipient
	for _, email := range emails {
		cc = append(cc, envelope.CopyRecipient{Name: email, Email: email})
	}
	return cc
}

func (s *Service) correct(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	id, err := requestID(r)
	if err != nil {
		return err
	}
	var body struct {
		Signer    *envelope.SignerCorrection `json:"signer"`
		Message   *string                    `json:"message"`
		ExpiresAt *time.Time                 `json:"expires_at"`
		CC        []string                   `json:"cc_email_addresses"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, httpx.MaxJSONBody))
	dec.DisallowUnknownFields()
	if dec.Decode(&body) != nil {
		return invalid("Invalid correction.")
	}
	if _, err := dec.Token(); err != io.EOF {
		return invalid("Invalid correction.")
	}
	e, err := s.envelopes.Correct(r.Context(), a, id, envelope.Correction{
		Signer: body.Signer, Message: body.Message, ExpiresAt: body.ExpiresAt, AddCC: copies(body.CC),
	})
	if err != nil {
		return err
	}
	v, err := s.present(r.Context(), e)
	if err != nil {
		return err
	}
	httpx.JSON(w, 200, object{"signature_request": v})
	return nil
}

// cancelReason is recorded in the audit trail and shown to signers already asked to sign.
const cancelReason = "Cancelled by the sender."

func (s *Service) cancel(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	id, err := requestID(r)
	if err != nil {
		return err
	}
	e, err := s.envelopes.Void(r.Context(), a, id, cancelReason)
	if notFound(err) {
		return missing("Signature request not found.")
	}
	if err != nil {
		return err
	}
	v, err := s.present(r.Context(), e)
	if err != nil {
		return err
	}
	httpx.JSON(w, 200, object{"signature_request": v})
	return nil
}

// active reports whether e is out for signature and not past its expiry.
func active(e envelope.Envelope) bool {
	return e.Status == "waiting" && (e.ExpiresAt == nil || e.ExpiresAt.After(store.Now()))
}

func (s *Service) remind(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	id, err := requestID(r)
	if err != nil {
		return err
	}
	var body struct {
		Email string `json:"email_address"`
	}
	if err := readJSON(w, r, &body); err != nil {
		return err
	}
	if strings.TrimSpace(body.Email) == "" {
		return invalid("email_address is required.")
	}
	ctx := r.Context()
	e, err := s.envelopes.Get(ctx, a, id)
	if notFound(err) {
		return missing("Signature request not found.")
	}
	if err != nil {
		return err
	}
	if !active(e) {
		return validation("No active envelope")
	}
	// "waiting" is a signer whose turn it is (viewed or not); a later sequential signer is "pending".
	i := slices.IndexFunc(e.Signers, func(p envelope.Signer) bool {
		return p.Status == "waiting" && strings.EqualFold(p.Email, strings.TrimSpace(body.Email))
	})
	if i < 0 {
		return missing("No pending signer with that email")
	}
	if _, err := s.signing.Remind(ctx, a, id, strings.TrimPrefix(e.Signers[i].ID, "sig_")); err != nil {
		return err
	}
	httpx.JSON(w, 200, object{"message": "Reminder sent"})
	return nil
}

func (s *Service) download(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	id, err := requestID(r)
	if err != nil {
		return err
	}
	fs, err := s.files.Files(r.Context(), a, id)
	if notFound(err) {
		return missing("Signed file not yet available")
	}
	if err != nil {
		return err
	}
	b, err := fs.Signed.Bytes(r.Context())
	if errors.Is(err, blob.ErrIntegrity) {
		s.log.ErrorContext(r.Context(), "finished file failed SHA-256 verification", "envelope_id", id, "file", fs.Signed.Name)
		return problem{500, "internal_error", "Integrity error: signed file hash mismatch."}
	}
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="signed.pdf"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(b)
	return nil
}

// signingURL issues a signing link for a signer whose turn it is, for the caller to deliver
// (signers asked for with "delivery": "url"). It revokes the signer's previous link, emailed
// or not, so only the returned URL works. Before the signer's turn it is 409.
func (s *Service) signingURL(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	id, err := requestID(r)
	if err != nil {
		return err
	}
	sid, err := publicID(r, "signer", "sig_", "Signer")
	if err != nil {
		return err
	}
	ctx := r.Context()
	e, err := s.envelopes.Get(ctx, a, id)
	if notFound(err) {
		return missing("Signature request not found.")
	}
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(e.Signers, func(p envelope.Signer) bool { return p.ID == "sig_"+sid }) {
		return missing("Signer not found.")
	}
	if !active(e) {
		return conflict("The signature request is not out for signature.")
	}
	links, err := s.issue(ctx, a, id, []string{sid})
	if err != nil {
		return err
	}
	l, ok := links[sid]
	if !ok {
		return conflict("It is not this signer's turn to sign.")
	}
	httpx.JSON(w, 200, object{"signing_url": l.signing, "embed_url": l.embed, "expires_at": l.expires.UTC()})
	return nil
}

type link struct {
	signing, embed string
	expires        time.Time
}

// issue issues signing links to those of signers (internal ids) whose turn it is now, as
// envelope.NextSigners reports it; signing.IssueLink checks the turn again as it issues.
func (s *Service) issue(ctx context.Context, a actor.Actor, id string, signers []string) (map[string]link, error) {
	out := map[string]link{}
	if len(signers) == 0 {
		return out, nil
	}
	next, err := s.envelopes.NextSigners(ctx, id)
	if err != nil {
		var state envelope.StateError
		if errors.As(err, &state) {
			return out, conflict("The signature request is not out for signature.")
		}
		return nil, err
	}
	for _, sid := range signers {
		if !slices.ContainsFunc(next, func(p envelope.Signer) bool { return p.ID == sid }) {
			continue
		}
		l, err := s.signing.IssueLink(ctx, a, id, sid)
		if err != nil {
			return nil, err
		}
		origin := strings.TrimSuffix(l.URL, "/sign/"+l.Token)
		out[sid] = link{signing: l.URL, embed: origin + "/embed/sign/" + l.Token, expires: l.ExpiresAt}
	}
	return out, nil
}
