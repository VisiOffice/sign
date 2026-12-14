package signing

import (
	"context"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/envelope"
	"github.com/VisiOffice/sign/internal/store"
)

// The sender's side of the signing flow for Go callers; the sender routes use the same code.
// Envelope and signer ids are internal (without "sr_" and "sig_"). An envelope or signer outside
// the caller's organisation is store.ErrNotFound. The caller's IP for the audit trail is read
// from envelope.WithClientIP.

// Link is a signing link issued to the caller rather than emailed.
type Link struct {
	URL       string    // origin + "/sign/" + Token
	Token     string    // the 256-bit bearer; only its SHA-256 is stored
	ExpiresAt time.Time // 14 days, or the envelope's expiry if sooner
}

// Remind emails a fresh signing link to signerID, or with signerID "" to every signer whose
// turn it is, revoking each one's previous link and sessions. It returns how many were sent.
// A named signer who is not at their turn is an error.
func (s *Service) Remind(ctx context.Context, a actor.Actor, envelopeID, signerID string) (int, error) {
	l, err := s.issueLinks(ctx, a, envelopeID, signerID, reminder, contextEvidence(ctx))
	return l.count, err
}

// IssueLink returns a fresh signing link for signerID, whose turn it must be, for the caller to
// deliver. Only the creator and organization managers can retrieve it. It revokes the signer's previous link and sessions, including an emailed link, and
// counts as this turn's invitation: none is emailed for the turn afterwards, though reminders
// still are.
func (s *Service) IssueLink(ctx context.Context, a actor.Actor, envelopeID, signerID string) (Link, error) {
	if signerID == "" {
		return Link{}, turn
	}
	l, err := s.issueLinks(ctx, a, envelopeID, signerID, copyLink, contextEvidence(ctx))
	if err != nil {
		return Link{}, err
	}
	return Link{URL: l.url, Token: l.url[len(s.origin+"/sign/"):], ExpiresAt: l.expires}, nil
}

// SignerEnvelope returns the envelope of signerID, if it is one of a's organisation's.
func (s *Service) SignerEnvelope(ctx context.Context, a actor.Actor, signerID string) (string, error) {
	if !validSender(a) {
		return "", store.ErrNotFound
	}
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT e.id FROM signers p JOIN envelopes e ON e.id=p.envelope_id
		WHERE p.id=? AND e.org_id=? AND e.deleted_at IS NULL`, signerID, a.OrgID).Scan(&id)
	return id, err
}

func validSender(a actor.Actor) bool {
	return a.OrgID != "" && (a.Via == actor.ViaSession && a.UserID != "" || a.Via == actor.ViaAPIKey && a.KeyID != "")
}

func contextEvidence(ctx context.Context) evidence { return evidence{ip: envelope.ClientIP(ctx)} }

type issued struct {
	count   int
	url     string
	expires time.Time
}

// issueLinks issues kind of link to signerID, or with "" to every signer whose turn it is.
func (s *Service) issueLinks(ctx context.Context, a actor.Actor, envelopeID, signerID string, kind issueKind, req evidence) (issued, error) {
	var out issued
	if !validSender(a) {
		return out, store.ErrNotFound
	}
	if kind == copyLink && signerID == "" {
		return out, turn
	}
	err := s.db.InTx(ctx, func(tx *store.Tx) error {
		e, err := load(ctx, tx, envelopeID)
		if err != nil {
			return err
		}
		if e.org != a.OrgID {
			return store.ErrNotFound
		}
		isCreator := a.Via == actor.ViaSession && a.UserID == e.creator
		if kind == copyLink && !isCreator && !a.CanManage() {
			return store.ErrNotFound
		}
		who := audit.Actor{Kind: audit.ActorSender, ID: a.UserID}
		if a.Via == actor.ViaAPIKey {
			who = audit.Actor{Kind: audit.ActorAPI, ID: a.KeyID}
		}
		if !e.active(s.now()) {
			return inactive
		}
		ps, err := recipients(ctx, tx, e.id)
		if err != nil {
			return err
		}
		for _, p := range current(e, ps) {
			if signerID != "" && p.id != signerID {
				continue
			}
			out.url, out.expires, err = s.issue(ctx, tx, e, p, kind, who, req)
			if err != nil {
				return err
			}
			out.count++
		}
		if out.count == 0 && signerID != "" {
			return turn
		}
		return nil
	})
	if err != nil {
		return issued{}, err
	}
	return out, nil
}
