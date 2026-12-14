// Package signing exchanges emailed links for short-lived signer sessions and
// coordinates their evidence, delivery and envelope lifecycle jobs.
package signing

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/envelope"
	"github.com/VisiOffice/sign/internal/httpx"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/store"
)

const cookieName = "__Host-visisign-signer"
const consentVersion = "v1"

// The public record reference binds MarkSigned to the exact session that accepted
// this text. Migration 0006 checks that record inside MarkSigned's transaction.
const consentText = "VisiSign electronic signature consent v1. I agree to conduct this transaction electronically and to sign this document using my electronic signature. I may decline before signing. Consent record "

type Service struct {
	db        *store.DB
	blobs     blob.Store
	envelopes *envelope.Service
	origin    string
	now       func() time.Time
	transport mail.Transport
}

// Options adjusts a Service. The zero value is the production default.
type Options struct {
	// Now is the clock for link and session lifetimes, reminders and expiry; nil is store.Now.
	Now func() time.Time
}

// New takes the public origin and the transport used for email codes. Wire
// DeliveryTransport around the outbox transport when registering mail.send.
func New(db *store.DB, blobs blob.Store, baseURL string, transport mail.Transport, o Options) (*Service, error) {
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("signing: invalid public origin")
	}
	// Browsers serialize an origin with a lowercase host and omit its default port.
	host := strings.ToLower(u.Host)
	if u.Scheme == "https" {
		host = strings.TrimSuffix(host, ":443")
	} else {
		host = strings.TrimSuffix(host, ":80")
	}
	now := o.Now
	if now == nil {
		now = store.Now
	}
	return &Service{db: db, blobs: blobs, envelopes: envelope.New(db, blobs), origin: u.Scheme + "://" + host, now: now, transport: transport}, nil
}

func token() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

type problem struct {
	status        int
	code, message string
}

func (e *problem) Error() string { return e.message }

var (
	invalid  = &problem{401, "link_invalid", "Signing access has expired or is unavailable."}
	turn     = &problem{409, "waiting_turn", "This recipient cannot sign now."}
	inactive = &problem{409, "inactive", "The envelope is no longer available for signing."}
	required = &problem{403, "verification_required", "Verify access to continue."}
	locked   = &problem{429, "code_locked", "Too many incorrect codes. Request a fresh signing link."}
	wrong    = &problem{403, "code_invalid", "The code could not be verified."}
	bad      = &problem{400, "invalid_request", "Invalid signing request."}
)

func writeError(w http.ResponseWriter, err error) {
	var p *problem
	var v envelope.ValidationError
	var state envelope.StateError
	switch {
	case errors.As(err, &p):
		httpx.Error(w, p.status, p.code, p.message)
	case errors.As(err, &v):
		httpx.Error(w, 400, "invalid_fields", v.Error())
	case errors.As(err, &state):
		httpx.Error(w, 409, "inactive", "The signing turn is unavailable.")
	case errors.Is(err, sql.ErrNoRows), errors.Is(err, store.ErrNotFound):
		httpx.Error(w, 404, "not_found", "Record not found.")
	default:
		httpx.Error(w, 500, "internal_error", "Could not process the signing request.")
	}
}

type evidence struct{ ip, agent string }

func requestEvidence(r *http.Request) evidence {
	ip := ""
	if peer, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		ip = peer.Addr().String()
	}
	agent := r.UserAgent()
	if len(agent) > 512 {
		agent = agent[:512]
	}
	return evidence{ip, strings.ToValidUTF8(agent, "")}
}

func (s *Service) record(ctx context.Context, tx *store.Tx, eid, sid string, action audit.Action, req evidence, meta map[string]any) error {
	who := audit.Actor{Kind: audit.ActorSigner, ID: sid}
	if sid == "" {
		who.Kind = audit.ActorSystem
	}
	_, err := audit.Append(ctx, audit.InTx(tx), eid, audit.Event{Actor: who, Action: action, IP: req.ip, UserAgent: req.agent, Metadata: meta, OccurredAt: s.now()})
	return err
}

// All mutations and authorization reads serialize on the same envelope row as
// envelope.MarkSigned, send, self-sign and void. SQLite uses BEGIN IMMEDIATE.
type envelopeState struct {
	id, org, creator, title, message, status, order, orgName, key, sha string
	sender                                                             mail.Address
	pages, interval, maximum                                           int
	emailCode                                                          bool
	expires, voided                                                    *time.Time
	voidReason                                                         string
}

func load(ctx context.Context, tx *store.Tx, id string) (envelopeState, error) {
	var e envelopeState
	q := `SELECT e.id,e.org_id,e.created_by,e.title,e.message,e.status,e.signing_order,o.name,
		v.blob_key,v.sha256,v.page_count,e.reminder_interval_days,e.reminder_max,e.email_code_required,
		e.expires_at,e.voided_at,coalesce(e.void_reason,''),coalesce(u.display_name,(SELECT k.name FROM api_keys k WHERE k.id=e.created_by),''),coalesce(u.email,'')
		FROM envelopes e JOIN document_versions v ON v.id=e.document_version_id
		JOIN organizations o ON o.id=e.org_id JOIN envelope_senders es ON es.envelope_id=e.id
		LEFT JOIN users u ON u.id=es.user_id
		WHERE e.id=? AND e.deleted_at IS NULL`
	if tx.Dialect() == store.Postgres {
		q += " FOR UPDATE OF e"
	}
	err := tx.QueryRowContext(ctx, q, id).Scan(&e.id, &e.org, &e.creator, &e.title, &e.message, &e.status, &e.order, &e.orgName, &e.key, &e.sha, &e.pages, &e.interval, &e.maximum, &e.emailCode, &e.expires, &e.voided, &e.voidReason, &e.sender.Name, &e.sender.Email)
	return e, err
}

func (e envelopeState) active(now time.Time) bool {
	return e.status == "sent" && (e.expires == nil || e.expires.After(now))
}

type recipient struct {
	id                                                 string
	to                                                 mail.Address
	order                                              int
	status, role                                       string
	code                                               *string
	issued, notified, voidNotice, signed, signedNotice *time.Time
	urlDelivery                                        bool
	reminders                                          int
}

func recipients(ctx context.Context, tx *store.Tx, eid string) ([]recipient, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id,name,email,order_index,status,role,access_code_hash,link_issued_at,notified_at,void_notice_at,signed_at,signed_notice_at,reminder_count,url_delivery
	FROM signers WHERE envelope_id=? ORDER BY order_index,id`, eid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []recipient
	for rows.Next() {
		var p recipient
		if err := rows.Scan(&p.id, &p.to.Name, &p.to.Email, &p.order, &p.status, &p.role, &p.code, &p.issued, &p.notified, &p.voidNotice, &p.signed, &p.signedNotice, &p.reminders, &p.urlDelivery); err != nil {
			return nil, err
		}
		result = append(result, p)
	}
	return result, rows.Err()
}

func isCC(p recipient) bool { return strings.EqualFold(p.role, "cc") }
func current(e envelopeState, all []recipient) []recipient {
	var result []recipient
	var first *int
	for _, p := range all {
		if isCC(p) || p.status == "signed" || p.status == "declined" {
			continue
		}
		if first == nil {
			i := p.order
			first = &i
		}
		if e.order == "sequential" && p.order != *first {
			break
		}
		if p.status == "waiting" || p.status == "viewed" {
			result = append(result, p)
		}
	}
	return result
}

func checkTurn(ctx context.Context, tx *store.Tx, e envelopeState, sid string) (recipient, error) {
	ps, err := recipients(ctx, tx, e.id)
	if err != nil {
		return recipient{}, err
	}
	for _, p := range current(e, ps) {
		if p.id == sid {
			return p, nil
		}
	}
	return recipient{}, turn
}
