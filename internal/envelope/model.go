package envelope

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/store"
)

// Service owns document preparation and signer state transitions. Supply a tracked blob store
// in production. The signing service methods take internal envelope and signer IDs after the
// signing session has authenticated the recipient and verified any access code.
type Service struct {
	db    *store.DB
	blobs blob.Store
}

func New(db *store.DB, blobs blob.Store) *Service { return &Service{db: db, blobs: blobs} }

// ValidationError describes a request the caller can correct.
type ValidationError string

func (e ValidationError) Error() string { return string(e) }

// StateError means a draft or signer transition is unavailable in the current state.
type StateError string

func (e StateError) Error() string { return string(e) }

// Summary is an envelope as lists present it.
type Summary struct {
	ID          string     `json:"id"`
	Title       string     `json:"title"`
	Status      string     `json:"status"`
	Order       string     `json:"signing_order"`
	PageCount   int        `json:"page_count"`
	SHA         string     `json:"document_sha256"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	SentAt      *time.Time `json:"sent_at"`
	CompletedAt *time.Time `json:"completed_at"`
	ExpiresAt   *time.Time `json:"expires_at"`
	Signers     []Signer   `json:"signers"`
}

// Envelope is an envelope as the API presents it: public "sr_" and "sig_" ids, signers, fields
// and the audit trail.
type Envelope struct {
	Summary
	CanCorrect       bool        `json:"can_correct"`
	DocumentID       string      `json:"document_id"`
	VersionID        string      `json:"document_version_id"`
	Message          string      `json:"message"`
	ReminderDays     int         `json:"reminder_interval_days"`
	ReminderMax      int         `json:"reminder_max"`
	VoidedAt         *time.Time  `json:"voided_at"`
	VoidReason       *string     `json:"void_reason"`
	Fields           []Field     `json:"fields"`
	Events           []eventView `json:"audit_events"`
	HasCode          bool        `json:"has_access_code"`
	SignedSHA        *string     `json:"signed_document_sha256"`
	CertificateSHA   *string     `json:"certificate_sha256"`
	creator, blobKey string
}

type Signer struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Email         string     `json:"email"`
	Role          string     `json:"role"`
	Order         int        `json:"order"`
	IsMe          bool       `json:"is_me"`
	Status        string     `json:"status"`
	SignedAt      *time.Time `json:"signed_at"`
	DeclinedAt    *time.Time `json:"declined_at"`
	DeclineReason *string    `json:"decline_reason"`
	clientRef     string
	userID        string
	hasCode       bool
}

// Placement describes the editable layout of a field. Values and evidence are recorded separately.
type Placement struct {
	ID       string  `json:"id"`
	SignerID string  `json:"signer_id"`
	Type     string  `json:"type"`
	Role     string  `json:"role"`
	Page     int     `json:"page"`
	X        float64 `json:"x"`
	Y        float64 `json:"y"`
	Width    float64 `json:"width"`
	Height   float64 `json:"height"`
	Required bool    `json:"required"`
	Label    string  `json:"label"`
	Pattern  string  `json:"validation_pattern"`
	// MappingKey names the field's value in the public API's form_data: lowercase letters,
	// digits and underscores, at most 64; empty for none.
	MappingKey string `json:"mapping_key,omitempty"`
	// DefaultValue is pre-filled for the signer. It is never a signed value: only what the
	// signer submits is stored and stamped.
	DefaultValue string `json:"default_value"`
}

type Field struct {
	Placement
	Value            *string    `json:"value"`
	SignatureDataURL *string    `json:"signature_data_url,omitempty"`
	FilledAt         *time.Time `json:"filled_at"`
}

type eventView struct {
	ID         string       `json:"id"`
	EnvelopeID string       `json:"envelope_id"`
	Type       audit.Action `json:"event_type"`
	ActorKind  string       `json:"actor_kind"`
	ActorName  string       `json:"actor_name"`
	ActorEmail *string      `json:"actor_email"`
	Summary    string       `json:"summary"`
	IP         *string      `json:"ip_address"`
	At         time.Time    `json:"created_at"`
	Prev       audit.Hash   `json:"prev_hash"`
	Hash       audit.Hash   `json:"event_hash"`
}

const selectEnvelope = `SELECT e.id,e.document_id,e.document_version_id,e.title,e.message,e.status,e.signing_order,
	e.reminder_interval_days,e.reminder_max,e.created_at,e.updated_at,e.sent_at,e.completed_at,e.expires_at,e.voided_at,e.void_reason,
	e.created_by,v.page_count,v.sha256,v.blob_key FROM envelopes e JOIN document_versions v ON v.id=e.document_version_id`

func readEnvelope(ctx context.Context, q store.Querier, id, org string, lock bool) (Envelope, error) {

	query := selectEnvelope + " WHERE e.id=? AND e.deleted_at IS NULL"
	args := []any{id}
	if org != "" {
		query += " AND e.org_id=?"
		args = append(args, org)
	}
	if lock && q.Dialect() == store.Postgres {
		query += " FOR UPDATE OF e"
	}
	return scanEnvelope(q.QueryRowContext(ctx, query, args...))
}

func scanEnvelope(row interface{ Scan(...any) error }) (Envelope, error) {
	var e Envelope
	err := row.Scan(&e.ID, &e.DocumentID, &e.VersionID, &e.Title, &e.Message, &e.Status, &e.Order, &e.ReminderDays, &e.ReminderMax, &e.CreatedAt, &e.UpdatedAt, &e.SentAt, &e.CompletedAt, &e.ExpiresAt, &e.VoidedAt, &e.VoidReason, &e.creator, &e.PageCount, &e.SHA, &e.blobKey)
	return e, err
}

func readSigners(ctx context.Context, q store.Querier, id string) ([]Signer, error) {
	groups, err := signersByEnvelope(ctx, q, []string{id})
	return groups[id], err
}

func signersByEnvelope(ctx context.Context, q store.Querier, ids []string) (map[string][]Signer, error) {
	out := make(map[string][]Signer, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
		out[id] = []Signer{}
	}
	params := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	rows, err := q.QueryContext(ctx, `SELECT envelope_id,id,name,email,role,order_index,status,signed_at,declined_at,decline_reason,coalesce(user_id,''),coalesce(client_ref,''),access_code_hash IS NOT NULL FROM signers WHERE envelope_id IN (`+params+`) ORDER BY envelope_id,order_index,id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var s Signer
		var id string
		if err := rows.Scan(&id, &s.ID, &s.Name, &s.Email, &s.Role, &s.Order, &s.Status, &s.SignedAt, &s.DeclinedAt, &s.DeclineReason, &s.userID, &s.clientRef, &s.hasCode); err != nil {
			return nil, err
		}
		out[id] = append(out[id], s)
	}
	return out, rows.Err()
}

func readFields(ctx context.Context, q store.Querier, id, signer string) ([]Field, error) {
	query := `SELECT id,coalesce(signer_id,''),role,type,page,x,y,width,height,required,label,validation_pattern,coalesce(mapping_key,''),default_value,value,signature_data_url,filled_at FROM fields WHERE envelope_id=?`
	args := []any{id}
	if signer != "" {
		query += " AND signer_id=?"
		args = append(args, signer)
	}
	rows, err := q.QueryContext(ctx, query+" ORDER BY page,y,x,id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Field{}
	for rows.Next() {
		var f Field
		if err := rows.Scan(&f.ID, &f.SignerID, &f.Role, &f.Type, &f.Page, &f.X, &f.Y, &f.Width, &f.Height, &f.Required, &f.Label, &f.Pattern, &f.MappingKey, &f.DefaultValue, &f.Value, &f.SignatureDataURL, &f.FilledAt); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func caller(a actor.Actor) audit.Actor {
	if a.Via == actor.ViaAPIKey {
		return audit.Actor{Kind: audit.ActorAPI, ID: a.KeyID}
	}
	return audit.Actor{Kind: audit.ActorSender, ID: a.UserID}
}

func record(ctx context.Context, tx *store.Tx, id string, action audit.Action, who audit.Actor, meta map[string]any) error {
	// Snapshot display details at the time of the action; account profiles may change later.
	var name, email sql.NullString
	var err error
	switch who.Kind {
	case audit.ActorSender:
		err = tx.QueryRowContext(ctx, "SELECT display_name,email FROM users WHERE id=?", who.ID).Scan(&name, &email)
	case audit.ActorSigner:
		err = tx.QueryRowContext(ctx, "SELECT name,email FROM signers WHERE envelope_id=? AND id=?", id, who.ID).Scan(&name, &email)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if meta == nil {
		meta = map[string]any{}
	}
	if name.Valid {
		meta["actor_name"] = name.String
	}
	if email.Valid {
		meta["actor_email"] = email.String
	}
	_, err = audit.Append(ctx, audit.InTx(tx), id, audit.Event{Action: action, Actor: who, Metadata: meta, IP: ClientIP(ctx)})
	return err
}

// present converts to public ids. me is the user the caller acts for (see actingUser), or "".
func (e *Envelope) present(me string, signers []Signer) {
	for i := range signers {
		s := &signers[i]
		s.IsMe = me != "" && s.userID == me
		if s.Status == "viewed" {
			s.Status = "waiting"
		}
		s.ID = "sig_" + s.ID
		e.HasCode = e.HasCode || s.hasCode
	}
	e.Signers = signers
	if e.Status == "sent" {
		e.Status = "waiting"
	}
	e.ID = "sr_" + e.ID
}

func (e *Envelope) load(ctx context.Context, tx *store.Tx, me string) error {
	signers, err := readSigners(ctx, tx, e.ID)
	if err != nil {
		return err
	}
	if e.Status == "sent" {
		err := e.correctionAccess(ctx, tx, me)
		var state StateError
		if err != nil && !missing(err) && !errors.As(err, &state) {
			return err
		}
		e.CanCorrect = err == nil
	}
	if err = e.loadFinished(ctx, tx); err != nil {
		return err
	}

	e.Fields, err = readFields(ctx, tx, e.ID, "")
	if err != nil {
		return err
	}
	for i := range e.Fields {
		if e.Fields[i].SignerID != "" {
			e.Fields[i].SignerID = "sig_" + e.Fields[i].SignerID
		}
	}
	events, err := audit.InTx(tx).List(ctx, e.ID)
	if err != nil {
		return err
	}
	e.Events = []eventView{}
	for _, v := range events {
		ev := eventView{ID: v.ID, EnvelopeID: "sr_" + e.ID, Type: v.Action, ActorKind: string(v.Actor.Kind), ActorName: v.Actor.ID, Summary: strings.ReplaceAll(string(v.Action), ".", " "), At: v.OccurredAt, Prev: v.PrevHash, Hash: v.Hash}
		if v.Actor.Kind == audit.ActorSender {
			ev.ActorKind = "user"
		}
		if summary, ok := v.Metadata["summary"].(string); ok && v.Action == audit.ActionEnvelopeCorrected {
			ev.Summary = summary
		}
		if name, ok := v.Metadata["actor_name"].(string); ok && name != "" {
			ev.ActorName = name
		}
		if email, ok := v.Metadata["actor_email"].(string); ok && email != "" {
			ev.ActorEmail = &email
		}
		if v.IP != "" {
			ev.IP = &v.IP
		}
		e.Events = append(e.Events, ev)
	}
	e.present(me, signers)
	return nil
}

// loadFinished reports the SHA-256 of the signed PDF and certificate once they are published.
func (e *Envelope) loadFinished(ctx context.Context, q store.Querier) error {
	rows, err := q.QueryContext(ctx, "SELECT filename,sha256 FROM finished_files WHERE envelope_id=?", e.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name, sum string
		if err := rows.Scan(&name, &sum); err != nil {
			return err
		}
		switch name {
		case "signed.pdf":
			e.SignedSHA = &sum
		case "certificate.pdf":
			e.CertificateSHA = &sum
		}
	}
	return rows.Err()
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}
func missing(err error) bool {
	return errors.Is(err, sql.ErrNoRows) || errors.Is(err, store.ErrNotFound)
}
