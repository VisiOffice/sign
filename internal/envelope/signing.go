package envelope

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/store"
)

var fieldTypes = map[string]bool{"signature": true, "initials": true, "date": true, "text": true, "checkbox": true, "number": true, "email": true, "phone": true}
var phone = regexp.MustCompile(`^\+[1-9][0-9]{6,14}$`)
var number = regexp.MustCompile(`^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$`)

// Submission is a value for one field owned by the authenticated signer.
type Submission struct {
	ID               string  `json:"id"`
	Value            string  `json:"value"`
	SignatureDataURL *string `json:"signature_data_url,omitempty"`
}

// Use the same formats and decoder bounds as the PDF stamping core.
func validSignatureImage(url string) bool {
	header, encoded, ok := strings.Cut(url, ",")
	if !ok || len(encoded) > base64.StdEncoding.EncodedLen(16<<20) {
		return false
	}
	format := ""
	switch header {
	case "data:image/png;base64":
		format = "png"
	case "data:image/jpeg;base64":
		format = "jpeg"
	default:
		return false
	}
	b, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return false
	}
	cfg, kind, err := image.DecodeConfig(bytes.NewReader(b))
	if err != nil || kind != format || cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > (4096*4096)/cfg.Height {
		return false
	}
	_, _, err = image.Decode(bytes.NewReader(b))
	return err == nil
}

func validateValue(f Field) error {
	if f.SignatureDataURL != nil {
		if (f.Type != "signature" && f.Type != "initials") || !validSignatureImage(*f.SignatureDataURL) {
			return ValidationError("invalid signature image")
		}
	}
	v := ""
	if f.Value != nil {
		v = *f.Value
	}
	if strings.TrimSpace(v) == "" && f.SignatureDataURL == nil {
		if f.Required {
			return ValidationError("a required field is empty")
		}
		return nil
	}
	switch f.Type {
	case "signature", "initials":
		if strings.HasPrefix(v, "data:") && !validSignatureImage(v) {
			return ValidationError("invalid signature image")
		}
	case "text":
	case "date":
		if _, err := time.Parse(time.DateOnly, v); err != nil {
			return ValidationError("date must be YYYY-MM-DD")
		}
	case "number":
		n, err := strconv.ParseFloat(v, 64)
		if !number.MatchString(v) || err != nil || math.IsNaN(n) || math.IsInf(n, 0) {
			return ValidationError("invalid number")
		}
	case "email":
		if !validEmail(v) {
			return ValidationError("invalid email address")
		}
	case "phone":
		if !phone.MatchString(v) {
			return ValidationError("phone must include country code and digits")
		}
	case "checkbox":
		if v != "true" && (v != "false" || f.Required) {
			return ValidationError("invalid checkbox value")
		}
	default:
		return ValidationError("unsupported field type")
	}
	if f.Pattern != "" {
		ok, err := regexp.MatchString("^(?:"+f.Pattern+")$", v)
		if err != nil || !ok {
			return ValidationError("field value does not match its validation pattern")
		}
	}
	return nil
}

func active(e Envelope) error {
	if e.Status != "sent" {
		return StateError("envelope is not active")
	}
	if e.ExpiresAt != nil && !store.Now().Before(*e.ExpiresAt) {
		return StateError("envelope has expired")
	}
	return nil
}

// activate advances past CC and already-signed recipients. All callers hold the envelope lock.
func activate(ctx context.Context, tx *store.Tx, e Envelope) error {
	query := `UPDATE signers SET status='waiting' WHERE envelope_id=? AND status='pending' AND lower(role)<>'cc'`
	args := []any{e.ID}
	if e.Order == "sequential" {
		query += ` AND order_index=(SELECT MIN(order_index) FROM signers WHERE envelope_id=? AND status IN ('pending','waiting','viewed') AND lower(role)<>'cc')`
		args = append(args, e.ID)
	}
	_, err := tx.ExecContext(ctx, query, args...)
	return err
}

func checkTurn(ctx context.Context, tx *store.Tx, e Envelope, id string, draft bool) error {
	if !draft {
		if err := active(e); err != nil {
			return err
		}
	} else if e.ExpiresAt != nil && !store.Now().Before(*e.ExpiresAt) {
		return StateError("envelope has expired")
	}
	if id == "" {
		return store.ErrNotFound
	}
	var status, role, name string
	var index int
	if err := tx.QueryRowContext(ctx, "SELECT status,role,order_index,name FROM signers WHERE id=? AND envelope_id=?", id, e.ID).Scan(&status, &role, &index, &name); err != nil {
		return err
	}
	if draft && name == "" {
		return ValidationError("signer name is required")
	}
	if strings.EqualFold(role, "cc") || !(status == "waiting" || status == "viewed" || draft && status == "pending") {
		return StateError("recipient cannot sign now")
	}
	if e.Order == "sequential" {
		// Draft indices may still be incomplete. Account for every earlier turn before sealing one.
		if draft {
			var earlier int
			err := tx.QueryRowContext(ctx, `SELECT count(DISTINCT order_index) FROM signers WHERE envelope_id=? AND order_index>=1 AND order_index<? AND (lower(role)='cc' OR status='signed')`, e.ID, index).Scan(&earlier)
			if err != nil {
				return err
			}
			if earlier != index-1 {
				return StateError("earlier signing turns are incomplete")
			}
		}
		var first int
		if err := tx.QueryRowContext(ctx, `SELECT MIN(order_index) FROM signers WHERE envelope_id=? AND status IN ('pending','waiting','viewed') AND lower(role)<>'cc'`, e.ID).Scan(&first); err != nil {
			return err
		}
		if first != index {
			return StateError("another signer has the current turn")
		}
	}
	return nil
}

type signerAction func(*store.Tx, Envelope) error

func (s *Service) withSigner(ctx context.Context, id, signer string, fn signerAction) error {
	return s.db.InTx(ctx, func(tx *store.Tx) error {
		e, err := readEnvelope(ctx, tx, id, "", true)
		if err != nil {
			return err
		}
		if err = checkTurn(ctx, tx, e, signer, false); err != nil {
			return err
		}
		return fn(tx, e)
	})
}

// FieldsForSigner returns the active signer's fields with internal identifiers.
func (s *Service) FieldsForSigner(ctx context.Context, id, signer string) ([]Field, error) {
	var fields []Field
	err := s.withSigner(ctx, id, signer, func(tx *store.Tx, e Envelope) error {
		var err error
		fields, err = readFields(ctx, tx, id, signer)
		return err
	})
	return fields, err
}

// fill validates the resulting set before writing anything. An omitted field retains its value.
func fill(ctx context.Context, tx *store.Tx, id, signer string, values []Submission) error {
	fields, err := readFields(ctx, tx, id, signer)
	if err != nil {
		return err
	}
	byID := map[string]*Field{}
	for i := range fields {
		byID[fields[i].ID] = &fields[i]
	}
	seen := map[string]bool{}
	for _, v := range values {
		f := byID[v.ID]
		if f == nil {
			return store.ErrNotFound
		}
		if seen[v.ID] {
			return ValidationError("duplicate field submission")
		}
		seen[v.ID] = true
		f.Value = &v.Value
		f.SignatureDataURL = v.SignatureDataURL
	}
	for _, f := range fields {
		if err := validateValue(f); err != nil {
			return err
		}
	}
	now := store.Now()
	for _, v := range values {
		if _, err := tx.ExecContext(ctx, "UPDATE fields SET value=?,signature_data_url=?,filled_at=? WHERE envelope_id=? AND signer_id=? AND id=?", v.Value, v.SignatureDataURL, now, id, signer, v.ID); err != nil {
			return err
		}
	}
	return nil
}

// FillFields saves a validated set of values without closing the signing turn.
func (s *Service) FillFields(ctx context.Context, id, signer string, values []Submission) error {
	return s.withSigner(ctx, id, signer, func(tx *store.Tx, e Envelope) error { return fill(ctx, tx, id, signer, values) })
}

// MarkViewed records the first view of an active signing turn.
func (s *Service) MarkViewed(ctx context.Context, id, signer string) error {
	return s.withSigner(ctx, id, signer, func(tx *store.Tx, e Envelope) error {
		res, err := tx.ExecContext(ctx, "UPDATE signers SET status='viewed' WHERE id=? AND status='waiting'", signer)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil || n == 0 {
			return err
		}
		return record(ctx, tx, id, audit.ActionSignerViewed, audit.Actor{Kind: audit.ActorSigner, ID: signer}, nil)
	})
}

func digest(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }

// fieldDigest hashes fields in their stored signing order (page, y, x, id).
func fieldDigest(fields []Field) (string, error) {
	data, err := json.Marshal(fields)
	if err != nil {
		return "", err
	}
	return digest(data), nil
}

// MatchFieldDigest verifies the exact ordered JSON recorded when these fields were signed.
func MatchFieldDigest(fields []Field, want string) (bool, error) {
	actual, err := fieldDigest(fields)
	if err != nil || actual == want {
		return actual == want, err
	}
	// Signatures predating migration 0009 have no default_value member in
	// their JSON. Its stored value and the later mapping key must both be empty.
	type legacyField struct {
		Field
		DefaultValue string `json:"default_value,omitempty"`
	}
	legacy := make([]legacyField, len(fields))
	for i, f := range fields {
		if f.DefaultValue != "" || f.MappingKey != "" {
			return false, nil
		}
		legacy[i].Field = f
	}
	data, err := json.Marshal(legacy)
	if err != nil {
		return false, err
	}
	return digest(data) == want, nil
}

// EvidenceFields returns the same ordered rows used to record the signature digest.
func EvidenceFields(ctx context.Context, tx *store.Tx, id string) ([]Field, error) {
	return readFields(ctx, tx, id, "")
}

func markSigned(ctx context.Context, tx *store.Tx, e Envelope, signer, consent string, who audit.Actor, authorize func() error) error {
	if strings.TrimSpace(consent) == "" {
		return ValidationError("consent text is required")
	}
	fields, err := readFields(ctx, tx, e.ID, signer)
	if err != nil {
		return err
	}
	hasSignature := false
	for _, f := range fields {
		if err := validateValue(f); err != nil {
			return err
		}
		if f.Type == "signature" && (f.SignatureDataURL != nil || f.Value != nil && strings.TrimSpace(*f.Value) != "") {
			hasSignature = true
		}
	}
	if !hasSignature {
		return ValidationError("a signature is required")
	}
	fieldSHA, err := fieldDigest(fields)
	if err != nil {
		return err
	}
	if authorize != nil {
		if err := authorize(); err != nil {
			return err
		}
	}
	now := store.Now()
	// Session signatures retain their earlier acceptance via the signing_finish trigger.
	if _, err = tx.ExecContext(ctx, "UPDATE signers SET status='signed',signed_at=?,consent_text=?,consented_at=? WHERE id=?", now, consent, now, signer); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE envelopes SET updated_at=? WHERE id=?", now, e.ID); err != nil {
		return err
	}
	meta := map[string]any{"signer_id": signer, "consent_sha256": digest([]byte(consent)), "fields_sha256": fieldSHA, "document_sha256": e.SHA}
	if who.Kind == audit.ActorSender {
		meta["actor_kind"] = "user"
	}
	if err = record(ctx, tx, e.ID, audit.ActionSignerSigned, who, meta); err != nil {
		return err
	}
	if e.Status == "sent" {
		return activate(ctx, tx, e)
	}
	return nil
}

// MarkSigned seals the persisted fields and exact accepted consent, and releases the next turn.
// Pass final submissions here to save and sign them atomically. An omitted value keeps its
// previously saved contents. A later finalize worker owns the transition to completed.
func (s *Service) MarkSigned(ctx context.Context, id, signer, consent string, values ...Submission) error {
	return s.db.InTx(ctx, func(tx *store.Tx) error {
		return MarkSignedInTx(ctx, tx, id, signer, consent, values, nil)
	})
}

// MarkSignedInTx validates the fields, calls authorize to record session evidence in tx,
// and signs. An error rolls back all three operations in the caller's transaction.
func MarkSignedInTx(ctx context.Context, tx *store.Tx, id, signer, consent string, values []Submission, authorize func() error) error {
	e, err := readEnvelope(ctx, tx, id, "", true)
	if err != nil {
		return err
	}
	if err := checkTurn(ctx, tx, e, signer, false); err != nil {
		return err
	}
	if len(values) > 0 {
		if err := fill(ctx, tx, id, signer, values); err != nil {
			return err
		}
	}
	return markSigned(ctx, tx, e, signer, consent, audit.Actor{Kind: audit.ActorSigner, ID: signer}, authorize)
}

// Decline closes the envelope and records who declined and why.
func (s *Service) Decline(ctx context.Context, id, signer, reason string) error {
	return s.withSigner(ctx, id, signer, func(tx *store.Tx, e Envelope) error {
		if strings.TrimSpace(reason) == "" {
			return ValidationError("a decline reason is required")
		}
		now := store.Now()
		if _, err := tx.ExecContext(ctx, "UPDATE signers SET status='declined',declined_at=?,decline_reason=? WHERE id=?", now, reason, signer); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE envelopes SET status='declined',updated_at=? WHERE id=?", now, id); err != nil {
			return err
		}
		return record(ctx, tx, id, audit.ActionSignerDeclined, audit.Actor{Kind: audit.ActorSigner, ID: signer}, map[string]any{"reason": reason})
	})
}

// NextSigners returns the active recipients in order. An empty result signals readiness for finalize.
func (s *Service) NextSigners(ctx context.Context, id string) ([]Signer, error) {
	var next []Signer
	err := s.db.InTx(ctx, func(tx *store.Tx) error {
		e, err := readEnvelope(ctx, tx, id, "", true)
		if err != nil {
			return err
		}
		if err = active(e); err != nil {
			return err
		}
		signers, err := readSigners(ctx, tx, id)
		if err != nil {
			return err
		}
		for _, s := range signers {
			if s.Status == "waiting" || s.Status == "viewed" {
				next = append(next, s)
			}
		}
		return nil
	})
	return next, err
}

func selfSign(ctx context.Context, tx *store.Tx, a actor.Actor, e Envelope, values []Submission, consent string) error {
	// Signing is the sender's own act in their own session; an API key only prepares the draft.
	if a.Via != actor.ViaSession || a.UserID == "" {
		return store.ErrNotFound
	}
	if owner, err := senderUser(ctx, tx, e.ID); err != nil || owner != a.UserID {
		if err == nil {
			err = store.ErrNotFound
		}
		return err
	}
	var id string
	if err := tx.QueryRowContext(ctx, "SELECT id FROM signers WHERE envelope_id=? AND user_id=?", e.ID, a.UserID).Scan(&id); err != nil {
		return err
	}
	draft := e.Status == "draft"
	if err := checkTurn(ctx, tx, e, id, draft); err != nil {
		return err
	}
	if err := fill(ctx, tx, e.ID, id, values); err != nil {
		return err
	}
	return markSigned(ctx, tx, e, id, consent, caller(a), nil)
}
