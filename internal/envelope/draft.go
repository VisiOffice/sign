package envelope

import (
	"context"
	"encoding/json"
	"net/mail"
	"regexp"
	"strings"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/store"
	"golang.org/x/crypto/bcrypt"
)

// Patch edits a draft. A nil member leaves that part unchanged. Signers and Fields replace the
// whole list; a field's SignerID names a signer by its "sig_" id or by the ID its SignerInput
// gave. ExpiresAt is JSON: absent leaves it, null clears it, an RFC 3339 time sets it.
type Patch struct {
	Title        *string         `json:"title"`
	Message      *string         `json:"message"`
	Order        *string         `json:"signing_order"`
	Signers      *[]SignerInput  `json:"signers"`
	Fields       *[]Placement    `json:"fields"`
	ReminderDays *int            `json:"reminder_interval_days"`
	ReminderMax  *int            `json:"reminder_max"`
	ExpiresAt    json.RawMessage `json:"expires_at"`
}

// SignerInput is one recipient in a Patch. ID is an existing "sig_" id, or any other caller
// reference that fields can use as SignerID; empty makes a new recipient no field can name.
type SignerInput struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
	Order int    `json:"order"`
	IsMe  bool   `json:"is_me"`
	Role  string `json:"role"`
}

// createDraft makes a draft of the given version of an organisation's document, or of its latest
// version when versionID is empty, titled after the document and holding its suggested fields.
func createDraft(ctx context.Context, tx *store.Tx, a actor.Actor, documentID, versionID string) (string, error) {
	var version, title string
	var data, report []byte
	var sha string
	query := `SELECT d.title,v.id,v.suggested_fields,v.sha256,v.repair_report FROM documents d JOIN document_versions v ON v.document_id=d.id WHERE d.id=? AND d.org_id=?`
	args := []any{documentID, a.OrgID}
	if versionID != "" {
		query += " AND v.id=?"
		args = append(args, versionID)
	}
	err := tx.QueryRowContext(ctx, query+" ORDER BY v.created_at DESC,v.id DESC LIMIT 1", args...).Scan(&title, &version, &data, &sha, &report)
	if err != nil {
		return "", err
	}
	id, now := store.NewID(), store.Now()
	if _, err = tx.ExecContext(ctx, `INSERT INTO envelopes (id,org_id,document_id,document_version_id,created_by,title,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)`, id, a.OrgID, documentID, version, caller(a).ID, title, now, now); err != nil {
		return "", err
	}
	var fields []Placement
	if err = json.Unmarshal(data, &fields); err != nil {
		return "", err
	}
	for _, f := range fields {
		if err := insertField(ctx, tx, id, f); err != nil {
			return "", err
		}
	}
	meta := map[string]any{"document_version_id": version}
	note, err := UploadRepairNote(report, sha)
	if err != nil {
		return "", err
	}
	if note != "" {
		meta["upload_repair"] = note
		meta["repair_report_sha256"] = digest(report)
	}
	return id, record(ctx, tx, id, audit.ActionEnvelopeCreated, caller(a), meta)
}

func insertField(ctx context.Context, tx *store.Tx, id string, f Placement) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO fields (id,envelope_id,signer_id,role,type,page,x,y,width,height,required,label,validation_pattern,default_value,mapping_key) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, f.ID, id, nullable(f.SignerID), f.Role, f.Type, f.Page, f.X, f.Y, f.Width, f.Height, f.Required, f.Label, f.Pattern, f.DefaultValue, nullable(f.MappingKey))
	return err
}

var mappingKey = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// Validate checks a placement on a document of pageCount pages: its type, page and rectangle,
// its validation pattern, and that any default value is one a signer could submit.
func (p Placement) Validate(pageCount int) error {
	if p.MappingKey != "" && !mappingKey.MatchString(p.MappingKey) {
		return ValidationError("invalid mapping_key")
	}
	if !fieldTypes[p.Type] || p.Page < 1 || p.Page > pageCount || !(p.X >= 0 && p.Y >= 0 && p.Width > 0 && p.Height > 0 && p.X+p.Width <= 1 && p.Y+p.Height <= 1) {
		return ValidationError("invalid field type, page or rectangle")
	}
	if _, err := regexp.Compile(p.Pattern); err != nil {
		return ValidationError("invalid field validation pattern")
	}
	if p.DefaultValue == "" {
		return nil
	}
	if p.Type == "signature" || p.Type == "initials" {
		return ValidationError("signature and initials fields cannot have a default value")
	}
	f := Field{Placement: p, Value: &p.DefaultValue}
	f.Required = false
	if err := validateValue(f); err != nil {
		return ValidationError("invalid default value: " + err.Error())
	}
	return nil
}
func validEmail(s string) bool {
	addr, err := mail.ParseAddress(s)
	return err == nil && addr.Address == s && addr.Name == ""
}

func replaceSigners(ctx context.Context, tx *store.Tx, a actor.Actor, e Envelope, inputs []SignerInput, old []Signer) (map[string]string, error) {
	prior := map[string]Signer{}
	for _, s := range old {
		prior["sig_"+s.ID] = s
		if s.clientRef != "" {
			prior[s.clientRef] = s
		}
	}
	ids := map[string]string{}
	kept := map[string]bool{}
	bound := false
	me, owner, err := ownsDraft(ctx, tx, a, e.ID)
	if err != nil {
		return nil, err
	}
	// Release the unique self-sign binding before moving it to another recipient.
	if _, err := tx.ExecContext(ctx, "UPDATE signers SET user_id=NULL WHERE envelope_id=? AND status<>'signed'", e.ID); err != nil {
		return nil, err
	}
	for _, input := range inputs {
		if _, ok := ids[input.ID]; ok && input.ID != "" {
			return nil, ValidationError("duplicate signer id")
		}
		prev, exists := prior[input.ID]
		if !exists && strings.HasPrefix(input.ID, "sig_") {
			return nil, store.ErrNotFound
		}
		if exists && kept[prev.ID] {
			return nil, ValidationError("duplicate signer id")
		}
		id := prev.ID
		ref := prev.clientRef
		if !exists {
			id = store.NewID()
			ref = input.ID
		}
		email := strings.TrimSpace(input.Email)
		name := strings.TrimSpace(input.Name)
		userID := ""
		if input.IsMe {
			if bound || !owner {
				return nil, ValidationError("only the sender can bind their own signer")
			}
			var matches bool
			err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE id=? AND email_verified AND lower(email)=lower(?))`, me, email).Scan(&matches)
			if err != nil {
				return nil, err
			}
			if !matches {
				return nil, ValidationError("self-sign requires your verified account email")
			}
			userID = me
			bound = true
		} else if prev.userID != "" && prev.userID != me && strings.EqualFold(email, prev.Email) {
			userID = prev.userID
		}
		if prev.Status == "signed" {
			if name != prev.Name || email != prev.Email || input.Role != prev.Role || input.Order != prev.Order || userID != prev.userID {
				return nil, StateError("signed recipients cannot be changed")
			}
		} else if _, err := tx.ExecContext(ctx, `INSERT INTO signers (id,envelope_id,name,email,role,order_index,user_id,client_ref) VALUES (?,?,?,?,?,?,?,?)
			ON CONFLICT (id) DO UPDATE SET name=excluded.name,email=excluded.email,role=excluded.role,order_index=excluded.order_index,user_id=excluded.user_id`,
			id, e.ID, name, email, strings.TrimSpace(input.Role), input.Order, nullable(userID), nullable(ref)); err != nil {
			return nil, err
		}
		ids["sig_"+id] = id
		if ref != "" {
			ids[ref] = id
		}
		kept[id] = true
	}
	for _, s := range old {
		if kept[s.ID] {
			continue
		}
		if s.Status == "signed" {
			return nil, StateError("signed recipients cannot be removed")
		}
		if _, err := tx.ExecContext(ctx, "UPDATE fields SET signer_id=NULL WHERE envelope_id=? AND signer_id=?", e.ID, s.ID); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM signers WHERE envelope_id=? AND id=?", e.ID, s.ID); err != nil {
			return nil, err
		}
	}
	return ids, nil
}

func replaceFields(ctx context.Context, tx *store.Tx, e Envelope, inputs []Placement, ids map[string]string, signed map[string]bool) error {
	locked := map[string]Placement{}
	if len(signed) > 0 {
		old, err := readFields(ctx, tx, e.ID, "")
		if err != nil {
			return err
		}
		for _, f := range old {
			if signed[f.SignerID] {
				locked[f.ID] = f.Placement
			}
		}
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM fields WHERE envelope_id=? AND (signer_id IS NULL OR signer_id NOT IN (SELECT id FROM signers WHERE envelope_id=? AND status='signed'))", e.ID, e.ID); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, f := range inputs {
		if err := f.Validate(e.PageCount); err != nil {
			return err
		}
		if f.ID == "" {
			f.ID = store.NewID()
		}
		if seen[f.ID] {
			return ValidationError("duplicate field id")
		}
		seen[f.ID] = true
		if f.SignerID != "" {
			id, ok := ids[f.SignerID]
			if !ok {
				return store.ErrNotFound
			}
			f.SignerID = id
		}
		if old, ok := locked[f.ID]; ok {
			if old != f {
				return StateError("signed fields cannot be changed")
			}
			delete(locked, f.ID)
			continue
		}
		if signed[f.SignerID] {
			return StateError("fields cannot be added to a signed recipient")
		}
		if err := insertField(ctx, tx, e.ID, f); err != nil {
			return err
		}
	}
	if len(locked) > 0 {
		return StateError("signed fields cannot be removed")
	}
	return nil
}

func patch(ctx context.Context, tx *store.Tx, a actor.Actor, e Envelope, p Patch) error {
	if e.Status != "draft" {
		return StateError("only a draft can be edited")
	}
	if p.Signers != nil || p.Fields != nil || p.Order != nil {
		old, err := readSigners(ctx, tx, e.ID)
		if err != nil {
			return err
		}
		ids := map[string]string{}
		signed := map[string]bool{}
		for _, s := range old {
			if s.Status == "signed" {
				signed[s.ID] = true
				if p.Order != nil && *p.Order != e.Order {
					return StateError("signing order is sealed by a draft signature")
				}
			}
			ids["sig_"+s.ID] = s.ID
			if s.clientRef != "" {
				ids[s.clientRef] = s.ID
			}
		}
		if p.Signers != nil {
			ids, err = replaceSigners(ctx, tx, a, e, *p.Signers, old)
			if err != nil {
				return err
			}
		}
		if p.Fields != nil {
			if err := replaceFields(ctx, tx, e, *p.Fields, ids, signed); err != nil {
				return err
			}
		}
	}
	if p.Title != nil {
		e.Title = strings.TrimSpace(*p.Title)
		if e.Title == "" {
			return ValidationError("title is required")
		}
	}
	if p.Message != nil {
		e.Message = *p.Message
	}
	if p.Order != nil {
		e.Order = *p.Order
		if e.Order != "parallel" && e.Order != "sequential" {
			return ValidationError("invalid signing order")
		}
	}
	if p.ReminderDays != nil {
		e.ReminderDays = *p.ReminderDays
	}
	if p.ReminderMax != nil {
		e.ReminderMax = *p.ReminderMax
	}
	if e.ReminderDays < 0 || e.ReminderMax < 0 {
		return ValidationError("reminder settings cannot be negative")
	}
	if p.ExpiresAt != nil {
		if err := json.Unmarshal(p.ExpiresAt, &e.ExpiresAt); err != nil {
			return ValidationError("invalid expires_at")
		}
		if e.ExpiresAt != nil {
			t := e.ExpiresAt.UTC()
			e.ExpiresAt = &t
		}
	}
	_, err := tx.ExecContext(ctx, `UPDATE envelopes SET title=?,message=?,signing_order=?,reminder_interval_days=?,reminder_max=?,expires_at=?,updated_at=? WHERE id=?`, e.Title, e.Message, e.Order, e.ReminderDays, e.ReminderMax, e.ExpiresAt, store.Now(), e.ID)
	return err
}

func isCC(s Signer) bool { return strings.EqualFold(s.Role, "cc") }

func ready(ctx context.Context, tx *store.Tx, e Envelope) error {
	signers, err := readSigners(ctx, tx, e.ID)
	if err != nil {
		return err
	}
	fields, err := readFields(ctx, tx, e.ID, "")
	if err != nil {
		return err
	}
	hasSignature := map[string]bool{}
	hasRequired := map[string]bool{}
	for _, f := range fields {
		if f.Required && f.SignerID == "" {
			return ValidationError("assign every required field to a signer")
		}
		if f.Required {
			hasRequired[f.SignerID] = true
		}
		if f.Type == "signature" {
			hasSignature[f.SignerID] = true
		}
	}
	participants := 0
	unsigned := false
	for i, s := range signers {
		if err := validateRecipient(s.Name, s.Email); err != nil {
			return err
		}
		if e.Order == "sequential" && s.Order != i+1 {
			return ValidationError("sequential order must run from 1 to the number of recipients")
		}
		if isCC(s) {
			if hasRequired[s.ID] {
				return ValidationError("required fields cannot belong to CC recipients")
			}
			continue
		}
		if e.Order == "sequential" && unsigned && s.Status == "signed" {
			return ValidationError("a pending signer cannot precede a completed turn")
		}
		unsigned = unsigned || s.Status != "signed"
		participants++
		if !hasSignature[s.ID] {
			return ValidationError("each signer needs a signature field")
		}
	}
	if participants == 0 {
		return ValidationError("at least one signing recipient is required")
	}
	return nil
}

// SendOptions configures sending a draft. A nil member keeps the draft's message, sets no
// access code, and keeps the draft's expiry (14 days when it has none).
type SendOptions struct {
	// URLSigners are internal signer IDs whose invitations the API caller delivers.
	URLSigners  []string        `json:"-"`
	AddCC       []CopyRecipient `json:"add_cc,omitempty"`
	NotifyCC    bool            `json:"notify_cc,omitempty"`
	Message     *string         `json:"message"`
	AccessCode  *string         `json:"access_code"`
	ExpiresDays *int            `json:"expires_in_days"`
}

func sendDraft(ctx context.Context, tx *store.Tx, a actor.Actor, e Envelope, req SendOptions) error {
	if e.Status != "draft" {
		return StateError("only a draft can be sent")
	}
	for _, sid := range req.URLSigners {
		var updated string
		if err := tx.QueryRowContext(ctx, "UPDATE signers SET url_delivery=TRUE WHERE envelope_id=? AND id=? AND lower(role)<>'cc' RETURNING id", e.ID, sid).Scan(&updated); err != nil {
			return err
		}
	}
	for _, recipient := range req.AddCC {
		if _, err := addCopy(ctx, tx, e.ID, recipient); err != nil {
			return err
		}
	}
	if err := ready(ctx, tx, e); err != nil {
		return err
	}
	now := store.Now()
	if req.ExpiresDays != nil {
		if *req.ExpiresDays < 1 || *req.ExpiresDays > 36500 {
			return ValidationError("invalid expires_in_days")
		}
		exp := now.AddDate(0, 0, *req.ExpiresDays)
		e.ExpiresAt = &exp
	} else if e.ExpiresAt == nil {
		exp := now.AddDate(0, 0, 14)
		e.ExpiresAt = &exp
	}
	if !e.ExpiresAt.After(now) {
		return ValidationError("expiry must be in the future")
	}
	if req.AccessCode != nil && *req.AccessCode != "" {
		if len(*req.AccessCode) > 72 {
			return ValidationError("access code exceeds 72 bytes")
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(*req.AccessCode), bcrypt.DefaultCost)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "UPDATE signers SET access_code_hash=? WHERE envelope_id=? AND lower(role)<>'cc'", string(hash), e.ID); err != nil {
			return err
		}
	}
	if req.Message != nil {
		e.Message = *req.Message
	}
	if _, err := tx.ExecContext(ctx, `UPDATE envelopes SET status='sent',sent_at=?,updated_at=?,expires_at=?,message=? WHERE id=?`, now, now, e.ExpiresAt, e.Message, e.ID); err != nil {
		return err
	}
	if err := activate(ctx, tx, e); err != nil {
		return err
	}
	if err := record(ctx, tx, e.ID, audit.ActionEnvelopeSent, caller(a), map[string]any{"document_sha256": e.SHA, "document_version_id": e.VersionID}); err != nil {
		return err
	}
	if req.NotifyCC {
		if err := notifyCopies(ctx, tx, e); err != nil {
			return err
		}
	}
	return enqueue(ctx, tx, e.ID, "envelope.notify_signers")
}
func enqueue(ctx context.Context, tx *store.Tx, id, kind string) error {
	_, err := jobs.Enqueue(ctx, tx, kind, map[string]string{"envelope_id": id}, jobs.EnqueueOptions{})
	return err
}

// The caller holds the envelope lock shared with the last signature and finalize.
func checkAwaitingFinalize(ctx context.Context, tx *store.Tx, id string) error {
	var ready bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM envelopes_ready_to_finalize WHERE id=?)", id).Scan(&ready); err != nil {
		return err
	}
	if ready {
		return StateError("all required signers have signed")
	}
	return nil
}

func voidEnvelope(ctx context.Context, tx *store.Tx, a actor.Actor, e Envelope, reason string) error {
	if e.Status != "sent" && e.Status != "draft" {
		return StateError("only a draft or sent envelope can be voided")
	}
	if err := checkAwaitingFinalize(ctx, tx, e.ID); err != nil {
		return err
	}
	if strings.TrimSpace(reason) == "" {
		return ValidationError("a void reason is required")
	}
	now := store.Now()
	if _, err := tx.ExecContext(ctx, "UPDATE envelopes SET status='voided',void_reason=?,voided_at=?,updated_at=? WHERE id=?", reason, now, now, e.ID); err != nil {
		return err
	}
	if err := record(ctx, tx, e.ID, audit.ActionEnvelopeVoided, caller(a), map[string]any{"reason": reason}); err != nil {
		return err
	}
	return enqueue(ctx, tx, e.ID, "envelope.voided")
}
