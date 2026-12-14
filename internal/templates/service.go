package templates

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/envelope"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/store"
)

type roleInput struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Order        int    `json:"order"`
	DefaultName  string `json:"default_name"`
	DefaultEmail string `json:"default_email"`
}

type fieldInput struct {
	ID           string  `json:"id"`
	RoleID       string  `json:"role_id"`
	Role         string  `json:"role"`
	Type         string  `json:"type"`
	Page         int     `json:"page"`
	X            float64 `json:"x"`
	Y            float64 `json:"y"`
	Width        float64 `json:"width"`
	Height       float64 `json:"height"`
	Required     bool    `json:"required"`
	Label        string  `json:"label"`
	Pattern      string  `json:"validation_pattern"`
	MappingKey   string  `json:"mapping_key"`
	DefaultValue *string `json:"default_value"`
}

func (in fieldInput) placement() envelope.Placement {
	p := envelope.Placement{Type: in.Type, Role: in.Role, Page: in.Page, X: in.X, Y: in.Y, Width: in.Width, Height: in.Height, Required: in.Required, Label: in.Label, Pattern: in.Pattern, MappingKey: in.MappingKey}
	if in.DefaultValue != nil {
		p.DefaultValue = *in.DefaultValue
	}
	return p
}

type createRequest struct {
	Name              string        `json:"name"`
	Description       string        `json:"description"`
	DocumentID        string        `json:"document_id"`
	DocumentVersionID string        `json:"document_version_id"`
	EnvelopeID        string        `json:"envelope_id"`
	SigningOrder      string        `json:"signing_order"`
	Roles             *[]roleInput  `json:"roles"`
	Fields            *[]fieldInput `json:"fields"`
}

type updateRequest struct {
	Name         *string       `json:"name"`
	Description  *string       `json:"description"`
	SigningOrder *string       `json:"signing_order"`
	Roles        *[]roleInput  `json:"roles"`
	Fields       *[]fieldInput `json:"fields"`
}

// RoleMapping names the recipient who takes a template role in a new envelope. An omitted
// name or email falls back to the role's default.
type RoleMapping struct {
	Role  string `json:"role"`
	Name  string `json:"name"`
	Email string `json:"email"`
}

// EnvelopeRequest makes an envelope from a template: every role without both defaults must be
// mapped. With Send, the envelope is sent at once with AccessCode and ExpiresInDays.
type EnvelopeRequest struct {
	CustomFields  map[string]string        `json:"-"` // v1 prefill values by mapping key
	Roles         []RoleMapping            `json:"roles"`
	CC            []envelope.CopyRecipient `json:"cc,omitempty"`
	Title         string                   `json:"title"`
	Message       *string                  `json:"message"`
	Send          bool                     `json:"send"`
	AccessCode    *string                  `json:"access_code"`
	ExpiresInDays *int                     `json:"expires_in_days"`
}

type docInfo struct {
	documentID      string
	versionID       string
	title           string
	sourceKind      string
	pageCount       int
	suggestedFields []byte
}

func readDocument(ctx context.Context, tx *store.Tx, orgID, docID, versionID string) (docInfo, error) {
	var info docInfo
	var query string
	var args []any
	if versionID != "" {
		query = `SELECT d.id, v.id, d.title, d.source_kind, v.page_count, v.suggested_fields
			FROM documents d
			JOIN document_versions v ON v.document_id = d.id
			WHERE d.id = ? AND d.org_id = ? AND v.id = ?`
		args = []any{docID, orgID, versionID}
	} else {
		query = `SELECT d.id, v.id, d.title, d.source_kind, v.page_count, v.suggested_fields
			FROM documents d
			JOIN document_versions v ON v.document_id = d.id
			WHERE d.id = ? AND d.org_id = ?
			ORDER BY v.created_at DESC, v.id DESC LIMIT 1`
		args = []any{docID, orgID}
	}
	err := tx.QueryRowContext(ctx, query, args...).Scan(
		&info.documentID, &info.versionID, &info.title, &info.sourceKind, &info.pageCount, &info.suggestedFields,
	)
	return info, err
}

func createTemplate(ctx context.Context, tx *store.Tx, a actor.Actor, req createRequest) (Template, error) {
	docID := strings.TrimSpace(req.DocumentID)
	envIDRaw := strings.TrimSpace(req.EnvelopeID)
	if docID != "" && envIDRaw != "" {
		return Template{}, ValidationError("provide either document_id or envelope_id, not both")
	}
	if docID == "" && envIDRaw == "" {
		return Template{}, ValidationError("document_id or envelope_id is required")
	}
	if req.SigningOrder != "" && req.SigningOrder != "parallel" && req.SigningOrder != "sequential" {
		return Template{}, ValidationError("invalid signing_order")
	}

	var (
		name         string
		documentID   string
		versionID    string
		pageCount    int
		signingOrder string
		roles        []roleInput
		fields       []fieldInput
	)

	if envIDRaw != "" {
		if strings.TrimSpace(req.DocumentVersionID) != "" {
			return Template{}, ValidationError("document_version_id cannot be combined with envelope_id")
		}
		if req.Roles != nil || req.Fields != nil {
			return Template{}, ValidationError("roles and fields cannot be supplied when creating from a draft envelope")
		}
		envID, ok := strings.CutPrefix(envIDRaw, "sr_")
		if !ok || envID == "" {
			return Template{}, store.ErrNotFound
		}
		var err error
		documentID, versionID, name, signingOrder, pageCount, roles, fields, err = loadFromDraftEnvelope(ctx, tx, a.OrgID, envID)
		if err != nil {
			return Template{}, err
		}
		if strings.TrimSpace(req.Name) != "" {
			name = strings.TrimSpace(req.Name)
		}
		if req.SigningOrder != "" {
			signingOrder = req.SigningOrder
		}
	} else {
		doc, err := readDocument(ctx, tx, a.OrgID, docID, strings.TrimSpace(req.DocumentVersionID))
		if err != nil {
			return Template{}, err
		}
		documentID = doc.documentID
		versionID = doc.versionID
		pageCount = doc.pageCount
		name = strings.TrimSpace(req.Name)
		if name == "" {
			name = doc.title
		}
		signingOrder = req.SigningOrder
		if signingOrder == "" {
			signingOrder = "parallel"
		}
		roles, fields, err = resolveDocumentRolesAndFields(doc, req.Roles, req.Fields)
		if err != nil {
			return Template{}, err
		}
	}

	name = strings.TrimSpace(name)
	if name == "" {
		return Template{}, ValidationError("name is required")
	}

	id := store.NewID()
	now := store.Now()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO templates (id, org_id, name, description, document_id, document_version_id, signing_order, created_by, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, a.OrgID, name, req.Description, documentID, versionID, signingOrder, callerID(a), now, now,
	); err != nil {
		return Template{}, err
	}

	savedRoles, err := insertRoles(ctx, tx, id, roles)
	if err != nil {
		return Template{}, err
	}
	if err := insertFields(ctx, tx, id, pageCount, savedRoles, fields); err != nil {
		return Template{}, err
	}

	result, err := readTemplate(ctx, tx, id, a.OrgID, false)
	if err != nil {
		return Template{}, err
	}
	err = result.load(ctx, tx)
	return result, err
}

func resolveDocumentRolesAndFields(doc docInfo, reqRoles *[]roleInput, reqFields *[]fieldInput) ([]roleInput, []fieldInput, error) {
	var roles []roleInput
	if reqRoles != nil {
		roles = append(roles, (*reqRoles)...)
	}

	var fields []fieldInput
	if reqFields != nil {
		fields = append(fields, (*reqFields)...)
	}

	if doc.sourceKind != "markdown" {
		return roles, fields, nil
	}

	var suggested []envelope.Placement
	if len(doc.suggestedFields) > 0 {
		if err := json.Unmarshal(doc.suggestedFields, &suggested); err != nil {
			return nil, nil, fmt.Errorf("decoding suggested fields: %w", err)
		}
	}

	// Auto-populate roles from markdown field tokens when roles were omitted, or
	// merge missing token roles when fields are being auto-populated from markdown.
	if reqRoles == nil || reqFields == nil {
		seen := make(map[string]bool, len(roles))
		nextOrder := 0
		for i, r := range roles {
			key := strings.ToLower(strings.TrimSpace(r.Name))
			if key != "" {
				seen[key] = true
			}
			ord := r.Order
			if ord == 0 {
				ord = i + 1
			}
			if ord > nextOrder {
				nextOrder = ord
			}
		}
		for _, sf := range suggested {
			roleName := strings.TrimSpace(sf.Role)
			if roleName == "" {
				continue
			}
			key := strings.ToLower(roleName)
			if !seen[key] {
				nextOrder++
				roles = append(roles, roleInput{Name: roleName, Order: nextOrder})
				seen[key] = true
			}
		}
	}

	if reqFields == nil {
		for _, sf := range suggested {
			roleName := strings.TrimSpace(sf.Role)
			if roleName == "" {
				continue
			}
			fields = append(fields, fieldInput{
				Role:       roleName,
				Type:       sf.Type,
				Page:       sf.Page,
				X:          sf.X,
				Y:          sf.Y,
				Width:      sf.Width,
				Height:     sf.Height,
				Required:   sf.Required,
				Label:      sf.Label,
				Pattern:    sf.Pattern,
				MappingKey: sf.MappingKey,
			})
		}
	}

	return roles, fields, nil
}

func loadFromDraftEnvelope(ctx context.Context, tx *store.Tx, orgID, envID string) (
	docID, versionID, title, signingOrder string, pageCount int, roles []roleInput, fields []fieldInput, err error,
) {
	var status string
	err = tx.QueryRowContext(ctx,
		`SELECT e.document_id, e.document_version_id, e.title, e.status, e.signing_order, v.page_count
		 FROM envelopes e
		 JOIN document_versions v ON v.id = e.document_version_id
		 WHERE e.id = ? AND e.org_id = ? AND e.deleted_at IS NULL`,
		envID, orgID,
	).Scan(&docID, &versionID, &title, &status, &signingOrder, &pageCount)
	if err != nil {
		return
	}
	if status != "draft" {
		err = StateError("template can only be created from a draft envelope")
		return
	}

	type draftSigner struct {
		id         string
		name       string
		role       string
		orderIndex int
	}
	sRows, err := tx.QueryContext(ctx,
		`SELECT id, name, role, order_index FROM signers WHERE envelope_id = ? ORDER BY order_index, id`, envID)
	if err != nil {
		return
	}
	var signers []draftSigner
	for sRows.Next() {
		var ds draftSigner
		if err = sRows.Scan(&ds.id, &ds.name, &ds.role, &ds.orderIndex); err != nil {
			sRows.Close()
			return
		}
		signers = append(signers, ds)
	}
	sRows.Close()
	if err = sRows.Err(); err != nil {
		return
	}

	signerRoleName := make(map[string]string, len(signers))
	usedNames := make(map[string]bool, len(signers))
	nextOrder := 0
	for i, ds := range signers {
		base := strings.TrimSpace(ds.role)
		if base == "" {
			base = strings.TrimSpace(ds.name)
		}
		if base == "" {
			base = fmt.Sprintf("Signer %d", i+1)
		}
		roleName := uniqueRoleName(base, usedNames)
		usedNames[strings.ToLower(roleName)] = true
		ord := ds.orderIndex
		if ord <= 0 {
			ord = i + 1
		}
		if ord > nextOrder {
			nextOrder = ord
		}
		roles = append(roles, roleInput{Name: roleName, Order: ord})
		signerRoleName[ds.id] = roleName
	}

	fRows, err := tx.QueryContext(ctx,
		`SELECT coalesce(signer_id, ''), role, type, page, x, y, width, height, required, label, validation_pattern, nullif(default_value, ''), coalesce(mapping_key, '')
		 FROM fields WHERE envelope_id = ? ORDER BY page, y, x, id`, envID)
	if err != nil {
		return
	}
	defer fRows.Close()
	for fRows.Next() {
		var (
			signerID string
			fRole    string
			fi       fieldInput
		)
		if err = fRows.Scan(
			&signerID, &fRole, &fi.Type, &fi.Page, &fi.X, &fi.Y, &fi.Width, &fi.Height,
			&fi.Required, &fi.Label, &fi.Pattern, &fi.DefaultValue, &fi.MappingKey,
		); err != nil {
			return
		}
		if signerID != "" {
			rn, ok := signerRoleName[signerID]
			if !ok {
				err = ValidationError("draft field references unknown signer")
				return
			}
			fi.Role = rn
		} else if rn := strings.TrimSpace(fRole); rn != "" {
			key := strings.ToLower(rn)
			if !usedNames[key] {
				nextOrder++
				roles = append(roles, roleInput{Name: rn, Order: nextOrder})
				usedNames[key] = true
			}
			fi.Role = rn
		} else {
			err = ValidationError("every field on the draft envelope must be assigned to a signer or role")
			return
		}
		fields = append(fields, fi)
	}
	err = fRows.Err()
	return
}

func uniqueRoleName(base string, used map[string]bool) string {
	if !used[strings.ToLower(base)] {
		return base
	}
	for n := 2; ; n++ {
		candidate := fmt.Sprintf("%s %d", base, n)
		if !used[strings.ToLower(candidate)] {
			return candidate
		}
	}
}

func validateRoles(inputs []roleInput) ([]Role, error) {
	seenName := make(map[string]bool, len(inputs))
	seenID := make(map[string]bool, len(inputs))
	out := make([]Role, 0, len(inputs))
	for i, in := range inputs {
		name := strings.TrimSpace(in.Name)
		if name == "" {
			return nil, ValidationError("role name is required")
		}
		key := strings.ToLower(name)
		if seenName[key] {
			return nil, ValidationError(fmt.Sprintf("duplicate role name %q", name))
		}
		seenName[key] = true
		if in.Order < 0 {
			return nil, ValidationError("role order cannot be negative")
		}
		ord := in.Order
		if ord == 0 {
			ord = i + 1
		}
		defName := strings.TrimSpace(in.DefaultName)
		defEmail := strings.TrimSpace(in.DefaultEmail)
		if defEmail != "" && !validEmail(defEmail) {
			return nil, ValidationError(fmt.Sprintf("invalid default_email for role %q", name))
		}
		id := strings.TrimSpace(in.ID)
		if id != "" {
			if seenID[id] {
				return nil, ValidationError("duplicate role id")
			}
			seenID[id] = true
		}
		out = append(out, Role{
			ID:           id,
			Name:         name,
			Order:        ord,
			DefaultName:  defName,
			DefaultEmail: defEmail,
		})
	}
	return out, nil
}

func insertRoles(ctx context.Context, tx *store.Tx, templateID string, inputs []roleInput) ([]Role, error) {
	roles, err := validateRoles(inputs)
	if err != nil {
		return nil, err
	}
	for i := range roles {
		if roles[i].ID == "" {
			roles[i].ID = store.NewID()
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO template_roles (id, template_id, name, order_index, default_name, default_email)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			roles[i].ID, templateID, roles[i].Name, roles[i].Order, roles[i].DefaultName, roles[i].DefaultEmail,
		); err != nil {
			return nil, err
		}
	}
	return roles, nil
}

func insertFields(ctx context.Context, tx *store.Tx, templateID string, pageCount int, roles []Role, inputs []fieldInput) error {
	byID := make(map[string]Role, len(roles))
	byName := make(map[string]Role, len(roles))
	for _, r := range roles {
		byID[r.ID] = r
		byName[strings.ToLower(r.Name)] = r
	}
	seen := make(map[string]bool, len(inputs))
	for _, in := range inputs {
		if in.DefaultValue != nil && *in.DefaultValue == "" {
			in.DefaultValue = nil
		}
		// The same rules internal/envelope applies when the template is instantiated.
		if err := in.placement().Validate(pageCount); err != nil {
			return err
		}
		var role Role
		var ok bool
		if id := strings.TrimSpace(in.RoleID); id != "" {
			role, ok = byID[id]
			if !ok {
				return ValidationError(fmt.Sprintf("field references unknown role_id %q", id))
			}
			if rn := strings.TrimSpace(in.Role); rn != "" && !strings.EqualFold(rn, role.Name) {
				return ValidationError("field role and role_id do not match")
			}
		} else if rn := strings.TrimSpace(in.Role); rn != "" {
			role, ok = byName[strings.ToLower(rn)]
			if !ok {
				return ValidationError(fmt.Sprintf("field references unknown role %q", rn))
			}
		} else {
			return ValidationError("every field must belong to a role")
		}

		id := strings.TrimSpace(in.ID)
		if id == "" {
			id = store.NewID()
		}
		if seen[id] {
			return ValidationError("duplicate field id")
		}
		seen[id] = true

		if _, err := tx.ExecContext(ctx,
			`INSERT INTO template_fields (id, template_id, role_id, type, page, x, y, width, height, required, label, validation_pattern, default_value, mapping_key)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, nullif(?, ''))`,
			id, templateID, role.ID, in.Type, in.Page, in.X, in.Y, in.Width, in.Height,
			in.Required, in.Label, in.Pattern, in.DefaultValue, in.MappingKey,
		); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) updateTemplate(ctx context.Context, a actor.Actor, id string, req updateRequest) (Template, error) {
	var result Template
	err := s.db.InTx(ctx, func(tx *store.Tx) error {
		t, err := readTemplate(ctx, tx, id, a.OrgID, true)
		if err != nil {
			return err
		}
		if t.ArchivedAt != nil {
			return StateError("archived template cannot be updated")
		}
		if req.Name != nil {
			t.Name = strings.TrimSpace(*req.Name)
			if t.Name == "" {
				return ValidationError("name is required")
			}
		}
		if req.Description != nil {
			t.Description = *req.Description
		}
		if req.SigningOrder != nil {
			if *req.SigningOrder != "parallel" && *req.SigningOrder != "sequential" {
				return ValidationError("invalid signing_order")
			}
			t.SigningOrder = *req.SigningOrder
		}

		roles, err := readRoles(ctx, tx, t.ID)
		if err != nil {
			return err
		}

		if req.Roles != nil && req.Fields != nil {
			newRoles, err := resolveUpdatedRoles(roles, *req.Roles)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM template_fields WHERE template_id = ?", t.ID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM template_roles WHERE template_id = ?", t.ID); err != nil {
				return err
			}
			for _, r := range newRoles {
				if _, err := tx.ExecContext(ctx,
					`INSERT INTO template_roles (id, template_id, name, order_index, default_name, default_email)
					 VALUES (?, ?, ?, ?, ?, ?)`,
					r.ID, t.ID, r.Name, r.Order, r.DefaultName, r.DefaultEmail,
				); err != nil {
					return err
				}
			}
			if err := insertFields(ctx, tx, t.ID, t.PageCount, newRoles, *req.Fields); err != nil {
				return err
			}
		} else if req.Roles != nil {
			newRoles, err := resolveUpdatedRoles(roles, *req.Roles)
			if err != nil {
				return err
			}
			kept := make(map[string]bool, len(newRoles))
			for _, r := range newRoles {
				kept[r.ID] = true
			}
			existingFields, err := readFields(ctx, tx, t.ID)
			if err != nil {
				return err
			}
			for _, f := range existingFields {
				if !kept[f.RoleID] {
					return ValidationError(fmt.Sprintf("cannot remove role %q while fields reference it", f.Role))
				}
			}
			for _, old := range roles {
				if !kept[old.ID] {
					if _, err := tx.ExecContext(ctx, "DELETE FROM template_roles WHERE template_id = ? AND id = ?", t.ID, old.ID); err != nil {
						return err
					}
				}
			}
			// Two-pass update avoids unique index collisions when renaming or swapping role names.
			for _, old := range roles {
				if kept[old.ID] {
					if _, err := tx.ExecContext(ctx, "UPDATE template_roles SET name = ? WHERE template_id = ? AND id = ?", "__tmp_"+old.ID, t.ID, old.ID); err != nil {
						return err
					}
				}
			}
			for _, r := range newRoles {
				if _, err := tx.ExecContext(ctx,
					`INSERT INTO template_roles (id, template_id, name, order_index, default_name, default_email)
					 VALUES (?, ?, ?, ?, ?, ?)
					 ON CONFLICT (id) DO UPDATE SET name = excluded.name, order_index = excluded.order_index,
					 default_name = excluded.default_name, default_email = excluded.default_email`,
					r.ID, t.ID, r.Name, r.Order, r.DefaultName, r.DefaultEmail,
				); err != nil {
					return err
				}
			}
		} else if req.Fields != nil {
			if _, err := tx.ExecContext(ctx, "DELETE FROM template_fields WHERE template_id = ?", t.ID); err != nil {
				return err
			}
			if err := insertFields(ctx, tx, t.ID, t.PageCount, roles, *req.Fields); err != nil {
				return err
			}
		}

		if _, err := tx.ExecContext(ctx,
			`UPDATE templates SET name = ?, description = ?, signing_order = ?, updated_at = ? WHERE id = ?`,
			t.Name, t.Description, t.SigningOrder, store.Now(), t.ID,
		); err != nil {
			return err
		}

		result, err = readTemplate(ctx, tx, t.ID, a.OrgID, false)
		if err != nil {
			return err
		}
		return result.load(ctx, tx)
	})
	return result, err
}

func resolveUpdatedRoles(existing []Role, inputs []roleInput) ([]Role, error) {
	validated, err := validateRoles(inputs)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]Role, len(existing))
	byName := make(map[string]Role, len(existing))
	for _, r := range existing {
		byID[r.ID] = r
		byName[strings.ToLower(r.Name)] = r
	}
	usedID := make(map[string]bool, len(validated))
	for i := range validated {
		if validated[i].ID != "" {
			if _, ok := byID[validated[i].ID]; !ok {
				return nil, ValidationError(fmt.Sprintf("unknown role id %q", validated[i].ID))
			}
			usedID[validated[i].ID] = true
		}
	}
	for i := range validated {
		if validated[i].ID != "" {
			continue
		}
		if prev, ok := byName[strings.ToLower(validated[i].Name)]; ok && !usedID[prev.ID] {
			validated[i].ID = prev.ID
			usedID[prev.ID] = true
		} else {
			validated[i].ID = store.NewID()
		}
	}
	return validated, nil
}

func (s *Service) archiveTemplate(ctx context.Context, a actor.Actor, id string) (Template, error) {
	var result Template
	err := s.db.InTx(ctx, func(tx *store.Tx) error {
		t, err := readTemplate(ctx, tx, id, a.OrgID, true)
		if err != nil {
			return err
		}
		if t.ArchivedAt != nil {
			return StateError("template is already archived")
		}
		now := store.Now()
		if _, err := tx.ExecContext(ctx,
			`UPDATE templates SET archived_at = ?, updated_at = ? WHERE id = ?`, now, now, t.ID,
		); err != nil {
			return err
		}
		result, err = readTemplate(ctx, tx, t.ID, a.OrgID, false)
		if err != nil {
			return err
		}
		return result.load(ctx, tx)
	})
	return result, err
}

// CreateEnvelope instantiates template id (internal, without "tmpl_") of a's organisation, and
// sends the envelope when req.Send is set, in one internal/envelope transaction: on any error
// no envelope, audit event or job is left. An archived template cannot be used.
func (s *Service) CreateEnvelope(ctx context.Context, a actor.Actor, id string, req EnvelopeRequest) (envelope.Envelope, error) {
	var t Template
	err := s.db.InTx(ctx, func(tx *store.Tx) error {
		var err error
		t, err = readTemplate(ctx, tx, id, a.OrgID, false)
		if err != nil {
			return err
		}
		if t.ArchivedAt != nil {
			return StateError("archived template cannot be used to create envelopes")
		}
		t.Roles, err = readRoles(ctx, tx, t.ID)
		if err != nil {
			return err
		}
		t.Fields, err = readFields(ctx, tx, t.ID)
		return err
	})
	if err != nil {
		return envelope.Envelope{}, err
	}

	signers, fields, err := buildEnvelopeInputs(t, req.Roles, req.CustomFields)
	if err != nil {
		return envelope.Envelope{}, err
	}

	seenCC := make(map[string]bool)
	lastOrder := 0
	for _, signer := range signers {
		if strings.EqualFold(signer.Role, "cc") {
			seenCC[strings.ToLower(signer.Email)] = true
		}
		lastOrder = max(lastOrder, signer.Order)
	}
	for i, copy := range req.CC {
		name, email := strings.TrimSpace(copy.Name), strings.TrimSpace(copy.Email)
		if name == "" || (mail.Address{Name: name, Email: email}).Validate("recipient") != nil {
			return envelope.Envelope{}, ValidationError("each CC recipient needs a name and a valid email")
		}
		key := strings.ToLower(email)
		if seenCC[key] {
			return envelope.Envelope{}, ValidationError("duplicate CC email")
		}
		seenCC[key] = true
		signers = append(signers, envelope.SignerInput{Name: name, Email: email, Role: "cc", Order: lastOrder + i + 1})
	}

	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = t.Name
	}
	p := envelope.Patch{
		Title:   &title,
		Message: req.Message,
		Order:   &t.SigningOrder,
		Signers: &signers,
		Fields:  &fields,
	}
	var send *envelope.SendOptions
	if req.Send {
		send = &envelope.SendOptions{AccessCode: req.AccessCode, ExpiresDays: req.ExpiresInDays}
	}
	return s.envelopes.Create(ctx, a, t.DocumentID, t.DocumentVersionID, p, send)
}

func buildEnvelopeInputs(t Template, mappings []RoleMapping, customFields map[string]string) ([]envelope.SignerInput, []envelope.Placement, error) {
	rolesByName := make(map[string]Role, len(t.Roles))
	for _, r := range t.Roles {
		rolesByName[strings.ToLower(r.Name)] = r
	}

	provided := make(map[string]RoleMapping, len(mappings))
	for _, m := range mappings {
		rn := strings.TrimSpace(m.Role)
		if rn == "" {
			return nil, nil, ValidationError("role is required in each role mapping")
		}
		key := strings.ToLower(rn)
		if _, ok := rolesByName[key]; !ok {
			return nil, nil, ValidationError(fmt.Sprintf("unknown role %q", rn))
		}
		if _, dup := provided[key]; dup {
			return nil, nil, ValidationError(fmt.Sprintf("duplicate role mapping for %q", rn))
		}
		provided[key] = m
	}

	signers := make([]envelope.SignerInput, 0, len(t.Roles))
	roleRef := make(map[string]string, len(t.Roles))
	for i, r := range t.Roles {
		key := strings.ToLower(r.Name)
		m, hasMapping := provided[key]
		name := strings.TrimSpace(m.Name)
		email := strings.TrimSpace(m.Email)
		if name == "" {
			name = r.DefaultName
		}
		if email == "" {
			email = r.DefaultEmail
		}
		if !hasMapping && (r.DefaultName == "" || r.DefaultEmail == "") {
			return nil, nil, ValidationError(fmt.Sprintf("missing role mapping for %q", r.Name))
		}
		if name == "" {
			return nil, nil, ValidationError(fmt.Sprintf("name is required for role %q", r.Name))
		}
		if !validEmail(email) {
			return nil, nil, ValidationError(fmt.Sprintf("valid email is required for role %q", r.Name))
		}
		ord := r.Order
		if ord <= 0 {
			ord = i + 1
		}
		ref := "role_" + r.ID
		roleRef[r.ID] = ref
		signers = append(signers, envelope.SignerInput{
			ID:    ref,
			Name:  name,
			Email: email,
			Role:  r.Name,
			Order: ord,
		})
	}

	fields := make([]envelope.Placement, 0, len(t.Fields))
	for _, f := range t.Fields {
		ref, ok := roleRef[f.RoleID]
		if !ok {
			return nil, nil, fmt.Errorf("template field %s references missing role %s", f.ID, f.RoleID)
		}
		p := envelope.Placement{
			SignerID: ref,
			Role:     f.Role,
			Type:     f.Type,
			Page:     f.Page,
			X:        f.X,
			Y:        f.Y,
			Width:    f.Width,
			Height:   f.Height,
			Required: f.Required,
			Label:    f.Label,
			Pattern:  f.Pattern,
		}
		if f.DefaultValue != nil {
			p.DefaultValue = *f.DefaultValue
		}
		if f.MappingKey != nil {
			p.MappingKey = *f.MappingKey
			if value, ok := customFields[p.MappingKey]; ok {
				p.DefaultValue = value
			}
		}
		fields = append(fields, p)
	}

	return signers, fields, nil
}
