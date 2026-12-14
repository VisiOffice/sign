package templates

import (
	"context"
	"database/sql"
	"errors"
	"net/mail"
	"strings"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/envelope"
	"github.com/VisiOffice/sign/internal/store"
)

const publicIDPrefix = "tmpl_"

// ValidationError describes a client input error (HTTP 400).
type ValidationError string

func (e ValidationError) Error() string { return string(e) }

// StateError describes an operation disallowed in the template's current state (HTTP 409).
type StateError string

func (e StateError) Error() string { return string(e) }

// Service owns template storage, validation, and envelope instantiation.
type Service struct {
	db        *store.DB
	envelopes *envelope.Service
}

// New creates a template service backed by db that creates and sends envelopes through envelopes.
func New(db *store.DB, envelopes *envelope.Service) *Service {
	return &Service{db: db, envelopes: envelopes}
}

// Role is one named signing role on a template.
type Role struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Order        int    `json:"order"`
	DefaultName  string `json:"default_name,omitempty"`
	DefaultEmail string `json:"default_email,omitempty"`
}

// Field is one field placed on a template and assigned to a role.
type Field struct {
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
	MappingKey   *string `json:"mapping_key,omitempty"`
	DefaultValue *string `json:"default_value"`
}

// Summary is the list representation of a template.
type Summary struct {
	ID                string     `json:"id"`
	Name              string     `json:"name"`
	Description       string     `json:"description"`
	DocumentID        string     `json:"document_id"`
	DocumentVersionID string     `json:"document_version_id"`
	SourceKind        string     `json:"source_kind"`
	PageCount         int        `json:"page_count"`
	DocumentSHA256    string     `json:"document_sha256"`
	SigningOrder      string     `json:"signing_order"`
	CreatedBy         string     `json:"created_by"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
	ArchivedAt        *time.Time `json:"archived_at"`
	Roles             []Role     `json:"roles"`
}

// Template is the full representation of a template including its fields.
type Template struct {
	Summary
	Fields []Field `json:"fields"`
}

const selectTemplate = `SELECT t.id, t.name, t.description, t.document_id, t.document_version_id,
	d.source_kind, v.page_count, v.sha256, t.signing_order, t.created_by,
	t.created_at, t.updated_at, t.archived_at
	FROM templates t
	JOIN documents d ON d.id = t.document_id
	JOIN document_versions v ON v.id = t.document_version_id`

func scanTemplate(row interface{ Scan(...any) error }) (Template, error) {
	var t Template
	err := row.Scan(
		&t.ID, &t.Name, &t.Description, &t.DocumentID, &t.DocumentVersionID,
		&t.SourceKind, &t.PageCount, &t.DocumentSHA256, &t.SigningOrder, &t.CreatedBy,
		&t.CreatedAt, &t.UpdatedAt, &t.ArchivedAt,
	)
	return t, err
}

func readTemplate(ctx context.Context, q store.Querier, id, orgID string, lock bool) (Template, error) {
	query := selectTemplate + " WHERE t.id = ? AND t.org_id = ?"
	if lock && q.Dialect() == store.Postgres {
		query += " FOR UPDATE OF t"
	}
	return scanTemplate(q.QueryRowContext(ctx, query, id, orgID))
}

func rolesByTemplate(ctx context.Context, q store.Querier, ids []string) (map[string][]Role, error) {
	out := make(map[string][]Role, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
		out[id] = []Role{}
	}
	params := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	rows, err := q.QueryContext(ctx,
		`SELECT template_id, id, name, order_index, default_name, default_email
		 FROM template_roles
		 WHERE template_id IN (`+params+`)
		 ORDER BY template_id, order_index, id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var tid string
		var r Role
		if err := rows.Scan(&tid, &r.ID, &r.Name, &r.Order, &r.DefaultName, &r.DefaultEmail); err != nil {
			return nil, err
		}
		out[tid] = append(out[tid], r)
	}
	return out, rows.Err()
}

func readRoles(ctx context.Context, q store.Querier, templateID string) ([]Role, error) {
	groups, err := rolesByTemplate(ctx, q, []string{templateID})
	return groups[templateID], err
}

func readFields(ctx context.Context, q store.Querier, templateID string) ([]Field, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT f.id, f.role_id, r.name, f.type, f.page, f.x, f.y, f.width, f.height,
		        f.required, f.label, f.validation_pattern, f.default_value, f.mapping_key
		 FROM template_fields f
		 JOIN template_roles r ON r.template_id = f.template_id AND r.id = f.role_id
		 WHERE f.template_id = ?
		 ORDER BY f.page, f.y, f.x, f.id`, templateID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Field{}
	for rows.Next() {
		var f Field
		if err := rows.Scan(
			&f.ID, &f.RoleID, &f.Role, &f.Type, &f.Page, &f.X, &f.Y, &f.Width, &f.Height,
			&f.Required, &f.Label, &f.Pattern, &f.DefaultValue, &f.MappingKey,
		); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (t *Template) load(ctx context.Context, q store.Querier) error {
	var err error
	t.Roles, err = readRoles(ctx, q, t.ID)
	if err != nil {
		return err
	}
	t.Fields, err = readFields(ctx, q, t.ID)
	if err != nil {
		return err
	}
	t.ID = publicIDPrefix + t.ID
	return nil
}

func callerID(a actor.Actor) string {
	if a.Via == actor.ViaAPIKey {
		return a.KeyID
	}
	return a.UserID
}

func validEmail(s string) bool {
	addr, err := mail.ParseAddress(s)
	return err == nil && addr.Address == s && addr.Name == ""
}

func isMissing(err error) bool {
	return errors.Is(err, sql.ErrNoRows) || errors.Is(err, store.ErrNotFound)
}
