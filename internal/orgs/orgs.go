// Package orgs implements organisation settings and branding, user profile editing,
// member listing and role management, ownership transfer, and mail branding lookup.
//
// internal/auth owns the users, memberships, sessions and invites tables; this package
// reads them and writes only display_name on users, branding columns on organizations,
// role changes/removals on memberships, and session cleanup on last-membership removal.
// Verified email addresses are never modified by profile edits.
package orgs

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/store"
)

// Validation limits.
const (
	MaxNameRunes     = 200
	MaxLogoBytes     = 200 * 1024 // 200 KiB decoded PNG or JPEG
	maxLogoDimension = 4096
)

// Service serves organisation, profile and member settings endpoints.
type Service struct {
	db  *store.DB
	now func() time.Time
}

// New constructs an organisation settings service backed by db.
func New(db *store.DB) *Service {
	return &Service{db: db, now: store.Now}
}

// User is the JSON representation of the caller's profile (matching web/src/api/types.ts User).
type User struct {
	ID         string    `json:"id"`
	Issuer     string    `json:"issuer"`
	Subject    string    `json:"subject"`
	Name       string    `json:"name"`
	Email      string    `json:"email"`
	Role       string    `json:"role"`
	HasPasskey bool      `json:"has_passkey"`
	CreatedAt  time.Time `json:"created_at"`
}

// Organisation is the JSON representation of an organisation and its branding
// (matching web/src/api/types.ts Organisation).
type Organisation struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	BrandColor  string  `json:"brand_color"`
	LogoDataURL *string `json:"logo_data_url"`
}

// Member is an active member or pending invite of an organisation
// (matching web/src/api/types.ts Member).
type Member struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Email    string    `json:"email"`
	Role     string    `json:"role"`
	Status   string    `json:"status"`
	JoinedAt time.Time `json:"joined_at"`
}

// MailBranding returns the mail.Branding (organisation name and accent colour) for orgID.
// Returns store.ErrNotFound if orgID does not exist.
func (s *Service) MailBranding(ctx context.Context, orgID string) (mail.Branding, error) {
	return MailBranding(ctx, s.db, orgID)
}

// MailBranding loads the mail.Branding (organisation name and accent colour) for orgID from q.
// Returns store.ErrNotFound if orgID does not exist.
func MailBranding(ctx context.Context, q store.Querier, orgID string) (mail.Branding, error) {
	var name, brandColor string
	err := q.QueryRowContext(ctx,
		`SELECT name, brand_color FROM organizations WHERE id = ?`, orgID).
		Scan(&name, &brandColor)
	if errors.Is(err, sql.ErrNoRows) {
		return mail.Branding{}, store.ErrNotFound
	}
	if err != nil {
		return mail.Branding{}, fmt.Errorf("orgs: reading mail branding: %w", err)
	}
	return mail.Branding{
		OrganizationName: name,
		AccentColor:      brandColor,
	}, nil
}

func recordAuditEvent(ctx context.Context, tx *store.Tx, orgID, actorUserID, targetUserID, eventType string, detail map[string]any, now time.Time) error {
	body := []byte("{}")
	if len(detail) > 0 {
		var err error
		body, err = json.Marshal(detail)
		if err != nil {
			return fmt.Errorf("orgs: encoding audit detail: %w", err)
		}
	}
	var actorArg, targetArg any
	if actorUserID != "" {
		actorArg = actorUserID
	}
	if targetUserID != "" {
		targetArg = targetUserID
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO org_audit_events (id, org_id, actor_user_id, target_user_id, event_type, detail, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		store.NewID(), orgID, actorArg, targetArg, eventType, string(body), now); err != nil {
		return fmt.Errorf("orgs: recording audit event: %w", err)
	}
	return nil
}

// lockOrg serialises concurrent membership and ownership mutations for orgID on Postgres.
// On SQLite, store.DB opens transactions with _txlock=immediate, which already serialises writes.
func lockOrg(ctx context.Context, tx *store.Tx, orgID string) error {
	if tx.Dialect() != store.Postgres {
		return nil
	}
	var id string
	err := tx.QueryRowContext(ctx, `SELECT id FROM organizations WHERE id = ? FOR UPDATE`, orgID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("orgs: locking organisation: %w", err)
	}
	return nil
}
