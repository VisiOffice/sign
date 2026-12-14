package auth

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/VisiOffice/sign/internal/httpx"
	"github.com/VisiOffice/sign/internal/store"
)

// userJSON is a user as the web app sees it (web/src/api/types.ts User).
type userJSON struct {
	ID         string    `json:"id"`
	Issuer     string    `json:"issuer"`
	Subject    string    `json:"subject"`
	Name       string    `json:"name"`
	Email      string    `json:"email"`
	Role       string    `json:"role"`
	HasPasskey bool      `json:"has_passkey"`
	CreatedAt  time.Time `json:"created_at"`
}

// orgJSON is an organisation as the web app sees it (types.ts Organisation). Branding is not
// stored yet, so brand_color is empty and logo_data_url null.
type orgJSON struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	BrandColor  string  `json:"brand_color"`
	LogoDataURL *string `json:"logo_data_url"`
}

type meResponse struct {
	User         userJSON `json:"user"`
	Organisation *orgJSON `json:"organisation"`
}

func (a *Auth) handleOptions(w http.ResponseWriter, r *http.Request) {
	setup, err := setupRequired(r.Context(), a.db)
	if err != nil {
		a.internalError(w, r, "reading setup state", err)
		return
	}
	type provider struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	options := map[string]any{
		"setup_required":     setup,
		"passkey_enabled":    a.wa != nil,
		"email_link_enabled": a.builtin && a.emailEnabled,
		"oidc_providers":     []provider{},
	}
	if a.oidc != nil {
		options["oidc_providers"] = []provider{{ID: "oidc", Name: a.oidc.DisplayName()}}
		options["backchannel_logout_uri"] = a.baseURL + backchannelLogoutPath
	}
	httpx.JSON(w, http.StatusOK, options)
}

func (a *Auth) handleMe(w http.ResponseWriter, r *http.Request, p *principal) {
	me, err := a.me(r.Context(), p)
	if err != nil {
		a.internalError(w, r, "reading user", err)
		return
	}
	httpx.JSON(w, http.StatusOK, me)
}

// me describes the signed-in user and their current organisation (null when they have none).
func (a *Auth) me(ctx context.Context, p *principal) (*meResponse, error) {
	var (
		u     userJSON
		email sql.NullString
	)
	err := a.db.QueryRowContext(ctx, `SELECT u.id, u.display_name, u.email, u.created_at,
		  COALESCE((SELECT i.issuer FROM identities i WHERE i.user_id = u.id ORDER BY i.created_at LIMIT 1), ''),
		  COALESCE((SELECT i.subject FROM identities i WHERE i.user_id = u.id ORDER BY i.created_at LIMIT 1), ''),
		  EXISTS (SELECT 1 FROM passkeys k WHERE k.user_id = u.id)
		FROM users u WHERE u.id = ?`, p.userID).
		Scan(&u.ID, &u.Name, &email, &u.CreatedAt, &u.Issuer, &u.Subject, &u.HasPasskey)
	if err != nil {
		return nil, fmt.Errorf("reading user: %w", err)
	}
	u.Email = email.String
	u.Role = p.role
	res := &meResponse{User: u}
	if p.orgID != "" {
		o := &orgJSON{ID: p.orgID}
		if err := a.db.QueryRowContext(ctx, "SELECT name FROM organizations WHERE id = ?", p.orgID).Scan(&o.Name); err != nil {
			return nil, fmt.Errorf("reading organisation: %w", err)
		}
		res.Organisation = o
	}
	return res, nil
}

// meFor builds the me response for a user who has just signed in.
func (a *Auth) meFor(ctx context.Context, userID string) (*meResponse, error) {
	p := &principal{userID: userID}
	err := a.db.QueryRowContext(ctx,
		`SELECT org_id, role FROM memberships WHERE user_id = ? ORDER BY created_at, org_id LIMIT 1`, userID).
		Scan(&p.orgID, &p.role)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("reading membership: %w", err)
	}
	return a.me(ctx, p)
}

// createUser inserts a user and its identity. For built-in accounts pass issuer BuiltinIssuer
// and an empty subject: the subject becomes the user id.
func (a *Auth) createUser(ctx context.Context, tx *store.Tx, name, email string, verified bool, issuer, subject string) (string, error) {
	id := store.NewID()
	if subject == "" {
		subject = id
	}
	now := a.now()
	var em any
	if email != "" {
		em = email
	}
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO users (id, display_name, email, email_verified, created_at) VALUES (?, ?, ?, ?, ?)",
		id, name, em, verified, now); err != nil {
		return "", fmt.Errorf("creating user: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO identities (user_id, issuer, subject, created_at) VALUES (?, ?, ?, ?)",
		id, issuer, subject, now); err != nil {
		return "", fmt.Errorf("creating identity: %w", err)
	}
	return id, nil
}

// createOrg inserts an organisation with a slug derived from its name.
func (a *Auth) createOrg(ctx context.Context, tx *store.Tx, name string) (string, error) {
	id := store.NewID()
	base := slugify(name)
	slug := base
	for i := 0; ; i++ {
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM organizations WHERE slug = ?", slug).Scan(&n); err != nil {
			return "", fmt.Errorf("checking organisation slug: %w", err)
		}
		if n == 0 {
			break
		}
		if i >= 5 {
			return "", errors.New("could not find a free organisation slug")
		}
		slug = base + "-" + hex.EncodeToString(randomBytes(3))
	}
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO organizations (id, name, slug, created_at) VALUES (?, ?, ?, ?)",
		id, name, slug, a.now()); err != nil {
		return "", fmt.Errorf("creating organisation: %w", err)
	}
	return id, nil
}

// addMembership makes userID a member of orgID with role, keeping an existing membership.
func (a *Auth) addMembership(ctx context.Context, q store.Querier, orgID, userID, role string) error {
	if _, err := q.ExecContext(ctx,
		`INSERT INTO memberships (org_id, user_id, role, created_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT (org_id, user_id) DO NOTHING`, orgID, userID, role, a.now()); err != nil {
		return fmt.Errorf("adding membership: %w", err)
	}
	return nil
}

// builtinUserByEmail finds the built-in account (issuer "visisign") with this verified email,
// the oldest if there are several. It never matches an OIDC user: those are identified by
// their provider's (issuer, subject) only.
func builtinUserByEmail(ctx context.Context, q store.Querier, email string) (string, error) {
	var id string
	err := q.QueryRowContext(ctx, `SELECT u.id FROM users u
		JOIN identities i ON i.user_id = u.id AND i.issuer = ?
		WHERE lower(u.email) = ? AND u.email_verified = ? AND u.disabled_at IS NULL
		ORDER BY u.created_at, u.id LIMIT 1`, BuiltinIssuer, email, true).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", store.ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("finding user by email: %w", err)
	}
	return id, nil
}

// newSignInLink stores a single-use sign-in link for userID and returns its URL.
func (a *Auth) newSignInLink(ctx context.Context, q store.Querier, userID string, ttl time.Duration) (string, error) {
	token, hash := newToken()
	now := a.now()
	if _, err := q.ExecContext(ctx,
		"INSERT INTO sign_in_links (id, token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
		hash, hash, userID, now, now.Add(ttl)); err != nil {
		return "", fmt.Errorf("creating sign-in link: %w", err)
	}
	return a.baseURL + "/auth/link?token=" + token, nil
}

// slugify makes a URL-friendly organisation slug.
func slugify(name string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(name) {
		switch {
		case r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r)):
			b.WriteRune(r)
			dash = false
		case !dash && b.Len() > 0:
			b.WriteByte('-')
			dash = true
		}
		if b.Len() >= 40 {
			break
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		s = "org"
	}
	return s
}

// cleanName trims a display name and limits its length.
func cleanName(s string) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s))
	if len([]rune(s)) > 200 {
		s = string([]rune(s)[:200])
	}
	return s
}

// Serialize email conflict checks with user creation. SQLite already serializes writers.
func lockUserEmails(ctx context.Context, tx *store.Tx) error {
	if tx.Dialect() == store.Postgres {
		_, err := tx.ExecContext(ctx, "LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE")
		return err
	}
	return nil
}
