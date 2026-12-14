package orgs

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/httpx"
	"github.com/VisiOffice/sign/internal/store"
)

// Routes registers the organisation, profile and member settings endpoints on mux.
// Mount on the session-authenticated app mux.
func (s *Service) Routes(mux *http.ServeMux) {
	mux.HandleFunc("PATCH /api/settings/profile", requireSession(s.handleUpdateProfile))
	mux.HandleFunc("GET /api/settings/organisation", requireSession(s.handleGetOrganisation))
	mux.HandleFunc("PATCH /api/settings/organisation", requireSession(s.handleUpdateOrganisation))
	mux.HandleFunc("POST /api/settings/organisation/transfer", requireSession(s.handleTransferOwnership))
	mux.HandleFunc("GET /api/settings/members", requireSession(s.handleListMembers))
	mux.HandleFunc("PATCH /api/settings/members/{id}", requireSession(s.handleUpdateMember))
	mux.HandleFunc("DELETE /api/settings/members/{id}", requireSession(s.handleRemoveMember))
}

type apiError struct {
	status  int
	code    string
	message string
}

func (e *apiError) Error() string { return e.message }

func requireSession(next func(http.ResponseWriter, *http.Request, actor.Actor)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, ok := actor.From(r.Context())
		if !ok {
			httpx.Error(w, http.StatusUnauthorized, "unauthorized", "sign in to continue")
			return
		}
		if a.Via != actor.ViaSession || a.UserID == "" || a.OrgID == "" {
			httpx.Error(w, http.StatusForbidden, "forbidden", "a user session is required")
			return
		}
		next(w, r, a)
	}
}

func writeErr(w http.ResponseWriter, err error) {
	var ae *apiError
	switch {
	case errors.As(err, &ae):
		httpx.Error(w, ae.status, ae.code, ae.message)
	case errors.Is(err, store.ErrNotFound):
		httpx.Error(w, http.StatusNotFound, "not_found", "resource not found")
	default:
		httpx.Error(w, http.StatusInternalServerError, "internal", "something went wrong")
	}
}

// nullableString distinguishes omitted, explicit JSON null, and a string value.
type nullableString struct {
	set   bool
	valid bool
	value string
}

func (n *nullableString) UnmarshalJSON(data []byte) error {
	n.set = true
	if string(data) == "null" {
		n.valid = false
		n.value = ""
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	n.valid = true
	n.value = s
	return nil
}

// handleUpdateProfile changes the signed-in user's display name only.
// Verified email addresses are never modified by profile edits.
func (s *Service) handleUpdateProfile(w http.ResponseWriter, r *http.Request, a actor.Actor) {
	var req struct {
		Name string `json:"name"`
	}
	if !httpx.ReadJSON(w, r, &req) {
		return
	}
	name, err := cleanName(req.Name)
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_name", err.Error())
		return
	}

	ctx := r.Context()
	var user User
	err = s.db.InTx(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE users SET display_name = ? WHERE id = ?`, name, a.UserID)
		if err != nil {
			return fmt.Errorf("orgs: updating display name: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return store.ErrNotFound
		}
		user, err = readUser(ctx, tx, a.UserID, a.OrgID, a.Role)
		return err
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"user": user})
}

func (s *Service) handleGetOrganisation(w http.ResponseWriter, r *http.Request, a actor.Actor) {
	org, err := readOrganisation(r.Context(), s.db, a.OrgID)
	if err != nil {
		writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"organisation": org})
}

func (s *Service) handleUpdateOrganisation(w http.ResponseWriter, r *http.Request, a actor.Actor) {
	if !a.CanManage() {
		httpx.Error(w, http.StatusForbidden, "forbidden", "only owners and admins can update organisation settings")
		return
	}
	var req struct {
		Name        *string        `json:"name"`
		BrandColor  *string        `json:"brand_color"`
		LogoDataURL nullableString `json:"logo_data_url"`
	}
	if !httpx.ReadJSON(w, r, &req) {
		return
	}

	var (
		newName  string
		setName  bool
		newColor string
		setColor bool
		newLogo  *string
		setLogo  bool
	)
	if req.Name != nil {
		var err error
		newName, err = cleanName(*req.Name)
		if err != nil {
			httpx.Error(w, http.StatusBadRequest, "invalid_name", "organisation "+err.Error())
			return
		}
		setName = true
	}
	if req.BrandColor != nil {
		var err error
		newColor, err = validateBrandColor(*req.BrandColor)
		if err != nil {
			httpx.Error(w, http.StatusBadRequest, "invalid_brand_color", err.Error())
			return
		}
		setColor = true
	}
	if req.LogoDataURL.set {
		setLogo = true
		if req.LogoDataURL.valid {
			validated, err := validateLogoDataURL(req.LogoDataURL.value)
			if err != nil {
				httpx.Error(w, http.StatusBadRequest, "invalid_logo", err.Error())
				return
			}
			newLogo = &validated
		}
	}

	ctx := r.Context()
	now := s.now()
	var org Organisation
	err := s.db.InTx(ctx, func(tx *store.Tx) error {
		if err := lockOrg(ctx, tx, a.OrgID); err != nil {
			return err
		}
		role, err := readMembershipRole(ctx, tx, a.OrgID, a.UserID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return &apiError{http.StatusForbidden, "forbidden", "only owners and admins can update organisation settings"}
			}
			return err
		}
		if role != "owner" && role != "admin" {
			return &apiError{http.StatusForbidden, "forbidden", "only owners and admins can update organisation settings"}
		}

		org, err = readOrganisation(ctx, tx, a.OrgID)
		if err != nil {
			return err
		}
		if setName {
			org.Name = newName
		}
		if setColor {
			org.BrandColor = newColor
		}
		if setLogo {
			org.LogoDataURL = newLogo
		}

		var logoArg any
		if org.LogoDataURL != nil {
			logoArg = *org.LogoDataURL
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE organizations SET name = ?, brand_color = ?, logo_data_url = ? WHERE id = ?`,
			org.Name, org.BrandColor, logoArg, a.OrgID); err != nil {
			return fmt.Errorf("orgs: updating organisation: %w", err)
		}
		return recordAuditEvent(ctx, tx, a.OrgID, a.UserID, "", "organisation.updated", map[string]any{
			"name_changed":        setName,
			"brand_color_changed": setColor,
			"logo_changed":        setLogo,
		}, now)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"organisation": org})
}

func (s *Service) handleListMembers(w http.ResponseWriter, r *http.Request, a actor.Actor) {
	ctx := r.Context()
	now := s.now()
	members := []Member{}

	rows, err := s.db.QueryContext(ctx, `
		SELECT u.id, u.display_name, u.email, m.role, m.created_at
		FROM memberships m
		JOIN users u ON u.id = m.user_id
		WHERE m.org_id = ?
		ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END, m.created_at, u.id`,
		a.OrgID)
	if err != nil {
		writeErr(w, fmt.Errorf("orgs: listing members: %w", err))
		return
	}
	for rows.Next() {
		var (
			m     Member
			email sql.NullString
		)
		if err := rows.Scan(&m.ID, &m.Name, &email, &m.Role, &m.JoinedAt); err != nil {
			rows.Close()
			writeErr(w, fmt.Errorf("orgs: scanning member: %w", err))
			return
		}
		m.Email = email.String
		m.Status = "active"
		members = append(members, m)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		writeErr(w, fmt.Errorf("orgs: listing members: %w", err))
		return
	}
	rows.Close()

	invRows, err := s.db.QueryContext(ctx, `
		SELECT id, name, email, role, created_at
		FROM invites
		WHERE org_id = ? AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > ?
		ORDER BY created_at, id`,
		a.OrgID, now)
	if err != nil {
		writeErr(w, fmt.Errorf("orgs: listing pending invites: %w", err))
		return
	}
	defer invRows.Close()
	for invRows.Next() {
		var m Member
		if err := invRows.Scan(&m.ID, &m.Name, &m.Email, &m.Role, &m.JoinedAt); err != nil {
			writeErr(w, fmt.Errorf("orgs: scanning invite: %w", err))
			return
		}
		m.Status = "invited"
		members = append(members, m)
	}
	if err := invRows.Err(); err != nil {
		writeErr(w, fmt.Errorf("orgs: listing pending invites: %w", err))
		return
	}

	httpx.JSON(w, http.StatusOK, map[string]any{"members": members})
}

func (s *Service) handleUpdateMember(w http.ResponseWriter, r *http.Request, a actor.Actor) {
	if !a.CanManage() {
		httpx.Error(w, http.StatusForbidden, "forbidden", "only owners and admins can change member roles")
		return
	}
	var req struct {
		Role string `json:"role"`
	}
	if !httpx.ReadJSON(w, r, &req) {
		return
	}
	if req.Role != "admin" && req.Role != "member" {
		httpx.Error(w, http.StatusBadRequest, "invalid_role", "role must be admin or member")
		return
	}

	targetID := r.PathValue("id")
	ctx := r.Context()
	now := s.now()
	var updated Member
	err := s.db.InTx(ctx, func(tx *store.Tx) error {
		if err := lockOrg(ctx, tx, a.OrgID); err != nil {
			return err
		}
		callerRole, err := readMembershipRole(ctx, tx, a.OrgID, a.UserID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return &apiError{http.StatusForbidden, "forbidden", "only owners and admins can change member roles"}
			}
			return err
		}
		if callerRole != "owner" && callerRole != "admin" {
			return &apiError{http.StatusForbidden, "forbidden", "only owners and admins can change member roles"}
		}

		targetRole, err := readMembershipRole(ctx, tx, a.OrgID, targetID)
		if err != nil {
			return err
		}
		if targetID == a.UserID {
			return &apiError{http.StatusForbidden, "cannot_change_own_role", "you cannot change your own role"}
		}
		if targetRole == "owner" {
			return &apiError{http.StatusForbidden, "cannot_change_owner", "the owner's role cannot be changed; transfer ownership instead"}
		}
		if req.Role == "admin" && callerRole != "owner" {
			return &apiError{http.StatusForbidden, "owner_required", "only the organisation owner can make admins"}
		}

		if targetRole != req.Role {
			if _, err := tx.ExecContext(ctx,
				`UPDATE memberships SET role = ? WHERE org_id = ? AND user_id = ?`,
				req.Role, a.OrgID, targetID); err != nil {
				return fmt.Errorf("orgs: updating member role: %w", err)
			}
			if err := recordAuditEvent(ctx, tx, a.OrgID, a.UserID, targetID, "member.role_updated", map[string]any{
				"from": targetRole,
				"to":   req.Role,
			}, now); err != nil {
				return err
			}
		}

		updated, err = readMember(ctx, tx, a.OrgID, targetID)
		return err
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"member": updated})
}

func (s *Service) handleRemoveMember(w http.ResponseWriter, r *http.Request, a actor.Actor) {
	if !a.CanManage() {
		httpx.Error(w, http.StatusForbidden, "forbidden", "only owners and admins can remove members")
		return
	}

	targetID := r.PathValue("id")
	ctx := r.Context()
	now := s.now()
	err := s.db.InTx(ctx, func(tx *store.Tx) error {
		if err := lockOrg(ctx, tx, a.OrgID); err != nil {
			return err
		}
		callerRole, err := readMembershipRole(ctx, tx, a.OrgID, a.UserID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return &apiError{http.StatusForbidden, "forbidden", "only owners and admins can remove members"}
			}
			return err
		}
		if callerRole != "owner" && callerRole != "admin" {
			return &apiError{http.StatusForbidden, "forbidden", "only owners and admins can remove members"}
		}

		targetRole, err := readMembershipRole(ctx, tx, a.OrgID, targetID)
		if err != nil {
			return err
		}
		if targetRole == "owner" {
			if callerRole != "owner" {
				return &apiError{http.StatusForbidden, "forbidden", "only an owner can remove an owner"}
			}
			var ownerCount int
			if err := tx.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM memberships WHERE org_id = ? AND role = 'owner'`, a.OrgID).
				Scan(&ownerCount); err != nil {
				return fmt.Errorf("orgs: counting owners: %w", err)
			}
			if ownerCount <= 1 {
				return &apiError{http.StatusConflict, "last_owner", "cannot remove the last owner of the organisation"}
			}
		}
		if targetID == a.UserID {
			return &apiError{http.StatusForbidden, "cannot_remove_self", "you cannot remove yourself from the organisation"}
		}

		if _, err := tx.ExecContext(ctx,
			`DELETE FROM memberships WHERE org_id = ? AND user_id = ?`, a.OrgID, targetID); err != nil {
			return fmt.Errorf("orgs: removing membership: %w", err)
		}

		// Sessions are per user rather than per organisation: delete them only if the
		// user has no membership in any other organisation.
		var remaining int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM memberships WHERE user_id = ?`, targetID).
			Scan(&remaining); err != nil {
			return fmt.Errorf("orgs: checking remaining memberships: %w", err)
		}
		sessionsDeleted := false
		if remaining == 0 {
			if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, targetID); err != nil {
				return fmt.Errorf("orgs: deleting user sessions: %w", err)
			}
			sessionsDeleted = true
		}

		return recordAuditEvent(ctx, tx, a.OrgID, a.UserID, targetID, "member.removed", map[string]any{
			"role":             targetRole,
			"sessions_deleted": sessionsDeleted,
		}, now)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) handleTransferOwnership(w http.ResponseWriter, r *http.Request, a actor.Actor) {
	if a.Role != "owner" {
		httpx.Error(w, http.StatusForbidden, "forbidden", "only the organisation owner can transfer ownership")
		return
	}
	var req struct {
		MemberID string `json:"member_id"`
	}
	if !httpx.ReadJSON(w, r, &req) {
		return
	}
	targetID := strings.TrimSpace(req.MemberID)
	if targetID == "" {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "member_id is required")
		return
	}

	ctx := r.Context()
	now := s.now()
	var newOwner Member
	err := s.db.InTx(ctx, func(tx *store.Tx) error {
		if err := lockOrg(ctx, tx, a.OrgID); err != nil {
			return err
		}
		callerRole, err := readMembershipRole(ctx, tx, a.OrgID, a.UserID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return &apiError{http.StatusForbidden, "forbidden", "only the organisation owner can transfer ownership"}
			}
			return err
		}
		if callerRole != "owner" {
			return &apiError{http.StatusForbidden, "forbidden", "only the organisation owner can transfer ownership"}
		}

		targetRole, err := readMembershipRole(ctx, tx, a.OrgID, targetID)
		if err != nil {
			return err
		}
		if targetID == a.UserID || targetRole == "owner" {
			return &apiError{http.StatusConflict, "already_owner", "that member is already an owner"}
		}

		if _, err := tx.ExecContext(ctx,
			`UPDATE memberships SET role = 'owner' WHERE org_id = ? AND user_id = ?`, a.OrgID, targetID); err != nil {
			return fmt.Errorf("orgs: promoting new owner: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE memberships SET role = 'admin' WHERE org_id = ? AND user_id = ?`, a.OrgID, a.UserID); err != nil {
			return fmt.Errorf("orgs: demoting previous owner: %w", err)
		}
		if err := recordAuditEvent(ctx, tx, a.OrgID, a.UserID, targetID, "organisation.ownership_transferred", map[string]any{
			"from_user_id": a.UserID,
			"to_user_id":   targetID,
			"previous_to":  targetRole,
		}, now); err != nil {
			return err
		}
		newOwner, err = readMember(ctx, tx, a.OrgID, targetID)
		return err
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"member": newOwner})
}

func readUser(ctx context.Context, q store.Querier, userID, orgID, fallbackRole string) (User, error) {
	var (
		u     User
		email sql.NullString
		role  sql.NullString
	)
	err := q.QueryRowContext(ctx, `
		SELECT u.id, u.display_name, u.email, u.created_at,
		  COALESCE((SELECT i.issuer FROM identities i WHERE i.user_id = u.id ORDER BY i.created_at LIMIT 1), ''),
		  COALESCE((SELECT i.subject FROM identities i WHERE i.user_id = u.id ORDER BY i.created_at LIMIT 1), ''),
		  EXISTS (SELECT 1 FROM passkeys k WHERE k.user_id = u.id),
		  (SELECT m.role FROM memberships m WHERE m.org_id = ? AND m.user_id = u.id)
		FROM users u WHERE u.id = ?`, orgID, userID).
		Scan(&u.ID, &u.Name, &email, &u.CreatedAt, &u.Issuer, &u.Subject, &u.HasPasskey, &role)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, store.ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("orgs: reading user: %w", err)
	}
	u.Email = email.String
	if role.Valid {
		u.Role = role.String
	} else {
		u.Role = fallbackRole
	}
	return u, nil
}

func readOrganisation(ctx context.Context, q store.Querier, orgID string) (Organisation, error) {
	var (
		org  Organisation
		logo sql.NullString
	)
	err := q.QueryRowContext(ctx,
		`SELECT id, name, brand_color, logo_data_url FROM organizations WHERE id = ?`, orgID).
		Scan(&org.ID, &org.Name, &org.BrandColor, &logo)
	if errors.Is(err, sql.ErrNoRows) {
		return Organisation{}, store.ErrNotFound
	}
	if err != nil {
		return Organisation{}, fmt.Errorf("orgs: reading organisation: %w", err)
	}
	if logo.Valid {
		v := logo.String
		org.LogoDataURL = &v
	}
	return org, nil
}

func readMembershipRole(ctx context.Context, q store.Querier, orgID, userID string) (string, error) {
	var role string
	err := q.QueryRowContext(ctx,
		`SELECT role FROM memberships WHERE org_id = ? AND user_id = ?`, orgID, userID).
		Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		return "", store.ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("orgs: reading membership: %w", err)
	}
	return role, nil
}

func readMember(ctx context.Context, q store.Querier, orgID, userID string) (Member, error) {
	var (
		m        Member
		email    sql.NullString
		joinedAt time.Time
	)
	err := q.QueryRowContext(ctx, `
		SELECT u.id, u.display_name, u.email, m.role, m.created_at
		FROM memberships m
		JOIN users u ON u.id = m.user_id
		WHERE m.org_id = ? AND m.user_id = ?`, orgID, userID).
		Scan(&m.ID, &m.Name, &email, &m.Role, &joinedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Member{}, store.ErrNotFound
	}
	if err != nil {
		return Member{}, fmt.Errorf("orgs: reading member: %w", err)
	}
	m.Email = email.String
	m.Status = "active"
	m.JoinedAt = joinedAt
	return m, nil
}
