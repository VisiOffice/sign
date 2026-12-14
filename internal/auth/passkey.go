package auth

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/VisiOffice/sign/internal/httpx"
)

// Challenge cookie names; see the session cookie for the prefix rule.
const (
	challengeCookieSecure = "__Host-visisign-webauthn"
	challengeCookiePlain  = "visisign-webauthn"
)

var errChallenge = errors.New("passkey ceremony expired or not started")

// waUser adapts a user and their passkeys to webauthn.User. The user handle is the user id (a
// UUID: no personal data).
type waUser struct {
	id, name, email string
	creds           []webauthn.Credential
}

func (u *waUser) WebAuthnID() []byte { return []byte(u.id) }
func (u *waUser) WebAuthnName() string {
	if u.email != "" {
		return u.email
	}
	return u.id
}
func (u *waUser) WebAuthnDisplayName() string {
	if u.name != "" {
		return u.name
	}
	return u.WebAuthnName()
}
func (u *waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// loadWAUser reads an active user and their passkeys.
func (a *Auth) loadWAUser(ctx context.Context, userID string) (*waUser, error) {
	u := &waUser{id: userID}
	var email sql.NullString
	err := a.db.QueryRowContext(ctx,
		`SELECT display_name, email FROM users WHERE id = ? AND disabled_at IS NULL
		 AND EXISTS (SELECT 1 FROM identities WHERE user_id=users.id AND issuer=?)
		 AND NOT EXISTS (SELECT 1 FROM identities WHERE user_id=users.id AND issuer<>?)`, userID, BuiltinIssuer, BuiltinIssuer).Scan(&u.name, &email)
	if err != nil {
		return nil, fmt.Errorf("reading user: %w", err)
	}
	u.email = email.String
	rows, err := a.db.QueryContext(ctx, `SELECT id, public_key, attestation_type, attestation_format, transports,
		aaguid, attachment, sign_count, user_present, user_verified, backup_eligible, backup_state
		FROM passkeys WHERE user_id = ? ORDER BY created_at, id`, userID)
	if err != nil {
		return nil, fmt.Errorf("reading passkeys: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			c                   webauthn.Credential
			id, transports, aag string
			attachment          string
			signCount           int64
		)
		if err := rows.Scan(&id, &c.PublicKey, &c.AttestationType, &c.AttestationFormat, &transports, &aag,
			&attachment, &signCount, &c.Flags.UserPresent, &c.Flags.UserVerified,
			&c.Flags.BackupEligible, &c.Flags.BackupState); err != nil {
			return nil, fmt.Errorf("reading passkey: %w", err)
		}
		if c.ID, err = base64.RawURLEncoding.DecodeString(id); err != nil {
			return nil, fmt.Errorf("reading passkey id: %w", err)
		}
		if c.Authenticator.AAGUID, err = hex.DecodeString(aag); err != nil {
			return nil, fmt.Errorf("reading passkey aaguid: %w", err)
		}
		c.Authenticator.SignCount = uint32(signCount)
		c.Authenticator.Attachment = protocol.AuthenticatorAttachment(attachment)
		for t := range strings.SplitSeq(transports, ",") {
			if t != "" {
				c.Transport = append(c.Transport, protocol.AuthenticatorTransport(t))
			}
		}
		u.creds = append(u.creds, c)
	}
	return u, rows.Err()
}

func (a *Auth) challengeCookieName() string {
	if a.secure {
		return challengeCookieSecure
	}
	return challengeCookiePlain
}

// saveChallenge stores a ceremony's session data server side, keyed by a random value in a
// short-lived cookie.
func (a *Auth) saveChallenge(ctx context.Context, w http.ResponseWriter, kind, userID string, sd *webauthn.SessionData) error {
	data, err := json.Marshal(sd)
	if err != nil {
		return fmt.Errorf("encoding challenge: %w", err)
	}
	token, id := newToken()
	now := a.now()
	var uid any
	if userID != "" {
		uid = userID
	}
	if _, err := a.db.ExecContext(ctx,
		`INSERT INTO webauthn_challenges (id, kind, user_id, data, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)`,
		id, kind, uid, string(data), now, now.Add(challengeTTL)); err != nil {
		return fmt.Errorf("storing challenge: %w", err)
	}
	http.SetCookie(w, a.cookie(a.challengeCookieName(), token, challengeTTL))
	return nil
}

// popChallenge takes (and deletes) the ceremony named by the request's challenge cookie. It
// can succeed once per ceremony.
func (a *Auth) popChallenge(ctx context.Context, w http.ResponseWriter, r *http.Request, kind string) (string, webauthn.SessionData, error) {
	var sd webauthn.SessionData
	c, err := r.Cookie(a.challengeCookieName())
	if err != nil || !validToken(c.Value) {
		return "", sd, errChallenge
	}
	http.SetCookie(w, a.cookie(a.challengeCookieName(), "", 0))
	var (
		gotKind, data string
		userID        sql.NullString
		expires       time.Time
	)
	err = a.db.QueryRowContext(ctx,
		"DELETE FROM webauthn_challenges WHERE id = ? RETURNING kind, user_id, data, expires_at", hashToken(c.Value)).
		Scan(&gotKind, &userID, &data, &expires)
	if isNoRows(err) {
		return "", sd, errChallenge
	}
	if err != nil {
		return "", sd, fmt.Errorf("reading challenge: %w", err)
	}
	if gotKind != kind || !a.now().Before(expires) {
		return "", sd, errChallenge
	}
	if err := json.Unmarshal([]byte(data), &sd); err != nil {
		return "", sd, fmt.Errorf("decoding challenge: %w", err)
	}
	return userID.String, sd, nil
}

func (a *Auth) passkeysOff(w http.ResponseWriter) bool {
	if !a.builtin || a.wa == nil {
		httpx.Error(w, http.StatusNotFound, "feature_disabled", "passkeys are not enabled")
		return true
	}
	return false
}

func (a *Auth) handlePasskeyRegisterBegin(w http.ResponseWriter, r *http.Request, p *principal) {
	if a.passkeysOff(w) {
		return
	}
	ctx := r.Context()
	u, err := a.loadWAUser(ctx, p.userID)
	if isNoRows(err) {
		httpx.Error(w, http.StatusForbidden, "forbidden", "passkeys require a built-in account")
		return
	}
	if err != nil {
		a.internalError(w, r, "reading user", err)
		return
	}
	exclude := make([]protocol.CredentialDescriptor, len(u.creds))
	for i, c := range u.creds {
		exclude[i] = c.Descriptor()
	}
	creation, sd, err := a.wa.BeginRegistration(u,
		webauthn.WithExclusions(exclude),
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired))
	if err != nil {
		a.internalError(w, r, "starting passkey registration", err)
		return
	}
	if err := a.saveChallenge(ctx, w, "register", p.userID, sd); err != nil {
		a.internalError(w, r, "starting passkey registration", err)
		return
	}
	httpx.JSON(w, http.StatusOK, creation)
}

func (a *Auth) handlePasskeyRegisterFinish(w http.ResponseWriter, r *http.Request, p *principal) {
	if a.passkeysOff(w) {
		return
	}
	var req struct {
		Credential json.RawMessage `json:"credential"`
		Name       string          `json:"name"`
	}
	if !httpx.ReadJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	userID, sd, err := a.popChallenge(ctx, w, r, "register")
	if errors.Is(err, errChallenge) || (err == nil && userID != p.userID) {
		httpx.Error(w, http.StatusBadRequest, "challenge_invalid", errChallenge.Error())
		return
	}
	if err != nil {
		a.internalError(w, r, "finishing passkey registration", err)
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(req.Credential)
	if err != nil {
		a.passkeyRefused(w, r, "registration", err)
		return
	}
	u, err := a.loadWAUser(ctx, p.userID)
	if isNoRows(err) {
		httpx.Error(w, http.StatusForbidden, "forbidden", "passkeys require a built-in account")
		return
	}
	if err != nil {
		a.internalError(w, r, "reading user", err)
		return
	}
	cred, err := a.wa.CreateCredential(u, sd, parsed)
	if err != nil {
		a.passkeyRefused(w, r, "registration", err)
		return
	}
	name := cleanName(req.Name)
	if name == "" {
		name = "Passkey"
	}
	transports := make([]string, len(cred.Transport))
	for i, t := range cred.Transport {
		transports[i] = string(t)
	}
	id := base64.RawURLEncoding.EncodeToString(cred.ID)
	now := a.now()
	_, err = a.db.ExecContext(ctx, `INSERT INTO passkeys (id, user_id, name, public_key, attestation_type,
		attestation_format, transports, aaguid, attachment, sign_count, user_present, user_verified,
		backup_eligible, backup_state, attestation_object, client_data_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, p.userID, name, cred.PublicKey, cred.AttestationType, cred.AttestationFormat,
		strings.Join(transports, ","), hex.EncodeToString(cred.Authenticator.AAGUID), string(cred.Authenticator.Attachment),
		int64(cred.Authenticator.SignCount), cred.Flags.UserPresent, cred.Flags.UserVerified,
		cred.Flags.BackupEligible, cred.Flags.BackupState, cred.Attestation.Object, cred.Attestation.ClientDataJSON, now)
	if err != nil {
		// Most likely the credential is already registered (to anyone).
		a.log.WarnContext(ctx, "auth: storing passkey", "err", err, "user_id", p.userID)
		httpx.Error(w, http.StatusConflict, "passkey_exists", "this passkey could not be added")
		return
	}
	a.log.InfoContext(ctx, "passkey registered", "user_id", p.userID)
	httpx.JSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"passkey": map[string]any{"id": id, "name": name, "created_at": now},
	})
}

func (a *Auth) handlePasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	if a.passkeysOff(w) {
		return
	}
	if !a.ipLimit.allow("passkey:"+clientIP(r), a.now()) {
		w.Header().Set("Retry-After", "900")
		httpx.Error(w, http.StatusTooManyRequests, "rate_limited", "too many requests: try again later")
		return
	}
	assertion, sd, err := a.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		a.internalError(w, r, "starting passkey sign-in", err)
		return
	}
	if err := a.saveChallenge(r.Context(), w, "login", "", sd); err != nil {
		a.internalError(w, r, "starting passkey sign-in", err)
		return
	}
	httpx.JSON(w, http.StatusOK, assertion)
}

func (a *Auth) handlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	if a.passkeysOff(w) {
		return
	}
	var req struct {
		Credential json.RawMessage `json:"credential"`
	}
	if !httpx.ReadJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	_, sd, err := a.popChallenge(ctx, w, r, "login")
	if errors.Is(err, errChallenge) {
		httpx.Error(w, http.StatusBadRequest, "challenge_invalid", errChallenge.Error())
		return
	}
	if err != nil {
		a.internalError(w, r, "finishing passkey sign-in", err)
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(req.Credential)
	if err != nil {
		a.passkeyRefused(w, r, "sign-in", err)
		return
	}
	user, cred, err := a.wa.ValidatePasskeyLogin(func(_, userHandle []byte) (webauthn.User, error) {
		return a.loadWAUser(ctx, string(userHandle))
	}, sd, parsed)
	if err != nil {
		a.passkeyRefused(w, r, "sign-in", err)
		return
	}
	userID := string(user.WebAuthnID())
	if cred.Authenticator.CloneWarning {
		a.log.WarnContext(ctx, "auth: passkey signature counter went backwards: possible cloned authenticator; sign-in refused",
			"user_id", userID)
		httpx.Error(w, http.StatusUnauthorized, "passkey_refused", "this passkey could not be used")
		return
	}
	if _, err := a.db.ExecContext(ctx, `UPDATE passkeys SET sign_count = ?, user_present = ?, user_verified = ?,
		backup_eligible = ?, backup_state = ?, last_used_at = ? WHERE id = ? AND user_id = ?`,
		int64(cred.Authenticator.SignCount), cred.Flags.UserPresent, cred.Flags.UserVerified,
		cred.Flags.BackupEligible, cred.Flags.BackupState, a.now(),
		base64.RawURLEncoding.EncodeToString(cred.ID), userID); err != nil {
		a.internalError(w, r, "updating passkey", err)
		return
	}
	if err := a.startSession(ctx, w, r, userID, nil); err != nil {
		a.internalError(w, r, "starting session", err)
		return
	}
	me, err := a.meFor(ctx, userID)
	if err != nil {
		a.internalError(w, r, "reading user", err)
		return
	}
	httpx.JSON(w, http.StatusOK, me)
}

// passkeyRefused answers a failed ceremony without detail and logs the library's error kind.
func (a *Auth) passkeyRefused(w http.ResponseWriter, r *http.Request, what string, err error) {
	reason := "unknown"
	var pe *protocol.Error
	if errors.As(err, &pe) {
		reason = pe.Type + ": " + pe.Details
	}
	a.log.InfoContext(r.Context(), "auth: passkey "+what+" refused", "reason", reason)
	httpx.Error(w, http.StatusUnauthorized, "passkey_refused", "the passkey could not be verified")
}

func isNoRows(err error) bool { return errors.Is(err, sql.ErrNoRows) }
