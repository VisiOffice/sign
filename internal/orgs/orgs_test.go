package orgs_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/orgs"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
)

type fixture struct {
	t   *testing.T
	db  *store.DB
	svc *orgs.Service
	mux *http.ServeMux

	orgID       string
	otherOrgID  string
	owner       actor.Actor
	admin       actor.Actor
	admin2      actor.Actor
	member      actor.Actor
	otherMember actor.Actor
}

func newFixture(t *testing.T, db *store.DB) *fixture {
	t.Helper()
	f := &fixture{
		t:   t,
		db:  db,
		svc: orgs.New(db),
		mux: http.NewServeMux(),
	}
	f.svc.Routes(f.mux)

	f.orgID = f.seedOrg("Northstar Legal", "northstar")
	f.otherOrgID = f.seedOrg("Other Corp", "other-corp")

	ownerID := f.seedUser("Claire Owner", "claire@northstar.test", true)
	adminID := f.seedUser("Devon Admin", "devon@northstar.test", true)
	admin2ID := f.seedUser("Elena Admin", "elena@northstar.test", true)
	memberID := f.seedUser("Frank Member", "frank@northstar.test", true)
	otherID := f.seedUser("Grace Other", "grace@other.test", true)

	base := store.Now().Add(-10 * time.Minute)
	f.seedMembership(f.orgID, ownerID, "owner", base)
	f.seedMembership(f.orgID, adminID, "admin", base.Add(time.Minute))
	f.seedMembership(f.orgID, admin2ID, "admin", base.Add(2*time.Minute))
	f.seedMembership(f.orgID, memberID, "member", base.Add(3*time.Minute))
	f.seedMembership(f.otherOrgID, otherID, "owner", base)

	f.owner = actor.Actor{UserID: ownerID, OrgID: f.orgID, Role: "owner", Via: actor.ViaSession}
	f.admin = actor.Actor{UserID: adminID, OrgID: f.orgID, Role: "admin", Via: actor.ViaSession}
	f.admin2 = actor.Actor{UserID: admin2ID, OrgID: f.orgID, Role: "admin", Via: actor.ViaSession}
	f.member = actor.Actor{UserID: memberID, OrgID: f.orgID, Role: "member", Via: actor.ViaSession}
	f.otherMember = actor.Actor{UserID: otherID, OrgID: f.otherOrgID, Role: "owner", Via: actor.ViaSession}
	return f
}

func (f *fixture) seedOrg(name, slug string) string {
	f.t.Helper()
	id := store.NewID()
	if _, err := f.db.ExecContext(context.Background(),
		`INSERT INTO organizations (id, name, slug, created_at) VALUES (?, ?, ?, ?)`,
		id, name, slug, store.Now()); err != nil {
		f.t.Fatalf("seed org: %v", err)
	}
	return id
}

func (f *fixture) seedUser(name, email string, verified bool) string {
	f.t.Helper()
	id := store.NewID()
	now := store.Now()
	if _, err := f.db.ExecContext(context.Background(),
		`INSERT INTO users (id, display_name, email, email_verified, created_at) VALUES (?, ?, ?, ?, ?)`,
		id, name, email, verified, now); err != nil {
		f.t.Fatalf("seed user: %v", err)
	}
	if _, err := f.db.ExecContext(context.Background(),
		`INSERT INTO identities (user_id, issuer, subject, created_at) VALUES (?, 'visisign', ?, ?)`,
		id, id, now); err != nil {
		f.t.Fatalf("seed identity: %v", err)
	}
	return id
}

func (f *fixture) seedMembership(orgID, userID, role string, joinedAt time.Time) {
	f.t.Helper()
	if _, err := f.db.ExecContext(context.Background(),
		`INSERT INTO memberships (org_id, user_id, role, created_at) VALUES (?, ?, ?, ?)`,
		orgID, userID, role, joinedAt.UTC().Truncate(time.Microsecond)); err != nil {
		f.t.Fatalf("seed membership: %v", err)
	}
}

func (f *fixture) seedSession(userID string) string {
	f.t.Helper()
	var b [32]byte
	_, _ = rand.Read(b[:])
	sum := sha256.Sum256(b[:])
	sid := hex.EncodeToString(sum[:])
	now := store.Now()
	if _, err := f.db.ExecContext(context.Background(),
		`INSERT INTO sessions (id, user_id, created_at, last_seen_at, expires_at) VALUES (?, ?, ?, ?, ?)`,
		sid, userID, now, now, now.Add(time.Hour)); err != nil {
		f.t.Fatalf("seed session: %v", err)
	}
	return sid
}

func (f *fixture) seedInvite(orgID, name, email, role string, expiresAt time.Time, acceptedAt, revokedAt *time.Time) string {
	f.t.Helper()
	id := store.NewID()
	now := store.Now()
	if _, err := f.db.ExecContext(context.Background(),
		`INSERT INTO invites (id, org_id, email, name, role, created_at, expires_at, accepted_at, revoked_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, orgID, email, name, role, now, expiresAt.UTC().Truncate(time.Microsecond), acceptedAt, revokedAt); err != nil {
		f.t.Fatalf("seed invite: %v", err)
	}
	return id
}

func (f *fixture) do(a *actor.Actor, method, path string, body any) *httptest.ResponseRecorder {
	f.t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			f.t.Fatalf("encode body: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if a != nil {
		req = req.WithContext(actor.With(req.Context(), *a))
	}
	rec := httptest.NewRecorder()
	f.mux.ServeHTTP(rec, req)
	return rec
}

func decodeJSON[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	return out
}

func makePNGDataURL(t *testing.T, w, h int) string {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.Set(x, y, color.RGBA{R: 30, G: 64, B: 175, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())
}

func makeJPEGDataURL(t *testing.T, w, h int) string {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.Set(x, y, color.RGBA{R: 15, G: 118, B: 110, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 80}); err != nil {
		t.Fatalf("encode jpeg: %v", err)
	}
	return "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())
}

func makeOversizePNGDataURL(t *testing.T) string {
	t.Helper()
	// Noise image does not compress, easily exceeding 200 KiB.
	const w, h = 300, 300
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	_, _ = rand.Read(img.Pix)
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode oversize png: %v", err)
	}
	if buf.Len() <= orgs.MaxLogoBytes {
		t.Fatalf("expected > %d bytes, got %d", orgs.MaxLogoBytes, buf.Len())
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())
}

func TestAuthGuards(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := newFixture(t, db)
		apiKey := actor.Actor{OrgID: f.orgID, Role: "admin", Via: actor.ViaAPIKey, KeyID: store.NewID()}

		endpoints := []struct {
			method string
			path   string
			body   any
		}{
			{http.MethodPatch, "/api/settings/profile", map[string]any{"name": "X"}},
			{http.MethodGet, "/api/settings/organisation", nil},
			{http.MethodPatch, "/api/settings/organisation", map[string]any{"name": "X"}},
			{http.MethodPost, "/api/settings/organisation/transfer", map[string]any{"member_id": f.admin.UserID}},
			{http.MethodGet, "/api/settings/members", nil},
			{http.MethodPatch, "/api/settings/members/" + f.member.UserID, map[string]any{"role": "admin"}},
			{http.MethodDelete, "/api/settings/members/" + f.member.UserID, nil},
		}

		for _, ep := range endpoints {
			if rec := f.do(nil, ep.method, ep.path, ep.body); rec.Code != http.StatusUnauthorized {
				t.Errorf("%s %s unauthenticated: got %d, want 401", ep.method, ep.path, rec.Code)
			}
			if rec := f.do(&apiKey, ep.method, ep.path, ep.body); rec.Code != http.StatusForbidden {
				t.Errorf("%s %s api key: got %d, want 403", ep.method, ep.path, rec.Code)
			}
		}
	})
}

func TestProfileUpdate(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := newFixture(t, db)

		for _, tc := range []struct {
			label string
			act   actor.Actor
			name  string
		}{
			{"owner", f.owner, "Claire Updated"},
			{"admin", f.admin, "Devon Updated"},
			{"member", f.member, "Frank Updated"},
		} {
			rec := f.do(&tc.act, http.MethodPatch, "/api/settings/profile", map[string]any{"name": "  " + tc.name + "  "})
			if rec.Code != http.StatusOK {
				t.Fatalf("%s profile patch: got %d (%s)", tc.label, rec.Code, rec.Body.String())
			}
			got := decodeJSON[struct {
				User orgs.User `json:"user"`
			}](t, rec)
			if got.User.ID != tc.act.UserID || got.User.Name != tc.name || got.User.Role != tc.act.Role || got.User.Issuer != "visisign" {
				t.Fatalf("%s unexpected user: %+v", tc.label, got.User)
			}
		}

		// Profile edit cannot change email (rejected as unknown field, and DB email stays untouched).
		rec := f.do(&f.member, http.MethodPatch, "/api/settings/profile", map[string]any{
			"name":  "Sneaky",
			"email": "attacker@evil.test",
		})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("email in profile patch: got %d, want 400", rec.Code)
		}
		var email string
		var verified bool
		if err := db.QueryRowContext(context.Background(),
			`SELECT email, email_verified FROM users WHERE id = ?`, f.member.UserID).Scan(&email, &verified); err != nil {
			t.Fatal(err)
		}
		if email != "frank@northstar.test" || !verified {
			t.Fatalf("email modified: %q verified=%v", email, verified)
		}

		// Empty and overly long names rejected.
		if rec := f.do(&f.member, http.MethodPatch, "/api/settings/profile", map[string]any{"name": "   \t\n  "}); rec.Code != http.StatusBadRequest {
			t.Fatalf("empty name: got %d, want 400", rec.Code)
		}
		if rec := f.do(&f.member, http.MethodPatch, "/api/settings/profile", map[string]any{"name": strings.Repeat("a", orgs.MaxNameRunes+1)}); rec.Code != http.StatusBadRequest {
			t.Fatalf("long name: got %d, want 400", rec.Code)
		}
	})
}

func TestOrganisationGetAndPatch(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := newFixture(t, db)

		// Owner, admin, and member can all GET organisation settings.
		for _, act := range []actor.Actor{f.owner, f.admin, f.member} {
			rec := f.do(&act, http.MethodGet, "/api/settings/organisation", nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET org (%s): got %d (%s)", act.Role, rec.Code, rec.Body.String())
			}
			got := decodeJSON[struct {
				Organisation orgs.Organisation `json:"organisation"`
			}](t, rec)
			if got.Organisation.ID != f.orgID || got.Organisation.Name != "Northstar Legal" || got.Organisation.BrandColor != "" || got.Organisation.LogoDataURL != nil {
				t.Fatalf("unexpected org: %+v", got.Organisation)
			}
		}

		// Member cannot PATCH organisation settings.
		if rec := f.do(&f.member, http.MethodPatch, "/api/settings/organisation", map[string]any{"name": "Nope"}); rec.Code != http.StatusForbidden {
			t.Fatalf("member PATCH org: got %d, want 403", rec.Code)
		}

		// Owner updates name, brand colour (normalised to lower-case), and PNG logo.
		pngURL := makePNGDataURL(t, 16, 16)
		rec := f.do(&f.owner, http.MethodPatch, "/api/settings/organisation", map[string]any{
			"name":          "Northstar LLP",
			"brand_color":   "#1E40AF",
			"logo_data_url": pngURL,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("owner PATCH org: got %d (%s)", rec.Code, rec.Body.String())
		}
		got := decodeJSON[struct {
			Organisation orgs.Organisation `json:"organisation"`
		}](t, rec)
		if got.Organisation.Name != "Northstar LLP" || got.Organisation.BrandColor != "#1e40af" || got.Organisation.LogoDataURL == nil || *got.Organisation.LogoDataURL != pngURL {
			t.Fatalf("unexpected updated org: %+v", got.Organisation)
		}

		// Admin updates logo to JPEG while omitting name & brand_color (preserved).
		jpegURL := makeJPEGDataURL(t, 16, 16)
		rec = f.do(&f.admin, http.MethodPatch, "/api/settings/organisation", map[string]any{
			"logo_data_url": jpegURL,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("admin PATCH org jpeg: got %d (%s)", rec.Code, rec.Body.String())
		}
		got = decodeJSON[struct {
			Organisation orgs.Organisation `json:"organisation"`
		}](t, rec)
		if got.Organisation.Name != "Northstar LLP" || got.Organisation.BrandColor != "#1e40af" || got.Organisation.LogoDataURL == nil || *got.Organisation.LogoDataURL != jpegURL {
			t.Fatalf("partial patch did not preserve fields: %+v", got.Organisation)
		}

		// Clearing logo via explicit null and clearing brand colour via "".
		rec = f.do(&f.owner, http.MethodPatch, "/api/settings/organisation", map[string]any{
			"brand_color":   "",
			"logo_data_url": nil,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("clear logo/colour: got %d (%s)", rec.Code, rec.Body.String())
		}
		got = decodeJSON[struct {
			Organisation orgs.Organisation `json:"organisation"`
		}](t, rec)
		if got.Organisation.BrandColor != "" || got.Organisation.LogoDataURL != nil {
			t.Fatalf("expected cleared colour and logo: %+v", got.Organisation)
		}

		// Brand colour validation.
		for _, badColor := range []string{"#fff", "1e40af", "#zzzzzz", "#1e40af00", "red", "#1e40af; color: red"} {
			rec := f.do(&f.owner, http.MethodPatch, "/api/settings/organisation", map[string]any{"brand_color": badColor})
			if rec.Code != http.StatusBadRequest {
				t.Errorf("bad color %q: got %d, want 400", badColor, rec.Code)
			}
		}
	})
}

func TestLogoValidation(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := newFixture(t, db)
		validPNG := makePNGDataURL(t, 8, 8)
		validJPEG := makeJPEGDataURL(t, 8, 8)
		pngPayload := strings.TrimPrefix(validPNG, "data:image/png;base64,")
		jpegPayload := strings.TrimPrefix(validJPEG, "data:image/jpeg;base64,")

		cases := []struct {
			name string
			url  string
		}{
			{"empty string", ""},
			{"plain url", "https://example.com/logo.png"},
			{"svg data url", "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`))},
			{"gif data url", "data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7"},
			{"bad base64", "data:image/png;base64,!!!not-base64!!!"},
			{"whitespace in base64", "data:image/png;base64," + pngPayload[:4] + "\n" + pngPayload[4:]},
			{"not an image (png)", "data:image/png;base64," + base64.StdEncoding.EncodeToString([]byte("hello world not a png"))},
			{"not an image (jpeg)", "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString([]byte("hello world not a jpeg"))},
			{"mime mismatch jpeg-as-png", "data:image/png;base64," + jpegPayload},
			{"mime mismatch png-as-jpeg", "data:image/jpeg;base64," + pngPayload},
			{"truncated png", "data:image/png;base64," + base64.StdEncoding.EncodeToString([]byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"))},
			{"oversize png", makeOversizePNGDataURL(t)},
		}

		for _, tc := range cases {
			rec := f.do(&f.owner, http.MethodPatch, "/api/settings/organisation", map[string]any{"logo_data_url": tc.url})
			if rec.Code != http.StatusBadRequest {
				t.Errorf("%s: got %d (%s), want 400", tc.name, rec.Code, rec.Body.String())
			}
		}
	})
}

func TestListMembersAndPendingInvites(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := newFixture(t, db)
		now := store.Now()
		past := now.Add(-time.Hour)
		future := now.Add(24 * time.Hour)

		pendingID := f.seedInvite(f.orgID, "Priya Pending", "priya@northstar.test", "member", future, nil, nil)
		// Should NOT appear: expired, accepted, revoked, or other-org invites.
		f.seedInvite(f.orgID, "Expired", "expired@northstar.test", "member", past, nil, nil)
		f.seedInvite(f.orgID, "Accepted", "accepted@northstar.test", "member", future, &now, nil)
		f.seedInvite(f.orgID, "Revoked", "revoked@northstar.test", "admin", future, nil, &now)
		f.seedInvite(f.otherOrgID, "Other Org Invite", "other@other.test", "member", future, nil, nil)

		for _, act := range []actor.Actor{f.owner, f.admin, f.member} {
			rec := f.do(&act, http.MethodGet, "/api/settings/members", nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET members (%s): got %d (%s)", act.Role, rec.Code, rec.Body.String())
			}
			got := decodeJSON[struct {
				Members []orgs.Member `json:"members"`
			}](t, rec)
			// 4 active members + 1 pending invite = 5.
			if len(got.Members) != 5 {
				t.Fatalf("(%s) got %d members, want 5: %+v", act.Role, len(got.Members), got.Members)
			}
			if got.Members[0].ID != f.owner.UserID || got.Members[0].Role != "owner" || got.Members[0].Status != "active" {
				t.Fatalf("first member = %+v, want owner", got.Members[0])
			}
			last := got.Members[4]
			if last.ID != pendingID || last.Status != "invited" || last.Email != "priya@northstar.test" || last.Role != "member" {
				t.Fatalf("last entry = %+v, want pending invite", last)
			}
			for _, m := range got.Members {
				if m.ID == f.otherMember.UserID {
					t.Fatalf("leaked cross-org member: %+v", m)
				}
			}
		}
	})
}

func TestUpdateMemberRoles(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := newFixture(t, db)
		inviteID := f.seedInvite(f.orgID, "Pending", "p@northstar.test", "member", store.Now().Add(time.Hour), nil, nil)

		// Member cannot change roles.
		if rec := f.do(&f.member, http.MethodPatch, "/api/settings/members/"+f.admin.UserID, map[string]any{"role": "member"}); rec.Code != http.StatusForbidden {
			t.Fatalf("member patch role: got %d, want 403", rec.Code)
		}

		// Invalid role rejected.
		if rec := f.do(&f.owner, http.MethodPatch, "/api/settings/members/"+f.member.UserID, map[string]any{"role": "owner"}); rec.Code != http.StatusBadRequest {
			t.Fatalf("role=owner: got %d, want 400", rec.Code)
		}

		// Self-demotion refused for both owner and admin.
		if rec := f.do(&f.owner, http.MethodPatch, "/api/settings/members/"+f.owner.UserID, map[string]any{"role": "admin"}); rec.Code != http.StatusForbidden {
			t.Fatalf("owner self-demotion: got %d, want 403", rec.Code)
		}
		if rec := f.do(&f.admin, http.MethodPatch, "/api/settings/members/"+f.admin.UserID, map[string]any{"role": "member"}); rec.Code != http.StatusForbidden {
			t.Fatalf("admin self-demotion: got %d, want 403", rec.Code)
		}

		// Admin cannot change the owner's role.
		if rec := f.do(&f.admin, http.MethodPatch, "/api/settings/members/"+f.owner.UserID, map[string]any{"role": "member"}); rec.Code != http.StatusForbidden {
			t.Fatalf("admin demote owner: got %d, want 403", rec.Code)
		}

		// Admin cannot promote a member to admin (only owners can make admins).
		if rec := f.do(&f.admin, http.MethodPatch, "/api/settings/members/"+f.member.UserID, map[string]any{"role": "admin"}); rec.Code != http.StatusForbidden {
			t.Fatalf("admin promote member: got %d, want 403", rec.Code)
		}

		// Admin can demote another admin to member.
		rec := f.do(&f.admin, http.MethodPatch, "/api/settings/members/"+f.admin2.UserID, map[string]any{"role": "member"})
		if rec.Code != http.StatusOK {
			t.Fatalf("admin demote admin2: got %d (%s)", rec.Code, rec.Body.String())
		}
		got := decodeJSON[struct {
			Member orgs.Member `json:"member"`
		}](t, rec)
		if got.Member.Role != "member" {
			t.Fatalf("got role %q, want member", got.Member.Role)
		}

		// Owner can promote member to admin and demote back to member.
		rec = f.do(&f.owner, http.MethodPatch, "/api/settings/members/"+f.member.UserID, map[string]any{"role": "admin"})
		if rec.Code != http.StatusOK {
			t.Fatalf("owner promote member: got %d (%s)", rec.Code, rec.Body.String())
		}
		got = decodeJSON[struct {
			Member orgs.Member `json:"member"`
		}](t, rec)
		if got.Member.Role != "admin" {
			t.Fatalf("got role %q, want admin", got.Member.Role)
		}

		rec = f.do(&f.owner, http.MethodPatch, "/api/settings/members/"+f.member.UserID, map[string]any{"role": "member"})
		if rec.Code != http.StatusOK {
			t.Fatalf("owner demote member: got %d (%s)", rec.Code, rec.Body.String())
		}

		// Cross-org member ID and pending invite ID return 404.
		if rec := f.do(&f.owner, http.MethodPatch, "/api/settings/members/"+f.otherMember.UserID, map[string]any{"role": "member"}); rec.Code != http.StatusNotFound {
			t.Fatalf("cross-org patch: got %d, want 404", rec.Code)
		}
		if rec := f.do(&f.owner, http.MethodPatch, "/api/settings/members/"+inviteID, map[string]any{"role": "admin"}); rec.Code != http.StatusNotFound {
			t.Fatalf("invite id patch: got %d, want 404", rec.Code)
		}
	})
}

func TestRemoveMemberAndSessions(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := newFixture(t, db)
		ctx := context.Background()

		// Member cannot remove anyone.
		if rec := f.do(&f.member, http.MethodDelete, "/api/settings/members/"+f.admin2.UserID, nil); rec.Code != http.StatusForbidden {
			t.Fatalf("member delete: got %d, want 403", rec.Code)
		}

		// Admin cannot remove owner.
		if rec := f.do(&f.admin, http.MethodDelete, "/api/settings/members/"+f.owner.UserID, nil); rec.Code != http.StatusForbidden {
			t.Fatalf("admin delete owner: got %d, want 403", rec.Code)
		}

		// Admin cannot remove themselves.
		if rec := f.do(&f.admin, http.MethodDelete, "/api/settings/members/"+f.admin.UserID, nil); rec.Code != http.StatusForbidden {
			t.Fatalf("admin delete self: got %d, want 403", rec.Code)
		}

		// Last-owner protection: sole owner cannot be removed.
		ownerSession := f.seedSession(f.owner.UserID)
		if rec := f.do(&f.owner, http.MethodDelete, "/api/settings/members/"+f.owner.UserID, nil); rec.Code != http.StatusConflict {
			t.Fatalf("delete last owner: got %d (%s), want 409", rec.Code, rec.Body.String())
		}
		if countSessions(t, db, f.owner.UserID) != 1 || ownerSession == "" {
			t.Fatalf("owner session was unexpectedly deleted")
		}

		// Cross-org ID returns 404 and does not affect the other org's membership or sessions.
		f.seedSession(f.otherMember.UserID)
		if rec := f.do(&f.owner, http.MethodDelete, "/api/settings/members/"+f.otherMember.UserID, nil); rec.Code != http.StatusNotFound {
			t.Fatalf("cross-org delete: got %d, want 404", rec.Code)
		}
		if countSessions(t, db, f.otherMember.UserID) != 1 {
			t.Fatalf("cross-org user session was deleted")
		}

		// Single-org user: removing membership deletes all of their sessions.
		f.seedSession(f.member.UserID)
		f.seedSession(f.member.UserID)
		if rec := f.do(&f.admin, http.MethodDelete, "/api/settings/members/"+f.member.UserID, nil); rec.Code != http.StatusNoContent {
			t.Fatalf("admin delete single-org member: got %d (%s)", rec.Code, rec.Body.String())
		}
		if n := countSessions(t, db, f.member.UserID); n != 0 {
			t.Fatalf("single-org removed user still has %d sessions, want 0", n)
		}

		// Multi-org user: removing membership in org 1 keeps their sessions intact.
		f.seedMembership(f.otherOrgID, f.admin2.UserID, "member", store.Now())
		f.seedSession(f.admin2.UserID)
		if rec := f.do(&f.owner, http.MethodDelete, "/api/settings/members/"+f.admin2.UserID, nil); rec.Code != http.StatusNoContent {
			t.Fatalf("owner delete multi-org member: got %d (%s)", rec.Code, rec.Body.String())
		}
		if n := countSessions(t, db, f.admin2.UserID); n != 1 {
			t.Fatalf("multi-org removed user has %d sessions, want 1", n)
		}
		// Now remove them from the second org too -> sessions must be deleted.
		if rec := f.do(&f.otherMember, http.MethodDelete, "/api/settings/members/"+f.admin2.UserID, nil); rec.Code != http.StatusNoContent {
			t.Fatalf("other org delete last membership: got %d (%s)", rec.Code, rec.Body.String())
		}
		if n := countSessions(t, db, f.admin2.UserID); n != 0 {
			t.Fatalf("user with no remaining memberships has %d sessions, want 0", n)
		}

		// Verify audit events were recorded for removals.
		var auditCount int
		if err := db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM org_audit_events WHERE org_id = ? AND event_type = 'member.removed'`, f.orgID).
			Scan(&auditCount); err != nil {
			t.Fatal(err)
		}
		if auditCount != 2 {
			t.Fatalf("member.removed audit count = %d, want 2", auditCount)
		}
	})
}

func TestTransferOwnership(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := newFixture(t, db)
		ctx := context.Background()

		// Non-owners cannot transfer ownership.
		if rec := f.do(&f.admin, http.MethodPost, "/api/settings/organisation/transfer", map[string]any{"member_id": f.admin.UserID}); rec.Code != http.StatusForbidden {
			t.Fatalf("admin transfer: got %d, want 403", rec.Code)
		}
		if rec := f.do(&f.member, http.MethodPost, "/api/settings/organisation/transfer", map[string]any{"member_id": f.member.UserID}); rec.Code != http.StatusForbidden {
			t.Fatalf("member transfer: got %d, want 403", rec.Code)
		}

		// Empty member_id rejected.
		if rec := f.do(&f.owner, http.MethodPost, "/api/settings/organisation/transfer", map[string]any{"member_id": ""}); rec.Code != http.StatusBadRequest {
			t.Fatalf("empty member_id: got %d, want 400", rec.Code)
		}

		// Transferring to cross-org member returns 404.
		if rec := f.do(&f.owner, http.MethodPost, "/api/settings/organisation/transfer", map[string]any{"member_id": f.otherMember.UserID}); rec.Code != http.StatusNotFound {
			t.Fatalf("cross-org transfer: got %d, want 404", rec.Code)
		}

		// Transferring to self returns 409.
		if rec := f.do(&f.owner, http.MethodPost, "/api/settings/organisation/transfer", map[string]any{"member_id": f.owner.UserID}); rec.Code != http.StatusConflict {
			t.Fatalf("self transfer: got %d, want 409", rec.Code)
		}

		// Owner transfers ownership to member.
		rec := f.do(&f.owner, http.MethodPost, "/api/settings/organisation/transfer", map[string]any{"member_id": f.member.UserID})
		if rec.Code != http.StatusOK {
			t.Fatalf("owner transfer: got %d (%s)", rec.Code, rec.Body.String())
		}
		got := decodeJSON[struct {
			Member orgs.Member `json:"member"`
		}](t, rec)
		if got.Member.ID != f.member.UserID || got.Member.Role != "owner" {
			t.Fatalf("unexpected transfer result: %+v", got.Member)
		}

		// Former owner is now admin; new owner is owner.
		var oldRole, newRole string
		if err := db.QueryRowContext(ctx, `SELECT role FROM memberships WHERE org_id = ? AND user_id = ?`, f.orgID, f.owner.UserID).Scan(&oldRole); err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRowContext(ctx, `SELECT role FROM memberships WHERE org_id = ? AND user_id = ?`, f.orgID, f.member.UserID).Scan(&newRole); err != nil {
			t.Fatal(err)
		}
		if oldRole != "admin" || newRole != "owner" {
			t.Fatalf("roles after transfer: old=%q new=%q, want admin/owner", oldRole, newRole)
		}

		// Even with a stale owner actor claim, former owner can no longer transfer ownership.
		if rec := f.do(&f.owner, http.MethodPost, "/api/settings/organisation/transfer", map[string]any{"member_id": f.admin.UserID}); rec.Code != http.StatusForbidden {
			t.Fatalf("former owner stale transfer: got %d, want 403", rec.Code)
		}
	})
}

func TestMailBranding(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := newFixture(t, db)
		ctx := context.Background()

		// Missing org returns store.ErrNotFound.
		if _, err := f.svc.MailBranding(ctx, "missing-org"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("missing org err = %v, want store.ErrNotFound", err)
		}

		// Default branding before colour is configured.
		b, err := f.svc.MailBranding(ctx, f.orgID)
		if err != nil {
			t.Fatal(err)
		}
		if b.OrganizationName != "Northstar Legal" || b.AccentColor != "" {
			t.Fatalf("default branding = %+v", b)
		}

		// Update org name and colour, then verify MailBranding and mail template rendering.
		rec := f.do(&f.owner, http.MethodPatch, "/api/settings/organisation", map[string]any{
			"name":        "Northstar Partners",
			"brand_color": "#0f766e",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("patch org: %d (%s)", rec.Code, rec.Body.String())
		}

		b, err = orgs.MailBranding(ctx, db, f.orgID)
		if err != nil {
			t.Fatal(err)
		}
		if b.OrganizationName != "Northstar Partners" || b.AccentColor != "#0f766e" {
			t.Fatalf("updated branding = %+v", b)
		}

		msg, err := mail.Invite(mail.InviteData{
			To:        mail.Address{Email: "new@northstar.test"},
			Branding:  b,
			AcceptURL: "https://sign.example.test/auth/invite?token=test",
			ExpiresAt: store.Now().Add(24 * time.Hour),
		})
		if err != nil {
			t.Fatalf("render invite mail: %v", err)
		}
		if !strings.Contains(msg.HTML, "Northstar Partners") || !strings.Contains(msg.HTML, "#0f766e") {
			t.Fatalf("rendered mail missing branding: %s", msg.HTML)
		}
	})
}

func countSessions(t *testing.T, db *store.DB, userID string) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM sessions WHERE user_id = ?`, userID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
