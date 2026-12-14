package importer

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/VisiOffice/sign/internal/auth"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/store"
)

// Process memberships in commit order so a shared built-in user exists before later groups
// reference it, regardless of the order in users.jsonl.
func (p *plan) people() {
	type member struct {
		u    *user
		role string
	}
	byOrg := map[string][]member{}
	for i := range p.users {
		u := &p.users[i]
		for _, m := range u.Memberships {
			byOrg[m.Org] = append(byOrg[m.Org], member{u, m.Role})
		}
	}
	builtins := map[string]bool{}
	for _, org := range p.orgs {
		pending := map[string]bool{}
		g := p.groups[org.ID]
		for _, m := range byOrg[org.ID] {
			u := m.u
			pair := org.ID + ":" + u.ID
			if _, ok := p.existing("invite", pair, org.ID); ok {
				continue
			}
			if _, ok := p.existing("membership", pair, org.ID); ok {
				continue
			}
			if !p.opts.TrustEmails || !u.Verified {
				if pending[u.Email] {
					p.problems.add("user %s: another invitation for this email is planned in the same organization", u.ID)
					continue
				}
				pending[u.Email] = true
				p.invite(g, u, m.role, pair)
				continue
			}
			id, exists := p.existing("user", u.ID, "")
			if !exists {
				if builtins[u.Email] {
					p.problems.add("user %s: two new built-in identities would have the same email", u.ID)
				}
				builtins[u.Email] = true
				p.checkContact(g, "SELECT 1 FROM users u JOIN identities i ON i.user_id=u.id WHERE lower(u.email)=? AND i.issuer=?",
					"user "+u.ID+": built-in email already in use", u.Email, auth.BuiltinIssuer)
				id = store.NewID()
				g.insert("INSERT INTO users(id,display_name,email,email_verified,created_at) VALUES(?,?,?,?,?)", id, u.Name, u.Email, true, u.CreatedAt.UTC())
				g.insert("INSERT INTO identities(user_id,issuer,subject,created_at) VALUES(?,?,?,?)", id, auth.BuiltinIssuer, id, u.CreatedAt.UTC())
				p.remember(g, "user", u.ID, "", id)
			}
			g.insert("INSERT INTO memberships(org_id,user_id,role,created_at) VALUES(?,?,?,?)", g.id, id, m.role, u.CreatedAt.UTC())
			p.remember(g, "membership", pair, org.ID, id)
		}
	}
}

// Email alone is never an identity. Repeat the conflict check under the destination write
// lock so two imports cannot create ambiguous built-in logins or competing invitations.
func (p *plan) checkContact(g *group, query, problem string, args ...any) {
	if p.exists(query, args...) {
		p.problems.add("%s", problem)
	}
	g.checkContacts = true
	g.rows = append(g.rows, func(ctx context.Context, tx *store.Tx) error {
		var exists bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS ("+query+")", args...).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return errors.New(problem)
		}
		return nil
	})
}

func (p *plan) invite(g *group, u *user, role, pair string) {
	p.checkContact(g, "SELECT 1 FROM invites WHERE org_id=? AND lower(email)=? AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at>?",
		"user "+u.ID+": destination already has a pending invitation in this organization", g.id, u.Email, p.now)
	id := store.NewID()
	expires := p.now.Add(7 * 24 * time.Hour)
	var hash any
	if p.opts.InviteBaseURL != "" {
		var entropy [32]byte
		rand.Read(entropy[:])
		token := base64.RawURLEncoding.EncodeToString(entropy[:])
		hash = digest([]byte(token))
		msg, err := mail.Invite(mail.InviteData{To: mail.Address{Email: u.Email, Name: u.Name}, Branding: mail.Branding{OrganizationName: g.org.Name},
			Role: role, AcceptURL: strings.TrimRight(p.opts.InviteBaseURL, "/") + "/auth/invite?token=" + token, ExpiresAt: expires})
		if err != nil {
			p.problems.add("user %s: unable to build invitation email", u.ID)
			return
		}
		g.rows = append(g.rows, func(ctx context.Context, tx *store.Tx) error { _, err := mail.Enqueue(ctx, tx, msg); return err })
		g.counts["invite_email"]++
	}
	g.insert("INSERT INTO invites(id,org_id,email,name,role,token_hash,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?)", id, g.id, u.Email, u.Name, role, hash, p.now, expires)
	p.remember(g, "invite", pair, g.org.ID, id)
}

// Legacy history sometimes has no directly assignable creator. Keep those rows attributable
// without granting a membership or manufacturing a sign-in identity.
func (p *plan) creator(g *group, old string) string {
	if old != "" {
		if m, ok := p.ids[legacy{"user", old}]; ok && m.source == p.manifest.Source {
			if _, ok := p.ids[legacy{"membership", g.org.ID + ":" + old}]; ok {
				return m.id
			}
		}
	}
	if m, ok := p.ids[legacy{"import_actor", g.org.ID}]; ok {
		return m.id
	}
	id := store.NewID()
	g.insert("INSERT INTO users(id,display_name,created_at,disabled_at) VALUES(?,?,?,?)", id, "Historical import", p.now, p.now)
	p.remember(g, "import_actor", g.org.ID, g.org.ID, id)
	return id
}

func (p *plan) apiKey(k apiKey) {
	g := p.groups[k.Org]
	if _, ok := p.existing("api_key", k.ID, k.Org); ok {
		return
	}
	if p.exists("SELECT 1 FROM api_keys WHERE hash_kind='sha256' AND hash=?", k.SHA256) {
		p.problems.add("api_key %s: digest already in use", k.ID)
	}
	prefix, last := k.Prefix, k.Last4
	if prefix == "" {
		prefix = "vsk_????????"
	}
	if last == "" {
		last = "????"
	}
	id := store.NewID()
	g.insert(`INSERT INTO api_keys(id,org_id,name,prefix,last4,hash_kind,hash,created_by,created_at,last_used_at,revoked_at)
 VALUES(?,?,?,?,?,'sha256',?,?,?,?,?)`, id, g.id, k.Name, prefix, last, k.SHA256, p.creator(g, k.Creator), k.CreatedAt.UTC(), utc(k.LastUsed), utc(k.Revoked))
	p.remember(g, "api_key", k.ID, k.Org, id)
}

func (p *plan) webhook(h hook) {
	g := p.groups[h.Org]
	if _, ok := p.existing("webhook", h.ID, h.Org); ok {
		return
	}
	events, _ := json.Marshal(h.Events)
	g.rows = append(g.rows, func(ctx context.Context, tx *store.Tx) error {
		var id string
		if err := tx.QueryRowContext(ctx, "INSERT INTO webhook_endpoints(org_id,url,events,secret,created_at) VALUES(?,?,?,?,?) RETURNING id", g.id, h.URL, string(events), h.Secret, h.CreatedAt.UTC()).Scan(&id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, insertID, "webhook", h.ID, p.manifest.Source, h.Org, id)
		return err
	})
	g.counts["webhook"]++
}
func utc(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC()
}
