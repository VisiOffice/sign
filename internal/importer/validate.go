package importer

import (
	"context"
	"net/mail"
	"net/netip"
	"net/url"
	"strings"

	"github.com/VisiOffice/sign/internal/webhook"
)

func (e *Export) validate(p *issues) {
	orgs := map[string]bool{}
	owners := map[string]map[string]bool{}
	seen := map[string]map[string]bool{}
	unique := func(kind, id string) {
		if seen[kind] == nil {
			seen[kind] = map[string]bool{}
		}
		if seen[kind][id] {
			p.add("duplicate %s identifier", kind)
		}
		seen[kind][id] = true
	}
	for _, o := range e.orgs {
		unique("organization", o.ID)
		orgs[o.ID] = true
	}
	for i := range e.users {
		u := &e.users[i]
		u.Email = strings.ToLower(u.Email)
		unique("user", u.ID)
		if !emailOK(u.Email) {
			p.add("users %s: invalid email", u.ID)
		}
		owners[u.ID] = map[string]bool{}
		for _, m := range u.Memberships {
			if !orgs[m.Org] || owners[u.ID][m.Org] {
				p.add("users %s: unknown or duplicate membership", u.ID)
			}
			owners[u.ID][m.Org] = true
		}
	}
	checkOwner := func(kind string, r owned) {
		unique(kind, r.ID)
		if !orgs[r.Org] {
			p.add("%s %s: unknown organization", kind, r.ID)
		}
		if r.Creator != "" && !owners[r.Creator][r.Org] {
			p.add("%s %s: creator must belong to organization", kind, r.ID)
		}
	}
	for _, v := range e.envelopes {
		checkOwner("envelope", v.owned)
		e.checkDocuments(v.ID, v.Documents, v.Status == "completed", p)
		members := map[string]bool{}
		for _, s := range v.Signers {
			unique("signer", s.ID)
			members[s.ID] = true
			if !emailOK(s.Email) {
				p.add("envelope %s: invalid signer email", v.ID)
			}
		}
		checkFields(v.ID, v.Fields, v.Documents, members, false, p)
	}
	for id := range e.events {
		if !seen["envelope"][id] {
			p.add("audit: unknown envelope %s", id)
		}
	}
	for _, t := range e.templates {
		checkOwner("template", t.owned)
		e.checkDocuments(t.ID, t.Documents, false, p)
		roles := map[string]bool{}
		names := map[string]bool{}
		for _, r := range t.Roles {
			name := strings.ToLower(r.Name)
			if roles[r.ID] || names[name] {
				p.add("template %s: duplicate role", t.ID)
			}
			roles[r.ID] = true
			names[name] = true
		}
		checkFields(t.ID, t.Fields, t.Documents, roles, true, p)
	}
	for _, k := range e.keys {
		checkOwner("api_key", k.owned)
		unique("API key digest", k.SHA256)
	}
	for _, h := range e.hooks {
		checkOwner("webhook", h.owned)
		u, err := url.Parse(h.URL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
			p.add("webhook %s: invalid HTTPS endpoint", h.ID)
			continue
		}
		// Literal IPs need no DNS lookup. Delivery checks the actual destination again at dial time.
		if _, err := netip.ParseAddr(u.Hostname()); err == nil {
			if webhook.NewClient(webhook.Options{}).CheckURL(context.Background(), h.URL) != nil {
				p.add("webhook %s: blocked endpoint address", h.ID)
			}
		}
	}
}

func emailOK(s string) bool {
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s && !strings.ContainsAny(s, " \t\r\n<>,;\"")
}
func (e *Export) checkDocuments(id string, d documents, completed bool, p *issues) {
	if (d.Signed != nil) != completed || (d.Certificate != nil) != completed {
		p.add("%s: signed PDF and certificate belong to completed envelopes and both are required", id)
	}
	for _, r := range []*fileRef{&d.Original, d.Signed, d.Certificate} {
		if r != nil && (e.manifest.Files[r.File] != r.SHA256 || r.File != "files/"+r.SHA256+".pdf") {
			p.add("%s: invalid PDF reference or digest", id)
		}
	}
}
func checkFields(id string, fields []field, d documents, assignees map[string]bool, template bool, p *issues) {
	ids := map[string]bool{}
	for _, f := range fields {
		if ids[f.ID] {
			p.add("%s: duplicate field id", id)
		}
		ids[f.ID] = true
		if f.Page > len(d.Pages) || f.Rect.X+f.Rect.Width > 1 || f.Rect.Y+f.Rect.Height > 1 {
			p.add("%s field %s: outside page bounds", id, f.ID)
		}
		if template && !assignees[f.Role] || f.Signer != "" && !assignees[f.Signer] {
			p.add("%s field %s: unknown assignee", id, f.ID)
		}
	}
}
