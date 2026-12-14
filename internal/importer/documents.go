package importer

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/store"
)

func (p *plan) pdf(g *group, f fileRef) string {
	return p.addObject(g, object{file: f.File, digest: f.SHA256, mime: "application/pdf"})
}

func (p *plan) document(g *group, title, creator string, at time.Time, d documents) (string, string) {
	doc, version := store.NewID(), store.NewID()
	key := p.pdf(g, d.Original)
	sizes, _ := json.Marshal(d.Pages)
	g.insert("INSERT INTO documents(id,org_id,title,source_kind,created_by,created_at) VALUES(?,?,?,'pdf',?,?)", doc, g.id, title, creator, at.UTC())
	g.insert("INSERT INTO document_versions(id,document_id,blob_key,sha256,page_count,page_sizes,created_at) VALUES(?,?,?,?,?,?,?)", version, doc, key, d.Original.SHA256, len(d.Pages), string(sizes), at.UTC())
	g.counts["document"]++
	return doc, version
}
func (p *plan) envelope(e envelope) {
	g := p.groups[e.Org]
	if _, ok := p.existing("envelope", e.ID, e.Org); ok {
		return
	}
	id := store.NewID()
	by := p.creator(g, e.Creator)
	doc, version := p.document(g, e.Title, by, e.CreatedAt, e.Documents)
	status := e.Status
	voided := utc(e.VoidedAt)
	var reason any
	updated := e.CreatedAt.UTC()
	for _, t := range []*time.Time{e.SentAt, e.CompletedAt, e.VoidedAt} {
		if t != nil && updated.Before(*t) {
			updated = t.UTC()
		}
	}
	if status == "sent" {
		status = "voided"
		voided = p.now
		reason = "imported unfinished"
		updated = p.now
		g.counts["unfinished_voided"]++
	}
	g.insert(`INSERT INTO envelopes(id,org_id,document_id,document_version_id,created_by,title,message,status,signing_order,created_at,updated_at,sent_at,completed_at,voided_at,void_reason)
  VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, id, g.id, doc, version, by, e.Title, e.Message, status, e.Order, e.CreatedAt.UTC(), updated, utc(e.SentAt), utc(e.CompletedAt), voided, reason)
	p.remember(g, "envelope", e.ID, e.Org, id)
	signers := map[string]string{}
	var observations []any
	for i, s := range e.Signers {
		if _, ok := p.existing("signer", s.ID, e.ID); ok {
			p.problems.add("envelope %s: signer id already mapped", e.ID)
			continue
		}
		sid := store.NewID()
		signers[s.ID] = sid
		g.insert("INSERT INTO signers(id,envelope_id,name,email,role,order_index,status,signed_at,declined_at) VALUES(?,?,?,?,?,?,?,?,?)", sid, id, s.Name, s.Email, s.Role, i+1, s.Status, utc(s.SignedAt), utc(s.DeclinedAt))
		p.remember(g, "signer", s.ID, e.ID, sid)
		if s.IP != "" || s.UserAgent != "" || s.ViewedAt != nil {
			obs := map[string]string{"legacy_id": s.ID, "ip": s.IP, "user_agent": s.UserAgent}
			if s.ViewedAt != nil {
				obs["viewed_at"] = s.ViewedAt.UTC().Format(time.RFC3339Nano)
			}
			observations = append(observations, obs)
		}
	}
	for _, f := range e.Fields {
		var sid any
		if f.Signer != "" {
			sid = signers[f.Signer]
		}
		g.insert(`INSERT INTO fields(id,envelope_id,signer_id,type,page,x,y,width,height,required,label,value,mapping_key) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`, f.ID, id, sid, f.Type, f.Page, f.Rect.X, f.Rect.Y, f.Rect.Width, f.Rect.Height, f.Required, f.Label, f.Value, f.Mapping)
		g.counts["field"]++
	}
	hashes := map[string]string{"original.pdf": e.Documents.Original.SHA256}
	for _, f := range []struct {
		name string
		ref  *fileRef
	}{{"signed.pdf", e.Documents.Signed}, {"certificate.pdf", e.Documents.Certificate}} {
		if f.ref == nil {
			continue
		}
		key := p.pdf(g, *f.ref)
		hashes[f.name] = f.ref.SHA256
		g.insert("INSERT INTO finished_files(envelope_id,filename,blob_key,sha256) VALUES(?,?,?,?)", id, f.name, key, f.ref.SHA256)
	}
	// Assemble an array without re-encoding the opaque JSON lines (numbers and escapes included).
	var b bytes.Buffer
	b.WriteByte('[')
	for i, ev := range p.events[e.ID] {
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(ev)
	}
	b.WriteByte(']')
	key := p.addObject(g, object{mime: "application/json", data: b.Bytes()})
	meta := map[string]any{
		"source":              p.manifest.Source,
		"exported_at":         p.manifest.ExportedAt.UTC().Format(time.RFC3339Nano),
		"legacy_id":           e.ID,
		"legacy_status":       e.Status,
		"file_hashes":         hashes,
		"legacy_audit_key":    key,
		"legacy_audit_sha256": digest(b.Bytes()),
		"signer_observations": observations,
	}
	g.rows = append(g.rows, func(ctx context.Context, tx *store.Tx) error {
		_, err := audit.Append(ctx, audit.InTx(tx), id, audit.Event{Action: "envelope.imported", Actor: audit.Actor{Kind: audit.ActorSystem}, OccurredAt: p.now, Metadata: meta})
		return err
	})
	g.counts["audit_event"]++
}

func (p *plan) template(t template) {
	g := p.groups[t.Org]
	if _, ok := p.existing("template", t.ID, t.Org); ok {
		return
	}
	id := store.NewID()
	by := p.creator(g, t.Creator)
	doc, version := p.document(g, t.Name, by, t.CreatedAt, t.Documents)
	g.insert(`INSERT INTO templates(id,org_id,name,description,document_id,document_version_id,signing_order,created_by,created_at,updated_at)
 VALUES(?,?,?,?,?,?,?,?,?,?)`, id, g.id, t.Name, t.Description, doc, version, t.Order, by, t.CreatedAt.UTC(), t.CreatedAt.UTC())
	p.remember(g, "template", t.ID, t.Org, id)
	roles := map[string]string{}
	for i, r := range t.Roles {
		rid := store.NewID()
		roles[r.ID] = rid
		g.insert("INSERT INTO template_roles(id,template_id,name,order_index) VALUES(?,?,?,?)", rid, id, r.Name, i+1)
		g.counts["template_role"]++
	}
	for _, f := range t.Fields {
		g.insert("INSERT INTO template_fields(id,template_id,role_id,type,page,x,y,width,height,required,label,default_value) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", f.ID, id, roles[f.Role], f.Type, f.Page, f.Rect.X, f.Rect.Y, f.Rect.Width, f.Rect.Height, f.Required, f.Label, f.Value)
		g.counts["template_field"]++
	}
}
