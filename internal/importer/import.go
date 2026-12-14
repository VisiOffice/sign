package importer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/store"
)

// Options identifies the destination backend and optional verified-email trust. InviteBaseURL
// enables transactional invite email through the install's outbox when SMTP is configured.
type Options struct {
	DryRun, TrustEmails    bool
	OrgMap                 map[string]string
	Backend, InviteBaseURL string
}

type Report struct {
	DryRun       bool           `json:"dry_run"`
	Planned      map[string]int `json:"planned"`
	Created      map[string]int `json:"created"`
	Skipped      map[string]int `json:"skipped"`
	Unreferenced []string       `json:"unreferenced_blobs,omitempty"`
	Unconfirmed  []string       `json:"unconfirmed_blobs,omitempty"`
}

type object struct {
	key, file, digest, mime string
	data                    []byte
	size                    int64
}
type operation func(context.Context, *store.Tx) error
type group struct {
	org           organization
	id            string
	rows          []operation
	objects       []object
	counts        map[string]int
	checkContacts bool
}

func (g *group) insert(query string, args ...any) {
	g.rows = append(g.rows, func(ctx context.Context, tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, query, args...)
		return err
	})
}

type legacy struct{ kind, id string }
type mapping struct {
	source, parent, id string
	planned            bool
}
type plan struct {
	*Export
	opts     Options
	ctx      context.Context
	db       *store.DB
	ids      map[legacy]mapping
	groups   map[string]*group
	report   Report
	problems issues
	now      time.Time
}

// Apply plans against a migrated database, and uploads to the raw backend before each
// organisation transaction. Blob registry rows, mappings and application rows commit together.
func (e *Export) Apply(ctx context.Context, db *store.DB, backend blob.Store, opts Options) (Report, error) {
	p := plan{Export: e, ctx: ctx, db: db, opts: opts, groups: map[string]*group{}, ids: map[legacy]mapping{}, now: store.Now(),
		report: Report{DryRun: opts.DryRun, Planned: map[string]int{}, Created: map[string]int{}, Skipped: map[string]int{}}}
	err := p.prepare()
	for _, g := range p.groups {
		for k, n := range g.counts {
			p.report.Planned[k] += n
		}
	}
	if err != nil || opts.DryRun {
		return p.report, err
	}
	if backend == nil || opts.Backend == "" {
		return p.report, errors.New("missing import blob backend")
	}
	for _, org := range e.orgs {
		g := p.groups[org.ID]
		for _, obj := range g.objects {
			written, err := e.upload(ctx, backend, obj)
			if written {
				p.report.Unreferenced = append(p.report.Unreferenced, obj.key)
			}
			if err != nil {
				if errors.Is(err, errUnconfirmedUpload) {
					p.report.Unconfirmed = append(p.report.Unconfirmed, obj.key)
				}
				return p.report, fmt.Errorf("organization %s, blob %s: %w", org.ID, obj.key, err)
			}
		}
		if len(g.rows) > 0 {
			rowsWritten := false
			if err := db.InTx(ctx, func(tx *store.Tx) error {
				// SQLite already takes its writer lock at BEGIN. On Postgres acquire both
				// locks in the same order before checking the non-unique email indexes.
				if g.checkContacts && tx.Dialect() == store.Postgres {
					if _, err := tx.ExecContext(ctx, "LOCK TABLE users, invites IN SHARE ROW EXCLUSIVE MODE"); err != nil {
						return err
					}
				}
				for _, op := range g.rows {
					if err := op(ctx, tx); err != nil {
						return err
					}
				}
				rowsWritten = true
				return nil
			}); err != nil {
				if rowsWritten {
					p.report.Unconfirmed = p.report.Unreferenced
					p.report.Unreferenced = nil
					return p.report, fmt.Errorf("organization %s: commit could not be confirmed; check the legacy mappings before retrying", org.ID)
				}
				// Driver details can include row values, including webhook secrets and invite tokens.
				return p.report, fmt.Errorf("organization %s: destination transaction failed; check constraints, concurrent imports and database availability", org.ID)
			}
		}
		p.report.Unreferenced = nil
		for k, n := range g.counts {
			p.report.Created[k] += n
		}
	}
	return p.report, nil
}

var errUnconfirmedUpload = errors.New("blob backend did not confirm the upload")

func (e *Export) upload(ctx context.Context, s blob.Store, o object) (bool, error) {
	var r io.Reader = bytes.NewReader(o.data)
	if o.file != "" {
		f, err := os.Open(filepath.Join(e.dir, o.file))
		if err != nil {
			return false, err
		}
		defer f.Close()
		r = f
	}
	info, err := s.Put(ctx, o.key, r, o.mime)
	if err != nil {
		if errors.Is(err, blob.ErrExists) {
			return false, blob.ErrExists
		}
		return false, errUnconfirmedUpload
	}
	if info.SHA256 != o.digest || info.Size != o.size {
		return true, errors.New("uploaded content failed verification")
	}
	if err := s.Lock(ctx, o.key); err != nil {
		return true, errors.New("blob lock failed")
	}
	return true, nil
}

func (p *plan) loadIDs() error {
	rows, err := p.db.QueryContext(p.ctx, "SELECT kind,legacy_id,source,parent,new_id FROM legacy_ids")
	if err != nil {
		return errors.New("reading legacy_ids: run visisign migrate on the destination first")
	}
	defer rows.Close()
	for rows.Next() {
		var k legacy
		var m mapping
		if err := rows.Scan(&k.kind, &k.id, &m.source, &m.parent, &m.id); err != nil {
			return err
		}
		p.ids[k] = m
	}
	return rows.Err()
}
func (p *plan) exists(query string, args ...any) bool {
	var ok bool
	if err := p.db.QueryRowContext(p.ctx, "SELECT EXISTS ("+query+")", args...).Scan(&ok); err != nil {
		p.problems.add("destination lookup failed")
		return false
	}
	return ok
}
func (p *plan) existing(kind, old, parent string) (string, bool) {
	m, ok := p.ids[legacy{kind, old}]
	if ok && (m.source != p.manifest.Source || m.parent != parent) {
		p.problems.add("%s %s already belongs to another source or parent", kind, old)
	}
	if ok && !m.planned {
		p.report.Skipped[kind]++
	}
	return m.id, ok
}

const insertID = "INSERT INTO legacy_ids (kind,legacy_id,source,parent,new_id) VALUES (?,?,?,?,?)"

func (p *plan) remember(g *group, kind, old, parent, id string) {
	p.ids[legacy{kind, old}] = mapping{source: p.manifest.Source, parent: parent, id: id, planned: true}
	g.insert(insertID, kind, old, p.manifest.Source, parent, id)
	g.counts[kind]++
}

func (p *plan) prepare() error {
	if err := p.loadIDs(); err != nil {
		return err
	}
	slugs := map[string]bool{}
	targets := map[string]bool{}
	for _, o := range p.orgs {
		g := &group{org: o, counts: map[string]int{}}
		p.groups[o.ID] = g
		id, ok := p.existing("organization", o.ID, "")
		target := p.opts.OrgMap[o.ID]
		switch {
		case ok:
			g.id = id
			if target != "" && id != target {
				p.problems.add("organization %s: different existing mapping", o.ID)
			}
			if !p.exists("SELECT 1 FROM organizations WHERE id=?", id) {
				p.problems.add("organization %s: mapped destination is missing", o.ID)
			}
		case target != "":
			g.id = target
			if !p.exists("SELECT 1 FROM organizations WHERE id=?", target) {
				p.problems.add("organization %s: --org-map destination missing", o.ID)
			}
			p.remember(g, "organization", o.ID, "", target)
			delete(g.counts, "organization")
			g.counts["org_map"]++
		default:
			g.id = store.NewID()
			if slugs[o.Slug] || p.exists("SELECT 1 FROM organizations WHERE slug=?", o.Slug) {
				p.problems.add("organization %s: slug in use; specify --org-map or a free slug", o.ID)
			}
			slugs[o.Slug] = true
			g.insert("INSERT INTO organizations(id,name,slug,created_at) VALUES(?,?,?,?)", g.id, o.Name, o.Slug, o.CreatedAt.UTC())
			p.remember(g, "organization", o.ID, "", g.id)
		}
		if targets[g.id] {
			p.problems.add("multiple source organizations map to the same destination")
		}
		targets[g.id] = true
	}
	for old := range p.opts.OrgMap {
		if p.groups[old] == nil {
			p.problems.add("--org-map source missing from export")
		}
	}
	p.people()
	for _, e := range p.envelopes {
		p.envelope(e)
	}
	for _, t := range p.templates {
		p.template(t)
	}
	for _, k := range p.keys {
		p.apiKey(k)
	}
	for _, h := range p.hooks {
		p.webhook(h)
	}
	return errors.Join(p.problems...)
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (p *plan) addObject(g *group, o object) string {
	o.key = "imports/" + store.NewID()
	if o.file != "" {
		st, err := os.Stat(filepath.Join(p.dir, o.file))
		if err != nil {
			p.problems.add("verified PDF snapshot missing")
			return ""
		}
		o.size = st.Size()
	} else {
		o.size = int64(len(o.data))
		o.digest = digest(o.data)
	}
	g.objects = append(g.objects, o)
	g.insert("INSERT INTO blobs(id,backend,key,sha256,size,content_type,created_at,locked_at) VALUES(?,?,?,?,?,?,?,?)", store.NewID(), p.opts.Backend, o.key, o.digest, o.size, o.mime, p.now, p.now)
	g.counts["blob"]++
	return o.key
}
