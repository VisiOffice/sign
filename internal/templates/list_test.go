package templates_test

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/envelope"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
	"github.com/VisiOffice/sign/internal/templates"
)

// TestGoAPI drives List, Get and CreateEnvelope as the public API and MCP server do.
func TestGoAPI(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		ctx := t.Context()
		disk, err := blob.NewDisk(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		s := templates.New(db, envelope.New(db, blob.Tracked(disk, "disk", store.BlobRegistry{DB: db})))
		doc := f.uploadPDF("Lease.pdf")
		var ids []string
		for _, name := range []string{"Lease", "NDA", "Lease renewal"} {
			tmpl := tmplResponse(t, f.json(http.MethodPost, "/api/templates", map[string]any{
				"name": name, "document_id": doc.ID,
				"roles":  []map[string]any{{"name": "Tenant", "default_name": "Tia Tenant", "default_email": "tia@example.test"}, {"name": "Landlord"}},
				"fields": []map[string]any{{"role": "Tenant", "type": "signature", "page": 1, "x": 0.1, "y": 0.1, "width": 0.3, "height": 0.05, "required": true}, {"role": "Landlord", "type": "signature", "page": 2, "x": 0.1, "y": 0.1, "width": 0.3, "height": 0.05, "required": true}},
			}, http.StatusCreated))
			ids = append(ids, strings.TrimPrefix(tmpl.ID, "tmpl_"))
		}
		f.json(http.MethodPost, "/api/templates/tmpl_"+ids[1]+"/archive", nil, http.StatusOK)
		a := f.actor

		got, err := s.Get(ctx, a, ids[0])
		if err != nil || got.ID != "tmpl_"+ids[0] || len(got.Roles) != 2 || len(got.Fields) != 2 {
			t.Fatal(got, err)
		}
		if _, err := s.Get(ctx, actor.Actor{OrgID: "elsewhere", UserID: "other-user", Via: actor.ViaSession}, ids[0]); !errors.Is(err, sql.ErrNoRows) {
			t.Fatal("another organisation read the template", err)
		}

		list, err := s.List(ctx, a, templates.ListOptions{})
		if err != nil || list.Total != 2 || len(list.Templates) != 2 || list.Templates[0].ID != "tmpl_"+ids[2] || len(list.Templates[0].Roles) != 2 {
			t.Fatal(list, err)
		}
		list, err = s.List(ctx, a, templates.ListOptions{IncludeArchived: true, Limit: 2})
		if err != nil || list.Total != 3 || len(list.Templates) != 2 || list.NextCursor == nil {
			t.Fatal(list, err)
		}
		list, err = s.List(ctx, a, templates.ListOptions{IncludeArchived: true, Limit: 2, Cursor: *list.NextCursor})
		if err != nil || len(list.Templates) != 1 || list.Templates[0].ID != "tmpl_"+ids[0] || list.NextCursor != nil {
			t.Fatal(list, err)
		}
		list, err = s.List(ctx, a, templates.ListOptions{Query: "LEASE", Page: 2, Limit: 1})
		if err != nil || list.Total != 2 || len(list.Templates) != 1 || list.Templates[0].ID != "tmpl_"+ids[0] || list.NextCursor != nil {
			t.Fatal(list, err)
		}
		for _, bad := range []templates.ListOptions{{Limit: 101}, {Page: -1}, {Page: 1, Cursor: "tmpl_x"}, {Cursor: "x"}} {
			var v templates.ValidationError
			if _, err := s.List(ctx, a, bad); !errors.As(err, &v) {
				t.Fatalf("%+v: %v", bad, err)
			}
		}

		_, err = s.CreateEnvelope(ctx, a, ids[0], templates.EnvelopeRequest{})
		var v templates.ValidationError
		if !errors.As(err, &v) {
			t.Fatal("created without the landlord", err)
		}
		e, err := s.CreateEnvelope(ctx, a, ids[0], templates.EnvelopeRequest{
			Roles: []templates.RoleMapping{{Role: "landlord", Name: "Lou Landlord", Email: "lou@example.test"}}, Send: true,
		})
		if err != nil || e.Status != "waiting" || e.Title != "Lease" || len(e.Signers) != 2 || e.Signers[0].Email != "tia@example.test" {
			t.Fatal(e, err)
		}
		var state templates.StateError
		if _, err := s.CreateEnvelope(ctx, a, ids[1], templates.EnvelopeRequest{Roles: []templates.RoleMapping{{Role: "Landlord", Name: "L", Email: "l@example.test"}}}); !errors.As(err, &state) {
			t.Fatal("used an archived template", err)
		}
	})
}
