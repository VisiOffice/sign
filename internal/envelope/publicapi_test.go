package envelope

import (
	"errors"
	"testing"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
)

// The additions the public API uses: a field's mapping_key and Service.Document.
func TestMappingKeyAndDocument(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		ctx := t.Context()
		doc, err := f.s.Upload(ctx, f.a, Source{Title: "Lease", PDF: testPDF(t, false)})
		if err != nil {
			t.Fatal(err)
		}
		signers := &[]SignerInput{{ID: "a", Name: "Ann", Email: "ann@example.test", Order: 1}}
		keyed := func(key string) *[]Placement {
			p := field("one", "a", "signature")
			text := field("two", "a", "text")
			text.MappingKey = key
			return &[]Placement{p, text}
		}
		for _, bad := range []string{"Unit", "unit-no", "has space", string(make([]byte, 65))} {
			_, err := f.s.Create(ctx, f.a, doc.ID, "", Patch{Signers: signers, Fields: keyed(bad)}, nil)
			wantErr[ValidationError](t, err)
		}
		e, err := f.s.Create(ctx, f.a, doc.ID, "", Patch{Signers: signers, Fields: keyed("unit_no")}, nil)
		if err != nil {
			t.Fatal(err)
		}
		keys := map[string]string{}
		for _, fl := range e.Fields {
			keys[fl.Type] = fl.MappingKey
		}
		if keys["text"] != "unit_no" || keys["signature"] != "" {
			t.Fatalf("mapping keys %v", keys)
		}

		got, err := f.s.Document(ctx, f.a, doc.ID, "")
		if err != nil || got.ID != doc.ID || got.VersionID != doc.VersionID || len(got.Sizes) != doc.PageCount || got.Sizes[0].Width <= 0 {
			t.Fatalf("document %+v %v", got, err)
		}
		if got, err := f.s.Document(ctx, f.a, doc.ID, doc.VersionID); err != nil || got.VersionID != doc.VersionID {
			t.Fatalf("by version %+v %v", got, err)
		}
		for _, a := range []actor.Actor{{OrgID: "elsewhere", UserID: "x", Via: actor.ViaSession}, {}} {
			if _, err := f.s.Document(ctx, a, doc.ID, ""); !errors.Is(err, store.ErrNotFound) && !missing(err) {
				t.Fatalf("%+v read the document: %v", a, err)
			}
		}
		if _, err := f.s.Document(ctx, f.a, doc.ID, "nope"); !missing(err) && !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("unknown version: %v", err)
		}
	})
}
