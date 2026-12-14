package templates_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/envelope"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
	"github.com/VisiOffice/sign/internal/templates"
	"github.com/go-pdf/fpdf"
)

type fixture struct {
	t     *testing.T
	db    *store.DB
	mux   *http.ServeMux
	actor actor.Actor
}

func setup(t *testing.T, db *store.DB) *fixture {
	t.Helper()
	disk, err := blob.NewDisk(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	blobs := blob.Tracked(disk, "disk", store.BlobRegistry{DB: db})

	envSvc := envelope.New(db, blobs)
	tmplSvc := templates.New(db, envSvc)
	mux := http.NewServeMux()
	envSvc.Routes(mux)
	tmplSvc.Routes(mux)

	f := &fixture{
		t:     t,
		db:    db,
		mux:   mux,
		actor: actor.Actor{OrgID: "acme", UserID: "sender", Via: actor.ViaSession},
	}
	for _, org := range []string{"acme", "elsewhere"} {
		f.exec("INSERT INTO organizations (id, name, slug, created_at) VALUES (?, ?, ?, ?)", org, org, org, store.Now())
	}
	f.exec("INSERT INTO users (id, display_name, email, email_verified, created_at) VALUES (?, ?, ?, ?, ?)",
		"sender", "Alice Sender", "sender@acme.test", true, store.Now())
	f.exec("INSERT INTO users (id, display_name, email, email_verified, created_at) VALUES (?, ?, ?, ?, ?)",
		"other-user", "Other User", "other@elsewhere.test", true, store.Now())
	return f
}

func (f *fixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.db.ExecContext(f.t.Context(), query, args...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) request(method, path, ct string, body []byte, want int) []byte {
	f.t.Helper()
	r := httptest.NewRequest(method, path, bytes.NewReader(body))
	if ct != "" {
		r.Header.Set("Content-Type", ct)
	}
	if f.actor.OrgID != "" {
		r = r.WithContext(actor.With(f.t.Context(), f.actor))
	}
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, r)
	if w.Code != want {
		f.t.Fatalf("%s %s: got status %d want %d: %.600s", method, path, w.Code, want, w.Body.Bytes())
	}
	return w.Body.Bytes()
}

func (f *fixture) json(method, path string, body any, want int) []byte {
	f.t.Helper()
	var data []byte
	if body != nil {
		var err error
		data, err = json.Marshal(body)
		if err != nil {
			f.t.Fatal(err)
		}
	}
	ct := ""
	if body != nil {
		ct = "application/json"
	}
	return f.request(method, path, ct, data, want)
}

func decode[T any](t *testing.T, data []byte) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("unmarshal %s: %v", string(data), err)
	}
	return v
}

func testPDF(t *testing.T) []byte {
	t.Helper()
	p := fpdf.New("P", "pt", "Letter", "")
	p.AddPage()
	p.SetFont("Helvetica", "", 12)
	p.Text(50, 50, "Lease Agreement - Page 1")
	p.AddPage()
	p.Text(50, 50, "Lease Agreement - Page 2")
	var out bytes.Buffer
	if err := p.Output(&out); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

type uploadedDoc struct {
	ID        string `json:"id"`
	VersionID string `json:"version_id"`
	Title     string `json:"title"`
	Kind      string `json:"source_kind"`
	SHA       string `json:"sha256"`
	PageCount int    `json:"page_count"`
}

func (f *fixture) uploadPDF(filename string) uploadedDoc {
	f.t.Helper()
	body := f.multipartPDF("/api/documents", filename, "", testPDF(f.t), http.StatusCreated)
	return decode[struct {
		Document uploadedDoc `json:"document"`
	}](f.t, body).Document
}

func (f *fixture) multipartPDF(path, filename, name string, pdf []byte, status int) []byte {
	f.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	part, err := mw.CreateFormFile("file", filename)
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := part.Write(pdf); err != nil {
		f.t.Fatal(err)
	}
	if name != "" {
		if err := mw.WriteField("name", name); err != nil {
			f.t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		f.t.Fatal(err)
	}
	return f.request(http.MethodPost, path, mw.FormDataContentType(), buf.Bytes(), status)
}

func (f *fixture) uploadMarkdown(title, md string) uploadedDoc {
	f.t.Helper()
	body := f.json(http.MethodPost, "/api/documents", map[string]string{
		"title":    title,
		"markdown": md,
	}, http.StatusCreated)
	return decode[struct {
		Document uploadedDoc `json:"document"`
	}](f.t, body).Document
}

type envelopeDetail struct {
	ID        string            `json:"id"`
	Title     string            `json:"title"`
	Message   string            `json:"message"`
	Status    string            `json:"status"`
	Order     string            `json:"signing_order"`
	VersionID string            `json:"document_version_id"`
	Signers   []envelope.Signer `json:"signers"`
	Fields    []envelope.Field  `json:"fields"`
}

func tmplResponse(t *testing.T, data []byte) templates.Template {
	t.Helper()
	return decode[struct {
		Template templates.Template `json:"template"`
	}](t, data).Template
}

func envResponse(t *testing.T, data []byte) envelopeDetail {
	t.Helper()
	return decode[struct {
		Envelope envelopeDetail `json:"envelope"`
	}](t, data).Envelope
}

func TestStandaloneUpload(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		sound := testPDF(t)
		upload := func(name string, pdf []byte, status int) []byte {
			return f.multipartPDF("/api/templates", "Source.pdf", name, pdf, status)
		}
		tmpl := tmplResponse(t, upload("Lease", sound, 201))
		path := "/api/templates/" + tmpl.ID
		preview := f.request("GET", path+"/document", "", nil, 200)
		sum := sha256.Sum256(sound)
		if tmpl.Name != "Lease" || tmpl.PageCount != 2 || tmpl.DocumentSHA256 != hex.EncodeToString(sum[:]) || !bytes.Equal(sound, preview) {
			t.Fatal("template did not pin the uploaded PDF", tmpl)
		}

		// Damage the cross-reference offset. The repaired bytes become the pinned version.
		cut := bytes.LastIndex(sound, []byte("startxref"))
		damaged := append(bytes.Clone(sound[:cut]), []byte("startxref\n12\n%%EOF\n")...)
		repaired := tmplResponse(t, upload("Repaired", damaged, 201))
		preview = f.request("GET", "/api/templates/"+repaired.ID+"/document", "", nil, 200)
		sum = sha256.Sum256(preview)
		var report struct {
			Repaired bool   `json:"repaired"`
			Original string `json:"original_sha256"`
		}
		var raw string
		if err := db.QueryRowContext(t.Context(), "SELECT repair_report FROM document_versions WHERE id=?", repaired.DocumentVersionID).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		inputHash := sha256.Sum256(damaged)
		if err := json.Unmarshal([]byte(raw), &report); err != nil || !report.Repaired || report.Original != hex.EncodeToString(inputHash[:]) ||
			repaired.PageCount != 2 || repaired.DocumentSHA256 != hex.EncodeToString(sum[:]) || bytes.Equal(damaged, preview) {
			t.Fatalf("unexpected repaired version: %s, %+v", raw, repaired)
		}

		pdf := fpdf.New("P", "pt", "Letter", "")
		pdf.SetProtection(fpdf.CnProtectPrint, "reader", "owner")
		pdf.AddPage()
		var encrypted bytes.Buffer
		if err := pdf.Output(&encrypted); err != nil {
			t.Fatal(err)
		}
		if body := upload("Encrypted", encrypted.Bytes(), 400); !bytes.Contains(body, []byte("encrypted PDFs")) {
			t.Fatalf("unexpected encryption error: %s", body)
		}
		upload("Oversize", make([]byte, (25<<20)+1), 413)
		upload("", sound, 400)
		var documents, versions, templates, envelopes int
		if err := db.QueryRowContext(t.Context(), `SELECT (SELECT count(*) FROM documents), (SELECT count(*) FROM document_versions),
			(SELECT count(*) FROM templates), (SELECT count(*) FROM envelopes)`).Scan(&documents, &versions, &templates, &envelopes); err != nil {
			t.Fatal(err)
		}
		if documents != 2 || versions != 2 || templates != 2 || envelopes != 0 {
			t.Fatalf("got %d documents, %d versions, %d templates, %d envelopes", documents, versions, templates, envelopes)
		}

		f.actor = actor.Actor{OrgID: "elsewhere", UserID: "other-user", Via: actor.ViaSession}
		f.request("GET", path, "", nil, 404)
		f.request("GET", path+"/document", "", nil, 404)
		f.json("POST", path+"/envelopes", map[string]any{}, 404)
	})
}

func TestPDFTemplateWithTwoRolesAndEnvelopeCreation(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		doc := f.uploadPDF("Lease.pdf")
		defCity := "Austin"

		tmpl := tmplResponse(t, f.json(http.MethodPost, "/api/templates", map[string]any{
			"name":          "Residential Lease",
			"description":   "Standard two-party lease",
			"document_id":   doc.ID,
			"signing_order": "sequential",
			"roles": []map[string]any{
				{"name": "Tenant", "order": 1},
				{"name": "Landlord", "order": 2},
			},
			"fields": []map[string]any{
				{"role": "Tenant", "type": "signature", "page": 1, "x": 0.1, "y": 0.7, "width": 0.3, "height": 0.08, "required": true, "label": "Tenant Sig"},
				{"role": "Tenant", "type": "text", "page": 1, "x": 0.1, "y": 0.5, "width": 0.25, "height": 0.05, "required": false, "label": "City", "validation_pattern": "^[A-Za-z ]+$", "default_value": defCity},
				{"role": "Landlord", "type": "signature", "page": 2, "x": 0.5, "y": 0.8, "width": 0.3, "height": 0.08, "required": true, "label": "Landlord Sig"},
			},
		}, http.StatusCreated))

		if !strings.HasPrefix(tmpl.ID, "tmpl_") {
			t.Fatalf("expected tmpl_ prefix, got %q", tmpl.ID)
		}
		if tmpl.DocumentID != doc.ID || tmpl.DocumentVersionID != doc.VersionID || tmpl.PageCount != 2 || tmpl.SigningOrder != "sequential" {
			t.Fatalf("unexpected template metadata: %+v", tmpl)
		}
		if len(tmpl.Roles) != 2 || tmpl.Roles[0].Name != "Tenant" || tmpl.Roles[1].Name != "Landlord" {
			t.Fatalf("unexpected roles: %+v", tmpl.Roles)
		}
		if len(tmpl.Fields) != 3 {
			t.Fatalf("expected 3 fields, got %d", len(tmpl.Fields))
		}
		if tmpl.Fields[0].DefaultValue == nil || *tmpl.Fields[0].DefaultValue != defCity || tmpl.Fields[0].Pattern != "^[A-Za-z ]+$" {
			t.Fatalf("default value or validation pattern lost: %+v", tmpl.Fields[0])
		}

		// The pinned PDF previews before any envelope uses it.
		f.request(http.MethodGet, "/api/templates/"+tmpl.ID+"/document", "", nil, http.StatusOK)
		// Create a draft envelope (send: false) with role mapping.
		draft := envResponse(t, f.json(http.MethodPost, "/api/templates/"+tmpl.ID+"/envelopes", map[string]any{
			"title":   "123 Main St Lease",
			"cc":      []map[string]string{{"name": "Filing", "email": "filing@example.test"}},
			"message": "Please review and sign",
			"send":    false,
			"roles": []map[string]any{
				{"role": "Tenant", "name": "Jane Tenant", "email": "jane@example.test"},
				{"role": "Landlord", "name": "Bob Landlord", "email": "bob@example.test"},
			},
		}, http.StatusCreated))

		if !strings.HasPrefix(draft.ID, "sr_") || draft.Status != "draft" || draft.Title != "123 Main St Lease" || draft.Message != "Please review and sign" || draft.Order != "sequential" {
			t.Fatalf("unexpected draft envelope: %+v", draft)
		}
		if len(draft.Signers) != 3 || draft.Signers[2].Role != "cc" || draft.Signers[2].Email != "filing@example.test" || len(draft.Fields) != 3 {
			t.Fatalf("expected 2 signers, one CC and 3 fields, got %d and %d", len(draft.Signers), len(draft.Fields))
		}
		signerByRole := map[string]envelope.Signer{}
		for _, s := range draft.Signers {
			signerByRole[s.Role] = s
		}
		if signerByRole["Tenant"].Email != "jane@example.test" || signerByRole["Landlord"].Email != "bob@example.test" {
			t.Fatalf("unexpected signers: %+v", draft.Signers)
		}
		for _, fld := range draft.Fields {
			wantSigner := signerByRole[fld.Role].ID
			if fld.SignerID != wantSigner {
				t.Fatalf("field %s (role %s) mapped to signer %s, want %s", fld.Label, fld.Role, fld.SignerID, wantSigner)
			}
		}

		// Create and immediately send an envelope (send: true) through internal/envelope's send path.
		sent := envResponse(t, f.json(http.MethodPost, "/api/templates/"+tmpl.ID+"/envelopes", map[string]any{
			"message": "Sign now",
			"send":    true,
			"roles": []map[string]any{
				{"role": "tenant", "name": "Jane Tenant", "email": "jane@example.test"}, // case-insensitive role match
				{"role": "Landlord", "name": "Bob Landlord", "email": "bob@example.test"},
			},
		}, http.StatusCreated))

		if sent.Status != "waiting" || sent.Title != "Residential Lease" {
			t.Fatalf("expected sent (waiting) envelope with template title, got %+v", sent)
		}
		// Sequential order: Tenant (order 1) is waiting, Landlord (order 2) is pending.
		if sent.Signers[0].Status != "waiting" || sent.Signers[1].Status != "pending" {
			t.Fatalf("sequential activation did not run via envelope send path: %+v", sent.Signers)
		}

		// Verify audit trail and job enqueue came from internal/envelope.
		events, err := audit.NewSQLStore(db).List(t.Context(), strings.TrimPrefix(sent.ID, "sr_"))
		if err != nil {
			t.Fatal(err)
		}
		if len(events) != 2 || events[0].Action != audit.ActionEnvelopeCreated || events[1].Action != audit.ActionEnvelopeSent {
			t.Fatalf("unexpected audit events: %+v", events)
		}
		if err := audit.Verify(events); err != nil {
			t.Fatalf("audit verify failed: %v", err)
		}
		var jobCount int
		if err := db.QueryRowContext(t.Context(), "SELECT count(*) FROM jobs WHERE kind = ?", "envelope.notify_signers").Scan(&jobCount); err != nil || jobCount != 1 {
			t.Fatalf("expected 1 envelope.notify_signers job, got %d (err=%v)", jobCount, err)
		}

		// Pinning: adding a newer version of the document must not move the template's pinned version.
		f.exec(`INSERT INTO document_versions (id, document_id, blob_key, sha256, page_count, page_sizes, created_at)
			SELECT ?, document_id, blob_key, sha256, 1, '[]', ? FROM document_versions WHERE id = ?`,
			store.NewID(), tmpl.CreatedAt.Add(time.Minute), doc.VersionID)
		got := tmplResponse(t, f.json(http.MethodGet, "/api/templates/"+tmpl.ID, nil, http.StatusOK))
		preview := httptest.NewRequest(http.MethodGet, "/api/templates/"+tmpl.ID+"/document", nil)
		rec := httptest.NewRecorder()
		f.mux.ServeHTTP(rec, preview.WithContext(actor.With(t.Context(), f.actor)))
		if sum := sha256.Sum256(rec.Body.Bytes()); rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/pdf" || hex.EncodeToString(sum[:]) != doc.SHA {
			t.Fatalf("preview returned %d with the wrong bytes", rec.Code)
		}
		other := actor.Actor{OrgID: "elsewhere", UserID: "other-user", Via: actor.ViaSession}
		rec = httptest.NewRecorder()
		f.mux.ServeHTTP(rec, preview.WithContext(actor.With(t.Context(), other)))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("cross-organisation preview returned %d", rec.Code)
		}
		if got.DocumentVersionID != doc.VersionID || got.PageCount != 2 {
			t.Fatalf("template version drifted: got %+v", got)
		}
	})
}

func TestRoleMappingErrors(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		doc := f.uploadPDF("Contract.pdf")

		tmpl := tmplResponse(t, f.json(http.MethodPost, "/api/templates", map[string]any{
			"name":        "Two-Party Contract",
			"document_id": doc.ID,
			"roles": []map[string]any{
				{"name": "Tenant", "order": 1},
				{"name": "Landlord", "order": 2},
			},
			"fields": []map[string]any{
				{"role": "Tenant", "type": "signature", "page": 1, "x": 0.1, "y": 0.7, "width": 0.3, "height": 0.08, "required": true},
				{"role": "Landlord", "type": "signature", "page": 1, "x": 0.5, "y": 0.7, "width": 0.3, "height": 0.08, "required": true},
			},
		}, http.StatusCreated))

		path := "/api/templates/" + tmpl.ID + "/envelopes"

		// Missing role mapping refused.
		body := f.json(http.MethodPost, path, map[string]any{
			"roles": []map[string]any{
				{"role": "Tenant", "name": "Jane", "email": "jane@example.test"},
			},
		}, http.StatusBadRequest)
		if !bytes.Contains(body, []byte("Landlord")) {
			t.Fatalf("expected error naming missing role Landlord, got %s", body)
		}

		// Extra unknown role refused.
		body = f.json(http.MethodPost, path, map[string]any{
			"roles": []map[string]any{
				{"role": "Tenant", "name": "Jane", "email": "jane@example.test"},
				{"role": "Landlord", "name": "Bob", "email": "bob@example.test"},
				{"role": "Witness", "name": "Eve", "email": "eve@example.test"},
			},
		}, http.StatusBadRequest)
		if !bytes.Contains(body, []byte("Witness")) {
			t.Fatalf("expected error naming unknown role Witness, got %s", body)
		}

		// Duplicate role mapping refused.
		f.json(http.MethodPost, path, map[string]any{
			"roles": []map[string]any{
				{"role": "Tenant", "name": "Jane", "email": "jane@example.test"},
				{"role": "tenant", "name": "Jane 2", "email": "jane2@example.test"},
				{"role": "Landlord", "name": "Bob", "email": "bob@example.test"},
			},
		}, http.StatusBadRequest)

		// Invalid email refused.
		f.json(http.MethodPost, path, map[string]any{
			"roles": []map[string]any{
				{"role": "Tenant", "name": "Jane", "email": "not-an-email"},
				{"role": "Landlord", "name": "Bob", "email": "bob@example.test"},
			},
		}, http.StatusBadRequest)

		// Empty name refused.
		f.json(http.MethodPost, path, map[string]any{
			"roles": []map[string]any{
				{"role": "Tenant", "name": "  ", "email": "jane@example.test"},
				{"role": "Landlord", "name": "Bob", "email": "bob@example.test"},
			},
		}, http.StatusBadRequest)

		// Verify no envelopes were created by any of the refused requests.
		var count int
		if err := db.QueryRowContext(t.Context(), "SELECT count(*) FROM envelopes").Scan(&count); err != nil || count != 0 {
			t.Fatalf("expected 0 envelopes after refused requests, got %d (err=%v)", count, err)
		}
	})
}

func TestSendRulesDelegatedToEnvelope(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		doc := f.uploadPDF("NoSig.pdf")

		// Template has a text field but no signature field for Tenant.
		tmpl := tmplResponse(t, f.json(http.MethodPost, "/api/templates", map[string]any{
			"name":        "Missing Signature Template",
			"document_id": doc.ID,
			"roles":       []map[string]any{{"name": "Tenant", "order": 1}},
			"fields": []map[string]any{
				{"role": "Tenant", "type": "text", "page": 1, "x": 0.1, "y": 0.1, "width": 0.3, "height": 0.05, "required": true},
			},
		}, http.StatusCreated))

		// Creating a draft succeeds, but send: true is rejected by internal/envelope's send rules.
		body := f.json(http.MethodPost, "/api/templates/"+tmpl.ID+"/envelopes", map[string]any{
			"send":  true,
			"roles": []map[string]any{{"role": "Tenant", "name": "Jane", "email": "jane@example.test"}},
		}, http.StatusBadRequest)
		if !bytes.Contains(body, []byte("signature")) {
			t.Fatalf("expected envelope send validation error about signature, got %s", body)
		}

		// Failed send must not leave an active draft visible in GET /api/envelopes.
		list := decode[struct {
			Envelopes []envelopeDetail `json:"envelopes"`
		}](t, f.json(http.MethodGet, "/api/envelopes", nil, http.StatusOK))
		if len(list.Envelopes) != 0 {
			t.Fatalf("expected failed send to clean up draft, found %d envelopes", len(list.Envelopes))
		}
	})
}

func TestArchivedTemplateRefused(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		doc := f.uploadPDF("Archive.pdf")

		tmpl := tmplResponse(t, f.json(http.MethodPost, "/api/templates", map[string]any{
			"name":        "Old Agreement",
			"document_id": doc.ID,
			"roles":       []map[string]any{{"name": "Signer", "order": 1}},
			"fields": []map[string]any{
				{"role": "Signer", "type": "signature", "page": 1, "x": 0.1, "y": 0.7, "width": 0.3, "height": 0.08, "required": true},
			},
		}, http.StatusCreated))

		path := "/api/templates/" + tmpl.ID

		// Archive via POST /api/templates/{id}/archive.
		archived := tmplResponse(t, f.json(http.MethodPost, path+"/archive", nil, http.StatusOK))
		if archived.ArchivedAt == nil {
			t.Fatal("expected archived_at to be set")
		}

		// Excluded from default list, present when include_archived=true.
		type listResp struct {
			Templates []templates.Summary `json:"templates"`
		}
		if got := decode[listResp](t, f.json(http.MethodGet, "/api/templates", nil, http.StatusOK)); len(got.Templates) != 0 {
			t.Fatalf("archived template appeared in default list: %+v", got.Templates)
		}
		if got := decode[listResp](t, f.json(http.MethodGet, "/api/templates?include_archived=true", nil, http.StatusOK)); len(got.Templates) != 1 {
			t.Fatalf("archived template missing from include_archived=true list: %+v", got.Templates)
		}

		// Still readable with GET.
		fetched := tmplResponse(t, f.json(http.MethodGet, path, nil, http.StatusOK))
		if fetched.ArchivedAt == nil {
			t.Fatal("expected archived_at on GET")
		}

		// Update, re-archive, and envelope creation are all refused with 409.
		f.json(http.MethodPatch, path, map[string]any{"name": "Renamed"}, http.StatusConflict)
		f.json(http.MethodPost, path+"/archive", nil, http.StatusConflict)
		f.json(http.MethodDelete, path, nil, http.StatusConflict)
		f.json(http.MethodPost, path+"/envelopes", map[string]any{
			"roles": []map[string]any{{"role": "Signer", "name": "Jane", "email": "jane@example.test"}},
		}, http.StatusConflict)
	})
}

func TestOrgIsolation(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		doc := f.uploadPDF("Private.pdf")

		// Create a draft envelope in acme as well.
		draft := envResponse(t, f.json(http.MethodPost, "/api/envelopes", map[string]string{
			"document_id": doc.ID,
			"title":       "Private Draft",
		}, http.StatusCreated))

		tmpl := tmplResponse(t, f.json(http.MethodPost, "/api/templates", map[string]any{
			"name":        "Acme Template",
			"document_id": doc.ID,
			"roles":       []map[string]any{{"name": "Signer", "order": 1}},
			"fields": []map[string]any{
				{"role": "Signer", "type": "signature", "page": 1, "x": 0.1, "y": 0.7, "width": 0.3, "height": 0.08, "required": true},
			},
		}, http.StatusCreated))

		path := "/api/templates/" + tmpl.ID

		// Switch caller to another organisation.
		f.actor = actor.Actor{OrgID: "elsewhere", UserID: "other-user", Via: actor.ViaSession}

		// Every single-resource route must return 404.
		f.json(http.MethodGet, path, nil, http.StatusNotFound)
		f.json(http.MethodPatch, path, map[string]any{"name": "Stolen"}, http.StatusNotFound)
		f.json(http.MethodPost, path+"/archive", nil, http.StatusNotFound)
		f.json(http.MethodDelete, path, nil, http.StatusNotFound)
		f.json(http.MethodPost, path+"/envelopes", map[string]any{
			"roles": []map[string]any{{"role": "Signer", "name": "Eve", "email": "eve@elsewhere.test"}},
		}, http.StatusNotFound)

		// Creating a template from another org's document or draft envelope must return 404.
		f.json(http.MethodPost, "/api/templates", map[string]any{"name": "Bad", "document_id": doc.ID}, http.StatusNotFound)
		f.json(http.MethodPost, "/api/templates", map[string]any{"name": "Bad", "envelope_id": draft.ID}, http.StatusNotFound)

		// List returns empty for the other org.
		list := decode[struct {
			Templates []templates.Summary `json:"templates"`
		}](t, f.json(http.MethodGet, "/api/templates", nil, http.StatusOK))
		if len(list.Templates) != 0 {
			t.Fatalf("other org saw templates: %+v", list.Templates)
		}

		// Unauthenticated requests get 401.
		f.actor = actor.Actor{}
		f.json(http.MethodGet, "/api/templates", nil, http.StatusUnauthorized)
		f.json(http.MethodGet, path, nil, http.StatusUnauthorized)

		// Missing tmpl_ prefix returns 404.
		f.actor = actor.Actor{OrgID: "acme", UserID: "sender", Via: actor.ViaSession}
		f.json(http.MethodGet, "/api/templates/"+strings.TrimPrefix(tmpl.ID, "tmpl_"), nil, http.StatusNotFound)
	})
}

func TestMarkdownTemplateRoles(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		md := strings.Join([]string{
			"# Mutual NDA",
			"",
			"Disclosing Party: {{signature:Discloser:Discloser Signature}} {{date:Discloser:Date Signed}}",
			"",
			"Receiving Party: {{signature:Recipient:Recipient Signature}} {{initials:Recipient:Initials}}",
		}, "\n")
		doc := f.uploadMarkdown("Mutual NDA", md)

		// Creating a template from a markdown document extracts roles and fields automatically.
		tmpl := tmplResponse(t, f.json(http.MethodPost, "/api/templates", map[string]any{
			"document_id": doc.ID,
			"description": "Auto-extracted from markdown",
		}, http.StatusCreated))

		if tmpl.Name != "Mutual NDA" || tmpl.SourceKind != "markdown" {
			t.Fatalf("unexpected template metadata: %+v", tmpl)
		}
		if len(tmpl.Roles) != 2 || tmpl.Roles[0].Name != "Discloser" || tmpl.Roles[0].Order != 1 || tmpl.Roles[1].Name != "Recipient" || tmpl.Roles[1].Order != 2 {
			t.Fatalf("expected auto-extracted roles [Discloser, Recipient], got %+v", tmpl.Roles)
		}
		if len(tmpl.Fields) != 4 {
			t.Fatalf("expected 4 extracted fields, got %d: %+v", len(tmpl.Fields), tmpl.Fields)
		}

		// Instantiate and send directly from the markdown template.
		sent := envResponse(t, f.json(http.MethodPost, "/api/templates/"+tmpl.ID+"/envelopes", map[string]any{
			"send": true,
			"roles": []map[string]any{
				{"role": "Discloser", "name": "Alice Corp", "email": "alice@corp.test"},
				{"role": "Recipient", "name": "Bob Partner", "email": "bob@partner.test"},
			},
		}, http.StatusCreated))

		if sent.Status != "waiting" || len(sent.Signers) != 2 || len(sent.Fields) != 4 {
			t.Fatalf("unexpected sent markdown envelope: %+v", sent)
		}
		for _, fld := range sent.Fields {
			if fld.SignerID == "" {
				t.Fatalf("markdown template field was not bound to a signer: %+v", fld)
			}
		}

		// Missing role on markdown template is still refused.
		f.json(http.MethodPost, "/api/templates/"+tmpl.ID+"/envelopes", map[string]any{
			"roles": []map[string]any{
				{"role": "Discloser", "name": "Alice Corp", "email": "alice@corp.test"},
			},
		}, http.StatusBadRequest)
	})
}

func TestCreateFromDraftEnvelopeAndUpdate(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		doc := f.uploadPDF("Offer.pdf")

		// Prepare a draft envelope with two signers and fields.
		draft := envResponse(t, f.json(http.MethodPost, "/api/envelopes", map[string]string{
			"document_id": doc.ID,
			"title":       "Employment Offer",
		}, http.StatusCreated))

		draft = envResponse(t, f.json(http.MethodPatch, "/api/envelopes/"+draft.ID, map[string]any{
			"signing_order": "sequential",
			"signers": []map[string]any{
				{"id": "s1", "name": "Candidate", "email": "cand@example.test", "role": "Candidate", "order": 1},
				{"id": "s2", "name": "Hiring Manager", "email": "mgr@example.test", "role": "Manager", "order": 2},
			},
			"fields": []map[string]any{
				{"id": "f1", "signer_id": "s1", "type": "signature", "page": 1, "x": 0.1, "y": 0.7, "width": 0.3, "height": 0.08, "required": true, "label": "Candidate Signature", "mapping_key": "candidate_sig"},
				{"id": "f2", "signer_id": "s2", "type": "signature", "page": 1, "x": 0.5, "y": 0.7, "width": 0.3, "height": 0.08, "required": true, "label": "Manager Signature"},
			},
		}, http.StatusOK))

		// Create template from the draft envelope.
		tmpl := tmplResponse(t, f.json(http.MethodPost, "/api/templates", map[string]any{
			"envelope_id": draft.ID,
			"description": "Copied from draft",
		}, http.StatusCreated))

		if tmpl.Name != "Employment Offer" || tmpl.DocumentVersionID != draft.VersionID || tmpl.SigningOrder != "sequential" {
			t.Fatalf("unexpected template from draft: %+v", tmpl)
		}
		if len(tmpl.Roles) != 2 || tmpl.Roles[0].Name != "Candidate" || tmpl.Roles[1].Name != "Manager" {
			t.Fatalf("signers did not become roles: %+v", tmpl.Roles)
		}
		if len(tmpl.Fields) != 2 || tmpl.Fields[0].Role != "Candidate" || tmpl.Fields[1].Role != "Manager" {
			t.Fatalf("fields were not copied to roles: %+v", tmpl.Fields)
		}

		if key := tmpl.Fields[0].MappingKey; key == nil || *key != "candidate_sig" || tmpl.Fields[1].MappingKey != nil {
			t.Fatalf("draft mapping keys lost: %+v", tmpl.Fields)
		}

		// Sending the draft makes it ineligible for template creation (409).
		f.json(http.MethodPost, "/api/envelopes/"+draft.ID+"/send", map[string]any{}, http.StatusOK)
		f.json(http.MethodPost, "/api/templates", map[string]any{
			"envelope_id": draft.ID,
		}, http.StatusConflict)

		f.json("POST", "/api/envelopes/"+draft.ID+"/void", map[string]string{"reason": "New version"}, 200)
		pdf := f.request("GET", "/api/templates/"+tmpl.ID+"/document", "", nil, 200)
		sum := sha256.Sum256(pdf)
		if hex.EncodeToString(sum[:]) != doc.SHA {
			t.Fatal("voiding the source envelope changed the template PDF")
		}

		// Update keys, then reject invalid edits without losing the saved key.
		fields := tmpl.Fields
		key := strings.Repeat("a", 63) + "1"
		fields[0].MappingKey = &key
		path := "/api/templates/" + tmpl.ID
		f.json("PATCH", path, map[string]any{"fields": fields}, 200)
		for _, bad := range []string{"Upper", "two words", strings.Repeat("_", 65)} {
			fields[0].MappingKey = &bad
			f.json("PATCH", path, map[string]any{"fields": fields}, 400)
		}
		got := tmplResponse(t, f.json("GET", path, nil, 200))
		if got.Fields[0].MappingKey == nil || *got.Fields[0].MappingKey != key {
			t.Fatal("saved mapping key lost after rejected edits")
		}

		// Update template: rename roles (preserving existing fields) and set default recipient for Manager.
		updated := tmplResponse(t, f.json(http.MethodPatch, "/api/templates/"+tmpl.ID, map[string]any{
			"name": "Engineering Offer",
			"roles": []map[string]any{
				{"id": tmpl.Roles[0].ID, "name": "New Hire", "order": 1},
				{"id": tmpl.Roles[1].ID, "name": "VP Engineering", "order": 2, "default_name": "Pat VP", "default_email": "pat@acme.test"},
			},
		}, http.StatusOK))

		if updated.Name != "Engineering Offer" || updated.Roles[0].Name != "New Hire" || updated.Roles[1].Name != "VP Engineering" {
			t.Fatalf("unexpected updated template: %+v", updated)
		}
		if len(updated.Fields) != 2 || updated.Fields[0].Role != "New Hire" || updated.Fields[1].Role != "VP Engineering" {
			t.Fatalf("fields did not follow renamed roles: %+v", updated.Fields)
		}

		// Removing a role that still has fields without updating fields is refused.
		f.json(http.MethodPatch, "/api/templates/"+tmpl.ID, map[string]any{
			"roles": []map[string]any{
				{"id": tmpl.Roles[0].ID, "name": "New Hire", "order": 1},
			},
		}, http.StatusBadRequest)

		// Role with default_name and default_email can be omitted when creating an envelope.
		env := envResponse(t, f.json(http.MethodPost, "/api/templates/"+tmpl.ID+"/envelopes", map[string]any{
			"roles": []map[string]any{
				{"role": "New Hire", "name": "Sam Dev", "email": "sam@example.test"},
			},
		}, http.StatusCreated))
		if len(env.Signers) != 2 || env.Signers[1].Name != "Pat VP" || env.Signers[1].Email != "pat@acme.test" {
			t.Fatalf("default role recipient was not applied: %+v", env.Signers)
		}

		if env.Fields[0].MappingKey != key {
			t.Fatalf("new envelope field mapping key = %q", env.Fields[0].MappingKey)
		}

		// List search and pagination.
		tmpl2 := tmplResponse(t, f.json(http.MethodPost, "/api/templates", map[string]any{
			"name":        "Sales NDA",
			"document_id": doc.ID,
		}, http.StatusCreated))
		type listResp struct {
			Templates  []templates.Summary `json:"templates"`
			NextCursor *string             `json:"next_cursor"`
		}
		p1 := decode[listResp](t, f.json(http.MethodGet, "/api/templates?limit=1", nil, http.StatusOK))
		if len(p1.Templates) != 1 || p1.NextCursor == nil {
			t.Fatalf("expected 1 template with next_cursor, got %+v", p1)
		}
		p2 := decode[listResp](t, f.json(http.MethodGet, "/api/templates?limit=1&cursor="+*p1.NextCursor, nil, http.StatusOK))
		if len(p2.Templates) != 1 || p2.Templates[0].ID == p1.Templates[0].ID || p2.NextCursor != nil {
			t.Fatalf("unexpected second page: %+v", p2)
		}
		filtered := decode[listResp](t, f.json(http.MethodGet, "/api/templates?q=sales", nil, http.StatusOK))
		if len(filtered.Templates) != 1 || filtered.Templates[0].ID != tmpl2.ID {
			t.Fatalf("unexpected search result: %+v", filtered)
		}

		// DELETE /api/templates/{id} also archives cleanly.
		f.json(http.MethodDelete, "/api/templates/"+tmpl2.ID, nil, http.StatusNoContent)
		if got := tmplResponse(t, f.json(http.MethodGet, "/api/templates/"+tmpl2.ID, nil, http.StatusOK)); got.ArchivedAt == nil {
			t.Fatal("DELETE did not set archived_at")
		}
	})
}

func TestValidationRoleSwapAndAPIKey(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		doc := f.uploadPDF("Check.pdf")

		// Reject both document_id and envelope_id, or neither.
		f.json(http.MethodPost, "/api/templates", map[string]any{"name": "Empty"}, http.StatusBadRequest)
		f.json(http.MethodPost, "/api/templates", map[string]any{"document_id": doc.ID, "envelope_id": "sr_abc"}, http.StatusBadRequest)

		// Reject duplicate roles (case-insensitive).
		f.json(http.MethodPost, "/api/templates", map[string]any{
			"name":        "Dup Roles",
			"document_id": doc.ID,
			"roles":       []map[string]any{{"name": "Tenant"}, {"name": "tenant"}},
		}, http.StatusBadRequest)

		// Reject field referencing unknown role, invalid page, invalid box, invalid regex.
		for _, badField := range []map[string]any{
			{"role": "Ghost", "type": "signature", "page": 1, "x": 0.1, "y": 0.1, "width": 0.2, "height": 0.1, "required": true},
			{"role": "Tenant", "type": "signature", "page": 3, "x": 0.1, "y": 0.1, "width": 0.2, "height": 0.1, "required": true},
			{"role": "Tenant", "type": "signature", "page": 1, "x": 0.9, "y": 0.1, "width": 0.2, "height": 0.1, "required": true},
			{"role": "Tenant", "type": "text", "page": 1, "x": 0.1, "y": 0.1, "width": 0.2, "height": 0.1, "required": false, "validation_pattern": "["},
		} {
			f.json(http.MethodPost, "/api/templates", map[string]any{
				"name":        "Bad Field",
				"document_id": doc.ID,
				"roles":       []map[string]any{{"name": "Tenant"}},
				"fields":      []map[string]any{badField},
			}, http.StatusBadRequest)
		}

		// API key caller creates a template and swaps role names cleanly without unique-index collisions.
		f.actor = actor.Actor{OrgID: "acme", KeyID: "key_123", Role: "admin", Via: actor.ViaAPIKey}
		tmpl := tmplResponse(t, f.json(http.MethodPost, "/api/templates", map[string]any{
			"name":        "Swap Test",
			"document_id": doc.ID,
			"roles":       []map[string]any{{"name": "Alpha", "order": 1}, {"name": "Beta", "order": 2}},
			"fields": []map[string]any{
				{"role": "Alpha", "type": "signature", "page": 1, "x": 0.1, "y": 0.7, "width": 0.3, "height": 0.08, "required": true},
				{"role": "Beta", "type": "signature", "page": 1, "x": 0.5, "y": 0.7, "width": 0.3, "height": 0.08, "required": true},
			},
		}, http.StatusCreated))
		if tmpl.CreatedBy != "key_123" {
			t.Fatalf("expected created_by=key_123, got %q", tmpl.CreatedBy)
		}

		swapped := tmplResponse(t, f.json(http.MethodPatch, "/api/templates/"+tmpl.ID, map[string]any{
			"roles": []map[string]any{
				{"id": tmpl.Roles[0].ID, "name": "Beta", "order": 1},
				{"id": tmpl.Roles[1].ID, "name": "Alpha", "order": 2},
			},
		}, http.StatusOK))
		if swapped.Roles[0].Name != "Beta" || swapped.Roles[1].Name != "Alpha" || len(swapped.Fields) != 2 {
			t.Fatalf("role swap failed: %+v", swapped)
		}
	})
}

func (f *fixture) count(table string) int {
	f.t.Helper()
	var n int
	if err := f.db.QueryRowContext(f.t.Context(), "SELECT count(*) FROM "+table).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func TestFailedSendFromTemplateLeavesNothing(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		doc := f.uploadPDF("Atomic.pdf")
		tmpl := tmplResponse(t, f.json(http.MethodPost, "/api/templates", map[string]any{
			"name":        "Atomic",
			"document_id": doc.ID,
			"roles":       []map[string]any{{"name": "Signer", "order": 1}},
			"fields": []map[string]any{
				{"role": "Signer", "type": "signature", "page": 1, "x": 0.1, "y": 0.7, "width": 0.3, "height": 0.08, "required": true},
			},
		}, http.StatusCreated))
		path := "/api/templates/" + tmpl.ID + "/envelopes"
		roles := []map[string]any{{"role": "Signer", "name": "Jane", "email": "jane@example.test"}}
		empty := func(when string) {
			t.Helper()
			for _, table := range []string{"envelopes", "signers", "fields", "audit_events", "jobs"} {
				if n := f.count(table); n != 0 {
					t.Fatalf("%s: %d rows left in %s", when, n, table)
				}
			}
		}

		// Send fails on envelope's own rules after the draft, its recipients and its created event exist.
		f.json(http.MethodPost, path, map[string]any{"send": true, "expires_in_days": 0, "roles": roles}, http.StatusBadRequest)
		empty("rejected send")

		// Send fails at its very last step, queueing the notification, after the sent event is written.
		f.exec("ALTER TABLE jobs RENAME TO unavailable_jobs")
		f.json(http.MethodPost, path, map[string]any{"send": true, "roles": roles}, http.StatusInternalServerError)
		f.exec("ALTER TABLE unavailable_jobs RENAME TO jobs")
		empty("failed enqueue")

		// The same request then succeeds whole.
		sent := envResponse(t, f.json(http.MethodPost, path, map[string]any{"send": true, "roles": roles}, http.StatusCreated))
		if sent.Status != "waiting" || f.count("envelopes") != 1 || f.count("audit_events") != 2 || f.count("jobs") != 1 {
			t.Fatalf("unexpected state after successful send: %+v", sent)
		}
	})
}

func TestTemplateUsesPinnedVersion(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		f := setup(t, db)
		doc := f.uploadPDF("Pinned.pdf")
		note := "Unit 4"
		tmpl := tmplResponse(t, f.json(http.MethodPost, "/api/templates", map[string]any{
			"name":        "Pinned",
			"document_id": doc.ID,
			"roles":       []map[string]any{{"name": "Signer", "order": 1}},
			"fields": []map[string]any{
				{"role": "Signer", "type": "signature", "page": 2, "x": 0.1, "y": 0.7, "width": 0.3, "height": 0.08, "required": true},
				{"role": "Signer", "type": "text", "page": 1, "x": 0.1, "y": 0.2, "width": 0.3, "height": 0.05, "default_value": note},
			},
		}, http.StatusCreated))

		// A newer, one-page version of the document arrives after the template was made.
		newer := store.NewID()
		f.exec(`INSERT INTO document_versions (id, document_id, blob_key, sha256, page_count, page_sizes, created_at)
			SELECT ?, document_id, blob_key, sha256, 1, '[]', ? FROM document_versions WHERE id = ?`,
			newer, store.Now().Add(time.Hour), doc.VersionID)

		for _, send := range []bool{false, true} {
			env := envResponse(t, f.json(http.MethodPost, "/api/templates/"+tmpl.ID+"/envelopes", map[string]any{
				"send":  send,
				"roles": []map[string]any{{"role": "Signer", "name": "Jane", "email": "jane@example.test"}},
			}, http.StatusCreated))
			if env.VersionID != doc.VersionID || len(env.Fields) != 2 {
				t.Fatalf("send=%v: envelope used version %s, want pinned %s (newer %s): %+v", send, env.VersionID, doc.VersionID, newer, env)
			}
			for _, fld := range env.Fields {
				if fld.Type == "text" && (fld.DefaultValue != note || fld.Value != nil) {
					t.Fatalf("default value not carried as a suggestion: %+v", fld)
				}
			}
		}

		// A draft envelope can be pinned the same way, and the version must belong to the document.
		draft := envResponse(t, f.json(http.MethodPost, "/api/envelopes", map[string]any{"document_id": doc.ID, "document_version_id": doc.VersionID}, http.StatusCreated))
		if draft.VersionID != doc.VersionID {
			t.Fatalf("draft not pinned: %s", draft.VersionID)
		}
		if latest := envResponse(t, f.json(http.MethodPost, "/api/envelopes", map[string]any{"document_id": doc.ID}, http.StatusCreated)); latest.VersionID != newer {
			t.Fatalf("draft without a version should use the latest, got %s", latest.VersionID)
		}
		saved := tmplResponse(t, f.json("POST", "/api/templates", map[string]string{"envelope_id": draft.ID, "name": "Saved draft"}, 201))
		f.json("DELETE", "/api/envelopes/"+draft.ID, nil, 204)
		preview := f.request("GET", "/api/templates/"+saved.ID+"/document", "", nil, 200)
		sum := sha256.Sum256(preview)
		if saved.Name != "Saved draft" || saved.DocumentVersionID != doc.VersionID || hex.EncodeToString(sum[:]) != doc.SHA {
			t.Fatal("template lost its pinned PDF after draft deletion")
		}
		other := f.uploadPDF("Other.pdf")
		f.json(http.MethodPost, "/api/envelopes", map[string]any{"document_id": doc.ID, "document_version_id": other.VersionID}, http.StatusNotFound)

		// Defaults must be values a signer could submit, and never on signatures.
		for _, bad := range []map[string]any{
			{"role": "Signer", "type": "signature", "page": 1, "x": 0.1, "y": 0.1, "width": 0.2, "height": 0.1, "default_value": "Jane"},
			{"role": "Signer", "type": "number", "page": 1, "x": 0.1, "y": 0.1, "width": 0.2, "height": 0.1, "default_value": "ten"},
		} {
			f.json(http.MethodPatch, "/api/templates/"+tmpl.ID, map[string]any{"fields": []map[string]any{bad}}, http.StatusBadRequest)
		}
	})
}
