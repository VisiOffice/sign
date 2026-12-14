package mcpserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/apikey"
	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/config"
	"github.com/VisiOffice/sign/internal/envelope"
	"github.com/VisiOffice/sign/internal/finalize"
	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/signing"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
	"github.com/VisiOffice/sign/internal/templates"
	"github.com/go-pdf/fpdf"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const testBaseURL = "https://sign.example.test"

type testEnv struct {
	db        *store.DB
	envelopes *envelope.Service
	templates *templates.Service
	signing   *signing.Service
	finalize  *finalize.Service
	apiKeys   *apikey.Service
	mcp       *Server
	orgA      string
	userA     string
	userB     string
	actorA    actor.Actor
	actorB    actor.Actor
	rawKeyA   string
	rawKeyB   string
	protected http.Handler
}

type noopTransport struct{}

func (noopTransport) Send(context.Context, mail.Message) error { return nil }

func newTestEnv(t *testing.T, db *store.DB) *testEnv {
	t.Helper()

	disk, err := blob.NewDisk(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tracked := blob.Tracked(disk, "disk", store.BlobRegistry{DB: db})

	envelopes := envelope.New(db, tracked)
	tmpls := templates.New(db, envelopes)
	signer, err := signing.New(db, tracked, testBaseURL, noopTransport{}, signing.Options{})
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.BaseURL = testBaseURL
	fin := finalize.New(db, disk, cfg)
	keys := apikey.New(db)

	srv, err := New(Deps{
		Envelopes: envelopes,
		Templates: tmpls,
		Signing:   signer,
		Finalize:  fin,
		BaseURL:   testBaseURL,
		Version:   "test-1.0",
	})
	if err != nil {
		t.Fatal(err)
	}

	now := store.Now()
	orgA, orgB := store.NewID(), store.NewID()
	userA, userB := store.NewID(), store.NewID()

	mustExec(t, db, "INSERT INTO organizations (id, name, slug, created_at) VALUES (?, 'Org A', ?, ?)", orgA, "org-a-"+orgA[:8], now)
	mustExec(t, db, "INSERT INTO organizations (id, name, slug, created_at) VALUES (?, 'Org B', ?, ?)", orgB, "org-b-"+orgB[:8], now)
	mustExec(t, db, "INSERT INTO users (id, display_name, email, email_verified, created_at) VALUES (?, 'Alice Sender', 'sender-a@example.test', TRUE, ?)", userA, now)
	mustExec(t, db, "INSERT INTO users (id, display_name, email, email_verified, created_at) VALUES (?, 'Bob Other', 'sender-b@example.test', TRUE, ?)", userB, now)
	mustExec(t, db, "INSERT INTO memberships (org_id, user_id, role, created_at) VALUES (?, ?, 'owner', ?)", orgA, userA, now)
	mustExec(t, db, "INSERT INTO memberships (org_id, user_id, role, created_at) VALUES (?, ?, 'owner', ?)", orgB, userB, now)

	keyA, rawKeyA := createAPIKey(t, keys, actor.Actor{UserID: userA, OrgID: orgA, Role: "owner", Via: actor.ViaSession}, "MCP Key A")
	keyB, rawKeyB := createAPIKey(t, keys, actor.Actor{UserID: userB, OrgID: orgB, Role: "owner", Via: actor.ViaSession}, "MCP Key B")

	return &testEnv{
		db:        db,
		envelopes: envelopes,
		templates: tmpls,
		signing:   signer,
		finalize:  fin,
		apiKeys:   keys,
		mcp:       srv,
		orgA:      orgA,
		userA:     userA,
		userB:     userB,
		actorA:    actor.Actor{OrgID: orgA, Role: "admin", Via: actor.ViaAPIKey, KeyID: keyA},
		actorB:    actor.Actor{OrgID: orgB, Role: "admin", Via: actor.ViaAPIKey, KeyID: keyB},
		rawKeyA:   rawKeyA,
		rawKeyB:   rawKeyB,
		protected: keys.RequireAPIKey(srv.Handler()),
	}
}

func mustExec(t *testing.T, db *store.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}

func createAPIKey(t *testing.T, svc *apikey.Service, a actor.Actor, name string) (keyID, rawKey string) {
	t.Helper()
	mux := http.NewServeMux()
	svc.Routes(mux)
	body, _ := json.Marshal(map[string]string{"name": name})
	req := httptest.NewRequest(http.MethodPost, "/api/api-keys", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(actor.With(t.Context(), a))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("creating api key: status %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		APIKey struct {
			ID string `json:"id"`
		} `json:"api_key"`
		Key string `json:"key"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp.APIKey.ID, resp.Key
}

func generateTestPDF(t *testing.T, text string) []byte {
	t.Helper()
	p := fpdf.New("P", "pt", "Letter", "")
	p.AddPage()
	p.SetFont("Helvetica", "", 12)
	p.Text(48, 72, text)
	var buf bytes.Buffer
	if err := p.Output(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type handlerTransport struct {
	handler http.Handler
	bearer  string
}

func (tr *handlerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		var err error
		body, err = io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil {
			return nil, err
		}
	}
	r := httptest.NewRequest(req.Method, req.URL.String(), bytes.NewReader(body))
	r.Header = req.Header.Clone()
	if tr.bearer != "" {
		r.Header.Set("Authorization", "Bearer "+tr.bearer)
	}
	r = r.WithContext(req.Context())
	rec := httptest.NewRecorder()
	tr.handler.ServeHTTP(rec, r)
	return rec.Result(), nil
}

// connectClient opens an official MCP client session over Streamable HTTP against h.
func connectClient(t *testing.T, h http.Handler, bearer string) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0"}, nil)
	transport := &mcp.StreamableClientTransport{
		Endpoint: "http://visisign.test/mcp",
		HTTPClient: &http.Client{
			Transport: &handlerTransport{handler: h, bearer: bearer},
		},
	}
	session, err := client.Connect(t.Context(), transport, nil)
	if err != nil {
		t.Fatalf("connecting MCP client: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func callToolJSON[T any](t *testing.T, sess *mcp.ClientSession, name string, args map[string]any) T {
	t.Helper()
	res, err := sess.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("CallTool(%s) protocol error: %v", name, err)
	}
	if res.IsError {
		t.Fatalf("CallTool(%s) returned tool error: %s", name, toolErrorText(res))
	}
	if len(res.Content) == 0 {
		t.Fatalf("CallTool(%s) returned empty content", name)
	}
	tc, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("CallTool(%s) content[0] is %T, want *mcp.TextContent", name, res.Content[0])
	}
	var out T
	if err := json.Unmarshal([]byte(tc.Text), &out); err != nil {
		t.Fatalf("decoding %s response JSON: %v", name, err)
	}
	return out
}

func callToolExpectError(t *testing.T, sess *mcp.ClientSession, name string, args map[string]any) string {
	t.Helper()
	res, err := sess.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("CallTool(%s) returned protocol error instead of MCP tool error (isError): %v", name, err)
	}
	if !res.IsError {
		t.Fatalf("CallTool(%s) expected isError=true, got success: %+v", name, res.Content)
	}
	text := toolErrorText(res)
	if strings.TrimSpace(text) == "" {
		t.Fatalf("CallTool(%s) returned empty error text", name)
	}
	for _, forbidden := range []string{"goroutine", "panic", "SELECT ", "INSERT ", "UPDATE ", "DELETE ", "sql:", "sqlite", "pgx", "vsk_live_", "/sign/"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("CallTool(%s) error contained forbidden text", name)
		}
	}
	return text
}

func toolErrorText(res *mcp.CallToolResult) string {
	var parts []string
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			parts = append(parts, tc.Text)
		}
	}
	return strings.Join(parts, "; ")
}

func postRawMCP(t *testing.T, h http.Handler, a actor.Actor, payload string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if a != (actor.Actor{}) {
		req = req.WithContext(actor.With(t.Context(), a))
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestInitializeAndToolsList(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		env := newTestEnv(t, db)
		mux := http.NewServeMux()
		env.mcp.Routes(mux)

		// 1. Raw HTTP JSON-RPC initialize check.
		initRec := postRawMCP(t, mux, env.actorA, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl-test","version":"1.0"}}}`)
		if initRec.Code != http.StatusOK {
			t.Fatalf("initialize HTTP status = %d, want 200: %s", initRec.Code, initRec.Body.String())
		}
		if ct := initRec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("initialize Content-Type = %q, want application/json", ct)
		}
		if got := initRec.Header().Get("Referrer-Policy"); got != "no-referrer" {
			t.Fatalf("unexpected Referrer-Policy %q", got)
		}
		if got := initRec.Header().Get("Cache-Control"); got != "no-store" {
			t.Fatalf("Cache-Control = %q, want no-store", got)
		}
		var initResp struct {
			JSONRPC string `json:"jsonrpc"`
			ID      int    `json:"id"`
			Result  struct {
				ServerInfo struct {
					Name    string `json:"name"`
					Version string `json:"version"`
				} `json:"serverInfo"`
				Capabilities map[string]any `json:"capabilities"`
			} `json:"result"`
		}
		if err := json.Unmarshal(initRec.Body.Bytes(), &initResp); err != nil {
			t.Fatalf("decoding initialize response: %v (%s)", err, initRec.Body.String())
		}
		if initResp.Result.ServerInfo.Name != "visisign" || initResp.Result.ServerInfo.Version != "test-1.0" {
			t.Fatalf("unexpected serverInfo: %+v", initResp.Result.ServerInfo)
		}

		// 2. Official MCP client tools/list check.
		sess := connectClient(t, env.apiKeys.RequireAPIKey(mux), env.rawKeyA)
		listRes, err := sess.ListTools(t.Context(), nil)
		if err != nil {
			t.Fatalf("ListTools: %v", err)
		}

		expected := map[string]struct {
			readOnly    bool
			destructive bool
			openWorld   bool
			descMust    []string
		}{
			"list_signature_requests":   {readOnly: true, destructive: false, openWorld: false},
			"get_signature_request":     {readOnly: true, destructive: false, openWorld: false},
			"send_signature_request":    {readOnly: false, destructive: false, openWorld: true, descMust: []string{"email", "confirm"}},
			"send_from_template":        {readOnly: false, destructive: false, openWorld: true, descMust: []string{"email", "confirm"}},
			"list_templates":            {readOnly: true, destructive: false, openWorld: false},
			"get_template":              {readOnly: true, destructive: false, openWorld: false},
			"correct_signature_request": {readOnly: false, destructive: true, openWorld: true, descMust: []string{"email", "confirm"}},
			"cancel_signature_request":  {readOnly: false, destructive: true, openWorld: true, descMust: []string{"email", "confirm"}},
			"remind_signer":             {readOnly: false, destructive: false, openWorld: true, descMust: []string{"email", "confirm"}},
			"resend_signature_request":  {readOnly: false, destructive: false, openWorld: true, descMust: []string{"email", "confirm"}},
			"get_signing_link":          {readOnly: false, destructive: true, openWorld: false, descMust: []string{"revoke"}},
			"get_signed_file":           {readOnly: true, destructive: false, openWorld: false, descMust: []string{"completed"}},
			"prepare_self_sign_request": {readOnly: false, destructive: false, openWorld: false, descMust: []string{"draft"}},
		}

		if len(listRes.Tools) != len(expected) {
			t.Fatalf("got %d tools, want %d", len(listRes.Tools), len(expected))
		}
		seen := map[string]bool{}
		for _, tool := range listRes.Tools {
			spec, ok := expected[tool.Name]
			if !ok {
				t.Fatalf("unexpected tool %q", tool.Name)
			}
			seen[tool.Name] = true
			if tool.Annotations == nil {
				t.Fatalf("tool %q missing annotations", tool.Name)
			}
			if tool.Annotations.ReadOnlyHint != spec.readOnly {
				t.Errorf("tool %q readOnlyHint = %v, want %v", tool.Name, tool.Annotations.ReadOnlyHint, spec.readOnly)
			}
			if tool.Annotations.DestructiveHint == nil || *tool.Annotations.DestructiveHint != spec.destructive {
				t.Errorf("tool %q destructiveHint = %v, want %v", tool.Name, tool.Annotations.DestructiveHint, spec.destructive)
			}
			if tool.Annotations.OpenWorldHint == nil || *tool.Annotations.OpenWorldHint != spec.openWorld {
				t.Errorf("tool %q openWorldHint = %v, want %v", tool.Name, tool.Annotations.OpenWorldHint, spec.openWorld)
			}
			lowerDesc := strings.ToLower(tool.Description)
			for _, kw := range spec.descMust {
				if !strings.Contains(lowerDesc, kw) {
					t.Errorf("tool %q description missing %q: %s", tool.Name, kw, tool.Description)
				}
			}
		}
		for name := range expected {
			if !seen[name] {
				t.Errorf("missing expected tool %q", name)
			}
		}
	})
}

func TestAuthAndRequireAPIKey(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		env := newTestEnv(t, db)

		// Without actor in context, Handler() rejects with 401.
		rec := postRawMCP(t, env.mcp.Handler(), actor.Actor{}, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated status = %d, want 401", rec.Code)
		}

		sessionActor := actor.Actor{OrgID: env.orgA, UserID: env.userA, Via: actor.ViaSession, Role: "owner"}
		if rec := postRawMCP(t, env.mcp.Handler(), sessionActor, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); rec.Code != http.StatusUnauthorized {
			t.Fatalf("session actor status = %d, want 401", rec.Code)
		}

		// Mounted behind apikey.RequireAPIKey: invalid key -> 401, valid key -> succeeds.
		protected := env.apiKeys.RequireAPIKey(env.mcp.Handler())
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer vsk_live_notarealkey")
		badRec := httptest.NewRecorder()
		protected.ServeHTTP(badRec, req)
		if badRec.Code != http.StatusUnauthorized {
			t.Fatalf("bad API key status = %d, want 401", badRec.Code)
		}

		for _, tc := range []struct {
			host   string
			status int
		}{
			{"sign.example.test", http.StatusOK}, {"unexpected.example.test", http.StatusForbidden},
		} {
			req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
			req.Host = tc.host
			req.Header.Set("Authorization", "Bearer "+env.rawKeyA)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			ctx := context.WithValue(req.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080})
			rec := httptest.NewRecorder()
			protected.ServeHTTP(rec, req.WithContext(ctx))
			if rec.Code != tc.status {
				t.Errorf("loopback proxy with Host %s: got status %d, want %d", tc.host, rec.Code, tc.status)
			}
		}

		sess := connectClient(t, protected, env.rawKeyA)
		out := callToolJSON[listSignatureRequestsOutput](t, sess, "list_signature_requests", nil)
		if out.Total != 0 || len(out.SignatureRequests) != 0 {
			t.Fatalf("expected empty list for fresh org, got %+v", out)
		}
	})
}

func TestRequestToolsHappyPath(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		env := newTestEnv(t, db)
		sess := connectClient(t, env.protected, env.rawKeyA)

		// 1. send_signature_request with base64 PDF + explicit fractional fields + sequential order.
		pdfB64 := base64.StdEncoding.EncodeToString(generateTestPDF(t, "Mutual NDA Agreement"))
		sentPDF := callToolJSON[envelope.Envelope](t, sess, "send_signature_request", map[string]any{
			"title":         "Mutual NDA",
			"message":       "Please review and sign.",
			"pdf_base64":    pdfB64,
			"signing_order": "sequential",
			"signers": []map[string]any{
				{"name": "Carol First", "email": "carol@example.test", "order": 1},
				{"name": "Dave Second", "email": "dave@example.test", "order": 2},
			},
			"fields": []map[string]any{
				{"type": "signature", "page": 1, "x": 0.1, "y": 0.7, "width": 0.3, "height": 0.08, "signer_index": 0},
				{"type": "signature", "page": 1, "x": 0.55, "y": 0.7, "width": 0.3, "height": 0.08, "signer_index": 1},
			},
		})
		if !strings.HasPrefix(sentPDF.ID, "sr_") {
			t.Fatalf("expected sr_ prefix, got %q", sentPDF.ID)
		}
		if sentPDF.Status != "waiting" || sentPDF.Order != "sequential" {
			t.Fatalf("unexpected status/order: %s / %s", sentPDF.Status, sentPDF.Order)
		}
		if len(sentPDF.Signers) != 2 || !strings.HasPrefix(sentPDF.Signers[0].ID, "sig_") {
			t.Fatalf("unexpected signers: %+v", sentPDF.Signers)
		}
		if sentPDF.Signers[0].Status != "waiting" || sentPDF.Signers[1].Status != "pending" {
			t.Fatalf("sequential activation failed: %+v", sentPDF.Signers)
		}

		// 2. send_signature_request with Markdown field tokens (no explicit fields).
		md := "# Consulting Agreement\n\nClient signature: {{signature:Client}}\n\nDate: {{date:Client}}\n"
		sentMD := callToolJSON[envelope.Envelope](t, sess, "send_signature_request", map[string]any{
			"title":    "Consulting Agreement",
			"markdown": md,
			"signers": []map[string]any{
				{"name": "Eve Client", "email": "eve@example.test", "role": "Client"},
			},
		})
		if sentMD.Status != "waiting" || len(sentMD.Fields) != 2 {
			t.Fatalf("unexpected markdown envelope: status=%s fields=%d", sentMD.Status, len(sentMD.Fields))
		}

		// 3. list_signature_requests with pagination and status filter.
		page1 := callToolJSON[listSignatureRequestsOutput](t, sess, "list_signature_requests", map[string]any{
			"status":    "waiting",
			"page":      1,
			"page_size": 1,
		})
		if page1.Total != 2 || len(page1.SignatureRequests) != 1 || !page1.HasMore {
			t.Fatalf("unexpected page 1: %+v", page1)
		}
		page2 := callToolJSON[listSignatureRequestsOutput](t, sess, "list_signature_requests", map[string]any{
			"status":    "waiting",
			"page":      2,
			"page_size": 1,
		})
		if page2.Total != 2 || len(page2.SignatureRequests) != 1 || page2.HasMore {
			t.Fatalf("unexpected page 2: %+v", page2)
		}
		if page1.SignatureRequests[0].ID == page2.SignatureRequests[0].ID {
			t.Fatalf("page 1 and page 2 returned the same request %s", page1.SignatureRequests[0].ID)
		}

		// 4. get_signature_request.
		detail := callToolJSON[envelope.Envelope](t, sess, "get_signature_request", map[string]any{"id": sentMD.ID})
		if detail.ID != sentMD.ID || detail.Title != "Consulting Agreement" || len(detail.Events) == 0 {
			t.Fatalf("unexpected detail: %+v", detail)
		}

		corrected := callToolJSON[envelope.Envelope](t, sess, "correct_signature_request", map[string]any{
			"id": sentMD.ID,
			"correction": map[string]any{
				"signer": map[string]string{"id": sentMD.Signers[0].ID, "email": "corrected@example.test"},
				"add_cc": []map[string]string{{"name": "Records", "email": "records@example.test"}},
			},
		})
		if len(corrected.Signers) != 2 || corrected.Signers[0].Email != "corrected@example.test" || corrected.Signers[1].Role != "cc" {
			t.Fatal("MCP correction did not update the recipients")
		}

		// 5. cancel_signature_request.
		voided := callToolJSON[envelope.Envelope](t, sess, "cancel_signature_request", map[string]any{
			"id":     sentMD.ID,
			"reason": "Terms updated",
		})
		if voided.Status != "voided" || voided.VoidReason == nil || *voided.VoidReason != "Terms updated" {
			t.Fatalf("unexpected cancelled envelope: %+v", voided)
		}

		// Status filter now sees 1 waiting and 1 voided.
		voidedList := callToolJSON[listSignatureRequestsOutput](t, sess, "list_signature_requests", map[string]any{"status": "voided"})
		if voidedList.Total != 1 || voidedList.SignatureRequests[0].ID != sentMD.ID {
			t.Fatalf("unexpected voided list: %+v", voidedList)
		}
	})
}

func TestTemplateToolsHappyPath(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		env := newTestEnv(t, db)
		tmplID := seedTemplate(t, env, env.actorA, "Standard NDA", "# NDA\n\n{{signature:Contractor}}\n")

		if _, err := db.ExecContext(t.Context(), "UPDATE template_fields SET mapping_key=? WHERE template_id=?", "contractor_sig", strings.TrimPrefix(tmplID, "tmpl_")); err != nil {
			t.Fatal(err)
		}

		sess := connectClient(t, env.protected, env.rawKeyA)

		// list_templates.
		listed := callToolJSON[listTemplatesOutput](t, sess, "list_templates", nil)
		if len(listed.Templates) != 1 || listed.Templates[0].ID != tmplID {
			t.Fatalf("unexpected list_templates output: %+v", listed)
		}

		// get_template.
		got := callToolJSON[templates.Template](t, sess, "get_template", map[string]any{"id": tmplID})
		if got.ID != tmplID || len(got.Roles) != 1 || got.Roles[0].Name != "Contractor" || len(got.Fields) != 1 {
			t.Fatalf("unexpected get_template output: %+v", got)
		}

		if key := got.Fields[0].MappingKey; key == nil || *key != "contractor_sig" {
			t.Fatal("get_template omitted field mapping key")
		}

		// send_from_template.
		sent := callToolJSON[envelope.Envelope](t, sess, "send_from_template", map[string]any{
			"template_id": tmplID,
			"title":       "NDA for Frank",
			"message":     "Welcome aboard!",
			"roles": []map[string]any{
				{"role": "Contractor", "name": "Frank Builder", "email": "frank@example.test"},
			},
		})
		if !strings.HasPrefix(sent.ID, "sr_") || sent.Status != "waiting" || sent.Title != "NDA for Frank" {
			t.Fatalf("unexpected send_from_template result: %+v", sent)
		}
		if len(sent.Signers) != 1 || sent.Signers[0].Email != "frank@example.test" {
			t.Fatalf("unexpected signers from template: %+v", sent.Signers)
		}
	})
}

func TestSigningAndDownloadToolsHappyPath(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		env := newTestEnv(t, db)
		sess := connectClient(t, env.protected, env.rawKeyA)

		md := "# Partnership\n\nParty A: {{signature:PartyA}}\n\nParty B: {{signature:PartyB}}\n"
		sent := callToolJSON[envelope.Envelope](t, sess, "send_signature_request", map[string]any{
			"title":    "Partnership Agreement",
			"markdown": md,
			"signers": []map[string]any{
				{"name": "Grace One", "email": "grace@example.test", "role": "PartyA"},
				{"name": "Heidi Two", "email": "heidi@example.test", "role": "PartyB"},
			},
		})
		sig1 := sent.Signers[0].ID
		sig2 := sent.Signers[1].ID

		// 1. remind_signer using only signer_id (no signature_request_id).
		reminded := callToolJSON[remindSignerOutput](t, sess, "remind_signer", map[string]any{"signer_id": sig1})
		if reminded.Sent != 1 || reminded.SignatureRequestID != sent.ID || reminded.SignerID != sig1 {
			t.Fatalf("unexpected remind_signer output: %+v", reminded)
		}

		// 2. resend_signature_request sends to both waiting signers.
		resent := callToolJSON[resendSignatureRequestOutput](t, sess, "resend_signature_request", map[string]any{"id": sent.ID})
		if resent.Sent != 2 || resent.SignatureRequestID != sent.ID {
			t.Fatalf("unexpected resend_signature_request output: %+v", resent)
		}

		// 3. get_signing_link issues a fresh link and revokes the previous one.
		link1 := callToolJSON[getSigningLinkOutput](t, sess, "get_signing_link", map[string]any{"signer_id": sig1})
		if !strings.HasPrefix(link1.URL, testBaseURL+"/sign/") {
			t.Fatal("unexpected signing URL origin or path")
		}
		link2 := callToolJSON[getSigningLinkOutput](t, sess, "get_signing_link", map[string]any{"signer_id": sig1})
		if !strings.HasPrefix(link2.URL, testBaseURL+"/sign/") || link2.URL == link1.URL {
			t.Fatal("expected fresh distinct signing URL")
		}

		// Verify link1 was revoked and link2 is accepted by signing.PublicRoutes.
		pubMux := http.NewServeMux()
		env.signing.PublicRoutes(pubMux)
		tok1 := strings.TrimPrefix(link1.URL, testBaseURL+"/sign/")
		tok2 := strings.TrimPrefix(link2.URL, testBaseURL+"/sign/")

		rec1 := httptest.NewRecorder()
		pubMux.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "/sign/"+tok1, nil))
		if loc := rec1.Header().Get("Location"); loc != "/sign?error=link_invalid" {
			t.Fatalf("old link was not revoked: redirect = %q", loc)
		}
		rec2 := httptest.NewRecorder()
		pubMux.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/sign/"+tok2, nil))
		if loc := rec2.Header().Get("Location"); loc != "/sign" {
			t.Fatalf("fresh link was not accepted: redirect = %q", loc)
		}

		// 4. get_signed_file before completion fails with an MCP tool error.
		errText := callToolExpectError(t, sess, "get_signed_file", map[string]any{"id": sent.ID})
		if !strings.Contains(strings.ToLower(errText), "completed") {
			t.Fatalf("expected completed status error, got: %s", errText)
		}

		// 5. Complete both signatures and run finalize job, then call get_signed_file.
		completeAndFinalize(t, env, sent.ID, []string{sig1, sig2})

		res, err := sess.CallTool(t.Context(), &mcp.CallToolParams{
			Name:      "get_signed_file",
			Arguments: map[string]any{"id": sent.ID},
		})
		if err != nil {
			t.Fatalf("get_signed_file protocol error: %v", err)
		}
		if res.IsError {
			t.Fatalf("get_signed_file tool error: %s", toolErrorText(res))
		}
		var gotSigned, gotCert []byte
		for _, block := range res.Content {
			er, ok := block.(*mcp.EmbeddedResource)
			if !ok || er.Resource == nil {
				continue
			}
			sum := sha256.Sum256(er.Resource.Blob)
			if er.Resource.Meta["sha256"] != hex.EncodeToString(sum[:]) {
				t.Fatal("embedded resource digest does not match its PDF")
			}
			if er.Resource.MIMEType != "application/pdf" {
				t.Fatalf("unexpected resource MIME type: %q", er.Resource.MIMEType)
			}
			switch {
			case strings.HasSuffix(er.Resource.URI, "/signed.pdf"):
				gotSigned = er.Resource.Blob
			case strings.HasSuffix(er.Resource.URI, "/certificate.pdf"):
				gotCert = er.Resource.Blob
			}
		}
		if !bytes.HasPrefix(gotSigned, []byte("%PDF-")) {
			t.Fatalf("signed.pdf resource missing or invalid PDF (%d bytes)", len(gotSigned))
		}
		if !bytes.HasPrefix(gotCert, []byte("%PDF-")) {
			t.Fatalf("certificate.pdf resource missing or invalid PDF (%d bytes)", len(gotCert))
		}
	})
}

func TestPrepareSelfSignRequest(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		env := newTestEnv(t, db)
		sess := connectClient(t, env.protected, env.rawKeyA)

		md := "# Offer Letter\n\nCompany: {{signature:Company}}\n\nCandidate: {{signature:Candidate}}\n"
		draft := callToolJSON[prepareSelfSignOutput](t, sess, "prepare_self_sign_request", map[string]any{
			"title":       "Offer Letter",
			"markdown":    md,
			"sender_role": "Company",
			"signers": []map[string]any{
				{"name": "Ivan Candidate", "email": "ivan@example.test", "role": "Candidate"},
			},
		})
		if !strings.HasPrefix(draft.ID, "sr_") || draft.Status != "draft" {
			t.Fatalf("unexpected draft: %+v", draft)
		}
		wantURL := testBaseURL + "/documents/" + draft.ID + "/edit"
		if draft.EditURL != wantURL {
			t.Fatalf("edit_url = %q, want %q", draft.EditURL, wantURL)
		}
		if !strings.Contains(draft.Instructions, "your own browser") {
			t.Fatal("draft lacks browser signing instructions")
		}
		events, err := audit.NewSQLStore(db).List(t.Context(), strings.TrimPrefix(draft.ID, "sr_"))
		if err != nil {
			t.Fatal(err)
		}
		if len(events) != 1 || events[0].Action != audit.ActionEnvelopeCreated || events[0].Actor != (audit.Actor{Kind: audit.ActorAPI, ID: env.actorA.KeyID}) {
			t.Fatal("draft creation must be attributed to the authenticated key")
		}
		if len(draft.Envelope.Signers) != 2 {
			t.Fatalf("expected 2 signers (sender + candidate), got %+v", draft.Envelope.Signers)
		}
		var foundSelf bool
		for _, sg := range draft.Envelope.Signers {
			if sg.IsMe && sg.Email == "sender-a@example.test" {
				foundSelf = true
			}
		}
		if !foundSelf {
			t.Fatalf("expected org sender bound with is_me=true, got %+v", draft.Envelope.Signers)
		}

		// Confirm no notification job was queued (it is a draft).
		var notifyJobs int
		if err := db.QueryRowContext(t.Context(), "SELECT count(*) FROM jobs WHERE kind = 'envelope.notify_signers'").Scan(&notifyJobs); err != nil {
			t.Fatal(err)
		}
		if notifyJobs != 0 {
			t.Fatalf("prepare_self_sign_request queued %d notify jobs, want 0", notifyJobs)
		}

		// Confirm the org sender can actually self-sign this draft in the browser API.
		var selfFieldID string
		var selfSignerID string
		for _, sg := range draft.Envelope.Signers {
			if sg.IsMe {
				selfSignerID = sg.ID
			}
		}
		for _, f := range draft.Envelope.Fields {
			if f.SignerID == selfSignerID && f.Type == "signature" {
				selfFieldID = f.ID
			}
		}
		if selfFieldID == "" {
			t.Fatalf("expected signature field assigned to self-signer %s", selfSignerID)
		}

		appMux := http.NewServeMux()
		env.envelopes.Routes(appMux)
		body, _ := json.Marshal(map[string]any{
			"consent_text": "I agree to sign electronically.",
			"fields": []map[string]any{
				{"id": selfFieldID, "value": "Alice Sender"},
			},
		})
		req := httptest.NewRequest(http.MethodPost, "/api/envelopes/"+draft.ID+"/self-sign", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req = req.WithContext(actor.With(t.Context(), actor.Actor{
			UserID: env.userA,
			OrgID:  env.orgA,
			Role:   "owner",
			Via:    actor.ViaSession,
		}))
		rec := httptest.NewRecorder()
		appMux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("browser self-sign failed: status %d: %s", rec.Code, rec.Body.String())
		}

		// Self-sign-only draft from a PDF with no extra signers or fields, and deduplication when sender email is listed.
		pdfB64 := base64.StdEncoding.EncodeToString(generateTestPDF(t, "Solo Self-Sign PDF"))
		solo := callToolJSON[prepareSelfSignOutput](t, sess, "prepare_self_sign_request", map[string]any{
			"title":      "Solo Self-Sign",
			"pdf_base64": pdfB64,
		})
		if solo.Status != "draft" || len(solo.Envelope.Signers) != 1 || !solo.Envelope.Signers[0].IsMe {
			t.Fatalf("unexpected solo self-sign draft: %+v", solo)
		}

		dedup := callToolJSON[prepareSelfSignOutput](t, sess, "prepare_self_sign_request", map[string]any{
			"title":      "Dedup Sender",
			"pdf_base64": pdfB64,
			"signers": []map[string]any{
				{"name": "Supplied Alias", "email": "SENDER-a@example.test"},
				{"name": "Other Party", "email": "other@example.test"},
			},
		})
		if sg := dedup.Envelope.Signers[0]; !sg.IsMe || sg.Name != "Alice Sender" || sg.Email != "sender-a@example.test" {
			t.Fatal("self-signer identity did not come from the key creator")
		}
		if len(dedup.Envelope.Signers) != 2 {
			t.Fatalf("expected deduplicated 2 signers, got %d", len(dedup.Envelope.Signers))
		}
	})
}

func TestSelfSignRequiresActiveCreator(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		env := newTestEnv(t, db)
		sess := connectClient(t, env.protected, env.rawKeyA)
		// A different eligible owner must never be substituted for the key creator.
		mustExec(t, db, "INSERT INTO memberships (org_id, user_id, role, created_at) VALUES (?, ?, 'owner', ?)", env.orgA, env.userB, store.Now())
		assertRejected := func() {
			t.Helper()
			msg := callToolExpectError(t, sess, "prepare_self_sign_request", map[string]any{"title": "Draft", "markdown": "# Test"})
			if !strings.Contains(msg, "key's creator must be an active member") {
				t.Fatalf("missing creator guidance: %s", msg)
			}
			listed := callToolJSON[listSignatureRequestsOutput](t, sess, "list_signature_requests", nil)
			if listed.Total != 0 {
				t.Fatal("a draft was saved for an ineligible creator")
			}
		}
		mustExec(t, db, "UPDATE users SET disabled_at=? WHERE id=?", store.Now(), env.userA)
		assertRejected()
		mustExec(t, db, "UPDATE users SET disabled_at=NULL WHERE id=?", env.userA)
		mustExec(t, db, "DELETE FROM memberships WHERE org_id=? AND user_id=?", env.orgA, env.userA)
		assertRejected()
	})
}

func TestPositionalMarkdownSignersAndSignerTargetValidation(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		env := newTestEnv(t, db)
		sess := connectClient(t, env.protected, env.rawKeyA)

		// Markdown with two distinct token roles, signers without explicit roles -> positional mapping.
		md := "# Agreement\n\nFirst: {{signature:PartyOne}}\n\nSecond: {{signature:PartyTwo}}\n"
		sent := callToolJSON[envelope.Envelope](t, sess, "send_signature_request", map[string]any{
			"title":    "Positional Roles",
			"markdown": md,
			"signers": []map[string]any{
				{"name": "Alpha", "email": "alpha@example.test"},
				{"name": "Beta", "email": "beta@example.test"},
			},
		})
		if len(sent.Signers) != 2 || len(sent.Fields) != 2 {
			t.Fatalf("unexpected positional markdown result: signers=%d fields=%d", len(sent.Signers), len(sent.Fields))
		}

		// Passing mismatched signature_request_id with signer_id returns not found.
		msg := callToolExpectError(t, sess, "get_signing_link", map[string]any{
			"signer_id":            sent.Signers[0].ID,
			"signature_request_id": "sr_" + store.NewID(),
		})
		if !strings.Contains(strings.ToLower(msg), "not found") {
			t.Fatalf("expected not found for mismatched sr_ id, got %q", msg)
		}
	})
}

func TestNewValidation(t *testing.T) {
	if _, err := New(Deps{}); err == nil {
		t.Fatal("expected error for empty Deps")
	}
	if _, err := New(Deps{
		Envelopes: &envelope.Service{}, Templates: &templates.Service{},
		Signing: &signing.Service{}, Finalize: &finalize.Service{},
		BaseURL: "not-a-url",
	}); err == nil {
		t.Fatal("expected error for invalid BaseURL")
	}
}

func TestOrgIsolation(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		env := newTestEnv(t, db)
		sessA := connectClient(t, env.protected, env.rawKeyA)
		sessB := connectClient(t, env.protected, env.rawKeyB)

		// Create an active envelope, a completed envelope, and a template in Org B.
		activeB := callToolJSON[envelope.Envelope](t, sessB, "send_signature_request", map[string]any{
			"title":    "Org B Secret Contract",
			"markdown": "# Secret\n\n{{signature:Signer}}\n",
			"signers":  []map[string]any{{"name": "Zoe B", "email": "zoe@orgb.test", "role": "Signer"}},
		})
		completedB := callToolJSON[envelope.Envelope](t, sessB, "send_signature_request", map[string]any{
			"title":    "Org B Finished Contract",
			"markdown": "# Done\n\n{{signature:Signer}}\n",
			"signers":  []map[string]any{{"name": "Zoe B", "email": "zoe@orgb.test", "role": "Signer"}},
		})
		completeAndFinalize(t, env, completedB.ID, []string{completedB.Signers[0].ID})
		tmplB := seedTemplate(t, env, env.actorB, "Org B Template", "# B\n\n{{signature:Signer}}\n")

		// Org A lists see nothing from Org B.
		listReqsA := callToolJSON[listSignatureRequestsOutput](t, sessA, "list_signature_requests", nil)
		if listReqsA.Total != 0 || len(listReqsA.SignatureRequests) != 0 || listReqsA.Counts["completed"] != 0 || listReqsA.Counts["waiting"] != 0 {
			t.Fatalf("org A saw org B requests: %+v", listReqsA)
		}
		listTmplsA := callToolJSON[listTemplatesOutput](t, sessA, "list_templates", nil)
		if len(listTmplsA.Templates) != 0 {
			t.Fatalf("org A saw org B templates: %+v", listTmplsA)
		}

		// Org A cannot read, mutate, link, download, or instantiate any Org B resource.
		cases := []struct {
			tool string
			args map[string]any
		}{
			{"get_signature_request", map[string]any{"id": activeB.ID}},
			{"cancel_signature_request", map[string]any{"id": activeB.ID, "reason": "nope"}},
			{"remind_signer", map[string]any{"signer_id": activeB.Signers[0].ID}},
			{"resend_signature_request", map[string]any{"id": activeB.ID}},
			{"get_signing_link", map[string]any{"signer_id": activeB.Signers[0].ID}},
			{"get_signed_file", map[string]any{"id": completedB.ID}},
			{"get_template", map[string]any{"id": tmplB}},
			{"send_from_template", map[string]any{
				"template_id": tmplB,
				"roles":       []map[string]any{{"role": "Signer", "name": "Mallory", "email": "m@example.test"}},
			}},
		}
		for _, tc := range cases {
			msg := callToolExpectError(t, sessA, tc.tool, tc.args)
			if !strings.Contains(strings.ToLower(msg), "not found") {
				t.Errorf("%s cross-org error = %q, want 'not found'", tc.tool, msg)
			}
		}
	})
}

func TestToolErrorsAreSafe(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		env := newTestEnv(t, db)
		sess := connectClient(t, env.protected, env.rawKeyA)

		// Void a draft, then exercise the invalid second cancellation.
		draft := callToolJSON[prepareSelfSignOutput](t, sess, "prepare_self_sign_request", map[string]any{
			"title":    "Draft Only",
			"markdown": "# Draft\n\n{{signature:Sender}}\n",
		})

		voided := callToolJSON[envelope.Envelope](t, sess, "cancel_signature_request", map[string]any{"id": draft.ID, "reason": "Cancel this draft"})
		if voided.Status != "voided" {
			t.Fatal("expected voided draft")
		}
		tmpl := seedTemplate(t, env, env.actorA, "Example", "# Example\n\n{{signature:Buyer}}")
		sent := callToolJSON[envelope.Envelope](t, sess, "send_signature_request", map[string]any{
			"title": "Example", "markdown": "# Example\n\n{{signature:Buyer}}",
			"signers": []map[string]any{{"name": "Buyer", "email": "buyer@example.test"}},
		})
		link := callToolJSON[getSigningLinkOutput](t, sess, "get_signing_link", map[string]any{"signer_id": sent.Signers[0].ID})
		token := strings.TrimPrefix(link.URL, testBaseURL+"/sign/")
		cases := []struct {
			name string
			tool string
			args map[string]any
		}{
			{"SDK rejects extra property", "list_templates", map[string]any{token: true}},
			{"SDK rejects credential in wrong type", "list_signature_requests", map[string]any{"page_size": env.rawKeyA}},
			{"template role validation", "send_from_template", map[string]any{
				"template_id": tmpl, "roles": []map[string]any{{"role": token}},
			}},
			{"MCP field validation", "send_signature_request", map[string]any{
				"title": "Example", "markdown": "# Example", "signers": []map[string]any{{"name": "Buyer", "email": "buyer@example.test"}},
				"fields": []map[string]any{{"type": "signature", "page": 1, "x": 0.1, "y": 0.1, "width": 0.1, "height": 0.1, "signer_email": link.URL}},
			}},
			{"bad sr prefix", "get_signature_request", map[string]any{"id": "not_an_id"}},
			{"bad tmpl prefix", "get_template", map[string]any{"id": "sr_123"}},
			{"bad sig prefix", "get_signing_link", map[string]any{"signer_id": "sr_123"}},
			{"invalid status filter", "list_signature_requests", map[string]any{"status": "bogus"}},
			{"invalid page", "list_signature_requests", map[string]any{"page": -1}},
			{"missing document", "send_signature_request", map[string]any{
				"title":   "No Doc",
				"signers": []map[string]any{{"name": "A", "email": "a@example.test"}},
			}},
			{"both pdf and markdown", "send_signature_request", map[string]any{
				"title":      "Both Docs",
				"pdf_base64": "JVBERi0=",
				"markdown":   "# hi",
				"signers":    []map[string]any{{"name": "A", "email": "a@example.test"}},
			}},
			{"invalid base64", "send_signature_request", map[string]any{
				"title":      "Bad B64",
				"pdf_base64": "!!!not-base64!!!",
				"signers":    []map[string]any{{"name": "A", "email": "a@example.test"}},
			}},
			{"non-pdf bytes", "send_signature_request", map[string]any{
				"title":      "Not PDF",
				"pdf_base64": base64.StdEncoding.EncodeToString([]byte("hello world")),
				"signers":    []map[string]any{{"name": "A", "email": "a@example.test"}},
			}},
			{"invalid field rectangle", "send_signature_request", map[string]any{
				"title":      "Bad Rect",
				"pdf_base64": base64.StdEncoding.EncodeToString(generateTestPDF(t, "test")),
				"signers":    []map[string]any{{"name": "A", "email": "a@example.test"}},
				"fields":     []map[string]any{{"type": "signature", "page": 1, "x": 0.9, "y": 0.9, "width": 0.5, "height": 0.5}},
			}},
			{"cancel voided", "cancel_signature_request", map[string]any{"id": draft.ID, "reason": "wrong state"}},
			{"cancel blank reason", "cancel_signature_request", map[string]any{"id": draft.ID, "reason": "   "}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				msg := callToolExpectError(t, sess, tc.tool, tc.args)
				if strings.Contains(msg, token) || strings.Contains(msg, env.rawKeyA) {
					t.Fatal("tool error echoed a credential")
				}
			})
		}
	})
}

func seedTemplate(t *testing.T, env *testEnv, a actor.Actor, name, md string) string {
	t.Helper()
	mux := http.NewServeMux()
	env.templates.Routes(mux)

	doc, err := env.envelopes.Upload(t.Context(), a, envelope.Source{Title: name, Markdown: []byte(md)})
	if err != nil {
		t.Fatal(err)
	}
	tmplBody, _ := json.Marshal(map[string]string{"name": name, "document_id": doc.ID})
	req := httptest.NewRequest(http.MethodPost, "/api/templates", bytes.NewReader(tmplBody))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(actor.With(t.Context(), a))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("seed template: status %d: %s", rec.Code, rec.Body.String())
	}
	var tmplResp struct {
		Template struct {
			ID string `json:"id"`
		} `json:"template"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tmplResp); err != nil {
		t.Fatal(err)
	}
	return tmplResp.Template.ID
}

func completeAndFinalize(t *testing.T, env *testEnv, srID string, sigIDs []string) {
	t.Helper()
	ctx := t.Context()
	envID := strings.TrimPrefix(srID, "sr_")

	var pngBuf bytes.Buffer
	im := image.NewRGBA(image.Rect(0, 0, 4, 4))
	im.Set(1, 1, color.Black)
	if err := png.Encode(&pngBuf, im); err != nil {
		t.Fatal(err)
	}
	sigDataURL := "data:image/png;base64," + base64.StdEncoding.EncodeToString(pngBuf.Bytes())

	for _, sigID := range sigIDs {
		id := strings.TrimPrefix(sigID, "sig_")
		if err := env.envelopes.MarkViewed(ctx, envID, id); err != nil {
			t.Fatalf("MarkViewed(%s): %v", sigID, err)
		}
		consent := "I accept this agreement."
		sum := sha256.Sum256([]byte(consent))
		if _, err := audit.Append(ctx, audit.NewSQLStore(env.db), envID, audit.Event{
			Action:   audit.ActionSignerConsent,
			Actor:    audit.Actor{Kind: audit.ActorSigner, ID: id},
			Metadata: map[string]any{"consent_text_sha256": hex.EncodeToString(sum[:])},
		}); err != nil {
			t.Fatalf("audit consent: %v", err)
		}
		fields, err := env.envelopes.FieldsForSigner(ctx, envID, id)
		if err != nil {
			t.Fatalf("FieldsForSigner(%s): %v", sigID, err)
		}
		subs := make([]envelope.Submission, 0, len(fields))
		for _, f := range fields {
			sub := envelope.Submission{ID: f.ID}
			switch f.Type {
			case "signature", "initials":
				sub.SignatureDataURL = &sigDataURL
			case "date":
				sub.Value = "2026-12-13"
			case "checkbox":
				sub.Value = "true"
			default:
				sub.Value = "Signed"
			}
			subs = append(subs, sub)
		}
		if err := env.envelopes.MarkSigned(ctx, envID, id, consent, subs...); err != nil {
			t.Fatalf("MarkSigned(%s): %v", sigID, err)
		}
	}

	q := jobs.New(env.db, jobs.Options{Workers: 1, PollInterval: 5 * time.Millisecond})
	if err := env.finalize.Register(q); err != nil {
		t.Fatal(err)
	}
	if err := q.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := q.Stop(stopCtx); err != nil {
			t.Errorf("stopping finalize worker: %v", err)
		}
	}()

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var status string
		if err := env.db.QueryRowContext(ctx, "SELECT status FROM envelopes WHERE id = ?", envID).Scan(&status); err != nil {
			t.Fatal(err)
		}
		if status == "completed" {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("envelope %s did not reach completed status before timeout", srID)
}
