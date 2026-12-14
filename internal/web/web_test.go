package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func testFS() fstest.MapFS {
	return fstest.MapFS{
		".gitkeep":                   {Data: []byte{}},
		"index.html":                 {Data: []byte("<!doctype html><html><body>VisiSign SPA</body></html>")},
		"favicon.svg":                {Data: []byte("<svg></svg>")},
		"assets/app-Ab12Cd34.js":     {Data: []byte("console.log('ok');")},
		"assets/pdf.worker-1a2b.mjs": {Data: []byte("export {};")},
		"assets/style-9f8e7d6.css":   {Data: []byte("body{margin:0}")},
	}
}

func TestHandlerRoutingAndCaching(t *testing.T) {
	h := NewHandler(testFS())

	tests := []struct {
		name           string
		method         string
		target         string
		wantStatus     int
		wantBodySubstr string
		wantCache      string
		wantReferrer   string
		wantContentTyp string
	}{
		{
			name:           "root serves index.html with no-cache",
			method:         http.MethodGet,
			target:         "/",
			wantStatus:     http.StatusOK,
			wantBodySubstr: "VisiSign SPA",
			wantCache:      "no-cache",
			wantReferrer:   "strict-origin-when-cross-origin",
			wantContentTyp: "text/html",
		},
		{
			name:           "unknown SPA path falls back to index.html",
			method:         http.MethodGet,
			target:         "/documents/env_123/edit",
			wantStatus:     http.StatusOK,
			wantBodySubstr: "VisiSign SPA",
			wantCache:      "no-cache",
			wantReferrer:   "strict-origin-when-cross-origin",
			wantContentTyp: "text/html",
		},
		{
			name:           "signing token path falls back and sets no-referrer",
			method:         http.MethodGet,
			target:         "/sign/secret-token-value",
			wantStatus:     http.StatusOK,
			wantBodySubstr: "VisiSign SPA",
			wantCache:      "no-cache",
			wantReferrer:   "no-referrer",
			wantContentTyp: "text/html",
		},
		{
			name:           "signing base path sets no-referrer",
			method:         http.MethodGet,
			target:         "/sign",
			wantStatus:     http.StatusOK,
			wantBodySubstr: "VisiSign SPA",
			wantCache:      "no-cache",
			wantReferrer:   "no-referrer",
			wantContentTyp: "text/html",
		},
		{
			name:           "hashed js asset gets immutable cache",
			method:         http.MethodGet,
			target:         "/assets/app-Ab12Cd34.js",
			wantStatus:     http.StatusOK,
			wantBodySubstr: "console.log('ok');",
			wantCache:      "public, max-age=31536000, immutable",
			wantReferrer:   "strict-origin-when-cross-origin",
		},
		{
			name:           "hashed mjs worker asset gets immutable cache and js content-type",
			method:         http.MethodGet,
			target:         "/assets/pdf.worker-1a2b.mjs",
			wantStatus:     http.StatusOK,
			wantBodySubstr: "export {};",
			wantCache:      "public, max-age=31536000, immutable",
			wantReferrer:   "strict-origin-when-cross-origin",
			wantContentTyp: "javascript",
		},
		{
			name:           "hashed css asset gets immutable cache",
			method:         http.MethodGet,
			target:         "/assets/style-9f8e7d6.css",
			wantStatus:     http.StatusOK,
			wantBodySubstr: "body{margin:0}",
			wantCache:      "public, max-age=31536000, immutable",
			wantReferrer:   "strict-origin-when-cross-origin",
		},
		{
			name:           "non-hashed static file served directly",
			method:         http.MethodGet,
			target:         "/favicon.svg",
			wantStatus:     http.StatusOK,
			wantBodySubstr: "<svg></svg>",
			wantCache:      "public, max-age=3600",
			wantReferrer:   "strict-origin-when-cross-origin",
		},
		{
			name:           "dotfile .gitkeep is not exposed",
			method:         http.MethodGet,
			target:         "/.gitkeep",
			wantStatus:     http.StatusOK,
			wantBodySubstr: "VisiSign SPA",
			wantCache:      "no-cache",
			wantReferrer:   "strict-origin-when-cross-origin",
		},
		{
			name:           "unknown /api path returns 404 JSON not index.html",
			method:         http.MethodGet,
			target:         "/api/does-not-exist",
			wantStatus:     http.StatusNotFound,
			wantBodySubstr: `"code":"not_found"`,
			wantCache:      "no-cache",
			wantReferrer:   "strict-origin-when-cross-origin",
			wantContentTyp: "application/json",
		},
		{
			name:           "unknown /v1 path returns 404 JSON not index.html",
			method:         http.MethodGet,
			target:         "/v1/envelopes",
			wantStatus:     http.StatusNotFound,
			wantBodySubstr: `"code":"not_found"`,
			wantCache:      "no-cache",
			wantReferrer:   "strict-origin-when-cross-origin",
			wantContentTyp: "application/json",
		},
		{
			name:         "HEAD request succeeds",
			method:       http.MethodHead,
			target:       "/documents",
			wantStatus:   http.StatusOK,
			wantCache:    "no-cache",
			wantReferrer: "strict-origin-when-cross-origin",
		},
		{
			name:         "POST to non-API path returns 405",
			method:       http.MethodPost,
			target:       "/documents",
			wantStatus:   http.StatusMethodNotAllowed,
			wantReferrer: "strict-origin-when-cross-origin",
		},
		{
			name:           "path traversal falls back safely to index.html",
			method:         http.MethodGet,
			target:         "/../../etc/passwd",
			wantStatus:     http.StatusOK,
			wantBodySubstr: "VisiSign SPA",
			wantCache:      "no-cache",
			wantReferrer:   "strict-origin-when-cross-origin",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(tc.method, tc.target, nil)
			h.ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body: %q)", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantBodySubstr != "" && !strings.Contains(rec.Body.String(), tc.wantBodySubstr) {
				t.Errorf("body = %q, want substring %q", rec.Body.String(), tc.wantBodySubstr)
			}
			if tc.wantCache != "" && rec.Header().Get("Cache-Control") != tc.wantCache {
				t.Errorf("Cache-Control = %q, want %q", rec.Header().Get("Cache-Control"), tc.wantCache)
			}
			if tc.wantReferrer != "" && rec.Header().Get("Referrer-Policy") != tc.wantReferrer {
				t.Errorf("Referrer-Policy = %q, want %q", rec.Header().Get("Referrer-Policy"), tc.wantReferrer)
			}
			if tc.wantContentTyp != "" && !strings.Contains(rec.Header().Get("Content-Type"), tc.wantContentTyp) {
				t.Errorf("Content-Type = %q, want prefix %q", rec.Header().Get("Content-Type"), tc.wantContentTyp)
			}

			// Verify required security headers on every response.
			if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
			}
			csp := rec.Header().Get("Content-Security-Policy")
			if !strings.Contains(csp, "frame-ancestors 'none'") {
				t.Errorf("CSP missing frame-ancestors 'none': %q", csp)
			}
			if !strings.Contains(csp, "script-src 'self'") {
				t.Errorf("CSP missing strict script-src 'self': %q", csp)
			}
			// Ensure script-src never permits unsafe-inline.
			for _, directive := range strings.Split(csp, ";") {
				d := strings.TrimSpace(directive)
				if strings.HasPrefix(d, "script-src") && strings.Contains(d, "unsafe-inline") {
					t.Errorf("script-src must not contain unsafe-inline: %q", d)
				}
			}
		})
	}
}

func TestHandlerUnbuiltDist(t *testing.T) {
	unbuilt := fstest.MapFS{
		".gitkeep": {Data: []byte{}},
	}
	h := NewHandler(unbuilt)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusServiceUnavailable)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("missing X-Content-Type-Options on 503 response")
	}
}

func TestEmbeddedHandlerConstructs(t *testing.T) {
	h := Handler()
	if h == nil {
		t.Fatal("Handler() returned nil")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sign/test-token", nil))
	if rec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("Referrer-Policy = %q, want no-referrer", rec.Header().Get("Referrer-Policy"))
	}
}
