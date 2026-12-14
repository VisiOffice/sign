package web

import (
	"bytes"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"

	webassets "github.com/VisiOffice/sign/web"
)

const (
	// ContentSecurityPolicy enforces no inline scripts and forbids framing.
	ContentSecurityPolicy = "default-src 'self'; " +
		"script-src 'self'; " +
		"style-src 'self' 'unsafe-inline'; " +
		"img-src 'self' data: blob:; " +
		"font-src 'self' data:; " +
		"connect-src 'self'; " +
		"worker-src 'self' blob:; " +
		"object-src 'none'; " +
		"base-uri 'self'; " +
		"form-action 'self'; " +
		"frame-ancestors 'none'"

	cacheImmutable = "public, max-age=31536000, immutable"
	cacheNoCache   = "no-cache"
	cacheShort     = "public, max-age=3600"
)

// Handler returns an http.Handler serving the embedded web/dist build.
func Handler() http.Handler {
	distFS, err := fs.Sub(webassets.Dist, "dist")
	if err != nil {
		// embed.FS always contains "dist" because web/dist/.gitkeep is embedded.
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			applySecurityHeaders(w, r.URL.Path)
			http.Error(w, "web assets unavailable", http.StatusServiceUnavailable)
		})
	}
	return NewHandler(distFS)
}

// NewHandler returns an http.Handler serving a built SPA from fsys.
// Unknown non-API paths fall back to index.html.
func NewHandler(fsys fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cleanPath := cleanRequestPath(r.URL.Path)
		applySecurityHeaders(w, cleanPath)

		if isAPIPath(cleanPath) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", cacheNoCache)
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"endpoint not found"}}`))
			return
		}

		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		rel := strings.TrimPrefix(cleanPath, "/")
		if rel != "" && !hasHiddenSegment(rel) {
			if served := serveFileIfExists(w, r, fsys, rel); served {
				return
			}
		}

		// SPA fallback to index.html
		if served := serveFileIfExists(w, r, fsys, "index.html"); served {
			return
		}

		w.Header().Set("Cache-Control", cacheNoCache)
		http.Error(w, "web app not built", http.StatusServiceUnavailable)
	})
}

func applySecurityHeaders(w http.ResponseWriter, cleanPath string) {
	h := w.Header()
	h.Set("Content-Security-Policy", ContentSecurityPolicy)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	if strings.HasPrefix(cleanPath, "/sign") {
		h.Set("Referrer-Policy", "no-referrer")
	} else {
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
	}
}

func cleanRequestPath(raw string) string {
	if raw == "" {
		return "/"
	}
	if !strings.HasPrefix(raw, "/") {
		raw = "/" + raw
	}
	return path.Clean(raw)
}

func isAPIPath(cleanPath string) bool {
	return cleanPath == "/api" ||
		strings.HasPrefix(cleanPath, "/api/") ||
		cleanPath == "/v1" ||
		strings.HasPrefix(cleanPath, "/v1/")
}

func hasHiddenSegment(rel string) bool {
	for _, part := range strings.Split(rel, "/") {
		if strings.HasPrefix(part, ".") {
			return true
		}
	}
	return false
}

func isHashedAsset(rel string) bool {
	return strings.HasPrefix(rel, "assets/")
}

func serveFileIfExists(w http.ResponseWriter, r *http.Request, fsys fs.FS, rel string) bool {
	f, err := fsys.Open(rel)
	if err != nil {
		return false
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || info.IsDir() {
		return false
	}

	switch {
	case rel == "index.html":
		w.Header().Set("Cache-Control", cacheNoCache)
	case isHashedAsset(rel):
		w.Header().Set("Cache-Control", cacheImmutable)
	default:
		w.Header().Set("Cache-Control", cacheShort)
	}

	if ct := mime.TypeByExtension(path.Ext(rel)); ct != "" {
		w.Header().Set("Content-Type", ct)
	}

	modTime := info.ModTime()
	if modTime.IsZero() {
		modTime = time.Time{}
	}

	if rs, ok := f.(io.ReadSeeker); ok {
		http.ServeContent(w, r, info.Name(), modTime, rs)
		return true
	}

	data, err := io.ReadAll(f)
	if err != nil {
		http.Error(w, "failed to read asset", http.StatusInternalServerError)
		return true
	}
	http.ServeContent(w, r, info.Name(), modTime, bytes.NewReader(data))
	return true
}
