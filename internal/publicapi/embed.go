package publicapi

import (
	"bytes"
	"io/fs"
	"net/http"
	"strings"

	"github.com/VisiOffice/sign/internal/web"
	webassets "github.com/VisiOffice/sign/web"
)

// The embedded signing page. embed_url is /embed/sign/{token}: signing.StartSession exchanges
// the token for a signer session (a Partitioned, SameSite=None cookie, so it works in a
// third-party iframe), exactly as /sign/{token} does, and the page served is the web app's
// signing page with a framing policy. A first-party script, run before the app, removes the
// token from the frame's address and history.

const (
	bootstrapPath = "/embed/signing-bootstrap.js"
	invalidPath   = "/embed/signing-invalid.js"
)

var scripts = map[string]string{
	bootstrapPath: `history.replaceState(null, "", "/sign");`,
	invalidPath:   `history.replaceState(null, "", "/sign?error=link_invalid");`,
}

// EmbedRoutes installs the embedded signing page on the root mux (no session, no API key).
func (s *Service) EmbedRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /embed/sign/{token}", s.embed)
	for path, body := range scripts {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			_, _ = w.Write([]byte(body))
		})
	}
}

func (s *Service) embed(w http.ResponseWriter, r *http.Request) {
	// StartSession sets Referrer-Policy: no-referrer and Cache-Control: no-store either way.
	script := invalidPath
	if s.signing.StartSession(w, r, r.PathValue("token"), true) {
		script = bootstrapPath
	}
	shell, err := s.indexHTML()
	head := []byte("<head>")
	if err != nil || !bytes.Contains(shell, head) {
		http.Error(w, "Signing page unavailable.", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Security-Policy", s.framePolicy())
	w.Header().Del("X-Frame-Options")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(bytes.Replace(shell, head, []byte(`<head><script src="`+script+`"></script>`), 1))
}

func (s *Service) indexHTML() ([]byte, error) {
	shell := s.shell
	if shell == nil {
		dist, err := fs.Sub(webassets.Dist, "dist")
		if err != nil {
			return nil, err
		}
		shell = dist
	}
	return fs.ReadFile(shell, "index.html")
}

// framePolicy is the web app's policy, but framable by any https page, and with its requests
// limited to the signer API and the app's own assets.
func (s *Service) framePolicy() string {
	policy := strings.Replace(web.ContentSecurityPolicy, "frame-ancestors 'none'", "frame-ancestors 'self' https:", 1)
	return strings.Replace(policy, "connect-src 'self'", "connect-src "+s.origin+"/api/sign/ "+s.origin+"/assets/ blob:", 1)
}
