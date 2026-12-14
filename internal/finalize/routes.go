package finalize

import (
	"errors"
	"net/http"
	"strings"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/httpx"
	"github.com/VisiOffice/sign/internal/store"
)

// Routes serves the finished files to the sender's organisation. Mount it behind the session
// (or API key) middleware; signers use PublicRoutes.
func (s *Service) Routes(mux *http.ServeMux) {
	for _, name := range []string{SignedPDF, CertificatePDF} {
		mux.HandleFunc("GET /api/envelopes/{id}/"+name, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			a, ok := actor.From(r.Context())
			if !ok || a.OrgID == "" || (a.Via == actor.ViaAPIKey && a.KeyID == "") || (a.Via != actor.ViaAPIKey && a.UserID == "") {
				httpx.Error(w, 401, "unauthenticated", "authentication required")
				return
			}
			id := strings.TrimPrefix(r.PathValue("id"), "sr_")
			fs, err := s.Files(r.Context(), a, id)
			if errors.Is(err, store.ErrNotFound) {
				httpx.Error(w, 404, "not_found", "resource not found")
				return
			}
			if err != nil {
				httpx.Error(w, 500, "internal_error", "could not read finished file")
				return
			}
			f, _ := fs.named(name)
			serveFile(w, r, id, f)
		})
	}
}
