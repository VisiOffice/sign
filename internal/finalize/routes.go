package finalize

import (
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/httpx"
)

func (s *Service) Routes(mux *http.ServeMux) {
	for _, file := range []string{"signed.pdf", "certificate.pdf"} {
		mux.HandleFunc("GET /api/envelopes/{id}/"+file, func(w http.ResponseWriter, r *http.Request) {
			ctx := r.Context()
			a, ok := actor.From(ctx)
			if !ok || a.OrgID == "" || (a.Via == actor.ViaAPIKey && a.KeyID == "") || (a.Via != actor.ViaAPIKey && a.UserID == "") {
				httpx.Error(w, 401, "unauthenticated", "authentication required")
				return
			}
			id := strings.TrimPrefix(r.PathValue("id"), "sr_")
			var key, sha string
			err := s.db.QueryRowContext(ctx, `SELECT f.blob_key,f.sha256 FROM finished_files f JOIN envelopes e ON e.id=f.envelope_id
				WHERE e.id=? AND e.org_id=? AND e.status='completed' AND e.deleted_at IS NULL AND f.filename=?`, id, a.OrgID, file).Scan(&key, &sha)
			if errors.Is(err, sql.ErrNoRows) {
				httpx.Error(w, 404, "not_found", "resource not found")
				return
			}
			var b []byte
			if err == nil {
				b, err = blob.ReadAll(ctx, s.backend, key, sha)
			}
			if errors.Is(err, blob.ErrIntegrity) {
				slog.ErrorContext(ctx, "finished file failed SHA-256 verification", "envelope_id", id, "file", file)
				httpx.Error(w, 500, "integrity_error", "document integrity check failed")
				return
			}
			if err != nil {
				httpx.Error(w, 500, "internal_error", "could not read finished file")
				return
			}
			w.Header().Set("Content-Type", "application/pdf")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Disposition", `attachment; filename="`+file+`"`)
			w.Header().Set("X-Content-Type-Options", "nosniff")
			_, _ = w.Write(b)
		})
	}
}
