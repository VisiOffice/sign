package drive

import (
	"net/http"
	"strings"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/httpx"
)

type fileStatus struct {
	Kind      string `json:"kind"`
	Status    string `json:"status"`
	FileID    string `json:"drive_file_id,omitempty"`
	Path      string `json:"path,omitempty"`
	Attempts  int    `json:"attempts"`
	LastError string `json:"last_error,omitempty"`
}

func (s *Service) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/envelopes/{id}/drive", s.status)
}

func (s *Service) status(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	a, ok := actor.From(ctx)
	if !ok || a.OrgID == "" || (a.Via == actor.ViaAPIKey && a.KeyID == "") || (a.Via != actor.ViaAPIKey && a.UserID == "") {
		httpx.Error(w, 401, "unauthenticated", "authentication required")
		return
	}
	id := strings.TrimPrefix(r.PathValue("id"), "sr_")
	rows, err := s.db.QueryContext(ctx, `SELECT COALESCE(f.filename,''),COALESCE(x.status,''),COALESCE(x.drive_file_id,''),
		COALESCE(x.path,''),COALESCE(x.attempts,0),COALESCE(x.last_error,'')
		FROM envelopes e LEFT JOIN finished_files f ON f.envelope_id=e.id AND e.status='completed'
		LEFT JOIN drive_exports x ON x.envelope_id=e.id AND f.filename=x.kind || '.pdf'
		WHERE e.id=? AND e.org_id=? AND e.deleted_at IS NULL ORDER BY f.filename`, id, a.OrgID)
	if err != nil {
		httpx.Error(w, 500, "internal_error", "could not read Drive export status")
		return
	}
	defer rows.Close()
	found := false
	files := []fileStatus{}
	for rows.Next() {
		found = true
		var name string
		var f fileStatus
		if err := rows.Scan(&name, &f.Status, &f.FileID, &f.Path, &f.Attempts, &f.LastError); err != nil {
			httpx.Error(w, 500, "internal_error", "could not read Drive export status")
			return
		}
		if name == "" || (f.Status == "" && s.client == nil) {
			continue
		}
		if f.Status == "" {
			f.Status = "pending"
		}
		f.Kind = strings.TrimSuffix(name, ".pdf")
		files = append(files, f)
	}
	if rows.Err() != nil {
		httpx.Error(w, 500, "internal_error", "could not read Drive export status")
		return
	}
	if !found {
		httpx.Error(w, 404, "not_found", "resource not found")
		return
	}
	httpx.JSON(w, 200, map[string]any{"enabled": s.client != nil, "files": files})
}
