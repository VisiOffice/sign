package envelope

import (
	"context"

	"github.com/VisiOffice/sign/internal/blob"
)

// VersionPDF returns the integrity-checked bytes of one stored document version
// belonging to org. Templates use it to preview the version they pin.
func (s *Service) VersionPDF(ctx context.Context, org, versionID string) ([]byte, error) {
	var key, sum string
	err := s.db.QueryRowContext(ctx, `SELECT v.blob_key, v.sha256 FROM document_versions v
		JOIN documents d ON d.id = v.document_id WHERE v.id = ? AND d.org_id = ?`, versionID, org).Scan(&key, &sum)
	if err != nil {
		return nil, err
	}
	return blob.ReadAll(ctx, s.blobs, key, sum)
}
