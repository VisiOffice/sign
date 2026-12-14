package drive

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/config"
	"github.com/VisiOffice/sign/internal/store"
)

type Service struct {
	db             *store.DB
	blobs          blob.Store
	issuer, folder string
	client         *Client
}

// New constructs an exporter. Disabled instances schedule no jobs and make no Drive requests.
func New(db *store.DB, blobs blob.Store, cfg config.Config, h *http.Client) (*Service, error) {
	s := &Service{db: db, blobs: blobs, issuer: cfg.Auth.OIDC.Issuer, folder: cfg.Drive.Folder}
	if cfg.Drive.Enabled {
		if s.issuer == "" {
			return nil, errors.New("drive: auth.oidc.issuer is required")
		}
		c, err := NewClient(cfg.Drive, h)
		if err != nil {
			return nil, err
		}
		s.client = c
	}
	return s, nil
}

type finishedFile struct {
	envelope, creator, title, kind, key, sha string
	completed                                time.Time
	subject                                  *string // empty for no identity, nil for multiple identities at this issuer
}

func filePath(folder string, f finishedFile) string {
	title := strings.Map(func(r rune) rune {
		if r == '/' || r == '\\' || unicode.IsControl(r) {
			return ' '
		}
		return r
	}, f.title)
	chars := []rune(strings.Join(strings.Fields(title), " "))
	title = strings.TrimSpace(string(chars[:min(len(chars), 120)]))
	if title == "" {
		title = "Document"
	}
	name := f.completed.UTC().Format(time.DateOnly) + " " + title + " (sr_" + f.envelope + ")"
	if f.kind == "certificate" {
		name += " certificate"
	}
	return folder + "/" + name + ".pdf"
}

func (s *Service) exportDue(ctx context.Context, nextTick time.Time) error {
	rows, err := s.db.QueryContext(ctx, `SELECT e.id,e.created_by,e.title,e.completed_at,f.filename,f.blob_key,f.sha256
		FROM finished_files f JOIN envelopes e ON e.id=f.envelope_id
		LEFT JOIN drive_exports x ON x.envelope_id=e.id AND f.filename=x.kind || '.pdf'
		WHERE e.status='completed' AND e.deleted_at IS NULL
		  AND (x.envelope_id IS NULL OR (x.status='pending' AND x.next_attempt_at<=?))
		ORDER BY COALESCE(x.next_attempt_at,e.completed_at), e.id,f.filename LIMIT 100`, store.Now())
	if err != nil {
		return err
	}
	defer rows.Close()
	var files []finishedFile
	for rows.Next() {
		var f finishedFile
		var filename string
		if err := rows.Scan(&f.envelope, &f.creator, &f.title, &f.completed, &filename, &f.key, &f.sha); err != nil {
			return err
		}
		f.kind = strings.TrimSuffix(filename, ".pdf")
		files = append(files, f)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, f := range files {
		// Leave time for the single SQLite worker to service other job kinds under backlog.
		if !store.Now().Before(nextTick) {
			break
		}
		if err := s.export(ctx, f); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) export(ctx context.Context, f finishedFile) error {
	// Resolve the identity when this file is attempted, after any earlier uploads in the batch.
	err := s.db.QueryRowContext(ctx, `SELECT CASE count(*) WHEN 0 THEN '' WHEN 1 THEN min(subject) ELSE NULL END
		FROM identities WHERE user_id=? AND issuer=?`, f.creator, s.issuer).Scan(&f.subject)
	if err != nil {
		return err
	}
	now := store.Now()
	var subject string
	if f.subject != nil {
		subject = *f.subject
	}
	// Commit the path and recipient before touching Drive. An expired claim may be
	// replayed after a crash. Its attempt number fences out a late result.
	var attempt int
	var path, pinnedIssuer, pinnedSubject string
	err = s.db.QueryRowContext(ctx, `INSERT INTO drive_exports
		(envelope_id,kind,status,path,issuer,subject,attempts,next_attempt_at,created_at,updated_at)
		VALUES (?,?,'pending',?,?,?,1,?,?,?)
		ON CONFLICT (envelope_id,kind) DO UPDATE SET attempts=drive_exports.attempts+1,
		  next_attempt_at=excluded.next_attempt_at, updated_at=excluded.updated_at
		WHERE drive_exports.status='pending' AND drive_exports.next_attempt_at<=excluded.updated_at
		RETURNING attempts,path,issuer,subject`,
		f.envelope, f.kind, filePath(s.folder, f), s.issuer, subject, now.Add(5*time.Minute), now, now).
		Scan(&attempt, &path, &pinnedIssuer, &pinnedSubject)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}

	result := s.deliver(ctx, f, path, pinnedIssuer, pinnedSubject)
	now = store.Now()
	var due *time.Time
	if result.status == "pending" {
		backoff := min(time.Minute<<min(attempt-1, 6), time.Hour)
		next := now.Add(backoff)
		due = &next
	}
	_, err = s.db.ExecContext(ctx, `UPDATE drive_exports SET status=?,drive_file_id=?,last_error=?,next_attempt_at=?,updated_at=?
		WHERE envelope_id=? AND kind=? AND status='pending' AND attempts=?`,
		result.status, result.fileID, result.reason, due, now, f.envelope, f.kind, attempt)
	return err
}

type result struct {
	status string
	reason string
	fileID *string
}

func (s *Service) deliver(ctx context.Context, f finishedFile, path, issuer, subject string) result {
	switch {
	case f.subject == nil:
		return result{status: "failed", reason: "ambiguous_identity"}
	case *f.subject == "":
		return result{status: "skipped", reason: "no_identity"}
	case *f.subject != subject || s.issuer != issuer:
		return result{status: "failed", reason: "identity_changed"}
	}
	data, err := blob.ReadAll(ctx, s.blobs, f.key, f.sha)
	if errors.Is(err, blob.ErrIntegrity) {
		return result{status: "failed", reason: "source_hash_mismatch"}
	}
	if err != nil {
		return result{status: "pending", reason: "source_read_error"}
	}
	file, err := s.client.Put(ctx, subject, path, f.sha, data)
	if err == nil {
		return result{status: "done", fileID: &file.ID}
	}
	var api apiError
	if !errors.As(err, &api) {
		return result{status: "failed", reason: "invalid_request"}
	}
	switch {
	case api.retry:
		return result{status: "pending", reason: api.code}
	case api.code == "no_account":
		return result{status: "skipped", reason: api.code}
	default:
		return result{status: "failed", reason: api.code}
	}
}
