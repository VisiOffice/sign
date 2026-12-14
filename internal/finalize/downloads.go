package finalize

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/httpx"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/store"
)

// The finished files, as Go callers and every download route read them.

const (
	SignedPDF      = "signed.pdf"
	CertificatePDF = "certificate.pdf"
)

// File is one finished file of a completed envelope.
type File struct {
	Name   string // SignedPDF or CertificatePDF
	SHA256 string
	key    string
	blobs  blob.Store
}

// Bytes reads the file and checks it against its recorded SHA-256. A mismatch is
// blob.ErrIntegrity: a finished file is never served or repaired silently.
func (f File) Bytes(ctx context.Context) ([]byte, error) {
	return blob.ReadAll(ctx, f.blobs, f.key, f.SHA256)
}

// Files are a completed envelope's signed PDF and completion certificate.
type Files struct {
	Signed, Certificate File
}

// Files returns the finished files of envelope id (internal, without "sr_") of a's
// organisation. It is store.ErrNotFound until the envelope is completed.
func (s *Service) Files(ctx context.Context, a actor.Actor, id string) (Files, error) {
	if a.OrgID == "" || !(a.Via == actor.ViaSession && a.UserID != "" || a.Via == actor.ViaAPIKey && a.KeyID != "") {
		return Files{}, store.ErrNotFound
	}
	return s.files(ctx, id, a.OrgID)
}

// files is the one rule for which finished files may be read: those of a completed envelope
// that is not deleted, in org when org is not "".
func (s *Service) files(ctx context.Context, id, org string) (Files, error) {
	query := `SELECT f.filename,f.blob_key,f.sha256 FROM finished_files f JOIN envelopes e ON e.id=f.envelope_id
		WHERE e.id=? AND e.status='completed' AND e.deleted_at IS NULL`
	args := []any{id}
	if org != "" {
		query += " AND e.org_id=?"
		args = append(args, org)
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return Files{}, err
	}
	defer rows.Close()
	var out Files
	for rows.Next() {
		f := File{blobs: s.backend}
		if err := rows.Scan(&f.Name, &f.key, &f.SHA256); err != nil {
			return Files{}, err
		}
		switch f.Name {
		case SignedPDF:
			out.Signed = f
		case CertificatePDF:
			out.Certificate = f
		}
	}
	if err := rows.Err(); err != nil {
		return Files{}, err
	}
	if out.Signed.key == "" || out.Certificate.key == "" {
		return Files{}, store.ErrNotFound
	}
	return out, nil
}

func (fs Files) named(name string) (File, bool) {
	switch name {
	case SignedPDF:
		return fs.Signed, true
	case CertificatePDF:
		return fs.Certificate, true
	}
	return File{}, false
}

// serveFile writes a finished file as a download. A file that fails its hash check is logged
// and answered with an integrity error, never served.
func serveFile(w http.ResponseWriter, r *http.Request, id string, f File) {
	ctx := r.Context()
	b, err := f.Bytes(ctx)
	if errors.Is(err, blob.ErrIntegrity) {
		slog.ErrorContext(ctx, "finished file failed SHA-256 verification", "envelope_id", id, "file", f.Name)
		httpx.Error(w, 500, "integrity_error", "document integrity check failed")
		return
	}
	if err != nil {
		httpx.Error(w, 500, "internal_error", "could not read finished file")
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="`+f.Name+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(b)
}

// Signer-scoped completion downloads.
//
// A signer has no account, so when the finished files are too large to attach to their
// completion email, the email carries a download link instead. Each link is a fresh 256-bit
// token, made for one signer of one envelope at completion, that serves only that envelope's
// finished files, for downloadLifetime, without a session. As with signing links, the outbox
// holds only a delivery reference: DeliveryTransport mints the token as the message is handed
// to the mail transport and stores its SHA-256, so no usable link is ever stored, and a retried
// delivery replaces the previous token.

const (
	downloadLifetime = 30 * 24 * time.Hour
	downloadPrefix   = "VisiSign download delivery "
	downloadPath     = "/download/"
)

func pendingDownload(grant string) string { return downloadPath + "pending-" + grant + "/" }

// grantDownload records a download for email of envelope id and returns its reference.
func (s *Service) grantDownload(ctx context.Context, tx *store.Tx, id, email string, at time.Time) (string, error) {
	grant := store.NewID()
	_, err := tx.ExecContext(ctx, "INSERT INTO completion_downloads (id,envelope_id,email,expires_at) VALUES (?,?,?,?)",
		grant, id, email, at.Add(downloadLifetime))
	return grant, err
}

func tokenHash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

type delivery struct {
	s    *Service
	next mail.Transport
}

// DeliveryTransport wraps the outbox's transport: it materializes signer download links in
// completion emails as they are delivered and passes every other message through unchanged.
func (s *Service) DeliveryTransport(next mail.Transport) mail.Transport { return delivery{s, next} }

func (d delivery) Send(ctx context.Context, m mail.Message) error {
	if m.Kind != mail.KindAllCompleted || !strings.HasPrefix(m.Text, downloadPrefix) {
		return d.next.Send(ctx, m)
	}
	header, body, _ := strings.Cut(m.Text, "\n")
	grant := strings.TrimPrefix(header, downloadPrefix)
	var b [32]byte
	rand.Read(b[:])
	raw := base64.RawURLEncoding.EncodeToString(b[:])
	res, err := d.s.db.ExecContext(ctx, `UPDATE completion_downloads SET token_hash=? WHERE id=? AND email=? AND expires_at>?`,
		tokenHash(raw), grant, m.To.Email, store.Now())
	if err != nil {
		return errors.New("finalize: preparing download delivery failed")
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		// Expired or unknown: a dead link is not worth sending.
		return err
	}
	marker, link := pendingDownload(grant), downloadPath+raw+"/"
	m.Text = strings.ReplaceAll(body, marker, link)
	m.HTML = strings.ReplaceAll(m.HTML, marker, link)
	links := make([]mail.Link, len(m.FallbackLinks))
	for i, l := range m.FallbackLinks {
		l.URL = strings.ReplaceAll(l.URL, marker, link)
		links[i] = l
	}
	m.FallbackLinks = links
	if err := d.next.Send(ctx, m); err != nil {
		return errors.New("finalize: mail delivery failed")
	}
	return nil
}

// PublicRoutes serves signer download links. Mount it outside the session middleware.
func (s *Service) PublicRoutes(mux *http.ServeMux) {
	for _, name := range []string{SignedPDF, CertificatePDF} {
		mux.HandleFunc("GET "+downloadPath+"{token}/"+name, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			ctx := r.Context()
			var id string
			err := sql.ErrNoRows
			if raw := r.PathValue("token"); len(raw) == 43 {
				err = s.db.QueryRowContext(ctx, "SELECT envelope_id FROM completion_downloads WHERE token_hash=? AND expires_at>?",
					tokenHash(raw), store.Now()).Scan(&id)
			}
			var fs Files
			if err == nil {
				fs, err = s.files(ctx, id, "")
			}
			if errors.Is(err, sql.ErrNoRows) || errors.Is(err, store.ErrNotFound) {
				httpx.Error(w, 404, "not_found", "This download link has expired or is unavailable.")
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
