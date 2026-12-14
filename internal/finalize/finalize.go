// Package finalize publishes the immutable files and notifications for a fully signed envelope.
package finalize

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/certificate"
	"github.com/VisiOffice/sign/internal/config"
	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/mail"
	"github.com/VisiOffice/sign/internal/pdfsign"
	"github.com/VisiOffice/sign/internal/pdfsign/seal"
	"github.com/VisiOffice/sign/internal/store"
)

// JobKind identifies the completion job scheduled by the signing flow.
const JobKind = "envelope.finalize"

type Service struct {
	db                   *store.DB
	backend              blob.Store
	backendName, baseURL string
	seal                 config.Seal
}

// New takes the underlying disk, S3 or Drive backend. Publication writes the blob registry
// in the envelope transaction. Passing a blob.Tracked wrapper would start a second SQLite writer.
func New(db *store.DB, backend blob.Store, cfg config.Config) *Service {
	return &Service{db: db, backend: backend, backendName: cfg.Storage.Backend, baseURL: cfg.BaseURL, seal: cfg.Seal}
}

func (s *Service) Register(q *jobs.Queue) error {
	return q.Register(JobKind, s.handle)
}

func (s *Service) handle(ctx context.Context, job jobs.Job) error {
	var p struct {
		EnvelopeID string `json:"envelope_id"`
	}
	if json.Unmarshal(job.Payload, &p) != nil || p.EnvelopeID == "" {
		return jobs.Permanent(errors.New("invalid envelope.finalize payload"))
	}

	// A signature (especially a TSA response) is not reproducible. Commit its exact bytes
	// before touching external storage so a failed lock, commit or process can be retried.
	var publish bool
	err := s.db.InTx(ctx, func(tx *store.Tx) error {
		status, err := lockEnvelope(ctx, tx, p.EnvelopeID)
		if err != nil || status == "completed" {
			return err
		}
		if status != "sent" {
			_, err = tx.ExecContext(ctx, "DELETE FROM finalize_pending WHERE envelope_id=?", p.EnvelopeID)
			return err
		}
		var ready, currentCertificate bool
		var sealedLevel sql.NullString
		err = tx.QueryRowContext(ctx, `SELECT
			EXISTS (SELECT 1 FROM envelopes_ready_to_finalize WHERE id=?),
			(SELECT seal_level FROM finalize_pending WHERE envelope_id=?),
			EXISTS (SELECT 1 FROM finalize_pending WHERE envelope_id=? AND certificate_head =
				(SELECT event_hash FROM audit_events WHERE envelope_id=? ORDER BY seq DESC LIMIT 1))`, p.EnvelopeID, p.EnvelopeID, p.EnvelopeID, p.EnvelopeID).Scan(&ready, &sealedLevel, &currentCertificate)
		if err != nil {
			return err
		}
		if !ready {
			return errors.New("envelope still requires signatures")
		}
		publish = true
		sealOff := s.seal.Cert == "" && s.seal.Key == ""
		if !currentCertificate && sealedLevel.String != "" && sealOff {
			return errors.New("seal configuration required to finish staged certificate")
		}
		if currentCertificate && sealedLevel.Valid && (sealOff || s.seal.Level != "" && sealedLevel.String == s.seal.Level) {
			return nil
		}
		return s.prepare(ctx, tx, p.EnvelopeID)
	})
	if err != nil {
		return fmt.Errorf("preparing finished PDF: %w", err)
	}
	if !publish {
		return nil
	}
	if err := s.db.InTx(ctx, func(tx *store.Tx) error {
		status, err := lockEnvelope(ctx, tx, p.EnvelopeID)
		if err != nil {
			return err
		}
		if status != "sent" {
			_, err = tx.ExecContext(ctx, "DELETE FROM finalize_pending WHERE envelope_id=?", p.EnvelopeID)
			return err
		}
		return s.publish(ctx, tx, p.EnvelopeID)
	}); err != nil {
		return fmt.Errorf("publishing finished envelope: %w", err)
	}
	return nil
}

func lockEnvelope(ctx context.Context, tx *store.Tx, id string) (string, error) {
	// SQLite already holds its write lock (BEGIN IMMEDIATE).
	query := "SELECT status FROM envelopes WHERE id=? AND deleted_at IS NULL"
	if tx.Dialect() == store.Postgres {
		query += " FOR UPDATE"
	}
	var status string
	err := tx.QueryRowContext(ctx, query, id).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return "", jobs.Permanent(store.ErrNotFound)
	}
	return status, err
}

func digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (s *Service) prepare(ctx context.Context, tx *store.Tx, id string) error {
	var key, sha string
	err := tx.QueryRowContext(ctx, `SELECT v.blob_key,v.sha256 FROM envelopes e JOIN document_versions v
		ON v.id=e.document_version_id WHERE e.id=?`, id).Scan(&key, &sha)
	if err != nil {
		return err
	}
	original, err := blob.ReadAll(ctx, s.backend, key, sha)
	if err != nil {
		return fmt.Errorf("reading pinned original: %w", err)
	}
	fields, err := stampFields(ctx, tx, id)
	if err != nil {
		return err
	}
	signed, report, err := pdfsign.Stamp(original, pdfsign.Request{Fields: fields})
	if err != nil {
		return fmt.Errorf("stamping PDF: %w", err)
	}
	if len(report.Skipped) != 0 {
		return errors.New("stamping omitted a filled field")
	}
	var opts seal.Options
	var expiry sql.NullTime
	level := ""
	if s.seal.Cert != "" || s.seal.Key != "" {
		level = s.seal.Level
		opts, err = sealOptions(s.seal)
		if err != nil {
			return err
		}
		signed, expiry.Time, err = sealDocument(ctx, signed, opts)
		if err != nil {
			return err
		}
		expiry.Valid = !expiry.Time.IsZero()
	}
	prepared, signedSHA := store.Now(), digest(signed)
	data, _, err := certificateData(ctx, tx, id, signedSHA, prepared)
	if err != nil {
		return err
	}
	cert, err := certificate.Generate(data, certificate.Options{})
	if err != nil {
		return fmt.Errorf("generating certificate: %w", err)
	}
	if opts.Signer != nil {
		cert, _, err = sealDocument(ctx, cert, opts)
		if err != nil {
			return fmt.Errorf("sealing completion certificate: %w", err)
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO finalize_pending (envelope_id,signed_pdf,signed_sha256,seal_level,prepared_at,tsa_expires_at,certificate_pdf,certificate_sha256,certificate_head) VALUES (?,?,?,?,?,?,?,?,?)
		ON CONFLICT (envelope_id) DO UPDATE SET signed_pdf=excluded.signed_pdf,signed_sha256=excluded.signed_sha256,
		seal_level=excluded.seal_level,prepared_at=excluded.prepared_at,tsa_expires_at=excluded.tsa_expires_at,
		certificate_pdf=excluded.certificate_pdf,certificate_sha256=excluded.certificate_sha256,certificate_head=excluded.certificate_head`, id, signed, signedSHA, level, prepared, expiry, cert, digest(cert), data.AuditChainHead)
	return err
}

func (s *Service) publish(ctx context.Context, tx *store.Tx, id string) error {
	var signed, cert []byte
	var sha, certSHA, certHead string
	var level string
	var expiry sql.NullTime
	var prepared time.Time
	err := tx.QueryRowContext(ctx, "SELECT signed_pdf,signed_sha256,prepared_at,seal_level,tsa_expires_at,certificate_pdf,certificate_sha256,certificate_head FROM finalize_pending WHERE envelope_id=?", id).Scan(&signed, &sha, &prepared, &level, &expiry, &cert, &certSHA, &certHead)
	if err != nil {
		return err
	}
	if digest(signed) != sha || digest(cert) != certSHA {
		return blob.ErrIntegrity
	}

	data, org, err := certificateData(ctx, tx, id, sha, prepared)
	if err != nil {
		return err
	}
	if certHead != data.AuditChainHead {
		return errors.New("certificate audit head changed before publication")
	}
	signedFile, err := s.storeFile(ctx, tx, org, id, "signed.pdf", signed, sha, data.CompletedAt)
	if err != nil {
		return err
	}
	certFile, err := s.storeFile(ctx, tx, org, id, "certificate.pdf", cert, certSHA, data.CompletedAt)
	if err != nil {
		return err
	}

	if level == "B-LT" || level == "B-LTA" {
		if _, err := tx.ExecContext(ctx, "INSERT INTO ltv_documents(envelope_id,expires_at,imprint_bits) VALUES (?,?,256)", id, expiry); err != nil {
			return err
		}
	}

	meta := map[string]any{"signed_pdf_sha256": sha, "certificate_sha256": certFile.SHA256}
	if data.Sender.Email == "" {
		meta["sender_mail_omitted"] = "missing_email"
	}
	_, err = audit.Append(ctx, audit.InTx(tx), id, audit.Event{
		Action: audit.ActionEnvelopeFinalized, Actor: audit.Actor{Kind: audit.ActorSystem},
		OccurredAt: data.CompletedAt, Metadata: meta,
	})
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE envelopes SET status='completed',completed_at=?,updated_at=? WHERE id=?", data.CompletedAt, data.CompletedAt, id); err != nil {
		return err
	}
	if err := s.notify(ctx, tx, org, data, signedFile, certFile); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "DELETE FROM finalize_pending WHERE envelope_id=?", id)
	return err
}

// storeFile runs under the envelope lock. A previous attempt may already have placed the
// object even though its SQL transaction rolled back. Verify that object before reusing it.
func (s *Service) storeFile(ctx context.Context, tx *store.Tx, org, id, filename string, data []byte, sha string, at time.Time) (mail.BlobAttachment, error) {
	key := "finished/" + org + "/" + id + "/" + sha + "/" + filename
	file := mail.BlobAttachment{BlobKey: key, Filename: filename, ContentType: "application/pdf", SHA256: sha, Size: int64(len(data))}
	info, err := s.backend.Put(ctx, key, bytes.NewReader(data), file.ContentType)
	switch {
	case errors.Is(err, blob.ErrExists):
		if _, err := blob.ReadAll(ctx, s.backend, key, sha); err != nil {
			return file, fmt.Errorf("checking existing finished file: %w", err)
		}
	case err != nil:
		return file, fmt.Errorf("storing finished file: %w", err)
	case info.SHA256 != sha || info.Key != key || info.Size != file.Size:
		return file, blob.ErrIntegrity
	}
	if err := s.backend.Lock(ctx, key); err != nil {
		return file, fmt.Errorf("locking finished file: %w", err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO blobs (id,backend,key,sha256,size,content_type,created_at,locked_at)
		VALUES (?,?,?,?,?,?,?,?)`, store.NewID(), s.backendName, key, sha, file.Size, file.ContentType, at, at)
	if err != nil {
		return file, err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO finished_files (envelope_id,filename,blob_key,sha256) VALUES (?,?,?,?)", id, filename, key, sha)
	return file, err
}
