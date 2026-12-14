package ltv

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/pdfsign/seal"
	"github.com/VisiOffice/sign/internal/store"
)

type source struct {
	org, key, sha   string
	legacy, pending bool
}

func (s *Service) renewJob(ctx context.Context, job jobs.Job) error {
	var w work
	if json.Unmarshal(job.Payload, &w) != nil || w.ID == "" || w.Sequence < 0 {
		return jobs.Permanent(errors.New("invalid ltv.renew payload"))
	}
	var src source
	err := s.db.QueryRowContext(ctx, `SELECT e.org_id,COALESCE(v.blob_key,f.blob_key),COALESCE(v.sha256,f.sha256),
		d.legacy, EXISTS (SELECT 1 FROM ltv_pending p WHERE p.envelope_id=d.envelope_id)
		FROM ltv_documents d JOIN envelopes e ON e.id=d.envelope_id
		JOIN finished_files f ON f.envelope_id=e.id AND f.filename='signed.pdf'
		LEFT JOIN ltv_versions v ON v.envelope_id=e.id AND v.sequence=d.sequence
		WHERE e.id=? AND d.sequence=? AND d.job_id=? AND e.status='completed' AND e.deleted_at IS NULL
		AND (d.sequence=0 OR v.sequence IS NOT NULL)`, w.ID, w.Sequence, job.ID).Scan(&src.org, &src.key, &src.sha, &src.legacy, &src.pending)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("loading archive predecessor: %w", err)
	}
	if !src.pending {
		ready, err := s.prepare(ctx, w, job.ID, src)
		if err != nil || !ready {
			return err
		}
	}
	return s.publish(ctx, w, job.ID, src)
}

func (s *Service) prepare(ctx context.Context, w work, owner string, src source) (bool, error) {
	pdf, err := blob.ReadAll(ctx, s.backend, src.key, src.sha)
	if err != nil {
		return false, fmt.Errorf("reading archive predecessor: %w", err)
	}
	opts, err := s.options()
	if err != nil {
		return false, err
	}
	var uploadedSize int64
	if src.legacy {
		// Earlier completions did not record the seal level. Exclude any
		// signature field that came from the upload itself.
		if err := s.db.QueryRowContext(ctx, `SELECT b.size FROM envelopes e
			JOIN document_versions v ON v.id=e.document_version_id JOIN blobs b ON b.key=v.blob_key
			WHERE e.id=?`, w.ID).Scan(&uploadedSize); err != nil {
			return false, err
		}
	}
	info, err := seal.InspectTimestamp(ctx, pdf, opts.Roots, uploadedSize)
	if src.legacy && errors.Is(err, seal.ErrNoTimestamp) {
		_, err := s.db.ExecContext(ctx, "DELETE FROM ltv_documents WHERE envelope_id=? AND job_id=? AND sequence=0", w.ID, owner)
		return false, err
	}
	if err != nil {
		return false, fmt.Errorf("inspecting archive predecessor: %w", err)
	}
	if info.ExpiresAt.After(s.now().Add(s.cfg.LTV.RenewalWindow)) && info.Imprint.Size() >= s.hash.Size() {
		_, err := s.db.ExecContext(ctx, "UPDATE ltv_documents SET legacy=FALSE,expires_at=?,imprint_bits=?,job_id=NULL WHERE envelope_id=? AND job_id=? AND sequence=?",
			info.ExpiresAt, info.Imprint.Size()*8, w.ID, owner, w.Sequence)
		return false, err
	}
	pdf, next, err := seal.RenewTimestamp(ctx, pdf, opts, s.hash)
	if err != nil {
		return false, fmt.Errorf("renewing document timestamp: %w", err)
	}
	// If the same near-expiry TSA is still issuing tokens, keep the last
	// renewal and check again on the next tick. Replaying or waiting a day
	// must not create daily copies with the same protection horizon.
	if w.Sequence > 0 && next.TSA == info.TSA && next.Imprint == info.Imprint && !next.ExpiresAt.After(info.ExpiresAt) {
		_, err := s.db.ExecContext(ctx, "UPDATE ltv_documents SET job_id=NULL WHERE envelope_id=? AND sequence=? AND job_id=?", w.ID, w.Sequence, owner)
		return false, err
	}
	// TSA and evidence requests run outside the writer transaction. If two
	// leases overlap, only the winning candidate can ever reach blob storage.
	q := `INSERT INTO ltv_pending(envelope_id,sequence,pdf,sha256,timestamp_at,tsa,expires_at,imprint_bits)
		SELECT envelope_id,sequence+1,?,?,?,?,?,? FROM ltv_documents WHERE envelope_id=? AND job_id=? AND sequence=?`
	if s.db.Dialect() == store.Postgres {
		// A publisher may be deleting the previous candidate. Recheck the
		// predecessor under its row lock before inserting a replacement.
		q += " FOR UPDATE"
	}
	_, err = s.db.ExecContext(ctx, q+" ON CONFLICT(envelope_id) DO NOTHING", pdf, digest(pdf), next.Time, next.TSA, next.ExpiresAt, next.Imprint.Size()*8, w.ID, owner, w.Sequence)
	return err == nil, err
}

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func (s *Service) publish(ctx context.Context, w work, owner string, src source) error {
	return s.db.InTx(ctx, func(tx *store.Tx) error {
		// Lock the schedule record before checking the fence. No second worker
		// can publish this predecessor or append a second audit event.
		q := `SELECT p.pdf,p.sha256,p.timestamp_at,p.tsa,p.expires_at,p.imprint_bits FROM ltv_documents d
			JOIN ltv_pending p ON p.envelope_id=d.envelope_id AND p.sequence=d.sequence+1
			JOIN envelopes e ON e.id=d.envelope_id
			WHERE d.envelope_id=? AND d.sequence=? AND d.job_id=? AND e.status='completed' AND e.deleted_at IS NULL`
		if tx.Dialect() == store.Postgres {
			q += " FOR UPDATE OF d,e"
		}
		var data []byte
		var sha, tsa string
		var at, expiry time.Time
		var bits int
		err := tx.QueryRowContext(ctx, q, w.ID, w.Sequence, owner).Scan(&data, &sha, &at, &tsa, &expiry, &bits)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if digest(data) != sha {
			return blob.ErrIntegrity
		}
		seq := w.Sequence + 1
		key := fmt.Sprintf("finished/%s/%s/ltv/%d/%s.pdf", src.org, w.ID, seq, sha)
		info, err := s.backend.Put(ctx, key, bytes.NewReader(data), "application/pdf")
		switch {
		case errors.Is(err, blob.ErrExists):
			if _, err := blob.ReadAll(ctx, s.backend, key, sha); err != nil {
				return fmt.Errorf("checking existing archive version: %w", err)
			}
		case err != nil:
			return fmt.Errorf("storing archive version: %w", err)
		case info.Key != key || info.Size != int64(len(data)) || info.SHA256 != sha:
			return blob.ErrIntegrity
		}
		if err := s.backend.Lock(ctx, key); err != nil {
			return fmt.Errorf("locking archive version: %w", err)
		}
		now := s.now()
		if _, err := tx.ExecContext(ctx, `INSERT INTO blobs(id,backend,key,sha256,size,content_type,created_at,locked_at)
			VALUES(?,?,?,?,?,'application/pdf',?,?)`, store.NewID(), s.cfg.Storage.Backend, key, sha, len(data), now, now); err != nil {
			return err
		}
		due := expiry.Add(-s.cfg.LTV.RenewalWindow)
		if due.Before(at) {
			due = at
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO ltv_versions(envelope_id,sequence,previous_blob_key,blob_key,sha256,timestamp_at,tsa,expires_at,next_renewal_due)
			VALUES(?,?,?,?,?,?,?,?,?)`, w.ID, seq, src.key, key, sha, at, tsa, expiry, due); err != nil {
			return err
		}
		if _, err := audit.Append(ctx, audit.InTx(tx), w.ID, audit.Event{
			Action: audit.ActionTimestampRenewed, Actor: audit.Actor{Kind: audit.ActorSystem}, OccurredAt: now,
			Metadata: map[string]any{"sequence": seq, "previous_sha256": src.sha, "sha256": sha, "tsa_sha256": tsa, "timestamp_at": at.UTC().Format(time.RFC3339Nano)},
		}); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE ltv_documents SET sequence=?,expires_at=?,imprint_bits=?,legacy=FALSE,job_id=NULL WHERE envelope_id=?", seq, expiry, bits, w.ID); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM ltv_pending WHERE envelope_id=?", w.ID)
		return err
	})
}
