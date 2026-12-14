package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// BlobRecord is a row of the blobs table.
type BlobRecord struct {
	ID          string
	Backend     string
	Key         string
	SHA256      string
	Size        int64
	ContentType string
	CreatedAt   time.Time
	LockedAt    *time.Time
}

// BlobRegistry records stored files in the blobs table. It satisfies blob.Registry.
type BlobRegistry struct{ DB *DB }

// Record inserts a new file record. A duplicate key is an error.
func (r BlobRegistry) Record(ctx context.Context, backend, key, sha256 string, size int64, contentType string) error {
	_, err := r.DB.ExecContext(ctx,
		`INSERT INTO blobs (id, backend, key, sha256, size, content_type, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		NewID(), backend, key, sha256, size, contentType, Now())
	if err != nil {
		return fmt.Errorf("recording blob: %w", err)
	}
	return nil
}

// MarkLocked sets locked_at. Locking an already-locked record is a no-op; a missing record is
// ErrNotFound.
func (r BlobRegistry) MarkLocked(ctx context.Context, key string) error {
	res, err := r.DB.ExecContext(ctx, `UPDATE blobs SET locked_at = ? WHERE key = ? AND locked_at IS NULL`, Now(), key)
	if err != nil {
		return fmt.Errorf("locking blob record: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil
	}
	if _, err := r.Get(ctx, key); err != nil {
		return err
	}
	return nil
}

// Locked reports whether the record is locked. A missing record is ErrNotFound.
func (r BlobRegistry) Locked(ctx context.Context, key string) (bool, error) {
	rec, err := r.Get(ctx, key)
	if err != nil {
		return false, err
	}
	return rec.LockedAt != nil, nil
}

// Forget deletes an unlocked record. The database refuses to delete a locked one.
func (r BlobRegistry) Forget(ctx context.Context, key string) error {
	if _, err := r.DB.ExecContext(ctx, `DELETE FROM blobs WHERE key = ? AND locked_at IS NULL`, key); err != nil {
		return fmt.Errorf("deleting blob record: %w", err)
	}
	return nil
}

// Get returns the record for key, or ErrNotFound.
func (r BlobRegistry) Get(ctx context.Context, key string) (BlobRecord, error) {
	var (
		rec    BlobRecord
		locked sql.NullTime
	)
	err := r.DB.QueryRowContext(ctx,
		`SELECT id, backend, key, sha256, size, content_type, created_at, locked_at FROM blobs WHERE key = ?`, key,
	).Scan(&rec.ID, &rec.Backend, &rec.Key, &rec.SHA256, &rec.Size, &rec.ContentType, &rec.CreatedAt, &locked)
	if errors.Is(err, sql.ErrNoRows) {
		return BlobRecord{}, fmt.Errorf("blob record %q: %w", key, ErrNotFound)
	}
	if err != nil {
		return BlobRecord{}, fmt.Errorf("reading blob record: %w", err)
	}
	if locked.Valid {
		t := locked.Time
		rec.LockedAt = &t
	}
	return rec, nil
}
