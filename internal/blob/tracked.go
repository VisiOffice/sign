package blob

import (
	"context"
	"fmt"
	"io"
)

// Registry records objects in the database (the blobs table). store.BlobRegistry implements it.
type Registry interface {
	Record(ctx context.Context, backend, key, sha256 string, size int64, contentType string) error
	MarkLocked(ctx context.Context, key string) error
	Locked(ctx context.Context, key string) (bool, error)
	Forget(ctx context.Context, key string) error
}

// Tracked wraps a backend so every object is recorded in reg, and the lock recorded there is
// enforced whatever the backend supports: Lock records the lock before asking the backend, and
// Delete refuses when the record is locked (or cannot be read). Use it for every backend in
// production; it is what makes S3 buckets without Object Lock write-once for finished files.
func Tracked(s Store, backendName string, reg Registry) Store {
	return &tracked{s: s, name: backendName, reg: reg}
}

type tracked struct {
	s    Store
	name string
	reg  Registry
}

func (t *tracked) Put(ctx context.Context, key string, r io.Reader, contentType string) (Info, error) {
	info, err := t.s.Put(ctx, key, r, contentType)
	if err != nil {
		return Info{}, err
	}
	if err := t.reg.Record(ctx, t.name, info.Key, info.SHA256, info.Size, contentType); err != nil {
		// Keep storage and records in step: an unrecorded object would never be checked.
		_ = t.s.Delete(context.WithoutCancel(ctx), key)
		return Info{}, err
	}
	return info, nil
}

func (t *tracked) Get(ctx context.Context, key, wantSHA256 string) (io.ReadCloser, error) {
	return t.s.Get(ctx, key, wantSHA256)
}

func (t *tracked) Lock(ctx context.Context, key string) error {
	if err := t.reg.MarkLocked(ctx, key); err != nil {
		return err
	}
	return t.s.Lock(ctx, key)
}

func (t *tracked) Delete(ctx context.Context, key string) error {
	locked, err := t.reg.Locked(ctx, key)
	if err != nil {
		return fmt.Errorf("blob: checking lock before delete: %w", err)
	}
	if locked {
		return ErrLocked
	}
	if err := t.s.Delete(ctx, key); err != nil {
		return err
	}
	return t.reg.Forget(ctx, key)
}
