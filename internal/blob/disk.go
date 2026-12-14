package blob

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// Disk stores objects as files under a root directory.
//
// Put writes to a temp file in the target directory, fsyncs it and hard-links it into place;
// link(2) fails if the name exists, so a key is never overwritten even by concurrent writers.
// Objects are 0640 until locked and 0444 after; a read-only mode is what marks an object locked.
// The root's filesystem must support hard links (any local Linux filesystem does).
type Disk struct {
	root string
}

const (
	diskFileMode   = 0o640
	diskLockedMode = 0o444
	diskDirMode    = 0o750
)

// NewDisk returns a disk store rooted at dir, creating it if needed.
func NewDisk(dir string) (*Disk, error) {
	if dir == "" {
		return nil, errors.New("blob: disk path is empty")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("blob: disk path: %w", err)
	}
	if err := os.MkdirAll(abs, diskDirMode); err != nil {
		return nil, fmt.Errorf("blob: creating %s: %w", abs, err)
	}
	return &Disk{root: abs}, nil
}

func (d *Disk) path(key string) (string, error) {
	if err := ValidateKey(key); err != nil {
		return "", err
	}
	return filepath.Join(d.root, filepath.FromSlash(key)), nil
}

// Put implements Store.
func (d *Disk) Put(ctx context.Context, key string, r io.Reader, contentType string) (Info, error) {
	p, err := d.path(key)
	if err != nil {
		return Info{}, err
	}
	if _, err := os.Lstat(p); err == nil {
		return Info{}, ErrExists
	}
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, diskDirMode); err != nil {
		return Info{}, fmt.Errorf("blob: creating directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return Info{}, fmt.Errorf("blob: creating temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // after a successful link this removes only the temp name

	hr := newHashingReader(ctx, r)
	if _, err := io.Copy(tmp, hr); err != nil {
		tmp.Close()
		return Info{}, fmt.Errorf("blob: writing %s: %w", key, err)
	}
	if err := tmp.Chmod(diskFileMode); err != nil {
		tmp.Close()
		return Info{}, fmt.Errorf("blob: writing %s: %w", key, err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return Info{}, fmt.Errorf("blob: syncing %s: %w", key, err)
	}
	if err := tmp.Close(); err != nil {
		return Info{}, fmt.Errorf("blob: writing %s: %w", key, err)
	}
	if err := os.Link(tmpName, p); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return Info{}, ErrExists
		}
		return Info{}, fmt.Errorf("blob: placing %s: %w", key, err)
	}
	syncDir(dir)
	return Info{Key: key, SHA256: hr.sum(), Size: hr.n}, nil
}

// Get implements Store.
func (d *Disk) Get(ctx context.Context, key, wantSHA256 string) (io.ReadCloser, error) {
	if err := validateSHA256(wantSHA256); err != nil {
		return nil, err
	}
	p, err := d.path(key)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("blob: opening %s: %w", key, err)
	}
	return newVerifyingReader(f, wantSHA256), nil
}

// Lock implements Store: the file becomes read-only (0444).
func (d *Disk) Lock(ctx context.Context, key string) error {
	p, err := d.path(key)
	if err != nil {
		return err
	}
	if err := os.Chmod(p, diskLockedMode); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return ErrNotFound
		}
		return fmt.Errorf("blob: locking %s: %w", key, err)
	}
	return nil
}

// Delete implements Store. Read-only (locked) files are refused.
func (d *Disk) Delete(ctx context.Context, key string) error {
	p, err := d.path(key)
	if err != nil {
		return err
	}
	fi, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("blob: deleting %s: %w", key, err)
	}
	if fi.Mode().Perm()&0o222 == 0 {
		return ErrLocked
	}
	if err := os.Remove(p); err != nil {
		return fmt.Errorf("blob: deleting %s: %w", key, err)
	}
	return nil
}

func syncDir(dir string) {
	if f, err := os.Open(dir); err == nil {
		_ = f.Sync()
		f.Close()
	}
}
