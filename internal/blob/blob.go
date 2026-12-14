// Package blob stores files: local disk, S3-compatible object storage, and VisiOffice Drive.
// Every object is recorded with its SHA-256 and checked on read; finished files are write-once.
//
// Keys are slash-separated paths of letters, digits, '.', '_' and '-' (no empty, "." or ".."
// segments, no segment starting with '.'), at most 512 bytes. Put never overwrites: a key is
// written once. Lock makes an object permanent; Delete refuses locked objects.
package blob

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"strings"
)

// Errors returned by every backend. Test with errors.Is.
var (
	ErrExists         = errors.New("blob: key already exists")
	ErrNotFound       = errors.New("blob: not found")
	ErrIntegrity      = errors.New("blob: SHA-256 mismatch")
	ErrLocked         = errors.New("blob: locked")
	ErrInvalidKey     = errors.New("blob: invalid key")
	ErrNotImplemented = errors.New("blob: not implemented")
)

// Store is a file storage backend.
type Store interface {
	// Put writes a new object. It fails with ErrExists if the key is already in use.
	Put(ctx context.Context, key string, r io.Reader, contentType string) (Info, error)
	// Get opens an object for reading. wantSHA256 (lower-case hex) is required: the reader
	// hashes what it returns and, at the end, returns ErrIntegrity instead of io.EOF if the
	// content does not match. Callers must read to EOF before trusting any of the bytes (see
	// ReadAll).
	Get(ctx context.Context, key string, wantSHA256 string) (io.ReadCloser, error)
	// Lock makes the object permanent: it can no longer be deleted or overwritten.
	Lock(ctx context.Context, key string) error
	// Delete removes an object. It fails with ErrLocked for a locked object.
	Delete(ctx context.Context, key string) error
}

// Info describes a stored object.
type Info struct {
	Key    string
	SHA256 string // lower-case hex
	Size   int64
}

const maxKeyLen = 512

// ValidateKey reports whether key is acceptable to every backend. It rules out path traversal,
// absolute paths and hidden names (backends use dot-names for temp files).
func ValidateKey(key string) error {
	if key == "" || len(key) > maxKeyLen {
		return fmt.Errorf("%w: length must be 1-%d", ErrInvalidKey, maxKeyLen)
	}
	for seg := range strings.SplitSeq(key, "/") {
		if seg == "" || seg[0] == '.' {
			return fmt.Errorf("%w: empty, dot or hidden path segment", ErrInvalidKey)
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
				return fmt.Errorf("%w: only letters, digits, '.', '_', '-' and '/' are allowed", ErrInvalidKey)
			}
		}
	}
	return nil
}

func validateSHA256(s string) error {
	if len(s) != 64 {
		return fmt.Errorf("blob: wantSHA256 must be 64 lower-case hex characters")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return fmt.Errorf("blob: wantSHA256 must be 64 lower-case hex characters")
		}
	}
	return nil
}

// verifyingReader hashes everything read and turns EOF into ErrIntegrity on a mismatch.
type verifyingReader struct {
	rc   io.ReadCloser
	h    hash.Hash
	want string
	err  error // sticky result once EOF is reached
}

// newVerifyingReader wraps rc so that reaching EOF checks the SHA-256.
func newVerifyingReader(rc io.ReadCloser, wantSHA256 string) io.ReadCloser {
	return &verifyingReader{rc: rc, h: sha256.New(), want: wantSHA256}
}

func (v *verifyingReader) Read(p []byte) (int, error) {
	if v.err != nil {
		return 0, v.err
	}
	n, err := v.rc.Read(p)
	v.h.Write(p[:n])
	if errors.Is(err, io.EOF) {
		if got := hex.EncodeToString(v.h.Sum(nil)); got != v.want {
			v.err = fmt.Errorf("%w: stored object hashes to %s, expected %s", ErrIntegrity, got, v.want)
		} else {
			v.err = io.EOF
		}
		return n, v.err
	}
	return n, err
}

func (v *verifyingReader) Close() error { return v.rc.Close() }

// ReadAll reads a whole object and returns it only if its SHA-256 matches.
func ReadAll(ctx context.Context, s Store, key, wantSHA256 string) ([]byte, error) {
	rc, err := s.Get(ctx, key, wantSHA256)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		return nil, err
	}
	return b, nil
}

// hashingReader hashes and counts what passes through it, and stops when ctx is done.
type hashingReader struct {
	ctx context.Context
	r   io.Reader
	h   hash.Hash
	n   int64
}

func newHashingReader(ctx context.Context, r io.Reader) *hashingReader {
	return &hashingReader{ctx: ctx, r: r, h: sha256.New()}
}

func (h *hashingReader) Read(p []byte) (int, error) {
	if err := h.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := h.r.Read(p)
	h.h.Write(p[:n])
	h.n += int64(n)
	return n, err
}

func (h *hashingReader) sum() string { return hex.EncodeToString(h.h.Sum(nil)) }
