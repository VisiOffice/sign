package blob

import (
	"context"
	"io"
)

// Drive will store files in the user's VisiOffice Drive (the hosted default). Drive's server
// API is still being built, so every method returns ErrNotImplemented.
type Drive struct{}

// NewDrive returns the Drive stub.
func NewDrive() *Drive { return &Drive{} }

// Put returns ErrNotImplemented.
func (*Drive) Put(context.Context, string, io.Reader, string) (Info, error) {
	return Info{}, ErrNotImplemented
}

// Get returns ErrNotImplemented.
func (*Drive) Get(context.Context, string, string) (io.ReadCloser, error) {
	return nil, ErrNotImplemented
}

// Lock returns ErrNotImplemented.
func (*Drive) Lock(context.Context, string) error { return ErrNotImplemented }

// Delete returns ErrNotImplemented.
func (*Drive) Delete(context.Context, string) error { return ErrNotImplemented }
