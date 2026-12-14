// Package ltv renews archive timestamps on immutable completed envelopes.
package ltv

import (
	"context"
	"crypto"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"os"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/config"
	"github.com/VisiOffice/sign/internal/pdfsign/seal"
	"github.com/VisiOffice/sign/internal/store"
)

type Service struct {
	db      *store.DB
	backend blob.Store
	cfg     config.Config
	hash    crypto.Hash
	now     func() time.Time
}

// New takes the raw storage backend used by finalize. The service registers
// blob metadata in the transaction that publishes the archive version.
func New(db *store.DB, backend blob.Store, cfg config.Config) *Service {
	hash := map[string]crypto.Hash{"sha256": crypto.SHA256, "sha384": crypto.SHA384, "sha512": crypto.SHA512}[cfg.LTV.ImprintHash]
	return &Service{db: db, backend: backend, cfg: cfg, hash: hash, now: store.Now}
}

func (s *Service) enabled() bool { return s.cfg.LTV.Enabled && s.cfg.Seal.TSAURL != "" }

// Read the same public roots as finalization, including private self-signed CAs
// in the seal PEM chain. A renewal never needs the document signer's private key.
func (s *Service) options() (seal.Options, error) {
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	if file := s.cfg.Seal.Cert; file != "" {
		data, err := os.ReadFile(file)
		if err != nil {
			return seal.Options{}, errors.New("reading seal certificate chain failed")
		}
		leaf := true
		for {
			block, rest := pem.Decode(data)
			if block == nil {
				break
			}
			data = rest
			if block.Type != "CERTIFICATE" {
				continue
			}
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return seal.Options{}, errors.New("invalid seal certificate chain")
			}
			if !leaf && c.IsCA && c.CheckSignatureFrom(c) == nil {
				roots.AddCert(c)
			}
			leaf = false
		}
		if leaf {
			return seal.Options{}, errors.New("empty seal certificate chain")
		}
	}
	return seal.Options{Roots: roots, TSAURL: s.cfg.Seal.TSAURL, Now: s.now}, nil
}

// Version identifies a published renewal. Bytes verifies its recorded SHA-256.
type Version struct {
	Sequence                  int
	SHA256, TSA               string
	Timestamp, NextRenewalDue time.Time
	key                       string
	backend                   blob.Store
}

func (v Version) Bytes(ctx context.Context) ([]byte, error) {
	return blob.ReadAll(ctx, v.backend, v.key, v.SHA256)
}

// Latest returns the latest published renewal for a completed envelope belonging
// to the caller's organisation. Until the first renewal it returns store.ErrNotFound.
func (s *Service) Latest(ctx context.Context, a actor.Actor, id string) (Version, error) {
	if a.OrgID == "" || !(a.Via == actor.ViaSession && a.UserID != "" || a.Via == actor.ViaAPIKey && a.KeyID != "") {
		return Version{}, store.ErrNotFound
	}
	v := Version{backend: s.backend}
	err := s.db.QueryRowContext(ctx, `SELECT v.sequence,v.sha256,v.tsa,v.timestamp_at,v.next_renewal_due,v.blob_key
		FROM ltv_versions v JOIN envelopes e ON e.id=v.envelope_id
		WHERE e.id=? AND e.org_id=? AND e.status='completed' AND e.deleted_at IS NULL
		ORDER BY v.sequence DESC LIMIT 1`, id, a.OrgID).Scan(&v.Sequence, &v.SHA256, &v.TSA, &v.Timestamp, &v.NextRenewalDue, &v.key)
	if errors.Is(err, sql.ErrNoRows) {
		return Version{}, store.ErrNotFound
	}
	return v, err
}
