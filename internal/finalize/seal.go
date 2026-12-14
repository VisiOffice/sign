package finalize

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"time"

	"github.com/VisiOffice/sign/internal/config"
	"github.com/VisiOffice/sign/internal/pdfsign/seal"
)

func sealDocument(ctx context.Context, pdf []byte, cfg config.Seal) ([]byte, time.Time, error) {
	// Load on each attempt, so a corrected or rotated key pair can unblock a retry.
	pair, err := tls.LoadX509KeyPair(cfg.Cert, cfg.Key)
	if err != nil {
		return nil, time.Time{}, errors.New("loading seal certificate and private key failed")
	}
	signer, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, time.Time{}, errors.New("unsupported seal private key")
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	opts := seal.Options{Level: seal.Level(cfg.Level), Signer: signer, Roots: roots, TSAURL: cfg.TSAURL}
	for i, der := range pair.Certificate {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, time.Time{}, errors.New("invalid seal certificate chain")
		}
		opts.Chain = append(opts.Chain, cert)
		// Operators may include a private self-signed root in the configured PEM bundle.
		// An intermediate or the leaf must never bypass chain/revocation checks.
		if i > 0 && cert.IsCA && cert.CheckSignatureFrom(cert) == nil {
			roots.AddCert(cert)
		}
	}
	sealed, report, err := seal.Seal(ctx, pdf, opts)
	if err != nil {
		return nil, time.Time{}, errors.New("sealing finished PDF failed")
	}
	return sealed, report.TimestampPathExpiry, nil
}
