// Package seal appends PAdES baseline signatures to already-stamped PDFs.
package seal

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"
)

type Level string

const (
	BB   Level = "B-B"
	BT   Level = "B-T"
	BLT  Level = "B-LT"
	BLTA Level = "B-LTA"
)

type Options struct {
	Signer                 crypto.Signer
	Chain                  []*x509.Certificate // Signing certificate first, then intermediates.
	Level                  Level
	TSAURL                 string         // Required at B-T and above.
	HTTPClient             *http.Client   // Used for TSA, OCSP and CRL requests.
	Roots                  *x509.CertPool // Required explicit signing and TSA trust anchors.
	Reason, Location, Name string
	Now                    func() time.Time
}

// Report describes the new seal. Evidence counts refer to new DSS streams.
type Report struct {
	Level                                 Level
	SignatureTimestamp, DocumentTimestamp time.Time
	TimestampPathExpiry                   time.Time // Earliest expiry in the latest timestamp path.
	Certificates, OCSPResponses, CRLs     int
}

func pathFor(leaf *x509.Certificate, others []*x509.Certificate, roots *x509.CertPool, at time.Time, usage x509.ExtKeyUsage) ([]*x509.Certificate, error) {
	if roots == nil || leaf == nil || at.IsZero() {
		return nil, errors.New("missing certificate, trust anchors or validation time")
	}
	pool := x509.NewCertPool()
	for _, cert := range others {
		if cert == nil || len(cert.Raw) == 0 {
			return nil, errors.New("invalid certificate in chain")
		}
		pool.AddCert(cert)
	}
	paths, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: pool, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{usage}})
	if err != nil {
		return nil, errors.New("certificate path failed verification against configured roots")
	}
	for _, path := range paths {
		if usage != x509.ExtKeyUsageAny || permitsDocumentSigning(path) {
			return path, nil
		}
	}
	return nil, errors.New("certificate path excludes document signing")
}

func permitsDocumentSigning(path []*x509.Certificate) bool {
	for _, c := range path {
		if len(c.ExtKeyUsage)+len(c.UnknownExtKeyUsage) == 0 || slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageAny) {
			continue
		}
		// RFC 9336 id-kp-documentSigning.
		if !slices.ContainsFunc(c.UnknownExtKeyUsage, func(id asn1.ObjectIdentifier) bool {
			return id.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 36})
		}) {
			return false
		}
	}
	return true
}

func canSign(c *x509.Certificate) bool {
	return !c.IsCA && (c.KeyUsage == 0 || c.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment) != 0)
}

type operation struct {
	Options
	now time.Time
}

// Seal returns a new PDF only after every step required for Level succeeds.
// All levels check current revocation evidence for each non-anchor in the
// selected paths. B-LT and B-LTA also embed that verified evidence.
func Seal(ctx context.Context, pdf []byte, opts Options) (sealed []byte, report Report, err error) {
	// PDF and ASN.1 parsers process external bytes. A failing parser or signer
	// must not take down the job worker or expose its panic payload.
	defer func() {
		if recover() != nil {
			sealed, report, err = nil, Report{}, errors.New("seal parser or signing provider failed")
		}
	}()
	if ctx == nil {
		return nil, Report{}, errors.New("missing context")
	}
	if err := ctx.Err(); err != nil {
		return nil, Report{}, err
	}
	switch opts.Level {
	case BB:
	case BT, BLT, BLTA:
		if opts.TSAURL == "" {
			return nil, Report{}, errors.New("requested level requires a TSA URL")
		}
	default:
		return nil, Report{}, errors.New("unknown PAdES level")
	}
	if opts.Signer == nil || len(opts.Chain) == 0 || opts.Chain[0] == nil || opts.Roots == nil {
		return nil, Report{}, errors.New("a signer, certificate chain and explicit roots are required")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: 20 * time.Second}
	}
	op := operation{opts, opts.Now().UTC()}
	leaf := opts.Chain[0]
	pub, err := x509.MarshalPKIXPublicKey(opts.Signer.Public())
	if err != nil || !bytes.Equal(pub, leaf.RawSubjectPublicKeyInfo) || !canSign(leaf) {
		return nil, Report{}, errors.New("key or certificate is unsuitable for signing")
	}
	path, err := pathFor(leaf, opts.Chain[1:], opts.Roots, op.now, x509.ExtKeyUsageAny)
	if err != nil {
		return nil, Report{}, fmt.Errorf("checking signing path: %w", err)
	}
	out, report, err := op.seal(ctx, pdf, path)
	if err != nil {
		return nil, Report{}, err
	}
	if err := ctx.Err(); err != nil {
		return nil, Report{}, err
	}
	return out, report, nil
}

// signedRevision normally needs a small placeholder. If an authority
// returns a larger token, rebuild from the original revision and obtain a new
// signature/token for the changed ByteRange. Never transplant the first token.
func (op operation) signedRevision(ctx context.Context, src []byte, docTime bool, size int, makeDER func([]byte) ([]byte, timeToken, error)) ([]byte, timeToken, error) {
	return op.signedRevisionWithHash(ctx, src, docTime, size, crypto.SHA256, makeDER)
}

func (op operation) signedRevisionWithHash(ctx context.Context, src []byte, docTime bool, size int, hash crypto.Hash, makeDER func([]byte) ([]byte, timeToken, error)) ([]byte, timeToken, error) {
	for range 2 {
		p, err := prepare(ctx, src, op.Options, op.now, docTime, size)
		if err != nil {
			return nil, timeToken{}, err
		}
		der, ts, err := makeDER(p.digest(hash))
		if err != nil {
			return nil, timeToken{}, err
		}
		if len(der) <= size {
			hex.Encode(p.pdf[p.open+1:p.end-1], der)
			return p.pdf, ts, nil
		}
		// ECDSA signatures and TSA replies can vary slightly on retry.
		size = len(der) + 1024
	}
	return nil, timeToken{}, errors.New("signature exceeds reserved PDF space")
}

func (op operation) seal(ctx context.Context, src []byte, path []*x509.Certificate) ([]byte, Report, error) {
	size := 16384
	for _, c := range path {
		size += len(c.Raw)
	}
	e := newEvidence()
	out, sigTime, err := op.signedRevision(ctx, src, false, size, func(digest []byte) ([]byte, timeToken, error) {
		if err := op.collect(ctx, path, e); err != nil {
			return nil, timeToken{}, fmt.Errorf("checking signing path revocation: %w", err)
		}
		sd, err := signDigest(op.Signer, path, digest)
		if err != nil {
			return nil, timeToken{}, err
		}
		var ts timeToken
		if op.Level != BB {
			hash := sha256.Sum256(sd.Signers[0].Signature)
			ts, err = op.timestamp(ctx, hash[:])
			if err != nil {
				return nil, timeToken{}, fmt.Errorf("signature timestamp: %w", err)
			}
			for _, c := range path {
				if ts.at.Before(c.NotBefore) || ts.at.After(c.NotAfter) {
					return nil, timeToken{}, errors.New("signing path is invalid at signature timestamp")
				}
			}
			sd.Signers[0].UnsignedAttrs = []attribute{attr(oidSignatureTimestamp, ts.der)}
		}
		der, err := sd.encode()
		return der, ts, err
	})
	if err != nil {
		return nil, Report{}, err
	}
	report := Report{Level: op.Level, SignatureTimestamp: sigTime.at}
	if len(sigTime.path) != 0 {
		report.TimestampPathExpiry = sigTime.info(crypto.SHA256).ExpiresAt
	}
	if err := op.collect(ctx, sigTime.path, e); err != nil {
		return nil, Report{}, fmt.Errorf("checking TSA path revocation: %w", err)
	}
	if op.Level == BB || op.Level == BT {
		return out, report, nil
	}
	out, err = addDSS(ctx, out, e)
	if err != nil {
		return nil, Report{}, fmt.Errorf("adding validation evidence: %w", err)
	}
	report.Certificates, report.OCSPResponses, report.CRLs = len(e.certs), len(e.ocsps), len(e.crls)
	if op.Level == BLTA {
		var archive timeToken
		out, archive, err = op.signedRevision(ctx, out, true, len(sigTime.der)+1024, func(digest []byte) ([]byte, timeToken, error) {
			ts, err := op.timestamp(ctx, digest)
			return ts.der, ts, err
		})
		if err != nil {
			return nil, Report{}, fmt.Errorf("document timestamp: %w", err)
		}
		if archive.at.Before(sigTime.at) || !e.covers(archive.path) {
			return nil, Report{}, errors.New("document timestamp precedes signature timestamp or has a path outside the DSS")
		}
		report.DocumentTimestamp = archive.at
		report.TimestampPathExpiry = archive.info(crypto.SHA256).ExpiresAt
	}
	return out, report, nil
}
