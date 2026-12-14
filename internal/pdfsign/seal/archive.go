// Archive renewal operates on hash-checked finished files produced by VisiSign.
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
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"
)

// ErrNoTimestamp identifies finished files without a VisiSign B-LT or B-LTA seal.
var ErrNoTimestamp = errors.New("no renewable VisiSign timestamp")

// TimestampInfo describes the latest archive timestamp (the signature timestamp
// before the first archive update). ExpiresAt is the earliest expiry in its
// verified path. TSA identifies the signing certificate by its SHA-256.
type TimestampInfo struct {
	Time, ExpiresAt time.Time
	TSA             string
	Imprint         crypto.Hash
}

func (t timeToken) info(hash crypto.Hash) TimestampInfo {
	expiry := t.path[0].NotAfter
	for _, cert := range t.path[1:] {
		if cert.NotAfter.Before(expiry) {
			expiry = cert.NotAfter
		}
	}
	return TimestampInfo{Time: t.at.UTC(), ExpiresAt: expiry.UTC(), TSA: fmt.Sprintf("%x", sha256.Sum256(t.path[0].Raw)), Imprint: hash}
}

// InspectTimestamp authenticates the latest timestamp without contacting a TSA.
// uploadedSize excludes fields already present in the uploaded PDF during
// migration of old completions. Pass zero for a known VisiSign seal.
func InspectTimestamp(ctx context.Context, pdf []byte, roots *x509.CertPool, uploadedSize int64) (info TimestampInfo, err error) {
	defer func() {
		if recover() != nil {
			info, err = TimestampInfo{}, errors.New("archive timestamp parser failed")
		}
	}()
	_, info, err = latestToken(ctx, pdf, roots, uploadedSize)
	return
}

func latestToken(ctx context.Context, pdf []byte, roots *x509.CertPool, uploadedSize int64) (timeToken, TimestampInfo, error) {
	var empty timeToken
	var info TimestampInfo
	r, err := openRevision(ctx, pdf)
	if err != nil {
		return empty, info, err
	}
	if r.catalog["DSS"] == nil {
		return empty, info, ErrNoTimestamp
	}
	form, err := r.DereferenceDict(r.catalog["AcroForm"])
	if err != nil {
		return empty, info, err
	}
	fields, err := r.DereferenceArray(form["Fields"])
	if err != nil {
		return empty, info, err
	}
	if len(fields) == 0 {
		return empty, info, ErrNoTimestamp
	}
	// Both VisiSign writers append their field to the top-level Fields array.
	field := fields[len(fields)-1]
	if uploadedSize > 0 {
		ref, ok := field.(types.IndirectRef)
		if !ok {
			return empty, info, ErrNoTimestamp
		}
		entry := r.Table[ref.ObjectNumber.Value()]
		if entry == nil || entry.Offset == nil || *entry.Offset < uploadedSize {
			return empty, info, ErrNoTimestamp
		}
	}
	f, err := r.DereferenceDict(field)
	if err != nil {
		return empty, info, err
	}
	if f["FT"] != types.Name("Sig") {
		return empty, info, ErrNoTimestamp
	}
	d, err := r.DereferenceDict(f["V"])
	if err != nil {
		return empty, info, err
	}
	docTime := d["SubFilter"] == types.Name("ETSI.RFC3161") && d["Type"] == types.Name("DocTimeStamp")
	if !docTime && d["SubFilter"] != types.Name("ETSI.CAdES.detached") {
		return empty, info, ErrNoTimestamp
	}
	p, der, err := signedContents(pdf, d)
	if err != nil {
		return empty, info, err
	}
	if docTime && len(p.pdf) != len(pdf) {
		return empty, info, ErrNoTimestamp
	}
	var signature []byte
	if !docTime {
		// B-LT appends a DSS revision after the detached signature. B-B/B-T
		// may have inherited a DSS from the input but end at the signature.
		if len(p.pdf) == len(pdf) {
			return empty, info, ErrNoTimestamp
		}
		cms, err := pkcs7.Parse(der)
		if err != nil || cms.GetOnlySigner() == nil || len(cms.Content) != 0 {
			return empty, info, errors.New("invalid detached seal")
		}
		cms.Content = bytes.Join([][]byte{p.pdf[:p.open], p.pdf[p.end:]}, nil)
		if err := cms.Verify(); err != nil {
			return empty, info, errors.New("invalid detached seal signature")
		}
		signer := cms.Signers[0]
		if len(signer.UnauthenticatedAttributes) != 1 || !signer.UnauthenticatedAttributes[0].Type.Equal(oidSignatureTimestamp) {
			return empty, info, ErrNoTimestamp
		}
		signature, der = signer.EncryptedDigest, signer.UnauthenticatedAttributes[0].Value.Bytes
	}
	ts, err := timestamp.Parse(der)
	if err != nil || !archiveHash(ts.HashAlgorithm) {
		return empty, info, errors.New("unsupported or invalid archive timestamp")
	}
	var digest []byte
	if docTime {
		digest = p.digest(ts.HashAlgorithm)
	} else {
		h := ts.HashAlgorithm.New()
		h.Write(signature)
		digest = h.Sum(nil)
	}
	if !bytes.Equal(digest, ts.HashedMessage) {
		return empty, info, errors.New("archive timestamp imprint mismatch")
	}
	token, err := trustedToken(ts, roots)
	if err != nil {
		return empty, info, err
	}
	return token, token.info(ts.HashAlgorithm), nil
}

func signedContents(pdf []byte, d types.Dict) (prepared, []byte, error) {
	invalid := errors.New("invalid seal byte range or contents")
	br, ok := d["ByteRange"].(types.Array)
	if !ok || len(br) != 4 || br[0] != types.Integer(0) {
		return prepared{}, nil, invalid
	}
	var v [3]int
	for i := range v {
		n, ok := br[i+1].(types.Integer)
		if !ok || n <= 0 || n.Value() > len(pdf) {
			return prepared{}, nil, invalid
		}
		v[i] = n.Value()
	}
	open, end, tail := v[0], v[1], v[2]
	contents, ok := d["Contents"].(types.HexLiteral)
	if !ok || open >= end-1 || tail > len(pdf)-end || pdf[open] != '<' || pdf[end-1] != '>' ||
		!bytes.HasSuffix(bytes.TrimSpace(pdf[:end+tail]), []byte("%%EOF")) ||
		!bytes.EqualFold(pdf[open+1:end-1], []byte(contents)) || !bytes.HasSuffix(pdf[:open], []byte("/Contents")) {
		return prepared{}, nil, invalid
	}
	raw, err := hex.DecodeString(string(contents))
	if err != nil {
		return prepared{}, nil, invalid
	}
	var der asn1.RawValue
	rest, err := asn1.Unmarshal(raw, &der)
	if err != nil || len(bytes.Trim(rest, "\x00")) != 0 {
		return prepared{}, nil, invalid
	}
	return prepared{pdf[:end+tail], open, end}, der.FullBytes, nil
}

func archiveHash(hash crypto.Hash) bool {
	return hash == crypto.SHA256 || hash == crypto.SHA384 || hash == crypto.SHA512
}

// RenewTimestamp adds fresh DSS evidence followed by a document timestamp over
// the entire updated file. Only TSAURL, Roots, HTTPClient and Now are used.
// The new imprint is at least as strong as the previous one.
func RenewTimestamp(ctx context.Context, pdf []byte, opts Options, hash crypto.Hash) (out []byte, info TimestampInfo, err error) {
	defer func() {
		if recover() != nil {
			out, info, err = nil, TimestampInfo{}, errors.New("archive timestamp parser or provider failed")
		}
	}()
	if opts.TSAURL == "" || opts.Roots == nil || !archiveHash(hash) {
		return nil, TimestampInfo{}, errors.New("archive renewal requires a TSA, trust roots and a supported imprint")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: 20 * time.Second}
	}
	op := operation{opts, opts.Now().UTC()}
	prior, previous, err := latestToken(ctx, pdf, opts.Roots, 0)
	if err != nil {
		return nil, TimestampInfo{}, err
	}
	if !op.now.Before(previous.ExpiresAt) {
		return nil, TimestampInfo{}, errors.New("previous timestamp path has expired")
	}
	if previous.Imprint.Size() > hash.Size() {
		hash = previous.Imprint
	}
	e := newEvidence()
	path := prior.path
	for range 2 {
		if err := op.collect(ctx, path, e); err != nil {
			return nil, TimestampInfo{}, fmt.Errorf("checking archive revocation evidence: %w", err)
		}
		withDSS, err := addDSS(ctx, pdf, e)
		if err != nil {
			return nil, TimestampInfo{}, err
		}
		out, next, err := op.signedRevisionWithHash(ctx, withDSS, true, len(prior.der)+1024, hash, func(digest []byte) ([]byte, timeToken, error) {
			token, err := op.requestTimestamp(ctx, hash, digest)
			return token.der, token, err
		})
		if err != nil {
			return nil, TimestampInfo{}, err
		}
		if next.at.Before(prior.at) || !next.at.Before(previous.ExpiresAt) {
			return nil, TimestampInfo{}, errors.New("new timestamp outside prior timestamp validity")
		}
		if e.covers(next.path) {
			if err := ctx.Err(); err != nil {
				return nil, TimestampInfo{}, err
			}
			info := next.info(hash)
			if !op.Now().Before(info.ExpiresAt) {
				return nil, TimestampInfo{}, errors.New("new timestamp path has expired")
			}
			return out, info, nil
		}
		// A rotated TSA needs its own evidence in the covered revision. Discard
		// the first token and request another over the expanded DSS.
		path = next.path
	}
	return nil, TimestampInfo{}, errors.New("TSA path changed again during archive renewal")
}
