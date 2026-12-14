package seal

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha1" // Legacy ESSCertID identifies the TSA certificate by SHA-1.
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
)

func (op operation) fetch(ctx context.Context, url, mime, accept string, body []byte, limit int64) ([]byte, error) {
	method := http.MethodGet
	if body != nil {
		method = http.MethodPost
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil || (req.URL.Scheme != "http" && req.URL.Scheme != "https") || req.URL.Host == "" {
		return nil, errors.New("invalid validation endpoint")
	}
	if mime != "" {
		req.Header.Set("Content-Type", mime)
	}
	req.Header.Set("Accept", accept)
	resp, err := op.HTTPClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// URL and transport errors may include credentials.
		return nil, errors.New("validation endpoint unreachable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("validation endpoint returned HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(b) == 0 || int64(len(b)) > limit {
		return nil, errors.New("invalid validation response body")
	}
	return b, nil
}

const maxTimestampResponse = 1 << 20

type timeToken struct {
	der  []byte
	at   time.Time
	path []*x509.Certificate
}

func (op operation) timestamp(ctx context.Context, digest []byte) (timeToken, error) {
	return op.requestTimestamp(ctx, crypto.SHA256, digest)
}

func (op operation) requestTimestamp(ctx context.Context, hash crypto.Hash, digest []byte) (timeToken, error) {
	var random [16]byte
	rand.Read(random[:])
	nonce := new(big.Int).SetBytes(random[:])
	req := timestamp.Request{HashAlgorithm: hash, HashedMessage: digest, Certificates: true, Nonce: nonce}
	query, err := req.Marshal()
	if err != nil {
		return timeToken{}, fmt.Errorf("encoding timestamp request: %w", err)
	}
	body, err := op.fetch(ctx, op.TSAURL, "application/timestamp-query", "application/timestamp-reply", query, maxTimestampResponse)
	if err != nil {
		return timeToken{}, err
	}
	var resp struct {
		Status struct{ Code int }
		Token  asn1.RawValue
	}
	rest, err := asn1.Unmarshal(body, &resp)
	if err != nil || len(rest) != 0 || (resp.Status.Code != 0 && resp.Status.Code != 1) {
		return timeToken{}, errors.New("invalid or refused timestamp response")
	}
	// Parse verifies the CMS signature if certificates are present. Require
	// exactly one identified signer below and build its trusted path ourselves.
	ts, err := timestamp.Parse(resp.Token.FullBytes)
	if err != nil {
		return timeToken{}, errors.New("invalid timestamp signature or token")
	}
	if ts.HashAlgorithm != hash || !bytes.Equal(ts.HashedMessage, digest) || ts.Nonce == nil || nonce.Cmp(ts.Nonce) != 0 {
		return timeToken{}, errors.New("timestamp imprint or nonce mismatch")
	}
	if ts.Time.Before(op.now.Add(-5*time.Minute)) || ts.Time.After(op.Now().Add(5*time.Minute)) {
		return timeToken{}, errors.New("timestamp outside request time window")
	}
	return trustedToken(ts, op.Roots)
}

func trustedToken(ts *timestamp.Timestamp, roots *x509.CertPool) (timeToken, error) {
	for _, ext := range ts.Extensions {
		if ext.Critical {
			return timeToken{}, errors.New("unsupported critical timestamp extension")
		}
	}
	p7, err := pkcs7.Parse(ts.RawToken)
	if err != nil || p7.GetOnlySigner() == nil {
		return timeToken{}, errors.New("timestamp must identify one embedded signer")
	}
	cert := p7.GetOnlySigner()
	eku := asn1.ObjectIdentifier{2, 5, 29, 37}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageTimeStamping || len(cert.UnknownExtKeyUsage) != 0 ||
		!criticalExtension(cert.Extensions, eku) || !canSign(cert) {
		return timeToken{}, errors.New("invalid TSA certificate key usage")
	}
	if err := checkTokenAttributes(p7, ts.RawToken, cert); err != nil {
		return timeToken{}, err
	}
	path, err := pathFor(cert, p7.Certificates, roots, ts.Time, x509.ExtKeyUsageTimeStamping)
	if err != nil {
		return timeToken{}, err
	}
	return timeToken{ts.RawToken, ts.Time, path}, nil
}

func criticalExtension(exts []pkix.Extension, id asn1.ObjectIdentifier) bool {
	for _, ext := range exts {
		if ext.Id.Equal(id) {
			return ext.Critical
		}
	}
	return false
}

func checkTokenAttributes(p7 *pkcs7.PKCS7, der []byte, cert *x509.Certificate) error {
	var outer contentInfo
	var inner struct {
		Version int
		Digests []pkix.AlgorithmIdentifier `asn1:"set"`
		Content contentInfo
	}
	var info struct{ Version int }
	if _, err := asn1.Unmarshal(der, &outer); err != nil || !outer.Type.Equal(pkcs7.OIDSignedData) {
		return errors.New("invalid timestamp SignedData")
	}
	if _, err := asn1.Unmarshal(outer.Content.Bytes, &inner); err != nil || inner.Version != 3 || !inner.Content.Type.Equal(oidTSTInfo) {
		return errors.New("invalid timestamp content type")
	}
	if rest, err := asn1.Unmarshal(p7.Content, &info); err != nil || len(rest) != 0 || info.Version != 1 {
		return errors.New("invalid TSTInfo version")
	}
	si := p7.Signers[0]
	alg := si.DigestAlgorithm.Algorithm
	if len(inner.Digests) != 1 || !inner.Digests[0].Algorithm.Equal(alg) || !tsaAlgorithmsMatch(alg, si.DigestEncryptionAlgorithm.Algorithm) {
		return errors.New("unsupported or inconsistent TSA digest and signature algorithms")
	}
	seen := map[string]bool{}
	oidESSv1 := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 12}
	for _, a := range si.AuthenticatedAttributes {
		if seen[a.Type.String()] {
			return errors.New("duplicate timestamp signed attribute")
		}
		seen[a.Type.String()] = true
		var rest []byte
		var err error
		switch {
		case a.Type.Equal(pkcs7.OIDAttributeContentType):
			var t asn1.ObjectIdentifier
			rest, err = asn1.Unmarshal(a.Value.Bytes, &t)
			if !t.Equal(oidTSTInfo) {
				return errors.New("wrong timestamp signed content type")
			}
		case a.Type.Equal(pkcs7.OIDAttributeMessageDigest):
			var digest []byte
			rest, err = asn1.Unmarshal(a.Value.Bytes, &digest)
		case a.Type.Equal(oidESS):
			var sc signingCertificateV2
			rest, err = asn1.Unmarshal(a.Value.Bytes, &sc)
			if len(sc.Certs) == 0 || !sc.Certs[0].matches(cert) {
				return errors.New("timestamp ESS certificate mismatch")
			}
		case a.Type.Equal(oidESSv1):
			var sc struct {
				Certs []struct {
					Hash   []byte
					Issuer issuerSerial `asn1:"optional"`
				}
			}
			rest, err = asn1.Unmarshal(a.Value.Bytes, &sc)
			hash := sha1.Sum(cert.Raw)
			if len(sc.Certs) == 0 || !bytes.Equal(sc.Certs[0].Hash, hash[:]) || !sc.Certs[0].Issuer.matches(cert) {
				return errors.New("timestamp ESS certificate mismatch")
			}
		}
		if err != nil || len(rest) != 0 {
			return errors.New("invalid timestamp signed attribute")
		}
	}
	if !seen[pkcs7.OIDAttributeContentType.String()] || !seen[pkcs7.OIDAttributeMessageDigest.String()] || !(seen[oidESS.String()] || seen[oidESSv1.String()]) {
		return errors.New("missing required timestamp signed attribute")
	}
	return nil
}

func tsaAlgorithmsMatch(digest, signature asn1.ObjectIdentifier) bool {
	for _, suite := range []struct{ hash, rsa, ecdsa asn1.ObjectIdentifier }{
		{pkcs7.OIDDigestAlgorithmSHA256, pkcs7.OIDEncryptionAlgorithmRSASHA256, pkcs7.OIDDigestAlgorithmECDSASHA256},
		{pkcs7.OIDDigestAlgorithmSHA384, pkcs7.OIDEncryptionAlgorithmRSASHA384, pkcs7.OIDDigestAlgorithmECDSASHA384},
		{pkcs7.OIDDigestAlgorithmSHA512, pkcs7.OIDEncryptionAlgorithmRSASHA512, pkcs7.OIDDigestAlgorithmECDSASHA512},
	} {
		if digest.Equal(suite.hash) {
			// The CMS verifier checks the PSS parameters against digest.
			return signature.Equal(suite.rsa) || signature.Equal(suite.ecdsa) ||
				signature.Equal(pkcs7.OIDEncryptionAlgorithmRSA) || signature.Equal(pkcs7.OIDEncryptionAlgorithmRSAPSS)
		}
	}
	return false
}

func (id issuerSerial) matches(c *x509.Certificate) bool {
	if id.Serial == nil {
		return true // issuerSerial is optional
	}
	for _, name := range id.Names {
		if name.Class == 2 && name.Tag == 4 && bytes.Equal(name.Bytes, c.RawIssuer) {
			return id.Serial.Cmp(c.SerialNumber) == 0
		}
	}
	return false
}

func (id essID) matches(cert *x509.Certificate) bool {
	hash := crypto.SHA256
	switch oid := id.Algorithm.Algorithm; {
	case len(oid) == 0, oid.Equal(pkcs7.OIDDigestAlgorithmSHA256):
	case oid.Equal(pkcs7.OIDDigestAlgorithmSHA384):
		hash = crypto.SHA384
	case oid.Equal(pkcs7.OIDDigestAlgorithmSHA512):
		hash = crypto.SHA512
	default:
		return false
	}
	h := hash.New()
	h.Write(cert.Raw)
	return bytes.Equal(id.Hash, h.Sum(nil)) && id.Issuer.matches(cert)
}
