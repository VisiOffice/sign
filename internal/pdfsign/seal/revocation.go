package seal

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"

	"golang.org/x/crypto/ocsp"
)

type edge struct{ cert, issuer [32]byte }
type evidence struct {
	certs, ocsps, crls [][]byte
	seen               map[[32]byte]bool
	checked, checking  map[edge]bool
}

func newEvidence() *evidence {
	return &evidence{seen: make(map[[32]byte]bool), checked: make(map[edge]bool), checking: make(map[edge]bool)}
}

func (e *evidence) add(dst *[][]byte, der []byte) {
	hash := sha256.Sum256(der)
	if !e.seen[hash] {
		e.seen[hash] = true
		*dst = append(*dst, der)
	}
}

func link(c, issuer *x509.Certificate) edge {
	return edge{sha256.Sum256(c.Raw), sha256.Sum256(issuer.Raw)}
}

func (e *evidence) covers(path []*x509.Certificate) bool {
	for i, c := range path {
		if !e.seen[sha256.Sum256(c.Raw)] || (i+1 < len(path) && !e.checked[link(c, path[i+1])]) {
			return false
		}
	}
	return true
}

func (op operation) collect(ctx context.Context, path []*x509.Certificate, e *evidence) error {
	for i, c := range path {
		e.add(&e.certs, c.Raw)
		if i+1 < len(path) {
			if err := op.checkRevocation(ctx, c, path[i+1:], e); err != nil {
				return err
			}
		}
	}
	return nil
}

func (op operation) checkRevocation(ctx context.Context, cert *x509.Certificate, issuers []*x509.Certificate, e *evidence) error {
	issuer := issuers[0]
	key := link(cert, issuer)
	if e.checked[key] {
		return nil
	}
	if e.checking[key] || len(e.checking) >= 16 {
		return errors.New("circular or excessively deep OCSP delegation")
	}
	e.checking[key] = true
	defer delete(e.checking, key)
	if len(cert.OCSPServer)+len(cert.CRLDistributionPoints) == 0 {
		return errors.New("missing revocation endpoint for non-anchor certificate")
	}
	// Require good evidence from each advertised mechanism. A CRL must
	// never mask a revoked, unknown or unreachable OCSP response.
	if len(cert.OCSPServer) != 0 {
		q, err := ocsp.CreateRequest(cert, issuer, nil)
		if err != nil {
			return fmt.Errorf("encoding OCSP request: %w", err)
		}
		der, err := op.fetch(ctx, cert.OCSPServer[0], "application/ocsp-request", "application/ocsp-response", q, 1<<20)
		if err != nil {
			return fmt.Errorf("fetching OCSP: %w", err)
		}
		responder, err := verifyOCSP(der, cert, issuer, op.now)
		if err != nil {
			return err
		}
		e.add(&e.ocsps, der)
		if responder != nil {
			if _, err := pathFor(responder, issuers, op.Roots, op.now, x509.ExtKeyUsageOCSPSigning); err != nil {
				return fmt.Errorf("checking delegated OCSP path: %w", err)
			}
			e.add(&e.certs, responder.Raw)
			if !ocspNoCheck(responder) {
				if err := op.checkRevocation(ctx, responder, issuers, e); err != nil {
					return fmt.Errorf("checking delegated OCSP responder: %w", err)
				}
			}
		}
	}
	if len(cert.CRLDistributionPoints) != 0 {
		der, err := op.fetch(ctx, cert.CRLDistributionPoints[0], "", "application/pkix-crl", nil, 16<<20)
		if err != nil {
			return fmt.Errorf("fetching CRL: %w", err)
		}
		if err := verifyCRL(der, cert, issuer, op.now); err != nil {
			return err
		}
		e.add(&e.crls, der)
	}
	e.checked[key] = true
	return nil
}

func ocspNoCheck(c *x509.Certificate) bool {
	for _, ext := range c.Extensions {
		if ext.Id.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}) && bytes.Equal(ext.Value, asn1.NullBytes) {
			return true
		}
	}
	return false
}

func fresh(start, end, now time.Time) bool {
	return !start.IsZero() && !start.After(now) && end.After(now)
}

func verifyCRL(der []byte, cert, issuer *x509.Certificate, now time.Time) error {
	// crypto/x509 exposes the URI list but discards reason masks and
	// cRLIssuer. Reject those certificate-side restrictions as well.
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 31}) {
			continue
		}
		var points []struct {
			Name    asn1.RawValue  `asn1:"optional,tag:0"`
			Reasons asn1.BitString `asn1:"optional,tag:1"`
			Issuer  asn1.RawValue  `asn1:"optional,tag:2"`
		}
		if rest, err := asn1.Unmarshal(ext.Value, &points); err != nil || len(rest) != 0 {
			return errors.New("invalid CRL distribution points")
		}
		for _, p := range points {
			if p.Reasons.BitLength != 0 || len(p.Issuer.FullBytes) != 0 {
				return errors.New("unsupported restricted CRL distribution point")
			}
		}
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil || !bytes.Equal(crl.Raw, der) || !bytes.Equal(crl.RawIssuer, issuer.RawSubject) ||
		crl.CheckSignatureFrom(issuer) != nil {
		return errors.New("invalid CRL issuer or signature")
	}
	if !fresh(crl.ThisUpdate, crl.NextUpdate, now) {
		return errors.New("stale or not yet valid CRL")
	}
	for _, ext := range crl.Extensions {
		// Only full, direct CRLs can prove good status by absence.
		if ext.Critical || ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 27}) || ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 28}) {
			return errors.New("unsupported critical, delta or scoped CRL")
		}
	}
	for _, entry := range crl.RevokedCertificateEntries {
		if cert.SerialNumber.Cmp(entry.SerialNumber) == 0 {
			return errors.New("certificate revoked by CRL")
		}
		for _, ext := range entry.Extensions {
			if ext.Critical || ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 29}) {
				return errors.New("unsupported CRL entry extension")
			}
		}
	}
	return nil
}

func verifyOCSP(der []byte, cert, issuer *x509.Certificate, now time.Time) (*x509.Certificate, error) {
	// ParseResponseForCert selects by serial number. Also check the complete
	// CertID, the responder's identity and its authority to speak for issuer.
	resp, err := ocsp.ParseResponseForCert(der, cert, nil)
	if err != nil {
		return nil, errors.New("invalid OCSP response")
	}
	if resp.Status != ocsp.Good {
		return nil, errors.New("OCSP reports revoked or unknown certificate")
	}
	if !fresh(resp.ThisUpdate, resp.NextUpdate, now) || resp.ProducedAt.Before(resp.ThisUpdate) || resp.ProducedAt.After(now.Add(5*time.Minute)) {
		return nil, errors.New("stale or not yet valid OCSP response")
	}
	if err := checkCertID(resp, cert, issuer); err != nil {
		return nil, err
	}
	responder := resp.Certificate
	if responder == nil {
		responder = issuer
	}
	if resp.CheckSignatureFrom(responder) != nil {
		return nil, errors.New("invalid OCSP signature")
	}
	if len(resp.RawResponderName) > 0 {
		if !bytes.Equal(resp.RawResponderName, responder.RawSubject) {
			return nil, errors.New("OCSP responder name mismatch")
		}
	} else {
		key, err := keyBits(responder)
		if err != nil {
			return nil, err
		}
		hash := sha1.Sum(key) // RFC 6960 ResponderID byKey.
		if !bytes.Equal(resp.ResponderKeyHash, hash[:]) {
			return nil, errors.New("OCSP responder key mismatch")
		}
	}
	if responder.Equal(issuer) {
		return nil, nil
	}
	if !bytes.Equal(responder.RawIssuer, issuer.RawSubject) || responder.CheckSignatureFrom(issuer) != nil ||
		!slices.Contains(responder.ExtKeyUsage, x509.ExtKeyUsageOCSPSigning) ||
		responder.KeyUsage != 0 && responder.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		resp.ProducedAt.Before(responder.NotBefore) || resp.ProducedAt.After(responder.NotAfter) ||
		now.Before(responder.NotBefore) || now.After(responder.NotAfter) {
		return nil, errors.New("unauthorized delegated OCSP responder")
	}
	return responder, nil
}

func keyBits(c *x509.Certificate) ([]byte, error) {
	var public struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	if _, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &public); err != nil {
		return nil, errors.New("invalid responder or issuer public key")
	}
	return public.Key.RightAlign(), nil
}

func checkCertID(resp *ocsp.Response, cert, issuer *x509.Certificate) error {
	var data struct {
		Version    int `asn1:"optional,explicit,tag:0,default:0"`
		Responder  asn1.RawValue
		ProducedAt time.Time
		Responses  []struct {
			ID struct {
				Hash      pkix.AlgorithmIdentifier
				Name, Key []byte
				Serial    *big.Int
			}
		}
		Extensions []pkix.Extension `asn1:"optional,explicit,tag:1"`
	}
	if _, err := asn1.Unmarshal(resp.TBSResponseData, &data); err != nil || data.Version != 0 {
		return errors.New("invalid OCSP response data")
	}
	for _, ext := range data.Extensions {
		if ext.Critical {
			return errors.New("unsupported critical OCSP extension")
		}
	}
	key, err := keyBits(issuer)
	if err != nil {
		return err
	}
	if !resp.IssuerHash.Available() {
		return errors.New("unsupported OCSP issuer hash")
	}
	sum := func(h crypto.Hash, b []byte) []byte {
		hash := h.New()
		hash.Write(b)
		return hash.Sum(nil)
	}
	matches := 0
	for _, item := range data.Responses {
		if item.ID.Serial.Cmp(cert.SerialNumber) == 0 {
			if !bytes.Equal(item.ID.Name, sum(resp.IssuerHash, issuer.RawSubject)) || !bytes.Equal(item.ID.Key, sum(resp.IssuerHash, key)) {
				return errors.New("OCSP CertID issuer mismatch")
			}
			matches++
		}
	}
	if matches != 1 {
		return errors.New("ambiguous OCSP CertID")
	}
	return nil
}
