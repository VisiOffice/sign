package seal

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/digitorus/timestamp"
	"golang.org/x/crypto/ocsp"
)

type identity struct {
	*x509.Certificate
	key crypto.Signer
}

type authority struct {
	root, intermediate, signer, tsa, delegate identity
	tsaIssuer, archiveTSA                     identity
	opts                                      Options
	now                                       time.Time
	fault                                     string
	timestamps                                atomic.Int32
}

func issue(t *testing.T, now time.Time, name string, serial int64, parent identity, key crypto.Signer, configure func(*x509.Certificate)) identity {
	t.Helper()
	if key == nil {
		var err error
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
	}
	c := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(48 * time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	configure(c)
	if parent.Certificate == nil {
		parent = identity{c, key}
	}
	der, err := x509.CreateCertificate(rand.Reader, c, parent.Certificate, key.Public(), parent.key)
	if err != nil {
		t.Fatal(err)
	}
	c, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return identity{c, key}
}

func newAuthority(t *testing.T, fault string, rsaKey bool) *authority {
	t.Helper()
	a := &authority{now: time.Now().UTC().Truncate(time.Second), fault: fault}
	s := httptest.NewUnstartedServer(http.HandlerFunc(a.serve))
	base := "http://" + s.Listener.Addr().String()
	ca := func(c *x509.Certificate) {
		c.IsCA = true
		c.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}
	a.root = issue(t, a.now, "Root", 1, identity{}, nil, ca)
	a.intermediate = issue(t, a.now, "Intermediate", 2, a.root, nil, func(c *x509.Certificate) {
		ca(c)
		c.CRLDistributionPoints = []string{base + "/root-crl"}
	})
	var signer crypto.Signer
	if rsaKey {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		signer = key
	}
	a.signer = issue(t, a.now, "Document signer", 3, a.intermediate, signer, func(c *x509.Certificate) {
		c.KeyUsage |= x509.KeyUsageContentCommitment
		if fault != "missing revocation" {
			c.OCSPServer = []string{base + "/ocsp"}
		}
		if fault == "expired signer" {
			c.NotAfter = a.now.Add(-time.Hour)
		}
		if fault == "signer EKU" {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
	})
	a.tsaIssuer = a.intermediate
	if fault == "untrusted TSA" {
		a.tsaIssuer = issue(t, a.now, "Untrusted CA", 99, identity{}, nil, ca)
	}
	tsaConfig := func(c *x509.Certificate) {
		eku, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
		if err != nil {
			t.Fatal(err)
		}
		c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: fault != "TSA EKU", Value: eku}}
		c.OCSPServer = []string{base + "/ocsp"}
		c.CRLDistributionPoints = []string{base + "/crl"}
	}
	a.tsa = issue(t, a.now, "Timestamp authority", 4, a.tsaIssuer, nil, tsaConfig)
	a.archiveTSA = a.tsa
	if fault == "rotated archive TSA" {
		a.archiveTSA = issue(t, a.now, "New timestamp authority", 6, a.tsaIssuer, nil, tsaConfig)
	}
	a.delegate = issue(t, a.now, "OCSP delegate", 5, a.intermediate, nil, func(c *x509.Certificate) {
		if fault != "unauthorized responder" {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}
		}
		if fault != "missing responder status" {
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}, Value: asn1.NullBytes}}
		}
	})
	s.Start()
	t.Cleanup(s.Close)
	roots := x509.NewCertPool()
	roots.AddCert(a.root.Certificate)
	a.opts = Options{Signer: a.signer.key, Chain: []*x509.Certificate{a.signer.Certificate, a.intermediate.Certificate}, Roots: roots,
		TSAURL: base + "/tsa", HTTPClient: s.Client(), Level: BLTA, Now: func() time.Time { return a.now },
		Name: "Renée", Reason: "Accepted (final) /Contents", Location: "東京"}
	return a
}

func (a *authority) serve(w http.ResponseWriter, r *http.Request) {
	var der []byte
	var err error
	switch r.URL.Path {
	case "/tsa":
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/timestamp-query" || a.fault == "TSA unavailable" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		body, _ := io.ReadAll(r.Body)
		q, errQ := timestamp.ParseRequest(body)
		if errQ != nil || !q.Certificates || q.Nonce == nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		n := a.timestamps.Add(1)
		if a.fault == "archive unavailable" && n == 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		ts := timestamp.Timestamp{HashAlgorithm: q.HashAlgorithm, HashedMessage: q.HashedMessage, Nonce: q.Nonce, Policy: asn1.ObjectIdentifier{1, 2, 3, 4}, Time: a.now,
			AddTSACertificate: true, Certificates: []*x509.Certificate{a.tsaIssuer.Certificate}}
		if a.fault == "wrong imprint" || a.fault == "wrong archive imprint" && n == 2 {
			ts.HashedMessage[0] ^= 1
		}
		if a.fault == "wrong nonce" {
			ts.Nonce = big.NewInt(0)
		}
		if a.fault == "old timestamp" {
			ts.Time = a.now.Add(-time.Hour)
		}
		tsa := a.tsa
		if n > 1 {
			tsa = a.archiveTSA
		}
		if a.fault == "large token" {
			ts.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4, 5}, Value: make([]byte, 24000)}}
		}
		der, err = ts.CreateResponse(tsa.Certificate, tsa.key)
		if a.fault == "bad timestamp signature" && len(der) > 0 {
			der[len(der)-1] ^= 1
		}
		w.Header().Set("Content-Type", "application/timestamp-reply")
	case "/ocsp":
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/ocsp-request" || a.fault == "OCSP unavailable" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		body, _ := io.ReadAll(r.Body)
		q, errQ := ocsp.ParseRequest(body)
		if errQ != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		resp := ocsp.Response{SerialNumber: q.SerialNumber, Status: ocsp.Good, ThisUpdate: a.now.Add(-time.Hour), NextUpdate: a.now.Add(time.Hour), Certificate: a.delegate.Certificate}
		if a.fault == "revoked signer" || a.fault == "revoked TSA" && q.SerialNumber.Cmp(a.tsa.SerialNumber) == 0 {
			resp.Status = ocsp.Revoked
			resp.RevokedAt = a.now.Add(-time.Hour)
		}
		if a.fault == "unknown status" {
			resp.Status = ocsp.Unknown
		}
		if a.fault == "stale OCSP" {
			resp.NextUpdate = a.now
		}
		if a.fault == "wrong serial" {
			resp.SerialNumber = big.NewInt(99)
		}
		issuer := a.intermediate.Certificate
		if a.fault == "wrong CertID issuer" {
			issuer = a.root.Certificate
		}
		der, err = ocsp.CreateResponse(issuer, a.delegate.Certificate, resp, a.delegate.key)
		w.Header().Set("Content-Type", "application/ocsp-response")
	case "/crl", "/root-crl":
		if a.fault == "CRL unavailable" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		issuer := a.intermediate
		if r.URL.Path == "/root-crl" {
			issuer = a.root
		}
		list := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: a.now.Add(-time.Hour), NextUpdate: a.now.Add(time.Hour)}
		if a.fault == "revoked intermediate" {
			list.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: a.intermediate.SerialNumber, RevocationTime: a.now.Add(-time.Hour)}}
		}
		if a.fault == "stale CRL" {
			list.NextUpdate = a.now
		}
		if a.fault == "wrong CRL issuer" {
			issuer = a.root
		}
		if a.fault == "scoped CRL" {
			list.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true, Value: []byte{0x30, 0x00}}}
		}
		der, err = x509.CreateRevocationList(rand.Reader, list, issuer.Certificate, issuer.key)
		w.Header().Set("Content-Type", "application/pkix-crl")
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Write(der)
}
