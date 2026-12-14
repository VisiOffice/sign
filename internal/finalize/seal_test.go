package finalize

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/config"
	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
)

type testCRL struct {
	body      []byte
	available atomic.Bool
}

func (crl *testCRL) RoundTrip(r *http.Request) (*http.Response, error) {
	if !crl.available.Load() || r.URL.String() != "https://ca.example.test/root.crl" {
		return nil, errors.New("test authority unavailable")
	}
	return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(crl.body)), Request: r}, nil
}

func testSeal(t *testing.T) (config.Seal, *testCRL) {
	t.Helper()
	now := time.Now().UTC()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	requireOK(t, err)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Finalize Test Root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, rootKey.Public(), rootKey)
	requireOK(t, err)
	root, err = x509.ParseCertificate(rootDER)
	requireOK(t, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	requireOK(t, err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Test Document Signer"}, NotBefore: root.NotBefore, NotAfter: root.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true, CRLDistributionPoints: []string{"https://ca.example.test/root.crl"}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, root, key.Public(), rootKey)
	requireOK(t, err)
	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}, root, rootKey)
	requireOK(t, err)
	dir := t.TempDir()
	cfg := config.Seal{Cert: filepath.Join(dir, "chain.pem"), Key: filepath.Join(dir, "key.pem"), Level: "B-B"}
	var chain bytes.Buffer
	for _, b := range [][]byte{der, rootDER} {
		requireOK(t, pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: b}))
	}
	requireOK(t, os.WriteFile(cfg.Cert, chain.Bytes(), 0600))
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	requireOK(t, err)
	requireOK(t, os.WriteFile(cfg.Key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600))
	return cfg, &testCRL{body: crl}
}

func awaitJob(t *testing.T, db *store.DB, id string, predicate func(jobs.Status) bool) jobs.Status {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for {
		st, err := jobs.Get(t.Context(), db, id)
		requireOK(t, err)
		if predicate(st) {
			return st
		}
		if time.Now().After(deadline) || st.DeadAt != nil {
			t.Fatalf("job did not reach expected state: %+v", st)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestSealFailureRetriedByQueue(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		cfg := config.Default()
		sealConfig, crl := testSeal(t)
		cfg.Seal = sealConfig
		// The real seal engine fetches a fresh CRL through an in-memory transport.
		originalTransport := http.DefaultTransport
		http.DefaultTransport = crl
		t.Cleanup(func() { http.DefaultTransport = originalTransport })
		f := newFixture(t, db, cfg)
		f.sign(0)
		f.sign(1)
		j := f.job()
		q := jobs.New(db, jobs.Options{BaseBackoff: time.Second, PollInterval: 10 * time.Millisecond})
		requireOK(t, f.service.Register(q))
		requireOK(t, q.Start(t.Context()))
		t.Cleanup(func() { requireOK(t, q.Stop(context.Background())) })
		awaitJob(t, db, j.ID, func(st jobs.Status) bool { return st.LastError != "" && st.LockedUntil == nil && st.DoneAt == nil })
		count(t, db, "SELECT count(*) FROM envelopes WHERE status='sent' AND completed_at IS NULL", 1)
		count(t, db, "SELECT count(*) FROM finalize_pending", 0)
		count(t, db, "SELECT count(*) FROM blobs WHERE key LIKE 'finished/%'", 0)
		count(t, db, "SELECT count(*) FROM mail_outbox", 0)
		count(t, db, "SELECT count(*) FROM webhook_events", 0)
		f.download("signed.pdf", "org", 404)
		crl.available.Store(true)
		st := awaitJob(t, db, j.ID, func(st jobs.Status) bool { return st.DoneAt != nil })
		if st.Attempts < 2 {
			t.Fatal("worker did not retry")
		}
		pdf := f.download("signed.pdf", "org", 200)
		if !bytes.HasPrefix(pdf, f.original) || !bytes.Contains(pdf, []byte("/ETSI.CAdES.detached")) || !bytes.Contains(pdf, []byte("/ByteRange")) {
			t.Fatal("missing PAdES signature revision")
		}
		cert := f.download("certificate.pdf", "org", 200)
		if !bytes.Contains(cert, []byte("/ETSI.CAdES.detached")) {
			t.Error("completion certificate has no seal")
		}
		t.Run("sealed_qpdf", func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "sealed.pdf")
			requireOK(t, os.WriteFile(path, pdf, 0600))
			pdfTool(t, "qpdf", nil, "--check", path)
		})
		for name, data := range map[string][]byte{"signed.pdf": pdf, "certificate.pdf": cert} {
			t.Run("validate_"+name, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), name)
				requireOK(t, os.WriteFile(path, data, 0600))
				out := pdfTool(t, "pdfsig", nil, "-nocert", "-no-ocsp", path)
				if !bytes.Contains([]byte(out), []byte("Signature is Valid")) {
					t.Errorf("pdfsig: %s", out)
				}
			})
		}
	})
}

func TestRetryReusesBothSealedFiles(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		cfg := config.Default()
		sealCfg, crl := testSeal(t)
		cfg.Seal = sealCfg
		crl.available.Store(true)
		previous := http.DefaultTransport
		http.DefaultTransport = crl
		t.Cleanup(func() { http.DefaultTransport = previous })
		f := newFixture(t, db, cfg)
		f.sign(0)
		f.sign(1)
		f.service.backend = failCertificateLock{f.disk}
		job := f.job()
		if err := f.service.handle(t.Context(), job); err == nil {
			t.Fatal("expected certificate lock failure")
		}
		var signed, cert []byte
		requireOK(t, db.QueryRowContext(t.Context(), "SELECT signed_pdf,certificate_pdf FROM finalize_pending WHERE envelope_id=?", f.id).Scan(&signed, &cert))
		crl.available.Store(false)
		f.service.backend = f.disk
		requireOK(t, f.service.handle(t.Context(), job))
		if !bytes.Equal(signed, f.download(SignedPDF, "org", 200)) || !bytes.Equal(cert, f.download(CertificatePDF, "org", 200)) {
			t.Error("retry published different bytes")
		}
	})
}
