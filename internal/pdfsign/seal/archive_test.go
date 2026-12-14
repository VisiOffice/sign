package seal

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/digitorus/timestamp"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"
)

func TestRenewTimestamp(t *testing.T) {
	for _, level := range []Level{BLT, BLTA} {
		t.Run(string(level), func(t *testing.T) {
			a := newAuthority(t, "", false)
			a.opts.Level = level
			ctx := t.Context()
			pdf, _, err := Seal(ctx, testPDF(), a.opts)
			if err != nil {
				t.Fatal(err)
			}
			opts := a.opts
			opts.Signer = nil
			opts.Chain = nil
			for _, hash := range []crypto.Hash{crypto.SHA384, crypto.SHA256} {
				renewed, info, err := RenewTimestamp(ctx, pdf, opts, hash)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.HasPrefix(renewed, pdf) || info.Imprint != crypto.SHA384 || !info.ExpiresAt.Equal(a.tsa.NotAfter) || !info.Time.Equal(a.now) {
					t.Fatal("incorrect renewal or timestamp metadata")
				}
				doc, err := openRevision(ctx, renewed)
				if err != nil {
					t.Fatal(err)
				}
				form, err := doc.DereferenceDict(doc.catalog["AcroForm"])
				if err != nil {
					t.Fatal(err)
				}
				fields, err := doc.DereferenceArray(form["Fields"])
				if err != nil {
					t.Fatal(err)
				}
				sig := readSignature(t, doc.Context, fields[len(fields)-1], renewed)
				if sig.length != len(renewed) || sig.dict["Type"] != types.Name("DocTimeStamp") || bytes.Count(renewed[len(pdf):], []byte("/Type/DocTimeStamp")) != 1 {
					t.Fatal("expected exactly one new timestamp covering the final EOF")
				}
				token, err := timestamp.Parse(sig.der)
				h := crypto.SHA384.New()
				h.Write(sig.content)
				if err != nil || !bytes.Equal(token.HashedMessage, h.Sum(nil)) {
					t.Fatal("wrong archive token imprint")
				}
				for _, k := range []string{"/OCSPs", "/CRLs", "/Certs"} {
					if !bytes.Contains(sig.content[len(pdf):], []byte(k)) {
						t.Fatalf("renewal did not cover fresh %s", k)
					}
				}
				pdf = renewed
			}
			now := a.now
			opts.Now = func() time.Time { return now.Add(49 * time.Hour) }
			if out, _, err := RenewTimestamp(ctx, pdf, opts, crypto.SHA256); err == nil || out != nil {
				t.Fatal("renewed expired timestamp")
			}
			pdf[8] ^= 1
			if _, err := InspectTimestamp(ctx, pdf, a.opts.Roots, 0); err == nil {
				t.Fatal("accepted modified timestamped bytes")
			}
		})
	}
}

func TestRenewRefusesMissingEvidence(t *testing.T) {
	a := newAuthority(t, "", false)
	pdf, _, err := Seal(t.Context(), testPDF(), a.opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := InspectTimestamp(t.Context(), pdf, a.opts.Roots, int64(len(pdf))); !errors.Is(err, ErrNoTimestamp) {
		t.Fatal("claimed an uploaded timestamp for this envelope")
	}
	a.fault = "stale OCSP"
	if out, _, err := RenewTimestamp(t.Context(), pdf, a.opts, crypto.SHA256); err == nil || out != nil {
		t.Fatal("accepted stale evidence")
	}
	if _, err := InspectTimestamp(t.Context(), testPDF(), a.opts.Roots, 0); !errors.Is(err, ErrNoTimestamp) {
		t.Fatal(err)
	}
	if _, err := InspectTimestamp(t.Context(), pdf, x509.NewCertPool(), 0); err == nil {
		t.Fatal("accepted untrusted TSA")
	}
}

func TestRenewedPyHanko(t *testing.T) {
	bin, err := exec.LookPath("pyhanko")
	if err != nil {
		t.Skip("pyhanko is not on PATH")
	}
	a := newAuthority(t, "", true)
	pdf, _, err := Seal(t.Context(), testPDF(), a.opts)
	if err != nil {
		t.Fatal(err)
	}
	out, _, err := RenewTimestamp(t.Context(), pdf, a.opts, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	root := filepath.Join(dir, "root.pem")
	file := filepath.Join(dir, "renewed.pdf")
	if err := os.WriteFile(root, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.root.Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, out, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"sign", "adesverify", "--trust-replace", "--trust", root}
	help, err := exec.CommandContext(t.Context(), bin, "sign", "validate", "--help").CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(help, []byte("--ltv-profile")) {
		args = []string{"sign", "validate", "--ltv-profile", "pades-lta", "--trust-replace", "--trust", root}
	}
	output, err := exec.CommandContext(t.Context(), bin, append(args, file)...).CombinedOutput()
	if err != nil {
		t.Fatalf("pyHanko LTA validation: %v\n%s", err, output)
	}
	t.Logf("LTA validation of %x: %s", sha256.Sum256(out), output)
}
