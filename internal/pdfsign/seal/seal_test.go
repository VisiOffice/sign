package seal

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"
	"golang.org/x/crypto/ocsp"
)

// Include an existing field, page annotation and a signature-like comment.
// The arrays and form are indirect, as they often are in stamped documents.
func testPDF() []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n% /Contents<00> /ByteRange[0 0 0 0]\n")
	objects := []string{
		"<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>",
		"<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 400] /Resources <<>> /Annots 6 0 R >>",
		"<< /Fields 5 0 R >>", "[7 0 R]", "[7 0 R]",
		"<< /Type /Annot /Subtype /Widget /FT /Tx /Rect [0 0 0 0] /T (Existing) /P 3 0 R >>",
	}
	offsets := []int{0}
	for i, o := range objects {
		offsets = append(offsets, b.Len())
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(offsets))
	for _, off := range offsets[1:] {
		fmt.Fprintf(&b, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets), xref)
	return b.Bytes()
}

type signature struct {
	dict         types.Dict
	content, der []byte
	length       int
}

func readSignature(t *testing.T, doc *model.Context, field types.Object, pdf []byte) signature {
	t.Helper()
	widget, err := doc.DereferenceDict(field)
	if err != nil || widget["FT"] != types.Name("Sig") || widget["Subtype"] != types.Name("Widget") ||
		widget["Rect"].PDFString() != types.NewIntegerArray(0, 0, 0, 0).PDFString() {
		t.Fatalf("bad signature widget: %v", err)
	}
	d, err := doc.DereferenceDict(widget["V"])
	if err != nil {
		t.Fatal(err)
	}
	br := d["ByteRange"].(types.Array)
	open, end, tail := br[1].(types.Integer).Value(), br[2].(types.Integer).Value(), br[3].(types.Integer).Value()
	if len(br) != 4 || br[0] != types.Integer(0) || open <= 0 || end+tail > len(pdf) || end <= open || pdf[open] != '<' || pdf[end-1] != '>' {
		t.Fatalf("bad ByteRange %v", br)
	}
	contents := string(d["Contents"].(types.HexLiteral))
	if !strings.EqualFold(contents, string(pdf[open+1:end-1])) || !bytes.HasSuffix(pdf[:open], []byte("/Contents")) {
		t.Fatal("ByteRange gap is not exactly /Contents")
	}
	padded, err := hex.DecodeString(contents)
	if err != nil {
		t.Fatal(err)
	}
	var raw asn1.RawValue
	rest, err := asn1.Unmarshal(padded, &raw)
	if err != nil || len(bytes.Trim(rest, "\x00")) != 0 {
		t.Fatal("bad Contents DER or padding")
	}
	covered := bytes.Join([][]byte{pdf[:open], pdf[end : end+tail]}, nil)
	if !bytes.HasSuffix(bytes.TrimSpace(covered), []byte("%%EOF")) {
		t.Fatal("signature does not reach revision EOF")
	}
	return signature{d, covered, raw.FullBytes, end + tail}
}

func verifyToken(t *testing.T, a *authority, der, imprint []byte) {
	t.Helper()
	tok, err := timestamp.Parse(der)
	if err != nil {
		t.Fatal(err)
	}
	if tok.HashAlgorithm != crypto.SHA256 || !bytes.Equal(tok.HashedMessage, imprint) || !tok.Time.Equal(a.now) {
		t.Fatal("wrong timestamp imprint or time")
	}
	p, err := pkcs7.Parse(der)
	if err != nil || !a.tsa.Equal(p.GetOnlySigner()) {
		t.Fatal("wrong TSA identity")
	}
	if err := p.VerifyWithChainAtTime(a.opts.Roots, tok.Time); err != nil {
		t.Fatal(err)
	}
}

// The tests discover signatures through the form tree and parse each token
// independently of the seal package's offset calculations and CMS encoder.
func checkOutput(t *testing.T, a *authority, src, out []byte, report Report) {
	t.Helper()
	if !bytes.HasPrefix(out, src) {
		t.Fatal("input revision changed")
	}
	doc, err := pdfcpu.Read(t.Context(), bytes.NewReader(out), model.NewStatelessConfiguration())
	if err != nil {
		t.Fatal(err)
	}
	cat, err := doc.Catalog()
	if err != nil {
		t.Fatal(err)
	}
	form, err := doc.DereferenceDict(cat["AcroForm"])
	if err != nil || form["SigFlags"] != types.Integer(3) {
		t.Fatal("bad AcroForm")
	}
	fields, err := doc.DereferenceArray(form["Fields"])
	if err != nil {
		t.Fatal(err)
	}
	wantFields := 2
	if a.opts.Level == BLTA {
		wantFields++
	}
	if len(fields) != wantFields {
		t.Fatal("fields lost or duplicated")
	}
	existing, err := doc.DereferenceDict(fields[0])
	if err != nil || existing["T"] != types.StringLiteral("Existing") {
		t.Fatal("existing field lost")
	}
	if err := doc.EnsurePageCount(); err != nil {
		t.Fatal(err)
	}
	page, _, _, err := doc.PageDict(t.Context(), 1, false)
	if err != nil {
		t.Fatal(err)
	}
	annots, err := doc.DereferenceArray(page["Annots"])
	if err != nil || annots.PDFString() != fields.PDFString() {
		t.Fatal("page widgets lost")
	}
	sig := readSignature(t, doc, fields[1], out)
	if sig.dict["SubFilter"] != types.Name("ETSI.CAdES.detached") || sig.dict["Type"] != types.Name("Sig") {
		t.Fatal("wrong signature type")
	}
	cms, err := pkcs7.Parse(sig.der)
	if err != nil {
		t.Fatal(err)
	}
	if len(cms.Content) != 0 || len(cms.Signers) != 1 || !cms.GetOnlySigner().Equal(a.signer.Certificate) {
		t.Fatal("wrong detached signer")
	}
	cms.Content = sig.content
	if err = cms.VerifyWithChainAtTime(a.opts.Roots, a.now); err != nil {
		t.Fatal(err)
	}
	var md []byte
	hash := sha256.Sum256(sig.content)
	if err = cms.UnmarshalSignedAttribute(pkcs7.OIDAttributeMessageDigest, &md); err != nil || !bytes.Equal(md, hash[:]) {
		t.Fatal("ByteRange digest mismatch")
	}
	var ess signingCertificateV2
	if err = cms.UnmarshalSignedAttribute(oidESS, &ess); err != nil || len(ess.Certs) != 1 || !ess.Certs[0].matches(a.signer.Certificate) {
		t.Fatal("ESS binding mismatch")
	}
	var typ asn1.ObjectIdentifier
	if err = cms.UnmarshalSignedAttribute(pkcs7.OIDAttributeContentType, &typ); err != nil || !typ.Equal(pkcs7.OIDData) || len(cms.Signers[0].AuthenticatedAttributes) != 3 {
		t.Fatal("wrong signed attributes")
	}
	ua := cms.Signers[0].UnauthenticatedAttributes
	if a.opts.Level != BB {
		if len(ua) != 1 || !ua[0].Type.Equal(oidSignatureTimestamp) || !report.SignatureTimestamp.Equal(a.now) {
			t.Fatal("missing signature timestamp")
		}
		hash := sha256.Sum256(cms.Signers[0].EncryptedDigest)
		verifyToken(t, a, ua[0].Value.Bytes, hash[:])
	} else if len(ua) != 0 || !report.SignatureTimestamp.IsZero() {
		t.Fatal("unexpected timestamp")
	}
	if a.opts.Level == BLT || a.opts.Level == BLTA {
		if bytes.Contains(out[:sig.length], []byte("/DSS")) {
			t.Fatal("DSS must be in a subsequent revision")
		}
		checkDSS(t, a, doc, cat, report)
	} else if sig.length != len(out) || cat["DSS"] != nil {
		t.Fatal("unexpected revision after signature")
	}
	if a.opts.Level == BLTA {
		ts := readSignature(t, doc, fields[2], out)
		if ts.dict["Type"] != types.Name("DocTimeStamp") || ts.dict["SubFilter"] != types.Name("ETSI.RFC3161") || !report.DocumentTimestamp.Equal(a.now) ||
			ts.length != len(out) || !bytes.Contains(ts.content[sig.length:], []byte("/DSS")) {
			t.Fatal("archive timestamp does not cover DSS and final EOF")
		}
		hash := sha256.Sum256(ts.content)
		verifyToken(t, a, ts.der, hash[:])
	}
	cms.Content[0] ^= 1
	if cms.Verify() == nil {
		t.Fatal("modified PDF verified")
	}
}

func checkDSS(t *testing.T, a *authority, doc *model.Context, cat types.Dict, r Report) {
	t.Helper()
	d, err := doc.DereferenceDict(cat["DSS"])
	if err != nil || d["Type"] != types.Name("DSS") {
		t.Fatal("missing DSS")
	}
	if r.Certificates != 5 || r.OCSPResponses != 2 || r.CRLs != 2 {
		t.Fatalf("wrong evidence counts %+v", r)
	}
	certs := map[string]bool{}
	for _, id := range []identity{a.root, a.intermediate, a.signer, a.tsa, a.delegate} {
		certs[string(id.Raw)] = true
	}
	ocsps := map[int64]bool{a.signer.SerialNumber.Int64(): true, a.tsa.SerialNumber.Int64(): true}
	crls := map[string]*x509.Certificate{string(a.root.RawSubject): a.root.Certificate, string(a.intermediate.RawSubject): a.intermediate.Certificate}
	for _, key := range []string{"Certs", "OCSPs", "CRLs"} {
		arr, err := doc.DereferenceArray(d[key])
		if err != nil {
			t.Fatal(err)
		}
		for _, ref := range arr {
			s, _, err := doc.DereferenceStreamDict(ref)
			if err != nil || s == nil {
				t.Fatal("missing DSS stream")
			}
			if err := s.Decode(); err != nil {
				t.Fatal(err)
			}
			switch key {
			case "Certs":
				if !certs[string(s.Content)] {
					t.Fatal("unexpected certificate")
				}
				delete(certs, string(s.Content))
			case "OCSPs":
				resp, err := ocsp.ParseResponse(s.Content, a.intermediate.Certificate)
				if err != nil || resp.Status != ocsp.Good || !ocsps[resp.SerialNumber.Int64()] {
					t.Fatal("unexpected OCSP response")
				}
				delete(ocsps, resp.SerialNumber.Int64())
			case "CRLs":
				crl, err := x509.ParseRevocationList(s.Content)
				if err != nil {
					t.Fatal(err)
				}
				c := crls[string(crl.RawIssuer)]
				if c == nil || crl.CheckSignatureFrom(c) != nil {
					t.Fatal("unexpected CRL")
				}
				delete(crls, string(crl.RawIssuer))
			}
		}
	}
	if len(certs)+len(ocsps)+len(crls) != 0 {
		t.Fatal("DSS missing evidence")
	}
}

func TestLevels(t *testing.T) {
	for _, level := range []Level{BB, BT, BLT, BLTA} {
		t.Run(string(level), func(t *testing.T) {
			a := newAuthority(t, "", level == BB)
			a.opts.Level = level
			src := testPDF()
			out, r, err := Seal(t.Context(), src, a.opts)
			if err != nil {
				t.Fatal(err)
			}
			if r.Level != level {
				t.Fatalf("report level %q", r.Level)
			}
			checkOutput(t, a, src, out, r)
		})
	}
}

func TestFailClosed(t *testing.T) {
	for _, fault := range []string{"expired signer", "signer EKU", "missing revocation", "revoked signer", "revoked TSA", "revoked intermediate", "unknown status",
		"OCSP unavailable", "CRL unavailable", "TSA unavailable", "archive unavailable", "stale OCSP", "stale CRL", "wrong CertID issuer", "wrong serial", "wrong CRL issuer", "scoped CRL",
		"missing responder status", "unauthorized responder", "TSA EKU", "bad timestamp signature", "wrong nonce", "untrusted TSA", "rotated archive TSA", "old timestamp", "wrong imprint", "wrong archive imprint"} {
		t.Run(fault, func(t *testing.T) {
			a := newAuthority(t, fault, false)
			out, r, err := Seal(t.Context(), testPDF(), a.opts)
			if err == nil || out != nil || r != (Report{}) {
				t.Fatalf("expected atomic failure, got report %+v and error %v", r, err)
			}
			if strings.Contains(err.Error(), a.opts.TSAURL) {
				t.Fatal("endpoint leaked into error")
			}
		})
	}
}

func TestBadOptionsAndInput(t *testing.T) {
	a := newAuthority(t, "", false)
	for _, tc := range []struct {
		name   string
		change func(*Options)
	}{
		{"unknown level", func(o *Options) { o.Level = "other" }},
		{"nil roots", func(o *Options) { o.Roots = nil }},
		{"untrusted signer", func(o *Options) { o.Roots = x509.NewCertPool() }},
		{"wrong key", func(o *Options) { o.Signer = a.tsa.key }},
		{"no TSA", func(o *Options) { o.TSAURL = "" }},
		{"missing intermediate", func(o *Options) { o.Chain = o.Chain[:1] }},
		{"nil chain entry", func(o *Options) { o.Chain = []*x509.Certificate{nil} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := a.opts
			tc.change(&o)
			if out, _, err := Seal(t.Context(), testPDF(), o); err == nil || out != nil {
				t.Fatal("expected error")
			}
		})
	}
	if out, _, err := Seal(t.Context(), []byte("not a PDF"), a.opts); err == nil || out != nil {
		t.Fatal("invalid PDF accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if out, _, err := Seal(ctx, testPDF(), a.opts); err != context.Canceled || out != nil {
		t.Fatal("cancellation lost")
	}
}

func TestPyHanko(t *testing.T) {
	bin, err := exec.LookPath("pyhanko")
	if err != nil {
		t.Skip("pyhanko is not on PATH")
	}
	help, err := exec.CommandContext(t.Context(), bin, "sign", "validate", "--help").CombinedOutput()
	if err != nil {
		t.Fatalf("pyhanko help: %v: %s", err, help)
	}
	a := newAuthority(t, "", true)
	dir := t.TempDir()
	root := filepath.Join(dir, "root.pem")
	if err := os.WriteFile(root, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.root.Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	for _, level := range []Level{BB, BT, BLT, BLTA} {
		t.Run(string(level), func(t *testing.T) {
			a.opts.Level = level
			out, _, err := Seal(t.Context(), testPDF(), a.opts)
			if err != nil {
				t.Fatal(err)
			}
			name := filepath.Join(dir, string(level)+".pdf")
			if err := os.WriteFile(name, out, 0600); err != nil {
				t.Fatal(err)
			}
			args := []string{"sign", "validate", "--trust-replace", "--trust", root}
			if !bytes.Contains(help, []byte("--ltv-profile")) {
				args = append(args, "--no-revocation-check")
			} else {
				switch level {
				case BLT:
					args = append(args, "--ltv-profile", "pades-lt")
				case BLTA:
					args = append(args, "--ltv-profile", "pades-lta")
				default:
					args = append(args, "--no-revocation-check")
				}
			}
			if data, err := exec.CommandContext(t.Context(), bin, append(args, name)...).CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, data)
			}
		})
	}
}

// Exercise compressed catalog/page objects and a cross-reference stream with
// a second PDF implementation. qpdf checks the resulting incremental xrefs.
func TestObjectStreams(t *testing.T) {
	bin, err := exec.LookPath("qpdf")
	if err != nil {
		t.Skip("qpdf is not on PATH")
	}
	dir := t.TempDir()
	start := filepath.Join(dir, "original.pdf")
	compressed := filepath.Join(dir, "compressed.pdf")
	result := filepath.Join(dir, "sealed.pdf")
	if err := os.WriteFile(start, testPDF(), 0600); err != nil {
		t.Fatal(err)
	}
	if log, err := exec.CommandContext(t.Context(), bin, "--object-streams=generate", start, compressed).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, log)
	}
	src, err := os.ReadFile(compressed)
	if err != nil {
		t.Fatal(err)
	}
	a := newAuthority(t, "", false)
	out, r, err := Seal(t.Context(), src, a.opts)
	if err != nil {
		t.Fatal(err)
	}
	checkOutput(t, a, src, out, r)
	if err := os.WriteFile(result, out, 0600); err != nil {
		t.Fatal(err)
	}
	if log, err := exec.CommandContext(t.Context(), bin, "--check", result).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, log)
	}
}

func TestOpenSSLCAdES(t *testing.T) {
	bin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl is not on PATH")
	}
	help, _ := exec.CommandContext(t.Context(), bin, "cms", "-help").CombinedOutput()
	if !bytes.Contains(help, []byte("-cades")) {
		t.Skip("openssl lacks CAdES verification")
	}
	for _, rsa := range []bool{false, true} {
		a := newAuthority(t, "", rsa)
		a.opts.Level = BT
		out, _, err := Seal(t.Context(), testPDF(), a.opts)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := openRevision(t.Context(), out)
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
		sig := readSignature(t, doc.Context, fields[1], out)
		dir := t.TempDir()
		for name, b := range map[string][]byte{"contents.der": sig.der, "covered": sig.content, "root.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.root.Raw})} {
			if err := os.WriteFile(filepath.Join(dir, name), b, 0600); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.CommandContext(t.Context(), bin, "cms", "-verify", "-binary", "-cades", "-inform", "DER", "-in", "contents.der", "-content", "covered", "-CAfile", "root.pem", "-no-CApath", "-purpose", "any", "-out", os.DevNull)
		cmd.Dir = dir
		if data, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, data)
		}
	}
}

func TestLargeToken(t *testing.T) {
	a := newAuthority(t, "large token", false)
	src := testPDF()
	out, report, err := Seal(t.Context(), src, a.opts)
	if err != nil {
		t.Fatal(err)
	}
	if calls := a.timestamps.Load(); calls != 3 {
		t.Fatalf("expected a resized signature and one archive timestamp, got %d TSA calls", calls)
	}
	checkOutput(t, a, src, out, report)
}

func TestSealPlainPDFAndPreservePriorDSS(t *testing.T) {
	a := newAuthority(t, "", false)
	a.opts.Level = BLT
	src := testPDF()
	for _, entry := range []string{"/AcroForm 4 0 R", "/Annots 6 0 R"} {
		src = bytes.Replace(src, []byte(entry), bytes.Repeat([]byte(" "), len(entry)), 1)
	}
	first, _, err := Seal(t.Context(), src, a.opts)
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := Seal(t.Context(), first, a.opts)
	if err != nil || !bytes.HasPrefix(second, first) {
		t.Fatalf("adding second seal: %v", err)
	}
	doc, err := openRevision(t.Context(), second)
	if err != nil {
		t.Fatal(err)
	}
	form, err := doc.DereferenceDict(doc.catalog["AcroForm"])
	if err != nil {
		t.Fatal(err)
	}
	fields, err := doc.DereferenceArray(form["Fields"])
	if err != nil || len(fields) != 2 {
		t.Fatalf("missing seal fields: %v", err)
	}
	for _, field := range fields {
		sig := readSignature(t, doc.Context, field, second)
		cms, err := pkcs7.Parse(sig.der)
		if err != nil {
			t.Fatal(err)
		}
		cms.Content = sig.content
		if err := cms.VerifyWithChainAtTime(a.opts.Roots, a.now); err != nil {
			t.Fatal(err)
		}
	}
	prior, err := openRevision(t.Context(), first)
	if err != nil {
		t.Fatal(err)
	}
	oldDSS, err := prior.DereferenceDict(prior.catalog["DSS"])
	if err != nil {
		t.Fatal(err)
	}
	newDSS, err := doc.DereferenceDict(doc.catalog["DSS"])
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"Certs", "OCSPs", "CRLs"} {
		before, err := prior.DereferenceArray(oldDSS[key])
		if err != nil {
			t.Fatal(err)
		}
		after, err := doc.DereferenceArray(newDSS[key])
		if err != nil {
			t.Fatal(err)
		}
		if len(after) < len(before) || before.PDFString() != after[:len(before)].PDFString() {
			t.Fatalf("prior /%s streams lost", key)
		}
	}
}
