package pdfrepair_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/VisiOffice/sign/internal/pdfrepair"
	"github.com/VisiOffice/sign/internal/pdfsign"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
)

func TestSoundPDFUntouched(t *testing.T) {
	cases := []struct {
		name string
		data []byte
	}{
		{"classic-with-forms-and-unsigned-sig", buildRichPDF(richFixtureOpts{pages: 2, unsignedSigField: true})},
		{"flate-compressed-contents", buildRichPDF(richFixtureOpts{pages: 2, compressContents: true})},
		{"object-streams-pdf15", buildRichPDF(richFixtureOpts{pages: 2, objectStreams: true})},
	}

	if q, err := exec.LookPath("qpdf"); err == nil {
		base := buildRichPDF(richFixtureOpts{pages: 2})
		inPath := filepath.Join(t.TempDir(), "in.pdf")
		if err := os.WriteFile(inPath, base, 0600); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name string
			args []string
		}{
			{"qpdf-linearized", []string{"--linearize"}},
			{"qpdf-object-streams", []string{"--object-streams=generate"}},
		} {
			outPath := filepath.Join(t.TempDir(), tc.name+".pdf")
			if out, err := exec.Command(q, append(tc.args, inPath, outPath)...).CombinedOutput(); err != nil {
				t.Fatalf("qpdf %s failed: %v\n%s", tc.name, err, out)
			}
			b, err := os.ReadFile(outPath)
			if err != nil {
				t.Fatal(err)
			}
			cases = append(cases, struct {
				name string
				data []byte
			}{tc.name, b})
		}
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := pdfrepair.Check(tc.data)
			if err != nil {
				t.Fatalf("Check failed on sound PDF: %v (report: %+v)", err, rep)
			}
			if rep.NeedsRepair || rep.Repaired {
				t.Fatalf("expected sound PDF, got %+v", rep)
			}
			if rep.PageCount != 2 {
				t.Fatalf("expected 2 pages, got %d", rep.PageCount)
			}
			if rep.Summary == "" {
				t.Fatal("expected non-empty summary")
			}

			out, rrep, err := pdfrepair.Repair(tc.data)
			if err != nil {
				t.Fatalf("Repair failed on sound PDF: %v", err)
			}
			if rrep.NeedsRepair || rrep.Repaired {
				t.Fatalf("expected no repair needed, got %+v", rrep)
			}
			if !bytes.Equal(out, tc.data) {
				t.Fatal("sound PDF was modified by Repair")
			}
		})
	}
}

func TestRepairBrokenFixtures(t *testing.T) {
	qpdfPath, qpdfErr := exec.LookPath("qpdf")
	pdftotextPath, pdftotextErr := exec.LookPath("pdftotext")

	for _, fx := range makeBrokenFixtures() {
		t.Run(fx.name, func(t *testing.T) {
			chkRep, err := pdfrepair.Check(fx.data)
			if err != nil {
				t.Fatalf("Check returned unexpected error: %v (report: %+v)", err, chkRep)
			}
			if !chkRep.NeedsRepair {
				t.Fatalf("Check reported sound on broken fixture %q: %+v", fx.name, chkRep)
			}
			if len(chkRep.Issues) == 0 || chkRep.Summary == "" {
				t.Fatalf("Check report missing issues/summary: %+v", chkRep)
			}

			out, rep, err := pdfrepair.Repair(fx.data)
			if err != nil {
				t.Fatalf("Repair failed on %q: %v (report: %+v)", fx.name, err, rep)
			}
			if !rep.NeedsRepair || !rep.Repaired {
				t.Fatalf("expected NeedsRepair=true and Repaired=true, got %+v", rep)
			}
			if rep.PageCount != fx.expectedPages {
				t.Fatalf("expected %d pages, got %d", fx.expectedPages, rep.PageCount)
			}
			if len(rep.Issues) == 0 || len(rep.Actions) == 0 || rep.Summary == "" {
				t.Fatalf("expected plain-English issues, actions, and summary: %+v", rep)
			}
			if rep.OriginalSHA256 == "" || rep.RepairedSHA256 == "" || rep.OriginalSHA256 == rep.RepairedSHA256 {
				t.Fatalf("expected distinct non-empty original and repaired SHA-256 digests: %+v", rep)
			}

			// Re-checking repaired output must report sound.
			recheck, err := pdfrepair.Check(out)
			if err != nil || recheck.NeedsRepair {
				t.Fatalf("repaired PDF failed Check: err=%v rep=%+v", err, recheck)
			}

			// Determinism: repairing the exact same input again must produce
			// byte-for-byte identical output and identical Report.
			out2, rep2, err := pdfrepair.Repair(fx.data)
			if err != nil {
				t.Fatalf("second Repair call failed: %v", err)
			}
			if !bytes.Equal(out, out2) {
				t.Fatal("Repair output is not deterministic across repeated calls")
			}
			if !reflect.DeepEqual(rep, rep2) {
				t.Fatalf("Repair Report is not deterministic:\nfirst:  %+v\nsecond: %+v", rep, rep2)
			}

			// Idempotency: repairing the already-repaired PDF must leave it untouched.
			out3, rep3, err := pdfrepair.Repair(out)
			if err != nil || rep3.NeedsRepair || rep3.Repaired || !bytes.Equal(out3, out) {
				t.Fatalf("Repair is not idempotent on repaired output: err=%v rep=%+v", err, rep3)
			}

			// Verify internal/pdfsign can incrementally stamp the repaired PDF.
			stamped, srep, err := pdfsign.Stamp(out, pdfsign.Request{
				Fields: []pdfsign.Field{
					{Kind: pdfsign.Text, Page: 1, X: 0.1, Y: 0.8, W: 0.4, H: 0.05, Value: "Signed After Repair"},
				},
			})
			if err != nil {
				t.Fatalf("pdfsign.Stamp failed on repaired PDF: %v", err)
			}
			if srep.Drawn != 1 || !bytes.HasPrefix(stamped, out) {
				t.Fatalf("unexpected stamp result: %+v", srep)
			}

			// External check 1: qpdf --check (skip if unavailable).
			t.Run("qpdf", func(t *testing.T) {
				if qpdfErr != nil {
					t.Skip("qpdf unavailable")
				}
				p := filepath.Join(t.TempDir(), "repaired.pdf")
				if err := os.WriteFile(p, out, 0600); err != nil {
					t.Fatal(err)
				}
				if combined, err := exec.Command(qpdfPath, "--check", p).CombinedOutput(); err != nil {
					t.Fatalf("qpdf --check failed: %v\n%s", err, combined)
				}
			})

			// External check 2: pdftotext preserves text across pages (skip if unavailable).
			t.Run("pdftotext", func(t *testing.T) {
				if pdftotextErr != nil {
					t.Skip("pdftotext unavailable")
				}
				p := filepath.Join(t.TempDir(), "repaired.pdf")
				if err := os.WriteFile(p, out, 0600); err != nil {
					t.Fatal(err)
				}
				extracted, err := exec.Command(pdftotextPath, p, "-").CombinedOutput()
				if err != nil {
					t.Fatalf("pdftotext failed: %v\n%s", err, extracted)
				}
				text := string(extracted)
				for _, want := range fx.expectedTexts {
					if !strings.Contains(text, want) {
						t.Fatalf("repaired PDF missing expected text %q; got:\n%s", want, text)
					}
				}
			})
		})
	}
}

func TestRepairPreservesAnnotationsFormsAndMetadata(t *testing.T) {
	// Take a rich PDF (with Text annot, AcroForm Text field, unsigned Sig field,
	// XMP metadata, and Info dict) and break its startxref + prepend junk bytes.
	base := buildRichPDF(richFixtureOpts{pages: 2, unsignedSigField: true})
	idx := bytes.LastIndex(base, []byte("startxref"))
	broken := append([]byte("PREFIX-JUNK\n"), base[:idx]...)
	broken = append(broken, []byte("startxref\n0\n%%EOF\nTRAILING")...)

	out, rep, err := pdfrepair.Repair(broken)
	if err != nil || !rep.Repaired {
		t.Fatalf("Repair failed: err=%v rep=%+v", err, rep)
	}

	conf := model.NewStatelessConfiguration()
	conf.Offline = true
	doc, err := pdfcpu.Read(context.Background(), bytes.NewReader(out), conf)
	if err != nil {
		t.Fatalf("pdfcpu.Read on repaired PDF failed: %v", err)
	}
	if err := doc.EnsurePageCount(); err != nil || doc.PageCount != 2 {
		t.Fatalf("expected 2 pages, got %d (err=%v)", doc.PageCount, err)
	}

	// Verify /Info metadata preserved.
	if doc.Info == nil {
		t.Fatal("expected /Info dictionary to be preserved")
	}
	infoDict, err := doc.DereferenceDict(*doc.Info)
	if err != nil || infoDict == nil {
		t.Fatalf("dereferencing /Info: %v", err)
	}
	if got := infoDict["Title"]; got == nil || !strings.Contains(got.String(), "Repair Fixture Title") {
		t.Fatalf("expected /Title preserved, got %v", got)
	}
	if got := infoDict["Custom"]; got == nil || !strings.Contains(got.String(), "KeepMe") {
		t.Fatalf("expected custom /Info entry preserved, got %v", got)
	}

	// Verify XMP /Metadata preserved.
	cat, err := doc.Catalog()
	if err != nil || cat["Metadata"] == nil {
		t.Fatalf("expected catalog /Metadata to be preserved (err=%v)", err)
	}
	metaSD, _, err := doc.DereferenceStreamDict(cat["Metadata"])
	if err != nil || metaSD == nil || !bytes.Contains(metaSD.Raw, []byte("VisiSign Repair Test")) {
		t.Fatalf("expected XMP metadata stream contents preserved (err=%v)", err)
	}

	// Verify /AcroForm and fields preserved (Text field + unsigned Sig field).
	acro, err := doc.DereferenceDict(cat["AcroForm"])
	if err != nil || acro == nil {
		t.Fatalf("expected /AcroForm preserved (err=%v)", err)
	}
	fields, err := doc.DereferenceArray(acro["Fields"])
	if err != nil || len(fields) != 2 {
		t.Fatalf("expected 2 AcroForm fields preserved, got %d (err=%v)", len(fields), err)
	}

	// Verify page 1 /Annots preserved (Text annot + 2 widget annots = 3).
	p1, _, _, err := doc.PageDict(context.Background(), 1, false)
	if err != nil || p1 == nil {
		t.Fatalf("reading page 1: %v", err)
	}
	annots, err := doc.DereferenceArray(p1["Annots"])
	if err != nil || len(annots) != 3 {
		t.Fatalf("expected 3 annotations on page 1 preserved, got %d (err=%v)", len(annots), err)
	}
}

func TestRefusesEncryptedPDFs(t *testing.T) {
	var cases []struct {
		name string
		data []byte
	}

	// Synthetic encrypted trailer (both clean and damaged).
	synthEnc := buildRichPDF(richFixtureOpts{pages: 1, extraTrailer: "/Encrypt << /Filter /Standard /V 2 /R 3 /O (aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa) /U (bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb) /P -4 >>"})
	cases = append(cases,
		struct {
			name string
			data []byte
		}{"synthetic-encrypted", synthEnc},
		struct {
			name string
			data []byte
		}{"damaged-synthetic-encrypted", append(append([]byte("JUNK\n"), synthEnc...), []byte("TRAILING")...)},
	)

	// Real encrypted PDFs via qpdf when installed.
	if q, err := exec.LookPath("qpdf"); err == nil {
		base := buildRichPDF(richFixtureOpts{pages: 1})
		inPath := filepath.Join(t.TempDir(), "plain.pdf")
		if err := os.WriteFile(inPath, base, 0600); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name string
			args []string
		}{
			{"qpdf-empty-user-password", []string{"--encrypt", "", "", "256", "--"}},
			{"qpdf-user-password", []string{"--encrypt", "userpw", "ownerpw", "256", "--"}},
		} {
			outPath := filepath.Join(t.TempDir(), tc.name+".pdf")
			if out, err := exec.Command(q, append(tc.args, inPath, outPath)...).CombinedOutput(); err != nil {
				t.Fatalf("qpdf %s: %v\n%s", tc.name, err, out)
			}
			b, err := os.ReadFile(outPath)
			if err != nil {
				t.Fatal(err)
			}
			cases = append(cases,
				struct {
					name string
					data []byte
				}{tc.name, b},
				struct {
					name string
					data []byte
				}{tc.name + "-damaged", append(append([]byte(nil), b...), []byte("\nTRAILING-JUNK")...)},
			)
		}
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := pdfrepair.Check(tc.data)
			if !errors.Is(err, pdfrepair.ErrEncrypted) {
				t.Fatalf("Check expected ErrEncrypted, got err=%v rep=%+v", err, rep)
			}
			if !rep.Encrypted || rep.Summary == "" {
				t.Fatalf("expected Encrypted=true and summary, got %+v", rep)
			}

			out, rrep, err := pdfrepair.Repair(tc.data)
			if !errors.Is(err, pdfrepair.ErrEncrypted) {
				t.Fatalf("Repair expected ErrEncrypted, got err=%v rep=%+v", err, rrep)
			}
			if out != nil || !rrep.Encrypted || rrep.Repaired {
				t.Fatalf("expected nil output and Encrypted=true, got len=%d rep=%+v", len(out), rrep)
			}
		})
	}
}

func TestRefusesSignedPDFs(t *testing.T) {
	base := buildRichPDF(richFixtureOpts{pages: 1})
	realSealed := makeRealSealedPDF(t, base)

	// Synthetic PDF with /Type /Sig dictionary.
	synthSig := buildRichPDF(richFixtureOpts{
		pages:        1,
		extraCatalog: "/Perms << /DocMDP << /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached /ByteRange [0 10 20 30] /Contents <01020304> >> >>",
	})
	// Synthetic PDF with /Type /DocTimeStamp.
	synthDTS := buildRichPDF(richFixtureOpts{
		pages:        1,
		extraAnnots1: "<< /Type /Annot /Subtype /Widget /FT /Sig /T (TS1) /Rect [0 0 0 0] /V << /Type /DocTimeStamp /Filter /Adobe.PPKLite /SubFilter /ETSI.RFC3161 /ByteRange [0 10 20 30] /Contents <0102> >> >>",
	})

	cases := []struct {
		name string
		data []byte
	}{
		{"real-pades-sealed", realSealed},
		{"real-pades-sealed-with-trailing-junk", append(append([]byte(nil), realSealed...), []byte("\nJUNK")...)},
		{"real-pades-sealed-with-prefix-junk", append([]byte("PREFIX\n"), realSealed...)},
		{"synthetic-sig-docmdp", synthSig},
		{"synthetic-doctimestamp", synthDTS},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := pdfrepair.Check(tc.data)
			if !errors.Is(err, pdfrepair.ErrSigned) {
				t.Fatalf("Check expected ErrSigned, got err=%v rep=%+v", err, rep)
			}
			if !rep.Signed || rep.Summary == "" {
				t.Fatalf("expected Signed=true and summary, got %+v", rep)
			}

			out, rrep, err := pdfrepair.Repair(tc.data)
			if !errors.Is(err, pdfrepair.ErrSigned) {
				t.Fatalf("Repair expected ErrSigned, got err=%v rep=%+v", err, rrep)
			}
			if out != nil || !rrep.Signed || rrep.Repaired {
				t.Fatalf("expected nil output and Signed=true, got len=%d rep=%+v", len(out), rrep)
			}
		})
	}
}

func TestRefusesUnrepairableInputs(t *testing.T) {
	cases := []struct {
		name string
		data []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
		{"plain-text", []byte("hello world, not a pdf")},
		{"png-header", []byte("\x89PNG\r\n\x1a\n000000")},
		{"header-only", []byte("%PDF-1.7\n")},
		{"catalog-zero-pages", []byte("%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n%%EOF\n")},
		{"cyclic-page-tree", []byte("%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [2 0 R] /Count 1 >>\nendobj\n%%EOF\n")},
		{"degenerate-mediabox", []byte("%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 0 0] >>\nendobj\n%%EOF\n")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, rep, err := pdfrepair.Repair(tc.data)
			if !errors.Is(err, pdfrepair.ErrUnrepairable) {
				t.Fatalf("Repair expected ErrUnrepairable, got err=%v rep=%+v", err, rep)
			}
			if out != nil || rep.Repaired || rep.Summary == "" {
				t.Fatalf("expected nil output and non-empty summary, got len=%d rep=%+v", len(out), rep)
			}
		})
	}
}

func FuzzRepair(f *testing.F) {
	// Seed with sound, broken, encrypted, signed, and minimal inputs.
	f.Add([]byte{})
	f.Add([]byte("%PDF-1.7\n"))
	f.Add([]byte("not a pdf"))
	f.Add(buildRichPDF(richFixtureOpts{pages: 1}))
	f.Add(buildRichPDF(richFixtureOpts{pages: 1, objectStreams: true}))
	for _, fx := range makeBrokenFixtures() {
		f.Add(fx.data)
	}
	f.Add(buildRichPDF(richFixtureOpts{pages: 1, extraTrailer: "/Encrypt << /Filter /Standard /V 2 /R 3 /O (a) /U (b) /P -4 >>"}))
	f.Add(buildRichPDF(richFixtureOpts{pages: 1, extraCatalog: "/Perms << /DocMDP << /Type /Sig /ByteRange [0 1 2 3] /Contents <00> >> >>"}))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 2<<20 {
			return
		}
		_, _ = pdfrepair.Check(data)
		out, rep, err := pdfrepair.Repair(data)
		if err != nil {
			return
		}
		// Post-conditions on every successful Repair:
		// 1. Output must pass Check as sound.
		chk, err := pdfrepair.Check(out)
		if err != nil || chk.NeedsRepair {
			t.Fatalf("repaired output failed Check: err=%v rep=%+v (repair rep=%+v)", err, chk, rep)
		}
		// 2. Output must be deterministic.
		out2, _, err := pdfrepair.Repair(data)
		if err != nil || !bytes.Equal(out, out2) {
			t.Fatalf("Repair was not deterministic (err=%v)", err)
		}
		// 3. Output must be idempotent.
		out3, rep3, err := pdfrepair.Repair(out)
		if err != nil || rep3.NeedsRepair || rep3.Repaired || !bytes.Equal(out3, out) {
			t.Fatalf("Repair was not idempotent on output (err=%v rep=%+v)", err, rep3)
		}
	})
}

func TestManyRevisionRepairBudget(t *testing.T) {
	pdf := buildRichPDF(richFixtureOpts{pages: 1})
	// Model a long editing history on a benign generated document needing xref repair.
	for range 40 {
		pdf = append(pdf, []byte("\n%%EOF\n")...)
	}
	pdf = append(pdf, []byte("trailing data")...)
	out, _, err := pdfrepair.Repair(pdf)
	if err == nil || !strings.Contains(err.Error(), "budget exhausted") || out != nil {
		t.Fatalf("over-budget repair returned %d bytes, err=%v", len(out), err)
	}
}

func TestCancelledRepair(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := pdfrepair.RepairContext(ctx, buildRichPDF(richFixtureOpts{pages: 1})); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
