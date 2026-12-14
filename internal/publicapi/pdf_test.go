package publicapi

import (
	"bytes"
	"fmt"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/validate"
	"testing"
)

// Generate an AcroForm with an inherited field type, an offset crop box and a rotated page.
func TestAcroFormPlacement(t *testing.T) {
	objects := []string{
		"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 500] /CropBox [20 30 220 430] /Rotate 90 /Resources << >> /Annots [5 0 R] >>",
		"<< /FT /Tx /DA (/Helv 12 Tf 0 g) /T (Full Name) /Kids [5 0 R] >>",
		"<< /Type /Annot /Subtype /Widget /DA (/Helv 12 Tf 0 g) /Parent 4 0 R /Rect [40 70 120 90] /P 3 0 R >>",
	}
	var pdf bytes.Buffer
	pdf.WriteString("%PDF-1.7\n")
	offsets := []int{}
	for i, o := range objects {
		offsets = append(offsets, pdf.Len())
		fmt.Fprintf(&pdf, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	xref := pdf.Len()
	fmt.Fprintf(&pdf, "xref\n0 %d\n0000000000 65535 f \n", len(objects)+1)
	for _, n := range offsets {
		fmt.Fprintf(&pdf, "%010d 00000 n \n", n)
	}
	fmt.Fprintf(&pdf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objects)+1, xref)
	doc, err := pdfcpu.Read(t.Context(), bytes.NewReader(pdf.Bytes()), pdfConfig())
	if err != nil {
		t.Fatal(err)
	}
	if err := validate.XRefTable(t.Context(), doc); err != nil {
		t.Fatal(err)
	}
	fields, err := importFields(t.Context(), pdf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if len(fields) != 1 {
		t.Fatalf("got %d fields", len(fields))
	}
	f := fields[0]
	if f.Label != "Full Name" || f.Type != "text" || f.Page != 1 || f.X < .09999 || f.X > .10001 || f.Y != .1 || f.Width != .05 || f.Height != .4 || f.SignerID != ref(0) {
		t.Fatalf("unexpected placement %+v", f)
	}
}
