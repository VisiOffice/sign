package publicapi

import (
	"bytes"
	"context"
	"strings"

	"github.com/VisiOffice/sign/internal/envelope"
	"github.com/VisiOffice/sign/internal/pdfsign"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"

	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/validate"
)

func pdfConfig() *model.Configuration {
	c := model.NewStatelessConfiguration()
	c.Offline = true
	c.Cmd = model.ADDSIGNATURE
	return c
}
func testPDF(ctx context.Context, pdf []byte) ([]byte, error) {
	doc, err := pdfcpu.Read(ctx, bytes.NewReader(pdf), pdfConfig())
	if err != nil || doc.Encrypt != nil {
		return nil, validation("Invalid or encrypted PDF.")
	}
	if err := validate.XRefTable(ctx, doc); err != nil {
		return nil, validation("Invalid PDF.")
	}
	fields := make([]pdfsign.Field, doc.PageCount)
	for i := range fields {
		fields[i] = pdfsign.Field{Kind: pdfsign.Text, Page: i + 1, X: .03, Y: .01, W: .94, H: .04, Value: "TEST DOCUMENT - NON-BINDING"}
	}
	out, report, err := pdfsign.Stamp(pdf, pdfsign.Request{Fields: fields})
	if err != nil || len(fields) == 0 || report.Drawn != len(fields) {
		return nil, validation("Could not mark every page as a non-binding test document.")
	}
	return out, nil
}

// AcroForm widgets use bottom-left PDF coordinates, possibly on a cropped, rotated page.
func importFields(ctx context.Context, pdf []byte) ([]envelope.Placement, error) {
	doc, err := pdfcpu.Read(ctx, bytes.NewReader(pdf), pdfConfig())
	if err != nil || doc.Encrypt != nil {
		return nil, validation("Invalid or encrypted PDF.")
	}
	if err := validate.XRefTable(ctx, doc); err != nil {
		return nil, validation("Invalid PDF.")
	}
	boxes, err := doc.PageBoundaries(ctx, nil)
	if err != nil {
		return nil, validation("Invalid page bounds.")
	}
	var fields []envelope.Placement
	for i, b := range boxes {
		page, _, _, err := doc.PageDict(ctx, i+1, false)
		if err != nil {
			return nil, validation("Invalid page.")
		}
		annots, err := doc.DereferenceArray(page["Annots"])
		if err != nil {
			return nil, validation("Invalid form annotations.")
		}
		for _, obj := range annots {
			d, err := doc.DereferenceDict(obj)
			if err != nil {
				return nil, validation("Invalid annotation.")
			}
			if name := d.NameEntry("Subtype"); name == nil || *name != "Widget" {
				continue
			}
			rect, err := doc.DereferenceArray(d["Rect"])
			if err != nil || len(rect) != 4 {
				return nil, validation("Invalid form field rectangle.")
			}
			box, err := doc.RectForArray(rect)
			if err != nil {
				return nil, validation("Invalid form field rectangle.")
			}
			var ft, label string
			var flags int
			for depth := 0; d != nil; depth++ {
				if depth > 64 {
					return nil, validation("Invalid AcroForm field hierarchy.")
				}
				if v := d.NameEntry("FT"); v != nil && ft == "" {
					ft = *v
				}
				if v := d.IntEntry("Ff"); v != nil {
					flags |= *v
				}
				if d["T"] != nil && label == "" {
					label, err = doc.DereferenceStringOrHexLiteral(d["T"], model.V10, nil)
					if err != nil {
						return nil, validation("Invalid form field name.")
					}
				}
				if d["Parent"] == nil {
					break
				}
				d, err = doc.DereferenceDict(d["Parent"])
				if err != nil {
					return nil, validation("Invalid form field parent.")
				}
			}
			if flags&1 != 0 {
				continue
			}
			var kind string
			switch ft {
			case "Sig":
				kind = "signature"
			case "Tx", "Ch":
				kind = "text"
			case "Btn":
				if flags&(1<<16|1<<15) != 0 {
					continue
				}
				kind = "checkbox"
			default:
				continue
			}
			crop := b.CropBox()
			if crop == nil {
				return nil, validation("Missing page bounds.")
			}
			x := (box.LL.X - crop.LL.X) / crop.Width()
			y := (crop.UR.Y - box.UR.Y) / crop.Height()
			w := box.Width() / crop.Width()
			h := box.Height() / crop.Height()
			switch (b.Rot%360 + 360) % 360 {
			case 90:
				x, y, w, h = 1-y-h, x, h, w
			case 180:
				x, y = 1-x-w, 1-y-h
			case 270:
				x, y, w, h = y, 1-x-w, h, w
			}
			f := envelope.Placement{SignerID: ref(0), Type: kind, Page: i + 1, X: x, Y: y, Width: w, Height: h, Required: flags&2 != 0 || kind == "signature", Label: strings.TrimSpace(label)}
			fields = append(fields, f)
		}
	}
	return fields, nil
}
