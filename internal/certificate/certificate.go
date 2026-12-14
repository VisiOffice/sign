// Package certificate generates multi-page completion certificate PDFs from plain envelope data.
package certificate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/go-pdf/fpdf"
)

// PageSize selects the PDF page dimensions.
type PageSize string

const (
	// PageSizeA4 renders onto ISO A4 paper (210 x 297 mm).
	PageSizeA4 PageSize = "A4"
	// PageSizeLetter renders onto US Letter paper (215.9 x 279.4 mm).
	PageSizeLetter PageSize = "Letter"
)

// Options controls completion certificate rendering.
// The zero value uses A4 and derives PDF timestamps deterministically from Data.
type Options struct {
	// PageSize selects A4 (default when empty) or US Letter.
	PageSize PageSize
	// GeneratedAt overrides the PDF CreationDate and ModDate metadata.
	// When zero, Data.CompletedAt is used, then Data.SentAt, then the Unix epoch,
	// so output is deterministic for fixed inputs.
	GeneratedAt time.Time
}

// Sender identifies the person or account that sent the envelope.
type Sender struct {
	Name  string
	Email string
}

// Signer records one recipient's signing outcome and electronic consent evidence.
type Signer struct {
	Name               string
	Email              string
	Status             string
	SignedAt           time.Time
	DeclinedAt         time.Time
	IP                 string
	UserAgent          string
	VerificationMethod string
	ConsentAt          time.Time
	ConsentTextHash    string
}

// AuditEvent is a single entry from the envelope's append-only audit trail.
type AuditEvent struct {
	Time    time.Time
	Action  string
	Actor   string
	IP      string
	Details string
}

// Data holds all plain inputs required to build a completion certificate PDF.
type Data struct {
	DocumentTitle  string
	EnvelopeID     string
	Sender         Sender
	SentAt         time.Time
	CompletedAt    time.Time
	OriginalSHA256 string
	SignedSHA256   string
	AuditChainHead string
	Signers        []Signer
	Events         []AuditEvent
}

// Generate renders the completion certificate PDF for data and returns the PDF bytes.
func Generate(data Data, opts Options) ([]byte, error) {
	pageSize, err := resolvePageSize(opts.PageSize)
	if err != nil {
		return nil, fmt.Errorf("generating certificate: %w", err)
	}
	if strings.TrimSpace(data.EnvelopeID) == "" {
		return nil, fmt.Errorf("generating certificate: envelope id is required")
	}

	ts := resolveTimestamp(data, opts)
	title := sanitizeSingleLine(data.DocumentTitle)
	if title == "" {
		title = "(Untitled document)"
	}
	envelopeID := sanitizeSingleLine(data.EnvelopeID)

	pdf := fpdf.New(fpdf.OrientationPortrait, "mm", string(pageSize), "")
	pdf.SetCatalogSort(true)
	pdf.SetCreationDate(ts)
	pdf.SetModificationDate(ts)
	pdf.SetTitle("Completion Certificate - "+title, true)
	pdf.SetSubject("Completion Certificate for Envelope "+envelopeID, true)
	pdf.SetAuthor("VisiSign", true)
	pdf.SetCreator("VisiSign", true)
	pdf.SetProducer("VisiSign", true)
	pdf.SetCompression(true)
	pdf.SetAutoPageBreak(false, 0)
	pdf.SetCellMargin(0)

	registerFonts(pdf)
	if err := pdf.Error(); err != nil {
		return nil, fmt.Errorf("generating certificate: registering fonts: %w", err)
	}

	r := newRenderer(pdf, data, title, envelopeID)
	r.render()

	var buf bytes.Buffer
	if err := pdf.Output(&buf); err != nil {
		return nil, fmt.Errorf("generating certificate: encoding pdf: %w", err)
	}

	pdfID := derivePDFID(data, pageSize, ts)
	out, err := injectTrailerID(buf.Bytes(), pdfID)
	if err != nil {
		return nil, fmt.Errorf("generating certificate: setting pdf id: %w", err)
	}
	return out, nil
}

// Write renders the completion certificate PDF for data and writes it to w.
func Write(w io.Writer, data Data, opts Options) error {
	b, err := Generate(data, opts)
	if err != nil {
		return err
	}
	if _, err := w.Write(b); err != nil {
		return fmt.Errorf("writing certificate pdf: %w", err)
	}
	return nil
}

func resolvePageSize(ps PageSize) (PageSize, error) {
	switch ps {
	case "", PageSizeA4:
		return PageSizeA4, nil
	case PageSizeLetter:
		return PageSizeLetter, nil
	default:
		return "", fmt.Errorf("unsupported page size %q (want %q or %q)", ps, PageSizeA4, PageSizeLetter)
	}
}

func resolveTimestamp(data Data, opts Options) time.Time {
	switch {
	case !opts.GeneratedAt.IsZero():
		return opts.GeneratedAt.UTC()
	case !data.CompletedAt.IsZero():
		return data.CompletedAt.UTC()
	case !data.SentAt.IsZero():
		return data.SentAt.UTC()
	default:
		// Non-zero sentinel so fpdf never falls back to time.Now().
		return time.Unix(0, 0).UTC()
	}
}

func derivePDFID(data Data, pageSize PageSize, ts time.Time) string {
	h := sha256.New()
	writePart := func(s string) {
		_, _ = io.WriteString(h, s)
		_, _ = h.Write([]byte{0})
	}
	writePart("visisign:certificate:v1")
	writePart(data.EnvelopeID)
	writePart(string(pageSize))
	writePart(ts.UTC().Format(time.RFC3339Nano))
	writePart(data.OriginalSHA256)
	writePart(data.SignedSHA256)
	writePart(data.AuditChainHead)
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:16])
}

// injectTrailerID inserts a deterministic /ID entry into the PDF trailer dictionary.
// Because trailer follows xref in PDF files, inserting into the trailer dictionary
// does not alter any object byte offsets or the startxref offset.
func injectTrailerID(pdfBytes []byte, idHex string) ([]byte, error) {
	trailerMarker := []byte("\ntrailer\n<<\n")
	trailerIdx := bytes.LastIndex(pdfBytes, trailerMarker)
	if trailerIdx == -1 {
		return nil, fmt.Errorf("trailer dictionary not found")
	}

	endMarker := []byte("\n>>\nstartxref\n")
	relEnd := bytes.Index(pdfBytes[trailerIdx:], endMarker)
	if relEnd == -1 {
		return nil, fmt.Errorf("trailer end marker not found")
	}
	insertAt := trailerIdx + relEnd + 1 // immediately after trailing '\n', before ">>"

	idLine := []byte(fmt.Sprintf("/ID [<%s> <%s>]\n", idHex, idHex))
	out := make([]byte, 0, len(pdfBytes)+len(idLine))
	out = append(out, pdfBytes[:insertAt]...)
	out = append(out, idLine...)
	out = append(out, pdfBytes[insertAt:]...)
	return out, nil
}
