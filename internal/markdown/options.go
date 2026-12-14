package markdown

import (
	"fmt"
	"strings"
	"time"
)

// PageSize identifies the target PDF page dimensions.
type PageSize string

const (
	// PageA4 is ISO 216 A4 (210 × 297 mm).
	PageA4 PageSize = "a4"
	// PageLetter is US Letter (215.9 × 279.4 mm / 8.5 × 11 in).
	PageLetter PageSize = "letter"
)

// FontFamily selects the embedded body typeface.
type FontFamily string

const (
	// FontSans embeds Noto Sans (default).
	FontSans FontFamily = "sans"
	// FontSerif embeds Noto Serif.
	FontSerif FontFamily = "serif"
)

// Margins defines page margins in millimetres.
type Margins struct {
	Top    float64
	Right  float64
	Bottom float64
	Left   float64
}

// Options configures markdown-to-PDF rendering. Zero values select clean defaults
// (A4, Noto Sans, 10.5pt body, 20mm side/top and 22mm bottom margins, page numbers
// enabled, and a fixed metadata timestamp for deterministic output).
type Options struct {
	PageSize        PageSize
	Font            FontFamily
	FontSizePt      float64
	Margins         Margins
	HidePageNumbers bool
	Title           string
	CreationDate    time.Time
}

// defaultCreationDate is used when Options.CreationDate is zero so that
// identical inputs produce byte-for-byte identical PDFs.
var defaultCreationDate = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

type resolvedOptions struct {
	pageW           float64 // mm
	pageH           float64 // mm
	font            FontFamily
	fontSizePt      float64
	margins         Margins
	showPageNumbers bool
	title           string
	creationDate    time.Time
}

func resolveOptions(opts Options) (resolvedOptions, error) {
	var r resolvedOptions

	size := PageSize(strings.ToLower(strings.TrimSpace(string(opts.PageSize))))
	switch size {
	case "", PageA4:
		r.pageW, r.pageH = 210.0, 297.0
	case PageLetter:
		r.pageW, r.pageH = 215.9, 279.4
	default:
		return resolvedOptions{}, fmt.Errorf("unsupported page size %q (want %q or %q)", opts.PageSize, PageA4, PageLetter)
	}

	font := FontFamily(strings.ToLower(strings.TrimSpace(string(opts.Font))))
	switch font {
	case "", FontSans:
		r.font = FontSans
	case FontSerif:
		r.font = FontSerif
	default:
		return resolvedOptions{}, fmt.Errorf("unsupported font family %q (want %q or %q)", opts.Font, FontSans, FontSerif)
	}

	if opts.FontSizePt == 0 {
		r.fontSizePt = 10.5
	} else if opts.FontSizePt < 6 || opts.FontSizePt > 48 {
		return resolvedOptions{}, fmt.Errorf("font size %.2fpt out of range [6, 48]", opts.FontSizePt)
	} else {
		r.fontSizePt = opts.FontSizePt
	}

	r.margins = opts.Margins
	if r.margins.Top == 0 {
		r.margins.Top = 20
	}
	if r.margins.Right == 0 {
		r.margins.Right = 20
	}
	if r.margins.Bottom == 0 {
		r.margins.Bottom = 22
	}
	if r.margins.Left == 0 {
		r.margins.Left = 20
	}
	if r.margins.Top < 0 || r.margins.Right < 0 || r.margins.Bottom < 0 || r.margins.Left < 0 {
		return resolvedOptions{}, fmt.Errorf("margins must be non-negative: %+v", r.margins)
	}
	if r.pageW-r.margins.Left-r.margins.Right < 30 {
		return resolvedOptions{}, fmt.Errorf("horizontal margins (left=%.1fmm, right=%.1fmm) leave too little printable width on %.1fmm page", r.margins.Left, r.margins.Right, r.pageW)
	}
	if r.pageH-r.margins.Top-r.margins.Bottom < 30 {
		return resolvedOptions{}, fmt.Errorf("vertical margins (top=%.1fmm, bottom=%.1fmm) leave too little printable height on %.1fmm page", r.margins.Top, r.margins.Bottom, r.pageH)
	}

	r.showPageNumbers = !opts.HidePageNumbers
	r.title = opts.Title
	if opts.CreationDate.IsZero() {
		r.creationDate = defaultCreationDate
	} else {
		r.creationDate = opts.CreationDate.UTC()
	}

	return r, nil
}
