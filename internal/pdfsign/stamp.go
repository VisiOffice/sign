package pdfsign

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"strconv"
	"strings"
	"unicode"
)

var (
	// ErrEncrypted identifies a trailer that declares PDF encryption.
	ErrEncrypted = errors.New("encrypted PDF")
	// ErrDamaged identifies invalid structure or a structural parsing limit.
	ErrDamaged = errors.New("PDF cannot be updated incrementally")
)

// FieldKind selects how a signer value is drawn.
type FieldKind string

const (
	Signature FieldKind = "signature"
	Initials  FieldKind = "initials"
	Text      FieldKind = "text"
	Date      FieldKind = "date"
	Email     FieldKind = "email"
	Phone     FieldKind = "phone"
	Number    FieldKind = "number"
	Checkbox  FieldKind = "checkbox"
)

// Field coordinates are fractions of the displayed page, measured from its
// top-left corner. Page numbers start at one.
type Field struct {
	Kind       FieldKind
	Page       int
	X, Y, W, H float64
	Value      string
}

// Request describes a single stamping revision.
type Request struct {
	Producer string // Defaults to VisiSign.
	Fields   []Field
}

// Report records the digest of the complete output and the outcome for every field.
type Report struct {
	SHA256  string
	Drawn   int
	Skipped []Skip
}

// Skip identifies an undrawn field by its zero-based index in Request.Fields.
type Skip struct {
	Index  int
	Reason string
}

// Stamp returns a new PDF beginning with src and containing one additional
// revision, even when every field is skipped. On error it returns no PDF.
func Stamp(src []byte, req Request) ([]byte, Report, error) {
	d, err := readDocument(src)
	if err != nil {
		return nil, Report{}, err
	}
	pages, err := d.pages()
	if err != nil {
		return nil, Report{}, fmt.Errorf("reading page tree: %w", err)
	}
	s := stamper{d: d, r: newRevision(src, d.size), images: map[string]signatureImage{}}
	var rep Report
	for i, f := range req.Fields {
		reason := "page out of range"
		if f.Page >= 1 && f.Page <= len(pages) {
			reason, err = s.draw(pages[f.Page-1], f)
			if err != nil {
				return nil, Report{}, fmt.Errorf("stamping field %d: %w", i, err)
			}
		}
		if reason != "" {
			rep.Skipped = append(rep.Skipped, Skip{i, reason})
		} else {
			rep.Drawn++
		}
	}
	if s.font != nil && s.font.id != (ref{}) {
		if err := s.font.embed(s.r); err != nil {
			return nil, Report{}, err
		}
		s.version = max(s.version, "1.3")
	}
	if err := s.raiseVersion(); err != nil {
		return nil, Report{}, err
	}
	for _, p := range pages {
		p.write(s.r)
	}
	out, err := s.r.finish(d, req.Producer)
	if err != nil {
		return nil, Report{}, fmt.Errorf("writing trailer: %w", err)
	}
	sum := sha256.Sum256(out)
	rep.SHA256 = hex.EncodeToString(sum[:])
	return out, rep, nil
}

type stamper struct {
	d       *document
	r       *revision
	font    *stampFont
	images  map[string]signatureImage
	version string
}

type rect struct{ x, y, w, h float64 }

func num(x float64) string { return strconv.FormatFloat(x, 'f', -1, 64) }

func (s *stamper) draw(p *page, f Field) (string, error) {
	if f.Value == "" {
		return "empty value", nil
	}
	if !(f.X >= 0 && f.Y >= 0 && f.W > 0 && f.H > 0 && f.X+f.W <= 1 && f.Y+f.H <= 1) {
		return "invalid field rectangle", nil
	}
	b := rect{f.X * p.width, (1 - (f.Y + f.H)) * p.height, f.W * p.width, f.H * p.height}
	if b.w == 0 || b.h == 0 {
		return "invalid field rectangle", nil
	}
	switch f.Kind {
	case Checkbox:
		if f.Value != "true" {
			return "unchecked", nil
		}
		fmt.Fprintf(&p.ops, "q 0 G %s w 1 J 1 j %s %s m %s %s l %s %s l S Q\n",
			num(min(b.w, b.h)*0.08), num(b.x+.1*b.w), num(b.y+.5*b.h),
			num(b.x+.4*b.w), num(b.y+.15*b.h), num(b.x+.9*b.w), num(b.y+.85*b.h))
		return "", nil
	case Signature, Initials:
		for _, format := range []string{"png", "jpeg"} {
			payload, matched := strings.CutPrefix(f.Value, "data:image/"+format+";base64,")
			if !matched {
				continue
			}
			im, ok := s.images[f.Value]
			if !ok {
				im, ok = embedImage(s.r, format, payload)
				if !ok {
					return "invalid signature image", nil
				}
				s.images[f.Value] = im
			}
			if im.alpha {
				s.version = "1.4"
			}
			return "", im.draw(s.d, p, b)
		}
	case Text, Date, Email, Phone, Number:
	default:
		return "unknown field kind", nil
	}
	value := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, f.Value)
	if strings.TrimSpace(value) == "" {
		return "empty value", nil
	}
	if s.font == nil {
		var err error
		s.font, err = newStampFont()
		if err != nil {
			return "", err
		}
	}
	return s.font.draw(s.d, s.r, p, b, value)
}

// PDF 1.4 introduced catalog version overrides for incremental updates.
// A soft mask needs 1.4 and a CIDFontType2 needs 1.3.
func (s *stamper) raiseVersion() error {
	if s.version == "" || len(s.d.src) >= 8 && s.d.src[5:8] >= s.version {
		return nil
	}
	root, ok := s.d.trailer["Root"].(ref)
	if !ok {
		return ErrDamaged
	}
	meta, err := s.d.dictionary(root)
	if err != nil {
		return err
	}
	if v, ok := meta["Version"].(name); ok && string(v) >= s.version {
		return nil
	}
	meta = maps.Clone(meta)
	meta["Version"] = name(max(s.version, "1.4"))
	s.r.put(root, meta)
	return nil
}
