package pdfsign

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"strings"
	"sync"
	"unicode/utf16"

	"github.com/VisiOffice/sign/internal/fonts"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"
	"golang.org/x/text/language"
	"seehuhn.de/go/sfnt"
	"seehuhn.de/go/sfnt/glyph"
	"seehuhn.de/go/sfnt/parser"
)

var noto = fonts.SansRegular()

var readFont = sync.OnceValues(func() (*sfnt.Font, error) {
	return sfnt.Read(bytes.NewReader(noto), parser.NewBudget(int64(len(noto))))
})

// A CID identifies both the visible glyph and the text it represents. Two
// Unicode sequences can use the same glyph and still extract differently.
type character struct {
	gid  glyph.ID
	text string
}
type stampFont struct {
	face   *sfnt.Font
	layout *sfnt.Layouter
	chars  []character
	codes  map[character]uint16
	id     ref
}

func newStampFont() (*stampFont, error) {
	f, err := readFont()
	if err != nil {
		return nil, fmt.Errorf("reading embedded Noto Sans: %w", err)
	}
	layout, err := f.NewLayouter(language.Und, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("preparing Noto Sans: %w", err)
	}
	return &stampFont{face: f, layout: layout, chars: []character{{}}, codes: map[character]uint16{}}, nil
}

func (f *stampFont) draw(d *document, r *revision, p *page, b rect, s string) (string, error) {
	glyphs := f.layout.Layout(s)
	left, right, pen := 0., 0., 0.
	top, bottom := float64(f.face.Ascent), float64(f.face.Descent)
	for _, g := range glyphs {
		if g.GID == 0 {
			return "character unavailable in Noto Sans", nil
		}
		box := f.face.GlyphBBox(g.GID)
		x := pen + float64(g.XOffset)
		left = min(left, x+box.LLx)
		right = max(right, x+box.URx)
		top = max(top, float64(g.YOffset)+box.URy)
		bottom = min(bottom, float64(g.YOffset)+box.LLy)
		pen += float64(g.Advance)
	}
	right = max(right, pen)
	scale := min(14/float64(f.face.UnitsPerEm), b.h/(top-bottom))
	if right > left {
		scale = min(scale, b.w/(right-left))
	}
	x := b.x - left*scale
	y := b.y + (b.h-(top-bottom)*scale)/2 - bottom*scale
	if f.id == (ref{}) {
		f.id = r.alloc()
	}
	if p.font == "" {
		var err error
		p.font, err = p.resource(d, "Font", "VSF", f.id)
		if err != nil {
			return "", err
		}
	}
	fmt.Fprintf(&p.ops, "BT /%s %s Tf 0 g\n", p.font, num(float64(f.face.UnitsPerEm)*scale))
	pen = 0
	for _, g := range glyphs {
		c := character{g.GID, string(g.Text)}
		code := f.codes[c]
		if code == 0 {
			if len(f.chars) > math.MaxUint16 {
				return "", fmt.Errorf("Noto Sans character code space exhausted")
			}
			code = uint16(len(f.chars))
			f.codes[c] = code
			f.chars = append(f.chars, c)
		}
		fmt.Fprintf(&p.ops, "1 0 0 1 %s %s Tm <%04X> Tj\n", num(x+(pen+float64(g.XOffset))*scale), num(y+float64(g.YOffset)*scale), code)
		pen += float64(g.Advance)
	}
	p.ops.WriteString("ET\n")
	return "", nil
}

func (f *stampFont) embed(r *revision) error {
	gids := []glyph.ID{0}
	indices := map[glyph.ID]uint16{0: 0}
	var mapping []byte
	var widths array
	for _, c := range f.chars {
		idx, ok := indices[c.gid]
		if !ok {
			idx = uint16(len(gids))
			gids = append(gids, c.gid)
			indices[c.gid] = idx
		}
		mapping = binary.BigEndian.AppendUint16(mapping, idx)
		widths = append(widths, integer(math.Round(f.face.GlyphWidthPDF(c.gid))))
	}

	// Shaping is complete. Keep composite glyph components, and omit layout
	// lookups that could pull unrelated alternates into the embedded subset.
	face := f.face.Clone()
	face.Gsub, face.Gpos, face.Gdef = nil, nil, nil
	subset, err := face.Subset(gids)
	if err != nil {
		return fmt.Errorf("subsetting Noto Sans: %w", err)
	}
	var seed []byte
	for _, gid := range gids {
		seed = binary.BigEndian.AppendUint16(seed, uint16(gid))
	}
	sum := sha256.Sum256(seed)
	tag := make([]byte, 6)
	for i := range tag {
		tag[i] = 'A' + sum[i]%26
	}
	fontName := name(string(tag) + "+NotoSans-Regular")
	subset.FontName = string(fontName)
	var file bytes.Buffer
	if _, err = subset.WriteTrueTypePDF(&file); err != nil {
		return fmt.Errorf("encoding Noto Sans subset: %w", err)
	}
	fileID := r.stream(dict{"Length1": integer(file.Len())}, file.Bytes(), true)
	bb := subset.FontBBoxPDF()
	unit := 1000 / float64(face.UnitsPerEm)
	desc := r.add(dict{"Type": name("FontDescriptor"), "FontName": fontName, "Flags": integer(4),
		"FontBBox": array{integer(math.Floor(bb.LLx)), integer(math.Floor(bb.LLy)), integer(math.Ceil(bb.URx)), integer(math.Ceil(bb.URy))},
		"Ascent":   integer(math.Round(float64(face.Ascent) * unit)), "Descent": integer(math.Round(float64(face.Descent) * unit)),
		"CapHeight": integer(math.Round(float64(face.CapHeight) * unit)), "ItalicAngle": integer(0), "StemV": integer(80), "FontFile2": fileID})
	cidFont := r.add(dict{"Type": name("Font"), "Subtype": name("CIDFontType2"), "BaseFont": fontName,
		"CIDSystemInfo":  dict{"Registry": types.StringLiteral("Adobe"), "Ordering": types.StringLiteral("Identity"), "Supplement": integer(0)},
		"FontDescriptor": desc, "CIDToGIDMap": r.stream(dict{}, mapping, true), "W": array{integer(0), widths}})
	r.put(f.id, dict{"Type": name("Font"), "Subtype": name("Type0"), "BaseFont": fontName, "Encoding": name("Identity-H"),
		"DescendantFonts": array{cidFont}, "ToUnicode": r.stream(dict{}, toUnicode(f.chars), true)})
	return nil
}

func toUnicode(chars []character) []byte {
	var b strings.Builder
	b.WriteString("/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n/CMapName /VisiSign-UCS def\n/CMapType 2 def\n1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n")
	var group strings.Builder
	n := 0
	for i, c := range chars {
		if c.text != "" {
			fmt.Fprintf(&group, "<%04X> <", i)
			for _, u := range utf16.Encode([]rune(c.text)) {
				fmt.Fprintf(&group, "%04X", u)
			}
			group.WriteString(">\n")
			n++
		}
		if n == 100 || (i == len(chars)-1 && n > 0) {
			fmt.Fprintf(&b, "%d beginbfchar\n%sendbfchar\n", n, group.String())
			group.Reset()
			n = 0
		}
	}
	b.WriteString("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n")
	return []byte(b.String())
}
