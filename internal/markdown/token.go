package markdown

import (
	"fmt"
	"strings"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/text"
	"github.com/yuin/goldmark/util"
)

// FieldKind identifies the type of signing field placed by a markdown token.
type FieldKind string

const (
	FieldSignature FieldKind = "signature"
	FieldInitials  FieldKind = "initials"
	FieldDate      FieldKind = "date"
	FieldText      FieldKind = "text"
	FieldCheckbox  FieldKind = "checkbox"
	FieldNumber    FieldKind = "number"
	FieldEmail     FieldKind = "email"
	FieldPhone     FieldKind = "phone"
)

var validFieldKinds = map[string]FieldKind{
	string(FieldSignature): FieldSignature,
	string(FieldInitials):  FieldInitials,
	string(FieldDate):      FieldDate,
	string(FieldText):      FieldText,
	string(FieldCheckbox):  FieldCheckbox,
	string(FieldNumber):    FieldNumber,
	string(FieldEmail):     FieldEmail,
	string(FieldPhone):     FieldPhone,
}

// FieldBox describes a rendered signing field and its position on the PDF page.
// X, Y, W, H are fractions in [0, 1] relative to the page dimensions with a
// top-left origin, matching VisiSign's PDF stamping coordinates.
type FieldBox struct {
	Kind  FieldKind `json:"kind"`
	Role  string    `json:"role"`
	Label string    `json:"label,omitempty"`
	Page  int       `json:"page"` // 1-based page number
	X     float64   `json:"x"`
	Y     float64   `json:"y"`
	W     float64   `json:"w"`
	H     float64   `json:"h"`
}

// fieldDimensionsMM returns sensible default (width, height) in millimetres
// for each field kind. Widths are clamped to the available container width
// (e.g. inside narrow table cells) during layout.
func fieldDimensionsMM(kind FieldKind) (w, h float64) {
	switch kind {
	case FieldSignature:
		return 55.0, 14.0
	case FieldInitials:
		return 20.0, 12.0
	case FieldDate:
		return 32.0, 7.5
	case FieldText:
		return 55.0, 7.5
	case FieldCheckbox:
		return 5.0, 5.0
	case FieldNumber:
		return 28.0, 7.5
	case FieldEmail:
		return 55.0, 7.5
	case FieldPhone:
		return 38.0, 7.5
	default:
		return 40.0, 7.5
	}
}

type fieldSpec struct {
	Kind  FieldKind
	Role  string
	Label string
}

func parseFieldToken(raw, inner string) (fieldSpec, error) {
	trimmed := strings.TrimSpace(inner)
	if trimmed == "" {
		return fieldSpec{}, fmt.Errorf("invalid field token %q: empty token", raw)
	}
	parts := strings.SplitN(inner, ":", 3)
	if len(parts) < 2 {
		return fieldSpec{}, fmt.Errorf("invalid field token %q: expected {{kind:ROLE}}", raw)
	}
	rawKind := strings.TrimSpace(parts[0])
	kind, ok := validFieldKinds[strings.ToLower(rawKind)]
	if !ok {
		return fieldSpec{}, fmt.Errorf("invalid field token %q: unknown field kind %q", raw, rawKind)
	}
	role := strings.TrimSpace(parts[1])
	if role == "" {
		return fieldSpec{}, fmt.Errorf("invalid field token %q: missing role", raw)
	}
	var label string
	if len(parts) == 3 {
		label = strings.TrimSpace(parts[2])
	}
	return fieldSpec{
		Kind:  kind,
		Role:  role,
		Label: label,
	}, nil
}

// kindFieldToken is the goldmark AST node kind for inline {{kind:ROLE[:label]}} tokens.
var kindFieldToken = ast.NewNodeKind("FieldToken")

type fieldTokenNode struct {
	ast.BaseInline
	raw  string
	spec fieldSpec
	err  error
}

func (n *fieldTokenNode) Kind() ast.NodeKind { return kindFieldToken }

func (n *fieldTokenNode) Dump(source []byte, level int) {
	ast.DumpHelper(n, source, level, map[string]string{
		"Raw": n.raw,
	}, nil)
}

// fieldTokenParser parses {{...}} inline tokens at priority 150 (after backtick
// code spans at 100 so `{{...}}` stays literal, and before emphasis at 500 so
// underscores inside ROLE names like party_a are never turned into italics).
type fieldTokenParser struct{}

func (p *fieldTokenParser) Trigger() []byte {
	return []byte{'{'}
}

func (p *fieldTokenParser) Parse(_ ast.Node, block text.Reader, _ parser.Context) ast.Node {
	line, _ := block.PeekLine()
	if len(line) < 4 || line[0] != '{' || line[1] != '{' {
		return nil
	}
	end := -1
	for i := 2; i < len(line)-1; i++ {
		if line[i] == '\n' || line[i] == '\r' {
			return nil
		}
		if line[i] == '{' && line[i+1] == '{' {
			// Leave outer "{{" as plain text so the inner token can parse cleanly.
			return nil
		}
		if line[i] == '}' && line[i+1] == '}' {
			end = i
			break
		}
	}
	if end < 0 {
		return nil
	}
	raw := string(line[:end+2])
	inner := string(line[2:end])
	block.Advance(end + 2)

	spec, err := parseFieldToken(raw, inner)
	return &fieldTokenNode{
		raw:  raw,
		spec: spec,
		err:  err,
	}
}

type fieldTokenExtension struct{}

func (e *fieldTokenExtension) Extend(m goldmark.Markdown) {
	m.Parser().AddOptions(
		parser.WithInlineParsers(
			util.Prioritized(&fieldTokenParser{}, 150),
		),
	)
}

// isPageBreakComment reports whether raw is an HTML comment requesting a page
// break (<!-- pagebreak -->, <!-- page-break -->, or <!-- page break -->).
func isPageBreakComment(raw string) bool {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "<!--") || !strings.HasSuffix(s, "-->") {
		return false
	}
	inner := strings.ToLower(strings.TrimSpace(s[4 : len(s)-3]))
	return inner == "pagebreak" || inner == "page-break" || inner == "page break"
}

// isHTMLComment reports whether raw is an HTML comment (<!-- ... -->).
func isHTMLComment(raw string) bool {
	s := strings.TrimSpace(raw)
	return strings.HasPrefix(s, "<!--") && strings.HasSuffix(s, "-->")
}
