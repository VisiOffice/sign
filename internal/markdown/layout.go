package markdown

import (
	"strings"
	"unicode"
)

const (
	ptToMM        = 25.4 / 72.0
	lineHeightFac = 1.45
	codePadXMM    = 0.6
	boxPadVMM     = 1.6 // total vertical breathing room around inline boxes
)

type rgb struct {
	r, g, b int
}

var (
	colorBody       = rgb{30, 41, 59}    // #1E293B
	colorHeading    = rgb{15, 23, 42}    // #0F172A
	colorMuted      = rgb{100, 116, 139} // #64748B
	colorQuoteText  = rgb{51, 65, 85}    // #334155
	colorLink       = rgb{29, 78, 216}   // #1D4ED8
	colorRule       = rgb{203, 213, 225} // #CBD5E1
	colorTableHdr   = rgb{241, 245, 249} // #F1F5F9
	colorCodeBG     = rgb{248, 250, 252} // #F8FAFC
	colorCodeBorder = rgb{226, 232, 240} // #E2E8F0
	colorBoxFill    = rgb{248, 250, 252} // #F8FAFC
	colorBoxBorder  = rgb{148, 163, 184} // #94A3B8
)

type inlineStyle struct {
	bold   bool
	italic bool
	mono   bool
	link   bool
	sizePt float64
	color  rgb
}

func (s inlineStyle) fontStyle() string {
	if s.mono {
		return ""
	}
	switch {
	case s.bold && s.italic:
		return "BI"
	case s.bold:
		return "B"
	case s.italic:
		return "I"
	default:
		return ""
	}
}

type inlineItemKind int

const (
	itemText inlineItemKind = iota
	itemField
	itemBreak
	itemPageBreak
)

type inlineItem struct {
	kind  inlineItemKind
	text  string
	style inlineStyle
	field fieldSpec
}

type layoutAtom struct {
	isSpace bool
	isField bool
	text    string
	style   inlineStyle
	field   fieldSpec
	width   float64 // mm
	boxW    float64 // mm (for field atoms)
	boxH    float64 // mm (for field atoms)
}

type layoutLine struct {
	atoms     []layoutAtom
	width     float64
	height    float64
	pageBreak bool
}

type textAlign int

const (
	alignLeft textAlign = iota
	alignCenter
	alignRight
)

// sanitizeForFPDF normalizes runes that fpdf's BMP UTF-8 font engine cannot
// encode (> U+FFFF) to U+FFFD so rendering never panics or corrupts streams.
func sanitizeForFPDF(s string) string {
	needsFix := false
	for _, r := range s {
		if r > 0xFFFF || r == '\r' || r == '\t' {
			needsFix = true
			break
		}
	}
	if !needsFix {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\r':
			continue
		case r == '\t':
			b.WriteString("    ")
		case r > 0xFFFF:
			b.WriteRune('\uFFFD')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// splitTextTokens divides s into alternating non-whitespace and single-space
// tokens for prose line wrapping.
func splitTextTokens(s string) []string {
	s = sanitizeForFPDF(s)
	var out []string
	var cur strings.Builder
	inSpace := false

	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}

	for _, r := range s {
		if unicode.IsSpace(r) {
			if !inSpace {
				flush()
				inSpace = true
			}
		} else {
			if inSpace {
				out = append(out, " ")
				inSpace = false
			}
			cur.WriteRune(r)
		}
	}
	if inSpace {
		out = append(out, " ")
	}
	flush()
	return out
}

func (r *renderer) measureAtomText(s string, st inlineStyle) float64 {
	r.applyStyle(st)
	w := r.pdf.GetStringWidth(s)
	if st.mono && strings.TrimSpace(s) != "" {
		w += 2 * codePadXMM
	}
	return w
}

type cluster struct {
	isSpace   bool
	isField   bool
	isBreak   bool
	isPageBrk bool
	atoms     []layoutAtom
	width     float64
}

func (r *renderer) buildClusters(items []inlineItem, maxWidth float64, allowPageBreak bool) []cluster {
	var clusters []cluster
	var curText []layoutAtom
	curTextW := 0.0

	flushText := func() {
		if len(curText) > 0 {
			clusters = append(clusters, cluster{
				atoms: curText,
				width: curTextW,
			})
			curText = nil
			curTextW = 0
		}
	}

	for _, it := range items {
		switch it.kind {
		case itemBreak:
			flushText()
			clusters = append(clusters, cluster{isBreak: true})
		case itemPageBreak:
			flushText()
			if allowPageBreak {
				clusters = append(clusters, cluster{isPageBrk: true})
			}
		case itemField:
			flushText()
			boxW, boxH := fieldDimensionsMM(it.field.Kind)
			if maxWidth > 0 && boxW > maxWidth {
				boxW = maxWidth
			}
			atom := layoutAtom{
				isField: true,
				field:   it.field,
				width:   boxW,
				boxW:    boxW,
				boxH:    boxH,
			}
			clusters = append(clusters, cluster{
				isField: true,
				atoms:   []layoutAtom{atom},
				width:   boxW,
			})
		case itemText:
			tokens := splitTextTokens(it.text)
			for _, tok := range tokens {
				if tok == " " {
					flushText()
					// Collapse adjacent spaces across style boundaries.
					if len(clusters) > 0 && clusters[len(clusters)-1].isSpace {
						continue
					}
					w := r.measureAtomText(" ", it.style)
					clusters = append(clusters, cluster{
						isSpace: true,
						atoms: []layoutAtom{{
							isSpace: true,
							text:    " ",
							style:   it.style,
							width:   w,
						}},
						width: w,
					})
				} else {
					w := r.measureAtomText(tok, it.style)
					curText = append(curText, layoutAtom{
						text:  tok,
						style: it.style,
						width: w,
					})
					curTextW += w
				}
			}
		}
	}
	flushText()
	return clusters
}

// splitOversizedAtom breaks a single word wider than maxWidth into rune chunks
// that fit within maxWidth so text never overflows margins or table cells.
func (r *renderer) splitOversizedAtom(a layoutAtom, maxWidth float64) []layoutAtom {
	runes := []rune(a.text)
	if len(runes) <= 1 || maxWidth <= 0 {
		return []layoutAtom{a}
	}
	var out []layoutAtom
	start := 0
	for start < len(runes) {
		end := start + 1
		best := end
		for end <= len(runes) {
			part := string(runes[start:end])
			w := r.measureAtomText(part, a.style)
			if w > maxWidth && end > start+1 {
				break
			}
			best = end
			if w > maxWidth {
				break
			}
			end++
		}
		part := string(runes[start:best])
		out = append(out, layoutAtom{
			text:  part,
			style: a.style,
			width: r.measureAtomText(part, a.style),
		})
		start = best
	}
	return out
}

func (r *renderer) layoutLines(items []inlineItem, maxWidth float64, baseFontPt float64, allowPageBreak bool) []layoutLine {
	baseLineH := baseFontPt * ptToMM * lineHeightFac
	clusters := r.buildClusters(items, maxWidth, allowPageBreak)
	if len(clusters) == 0 {
		return nil
	}

	var lines []layoutLine
	var cur []layoutAtom
	curW := 0.0

	finalizeLine := func(forceEmpty bool) {
		for len(cur) > 0 && cur[len(cur)-1].isSpace {
			curW -= cur[len(cur)-1].width
			cur = cur[:len(cur)-1]
		}
		if len(cur) == 0 && !forceEmpty {
			curW = 0
			return
		}
		h := baseLineH
		for _, a := range cur {
			if a.isField {
				needed := a.boxH + boxPadVMM
				if needed > h {
					h = needed
				}
			}
		}
		lines = append(lines, layoutLine{
			atoms:  cur,
			width:  curW,
			height: h,
		})
		cur = nil
		curW = 0
	}

	appendAtom := func(a layoutAtom) {
		if len(cur) == 0 && a.isSpace {
			return
		}
		cur = append(cur, a)
		curW += a.width
	}

	for _, cl := range clusters {
		switch {
		case cl.isPageBrk:
			finalizeLine(false)
			lines = append(lines, layoutLine{pageBreak: true})
		case cl.isBreak:
			finalizeLine(true)
		case cl.isSpace:
			if len(cur) == 0 {
				continue
			}
			if curW+cl.width > maxWidth {
				finalizeLine(false)
				continue
			}
			appendAtom(cl.atoms[0])
		case cl.isField:
			if len(cur) > 0 && curW+cl.width > maxWidth {
				finalizeLine(false)
			}
			appendAtom(cl.atoms[0])
		default:
			if len(cur) > 0 && curW+cl.width > maxWidth {
				finalizeLine(false)
			}
			if cl.width <= maxWidth {
				for _, a := range cl.atoms {
					appendAtom(a)
				}
			} else {
				// Cluster wider than maxWidth: place atoms individually, splitting any
				// oversized single word across lines.
				for _, a := range cl.atoms {
					parts := []layoutAtom{a}
					if a.width > maxWidth {
						parts = r.splitOversizedAtom(a, maxWidth)
					}
					for _, p := range parts {
						if len(cur) > 0 && curW+p.width > maxWidth {
							finalizeLine(false)
						}
						appendAtom(p)
					}
				}
			}
		}
	}
	finalizeLine(false)
	return lines
}

// measureInlineNatural returns the unwrapped single-line width and the minimum
// indivisible atom width of items, used for computing balanced table column widths.
func (r *renderer) measureInlineNatural(items []inlineItem) (naturalW, minW float64) {
	clusters := r.buildClusters(items, 0, false)
	curLineW := 0.0
	for _, cl := range clusters {
		if cl.isBreak || cl.isPageBrk {
			if curLineW > naturalW {
				naturalW = curLineW
			}
			curLineW = 0
			continue
		}
		curLineW += cl.width
		if !cl.isSpace {
			w := cl.width
			if cl.isField && w > 18.0 {
				// Allow wide field boxes to flex slightly before squeezing adjacent
				// text columns into mid-word breaks.
				w = w * 0.5
				if w < 18.0 {
					w = 18.0
				}
			}
			if w > minW {
				minW = w
			}
		}
	}
	if curLineW > naturalW {
		naturalW = curLineW
	}
	return naturalW, minW
}
