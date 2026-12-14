package markdown

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/VisiOffice/sign/internal/fonts"
	"github.com/go-pdf/fpdf"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	extast "github.com/yuin/goldmark/extension/ast"
	"github.com/yuin/goldmark/text"
)

const (
	fontKeyBody = "body"
	fontKeyMono = "mono"
)

// Result holds the rendered PDF bytes, page count, extracted field boxes, and
// unique signer roles in first-appearance order.
type Result struct {
	PDF    []byte
	Pages  int
	Fields []FieldBox
	Roles  []string
}

// Render parses CommonMark (with GFM tables and VisiSign field tokens) and
// renders a clean, deterministic PDF along with the coordinates of every
// signing field box.
func Render(src []byte, opts Options) (*Result, error) {
	resolved, err := resolveOptions(opts)
	if err != nil {
		return nil, fmt.Errorf("markdown options: %w", err)
	}

	md := goldmark.New(
		goldmark.WithExtensions(
			extension.Table,
			&fieldTokenExtension{},
		),
	)
	doc := md.Parser().Parse(text.NewReader(src))

	// Validate all field tokens up front so invalid tokens always fail fast
	// with a clear error regardless of nesting.
	if err := validateTokens(doc); err != nil {
		return nil, err
	}

	pdf := fpdf.NewCustom(&fpdf.InitType{
		OrientationStr: "P",
		UnitStr:        "mm",
		Size: fpdf.SizeType{
			Wd: resolved.pageW,
			Ht: resolved.pageH,
		},
	})
	pdf.SetCatalogSort(true)
	pdf.SetCreationDate(resolved.creationDate)
	pdf.SetModificationDate(resolved.creationDate)
	pdf.SetProducer("VisiSign", false)
	pdf.SetCreator("VisiSign", false)
	if resolved.title != "" {
		pdf.SetTitle(sanitizeForFPDF(resolved.title), true)
	}
	pdf.SetMargins(resolved.margins.Left, resolved.margins.Top, resolved.margins.Right)
	pdf.SetCellMargin(0)
	pdf.SetAutoPageBreak(false, 0)

	fs := bodyFontSet(resolved.font)
	pdf.AddUTF8FontFromBytes(fontKeyBody, "", fs.regular)
	pdf.AddUTF8FontFromBytes(fontKeyBody, "B", fs.bold)
	pdf.AddUTF8FontFromBytes(fontKeyBody, "I", fs.italic)
	pdf.AddUTF8FontFromBytes(fontKeyBody, "BI", fs.boldItalic)
	pdf.AddUTF8FontFromBytes(fontKeyMono, "", fonts.MonoRegular())
	if err := pdf.Error(); err != nil {
		return nil, fmt.Errorf("loading embedded fonts: %w", err)
	}

	r := &renderer{
		pdf:      pdf,
		opts:     resolved,
		src:      src,
		roleSeen: make(map[string]struct{}),
	}
	r.newPage()

	if err := r.renderBlocks(doc); err != nil {
		return nil, err
	}

	if resolved.showPageNumbers {
		r.renderPageNumbers()
	}

	var buf bytes.Buffer
	if err := pdf.Output(&buf); err != nil {
		return nil, fmt.Errorf("generating pdf: %w", err)
	}

	return &Result{
		PDF:    buf.Bytes(),
		Pages:  pdf.PageCount(),
		Fields: r.fields,
		Roles:  r.roles,
	}, nil
}

func validateTokens(doc ast.Node) error {
	var firstErr error
	_ = ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		if tok, ok := n.(*fieldTokenNode); ok && tok.err != nil {
			firstErr = tok.err
			return ast.WalkStop, nil
		}
		return ast.WalkContinue, nil
	})
	return firstErr
}

type renderer struct {
	pdf             *fpdf.Fpdf
	opts            resolvedOptions
	src             []byte
	y               float64
	indentLeft      float64
	blockquoteDepth int
	listDepth       int
	fields          []FieldBox
	roles           []string
	roleSeen        map[string]struct{}
}

func (r *renderer) contentLeft() float64 {
	return r.opts.margins.Left + r.indentLeft
}

func (r *renderer) contentWidth() float64 {
	return r.opts.pageW - r.opts.margins.Right - r.contentLeft()
}

func (r *renderer) pageBottom() float64 {
	return r.opts.pageH - r.opts.margins.Bottom
}

func (r *renderer) atTopOfPage() bool {
	return r.y <= r.opts.margins.Top+0.1
}

func (r *renderer) newPage() {
	r.pdf.AddPage()
	r.y = r.opts.margins.Top
}

func (r *renderer) forcePageBreak() {
	if r.atTopOfPage() {
		return
	}
	r.newPage()
}

func (r *renderer) applyStyle(st inlineStyle) {
	family := fontKeyBody
	if st.mono {
		family = fontKeyMono
	}
	r.pdf.SetFont(family, st.fontStyle(), st.sizePt)
}

func (r *renderer) bodyStyle() inlineStyle {
	col := colorBody
	if r.blockquoteDepth > 0 {
		col = colorQuoteText
	}
	return inlineStyle{
		sizePt: r.opts.fontSizePt,
		color:  col,
	}
}

func (r *renderer) recordField(spec fieldSpec, boxX, boxY, boxW, boxH float64) {
	r.fields = append(r.fields, FieldBox{
		Kind:  spec.Kind,
		Role:  spec.Role,
		Label: spec.Label,
		Page:  r.pdf.PageNo(),
		X:     boxX / r.opts.pageW,
		Y:     boxY / r.opts.pageH,
		W:     boxW / r.opts.pageW,
		H:     boxH / r.opts.pageH,
	})
	if _, ok := r.roleSeen[spec.Role]; !ok {
		r.roleSeen[spec.Role] = struct{}{}
		r.roles = append(r.roles, spec.Role)
	}
}

func (r *renderer) drawBlockquoteBars(y, h float64) {
	if r.blockquoteDepth <= 0 {
		return
	}
	r.pdf.SetFillColor(colorBoxBorder.r, colorBoxBorder.g, colorBoxBorder.b)
	for level := 0; level < r.blockquoteDepth; level++ {
		barX := r.opts.margins.Left + float64(level)*6.0 + 1.5
		r.pdf.Rect(barX, y, 0.8, h, "F")
	}
}

func (r *renderer) renderBlocks(parent ast.Node) error {
	for child := parent.FirstChild(); child != nil; child = child.NextSibling() {
		if err := r.renderBlock(child); err != nil {
			return err
		}
	}
	return nil
}

func (r *renderer) renderBlock(n ast.Node) error {
	switch node := n.(type) {
	case *ast.Heading:
		return r.renderHeading(node)
	case *ast.Paragraph:
		return r.renderParagraph(node, 3.2)
	case *ast.TextBlock:
		return r.renderParagraph(node, 1.4)
	case *ast.List:
		return r.renderList(node)
	case *ast.Blockquote:
		return r.renderBlockquote(node)
	case *ast.FencedCodeBlock:
		return r.renderCodeBlock(node)
	case *ast.CodeBlock:
		return r.renderCodeBlock(node)
	case *ast.ThematicBreak:
		r.renderThematicBreak()
		return nil
	case *ast.HTMLBlock:
		r.renderHTMLBlock(node)
		return nil
	case *extast.Table:
		return r.renderTable(node)
	default:
		if n.HasChildren() {
			return r.renderBlocks(n)
		}
		return nil
	}
}

func (r *renderer) renderHTMLBlock(n *ast.HTMLBlock) {
	var buf strings.Builder
	lines := n.Lines()
	for i := 0; i < lines.Len(); i++ {
		seg := lines.At(i)
		buf.Write(seg.Value(r.src))
	}
	if isPageBreakComment(buf.String()) {
		r.forcePageBreak()
	}
}

func (r *renderer) renderThematicBreak() {
	spaceBefore := 3.0
	if r.atTopOfPage() {
		spaceBefore = 0
	}
	if r.y+spaceBefore+3.5 > r.pageBottom() {
		r.newPage()
		spaceBefore = 0
	}
	r.y += spaceBefore
	r.pdf.SetDrawColor(colorRule.r, colorRule.g, colorRule.b)
	r.pdf.SetLineWidth(0.3)
	r.pdf.Line(r.contentLeft(), r.y, r.contentLeft()+r.contentWidth(), r.y)
	r.y += 3.5
}

func (r *renderer) headingStyle(level int) (sizePt, spaceBefore, spaceAfter float64, col rgb, underline bool) {
	body := r.opts.fontSizePt
	switch level {
	case 1:
		return body * 1.75, 4.0, 4.0, colorHeading, true
	case 2:
		return body * 1.40, 5.5, 2.5, colorHeading, false
	case 3:
		return body * 1.18, 4.5, 2.0, colorHeading, false
	case 4:
		return body * 1.05, 3.5, 1.5, colorHeading, false
	case 5:
		return body * 1.00, 3.0, 1.2, colorHeading, false
	default:
		return body * 0.95, 2.5, 1.0, colorMuted, false
	}
}

func (r *renderer) renderHeading(n *ast.Heading) error {
	sizePt, spaceBefore, spaceAfter, col, underline := r.headingStyle(n.Level)
	st := inlineStyle{
		bold:   true,
		sizePt: sizePt,
		color:  col,
	}
	items, err := r.collectInlines(n, st)
	if err != nil {
		return err
	}
	lines := r.layoutLines(items, r.contentWidth(), sizePt, true)
	if len(lines) == 0 {
		return nil
	}

	if r.atTopOfPage() {
		spaceBefore = 0
	}
	totalH := 0.0
	for _, ln := range lines {
		if ln.pageBreak {
			break
		}
		totalH += ln.height
	}
	// Orphan protection: keep the heading with at least a couple lines of body text.
	minFollowing := r.opts.fontSizePt * ptToMM * lineHeightFac * 2.2
	if !r.atTopOfPage() && r.y+spaceBefore+totalH+spaceAfter+minFollowing > r.pageBottom() {
		r.newPage()
		spaceBefore = 0
	}

	r.y += spaceBefore
	for _, ln := range lines {
		if ln.pageBreak {
			r.forcePageBreak()
			continue
		}
		if r.y+ln.height > r.pageBottom() && !r.atTopOfPage() {
			r.newPage()
		}
		r.drawBlockquoteBars(r.y, ln.height)
		r.drawLine(ln, r.contentLeft(), r.y, r.contentWidth(), alignLeft, true)
		r.y += ln.height
	}
	if underline {
		r.y += 1.0
		r.pdf.SetDrawColor(colorRule.r, colorRule.g, colorRule.b)
		r.pdf.SetLineWidth(0.3)
		r.pdf.Line(r.contentLeft(), r.y, r.contentLeft()+r.contentWidth(), r.y)
		r.y += 1.0
	}
	r.y += spaceAfter
	return nil
}

func (r *renderer) renderParagraph(n ast.Node, spaceAfter float64) error {
	st := r.bodyStyle()
	items, err := r.collectInlines(n, st)
	if err != nil {
		return err
	}
	lines := r.layoutLines(items, r.contentWidth(), st.sizePt, true)
	if len(lines) == 0 {
		return nil
	}
	for _, ln := range lines {
		if ln.pageBreak {
			r.forcePageBreak()
			continue
		}
		if r.y+ln.height > r.pageBottom() && !r.atTopOfPage() {
			r.newPage()
		}
		r.drawBlockquoteBars(r.y, ln.height)
		r.drawLine(ln, r.contentLeft(), r.y, r.contentWidth(), alignLeft, true)
		r.y += ln.height
	}
	if !r.atTopOfPage() {
		r.y += spaceAfter
	}
	return nil
}

func (r *renderer) renderBlockquote(n *ast.Blockquote) error {
	r.blockquoteDepth++
	r.indentLeft += 6.0
	err := r.renderBlocks(n)
	r.indentLeft -= 6.0
	r.blockquoteDepth--
	if err != nil {
		return err
	}
	if !r.atTopOfPage() {
		r.y += 1.5
	}
	return nil
}

func (r *renderer) renderList(n *ast.List) error {
	const itemIndent = 6.5
	r.listDepth++
	defer func() { r.listDepth-- }()

	itemNum := n.Start
	if itemNum == 0 {
		itemNum = 1
	}

	bullets := []string{"\u2022", "\u2013", "\u00b7"} // •, –, · (present in Noto Sans & Serif)
	markerStyle := r.bodyStyle()

	for item := n.FirstChild(); item != nil; item = item.NextSibling() {
		var marker string
		if n.IsOrdered() {
			marker = fmt.Sprintf("%d.", itemNum)
			itemNum++
		} else {
			marker = bullets[(r.listDepth-1)%len(bullets)]
		}

		markerX := r.contentLeft()
		r.indentLeft += itemIndent

		firstChild := item.FirstChild()
		markerDrawn := false

		for child := firstChild; child != nil; child = child.NextSibling() {
			if !markerDrawn {
				switch blk := child.(type) {
				case *ast.Paragraph, *ast.TextBlock:
					spaceAfter := 1.4
					if !n.IsTight {
						spaceAfter = 2.6
					}
					if err := r.renderListItemParagraph(blk, marker, markerX, itemIndent, markerStyle, spaceAfter); err != nil {
						r.indentLeft -= itemIndent
						return err
					}
					markerDrawn = true
					continue
				default:
					lineH := r.opts.fontSizePt * ptToMM * lineHeightFac
					if r.y+lineH > r.pageBottom() && !r.atTopOfPage() {
						r.newPage()
					}
					r.drawListMarker(marker, markerX, itemIndent, lineH, markerStyle)
					markerDrawn = true
				}
			}
			if err := r.renderBlock(child); err != nil {
				r.indentLeft -= itemIndent
				return err
			}
		}

		if !markerDrawn {
			lineH := r.opts.fontSizePt * ptToMM * lineHeightFac
			if r.y+lineH > r.pageBottom() && !r.atTopOfPage() {
				r.newPage()
			}
			r.drawListMarker(marker, markerX, itemIndent, lineH, markerStyle)
			r.y += lineH
		}

		r.indentLeft -= itemIndent
	}

	if r.listDepth == 1 && !r.atTopOfPage() {
		r.y += 2.2
	}
	return nil
}

func (r *renderer) renderListItemParagraph(n ast.Node, marker string, markerX, gutterW float64, markerStyle inlineStyle, spaceAfter float64) error {
	st := r.bodyStyle()
	items, err := r.collectInlines(n, st)
	if err != nil {
		return err
	}
	lines := r.layoutLines(items, r.contentWidth(), st.sizePt, true)
	if len(lines) == 0 {
		lineH := st.sizePt * ptToMM * lineHeightFac
		if r.y+lineH > r.pageBottom() && !r.atTopOfPage() {
			r.newPage()
		}
		r.drawListMarker(marker, markerX, gutterW, lineH, markerStyle)
		r.y += lineH
		return nil
	}

	markerDrawn := false
	for _, ln := range lines {
		if ln.pageBreak {
			r.forcePageBreak()
			continue
		}
		if r.y+ln.height > r.pageBottom() && !r.atTopOfPage() {
			r.newPage()
		}
		r.drawBlockquoteBars(r.y, ln.height)
		if !markerDrawn {
			r.drawListMarker(marker, markerX, gutterW, ln.height, markerStyle)
			markerDrawn = true
		}
		r.drawLine(ln, r.contentLeft(), r.y, r.contentWidth(), alignLeft, true)
		r.y += ln.height
	}
	if !r.atTopOfPage() {
		r.y += spaceAfter
	}
	return nil
}

func (r *renderer) drawListMarker(marker string, x, gutterW, lineH float64, st inlineStyle) {
	r.applyStyle(st)
	r.pdf.SetTextColor(st.color.r, st.color.g, st.color.b)
	w := r.pdf.GetStringWidth(marker)
	drawX := x + gutterW - w - 2.0
	if drawX < x {
		drawX = x
	}
	r.pdf.SetXY(drawX, r.y)
	r.pdf.CellFormat(w, lineH, marker, "", 0, "L", false, 0, "")
}

func (r *renderer) renderCodeBlock(n ast.Node) error {
	var rawLines []string
	lines := n.Lines()
	for i := 0; i < lines.Len(); i++ {
		seg := lines.At(i)
		line := strings.TrimRight(string(seg.Value(r.src)), "\r\n")
		rawLines = append(rawLines, sanitizeForFPDF(line))
	}
	if len(rawLines) == 0 {
		return nil
	}

	const padX = 3.0
	const padY = 2.2
	codeSizePt := r.opts.fontSizePt * 0.85
	lineH := codeSizePt * ptToMM * 1.38
	innerW := r.contentWidth() - 2*padX

	st := inlineStyle{
		mono:   true,
		sizePt: codeSizePt,
		color:  colorBody,
	}
	r.applyStyle(st)

	// Wrap long code lines rune-by-rune so code never overflows the box.
	var wrapped []string
	for _, raw := range rawLines {
		if raw == "" {
			wrapped = append(wrapped, "")
			continue
		}
		runes := []rune(raw)
		for len(runes) > 0 {
			end := 1
			for end <= len(runes) {
				if r.pdf.GetStringWidth(string(runes[:end])) > innerW && end > 1 {
					end--
					break
				}
				end++
			}
			if end > len(runes) {
				end = len(runes)
			}
			wrapped = append(wrapped, string(runes[:end]))
			runes = runes[end:]
		}
	}

	// Render chunk by chunk across pages if necessary.
	idx := 0
	for idx < len(wrapped) {
		avail := r.pageBottom() - r.y - 2*padY
		maxLines := int(avail / lineH)
		if maxLines < 1 {
			if !r.atTopOfPage() {
				r.newPage()
				continue
			}
			maxLines = 1
		}
		chunkEnd := idx + maxLines
		if chunkEnd > len(wrapped) {
			chunkEnd = len(wrapped)
		}
		chunk := wrapped[idx:chunkEnd]
		boxH := float64(len(chunk))*lineH + 2*padY

		r.drawBlockquoteBars(r.y, boxH)
		r.pdf.SetFillColor(colorCodeBG.r, colorCodeBG.g, colorCodeBG.b)
		r.pdf.SetDrawColor(colorCodeBorder.r, colorCodeBorder.g, colorCodeBorder.b)
		r.pdf.SetLineWidth(0.25)
		r.pdf.Rect(r.contentLeft(), r.y, r.contentWidth(), boxH, "FD")

		r.applyStyle(st)
		r.pdf.SetTextColor(st.color.r, st.color.g, st.color.b)
		cy := r.y + padY
		for _, ln := range chunk {
			r.pdf.SetXY(r.contentLeft()+padX, cy)
			r.pdf.CellFormat(innerW, lineH, ln, "", 0, "L", false, 0, "")
			cy += lineH
		}

		r.y += boxH
		idx = chunkEnd
		if idx < len(wrapped) {
			r.newPage()
		}
	}
	r.y += 3.2
	return nil
}

type tableCellData struct {
	items []inlineItem
	align textAlign
	lines []layoutLine
}

type tableRowData struct {
	isHeader bool
	cells    []tableCellData
	height   float64
}

func convertTableAlign(a extast.Alignment) textAlign {
	switch a {
	case extast.AlignCenter:
		return alignCenter
	case extast.AlignRight:
		return alignRight
	default:
		return alignLeft
	}
}

func (r *renderer) renderTable(tbl *extast.Table) error {
	const (
		cellPadX = 2.5
		cellPadY = 2.0
	)
	bodySizePt := r.opts.fontSizePt * 0.94

	var headerRow *tableRowData
	var bodyRows []tableRowData
	numCols := 0

	for rowNode := tbl.FirstChild(); rowNode != nil; rowNode = rowNode.NextSibling() {
		var isHeader bool
		switch rowNode.(type) {
		case *extast.TableHeader:
			isHeader = true
		case *extast.TableRow:
			isHeader = false
		default:
			continue
		}

		var row tableRowData
		row.isHeader = isHeader
		colIdx := 0
		for cellNode := rowNode.FirstChild(); cellNode != nil; cellNode = cellNode.NextSibling() {
			cell, ok := cellNode.(*extast.TableCell)
			if !ok {
				continue
			}
			st := inlineStyle{
				bold:   isHeader,
				sizePt: bodySizePt,
				color:  colorBody,
			}
			if isHeader {
				st.color = colorHeading
			}
			items, err := r.collectInlines(cell, st)
			if err != nil {
				return err
			}
			align := convertTableAlign(cell.Alignment)
			if cell.Alignment == extast.AlignNone && colIdx < len(tbl.Alignments) {
				align = convertTableAlign(tbl.Alignments[colIdx])
			}
			row.cells = append(row.cells, tableCellData{
				items: items,
				align: align,
			})
			colIdx++
		}
		if len(row.cells) > numCols {
			numCols = len(row.cells)
		}
		if isHeader {
			cp := row
			headerRow = &cp
		} else {
			bodyRows = append(bodyRows, row)
		}
	}

	if numCols == 0 {
		return nil
	}

	// Pad short rows so every row has numCols cells.
	padRow := func(row *tableRowData) {
		for len(row.cells) < numCols {
			align := alignLeft
			if len(row.cells) < len(tbl.Alignments) {
				align = convertTableAlign(tbl.Alignments[len(row.cells)])
			}
			row.cells = append(row.cells, tableCellData{align: align})
		}
	}
	if headerRow != nil {
		padRow(headerRow)
	}
	for i := range bodyRows {
		padRow(&bodyRows[i])
	}

	availW := r.contentWidth()
	colWidths := r.computeTableColumnWidths(headerRow, bodyRows, numCols, availW, cellPadX)

	layoutRow := func(row *tableRowData) {
		maxH := bodySizePt * ptToMM * lineHeightFac
		for c := 0; c < numCols; c++ {
			innerW := colWidths[c] - 2*cellPadX
			if innerW < 1 {
				innerW = 1
			}
			lines := r.layoutLines(row.cells[c].items, innerW, bodySizePt, false)
			row.cells[c].lines = lines
			cellH := 0.0
			for _, ln := range lines {
				cellH += ln.height
			}
			if cellH > maxH {
				maxH = cellH
			}
		}
		row.height = maxH + 2*cellPadY
	}

	if headerRow != nil {
		layoutRow(headerRow)
	}
	for i := range bodyRows {
		layoutRow(&bodyRows[i])
	}

	// Keep header with first body row if they would split across pages.
	if headerRow != nil {
		firstNeed := headerRow.height
		if len(bodyRows) > 0 {
			firstNeed += bodyRows[0].height
		}
		if !r.atTopOfPage() && r.y+firstNeed > r.pageBottom() {
			r.newPage()
		}
		r.drawTableRow(headerRow, colWidths, cellPadX, cellPadY, true)
	}

	for i := range bodyRows {
		row := &bodyRows[i]
		if !r.atTopOfPage() && r.y+row.height > r.pageBottom() {
			r.newPage()
			if headerRow != nil {
				// Repeat header on continuation page without duplicating fields.
				r.drawTableRow(headerRow, colWidths, cellPadX, cellPadY, false)
			}
		}
		r.drawTableRow(row, colWidths, cellPadX, cellPadY, true)
	}

	if !r.atTopOfPage() {
		r.y += 3.5
	}
	return nil
}

func (r *renderer) computeTableColumnWidths(header *tableRowData, body []tableRowData, numCols int, availW, padX float64) []float64 {
	pref := make([]float64, numCols)
	minW := make([]float64, numCols)

	floorW := availW / float64(numCols)
	if floorW > 16.0 {
		floorW = 16.0
	}

	measureRow := func(row *tableRowData) {
		for c := 0; c < numCols; c++ {
			nat, mn := r.measureInlineNatural(row.cells[c].items)
			nat += 2*padX + 1.0
			mn += 2*padX + 0.5
			if nat > pref[c] {
				pref[c] = nat
			}
			if mn > minW[c] {
				minW[c] = mn
			}
		}
	}
	if header != nil {
		measureRow(header)
	}
	for i := range body {
		measureRow(&body[i])
	}

	for c := 0; c < numCols; c++ {
		if minW[c] < floorW {
			minW[c] = floorW
		}
		if pref[c] < minW[c] {
			pref[c] = minW[c]
		}
	}

	sumPref := 0.0
	sumMin := 0.0
	for c := 0; c < numCols; c++ {
		sumPref += pref[c]
		sumMin += minW[c]
	}

	widths := make([]float64, numCols)
	switch {
	case sumPref <= availW:
		// Distribute spare space proportionally so the table fills content width cleanly.
		extra := availW - sumPref
		for c := 0; c < numCols; c++ {
			widths[c] = pref[c] + extra*(pref[c]/sumPref)
		}
	case sumMin <= availW:
		// Guarantee minimum widths and distribute remaining width by preferred slack.
		rem := availW - sumMin
		slackTotal := 0.0
		for c := 0; c < numCols; c++ {
			slackTotal += pref[c] - minW[c]
		}
		for c := 0; c < numCols; c++ {
			if slackTotal > 0 {
				widths[c] = minW[c] + rem*((pref[c]-minW[c])/slackTotal)
			} else {
				widths[c] = minW[c] + rem/float64(numCols)
			}
		}
	default:
		// Even minimum widths exceed availW; scale proportionally (field boxes clamp to column inner width).
		for c := 0; c < numCols; c++ {
			widths[c] = availW * (minW[c] / sumMin)
		}
	}
	return widths
}

func (r *renderer) drawTableRow(row *tableRowData, colWidths []float64, padX, padY float64, recordFields bool) {
	startX := r.contentLeft()
	rowY := r.y
	rowH := row.height

	r.drawBlockquoteBars(rowY, rowH)

	x := startX
	for c, cell := range row.cells {
		colW := colWidths[c]
		r.pdf.SetDrawColor(colorRule.r, colorRule.g, colorRule.b)
		r.pdf.SetLineWidth(0.25)
		if row.isHeader {
			r.pdf.SetFillColor(colorTableHdr.r, colorTableHdr.g, colorTableHdr.b)
			r.pdf.Rect(x, rowY, colW, rowH, "FD")
		} else {
			r.pdf.Rect(x, rowY, colW, rowH, "D")
		}

		// Vertically center cell content inside the row height.
		contentH := 0.0
		for _, ln := range cell.lines {
			contentH += ln.height
		}
		cy := rowY + padY + (rowH-2*padY-contentH)/2
		innerW := colW - 2*padX
		for _, ln := range cell.lines {
			r.drawLine(ln, x+padX, cy, innerW, cell.align, recordFields)
			cy += ln.height
		}

		x += colW
	}
	r.y += rowH
}

func (r *renderer) drawLine(ln layoutLine, startX, lineY, maxW float64, align textAlign, recordFields bool) {
	dx := 0.0
	switch align {
	case alignCenter:
		dx = (maxW - ln.width) / 2
	case alignRight:
		dx = maxW - ln.width
	}
	if dx < 0 {
		dx = 0
	}

	x := startX + dx
	for _, a := range ln.atoms {
		if a.isField {
			boxX := x
			boxY := lineY + (ln.height-a.boxH)/2
			r.pdf.SetFillColor(colorBoxFill.r, colorBoxFill.g, colorBoxFill.b)
			r.pdf.SetDrawColor(colorBoxBorder.r, colorBoxBorder.g, colorBoxBorder.b)
			r.pdf.SetLineWidth(0.3)
			r.pdf.Rect(boxX, boxY, a.boxW, a.boxH, "FD")
			if recordFields {
				r.recordField(a.field, boxX, boxY, a.boxW, a.boxH)
			}
			x += a.width
			continue
		}

		if a.style.mono && strings.TrimSpace(a.text) != "" {
			pillH := a.style.sizePt * ptToMM * 1.35
			pillY := lineY + (ln.height-pillH)/2
			r.pdf.SetFillColor(colorTableHdr.r, colorTableHdr.g, colorTableHdr.b)
			r.pdf.Rect(x, pillY, a.width, pillH, "F")
		}

		r.applyStyle(a.style)
		r.pdf.SetTextColor(a.style.color.r, a.style.color.g, a.style.color.b)
		textX := x
		textW := a.width
		if a.style.mono && strings.TrimSpace(a.text) != "" {
			textX += codePadXMM
			textW -= 2 * codePadXMM
		}
		r.pdf.SetXY(textX, lineY)
		r.pdf.CellFormat(textW, ln.height, a.text, "", 0, "L", false, 0, "")

		if a.style.link && strings.TrimSpace(a.text) != "" {
			r.pdf.SetDrawColor(a.style.color.r, a.style.color.g, a.style.color.b)
			r.pdf.SetLineWidth(0.2)
			ulY := lineY + ln.height/2 + a.style.sizePt*ptToMM*0.48
			r.pdf.Line(textX, ulY, textX+textW, ulY)
		}

		x += a.width
	}
}

func (r *renderer) collectInlines(parent ast.Node, st inlineStyle) ([]inlineItem, error) {
	var out []inlineItem
	if err := r.walkInlines(parent, st, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (r *renderer) walkInlines(parent ast.Node, st inlineStyle, out *[]inlineItem) error {
	for c := parent.FirstChild(); c != nil; c = c.NextSibling() {
		switch node := c.(type) {
		case *ast.Text:
			seg := string(node.Segment.Value(r.src))
			if seg != "" {
				*out = append(*out, inlineItem{
					kind:  itemText,
					text:  seg,
					style: st,
				})
			}
			if node.HardLineBreak() {
				*out = append(*out, inlineItem{kind: itemBreak})
			} else if node.SoftLineBreak() {
				*out = append(*out, inlineItem{
					kind:  itemText,
					text:  " ",
					style: st,
				})
			}
		case *ast.String:
			if len(node.Value) > 0 {
				*out = append(*out, inlineItem{
					kind:  itemText,
					text:  string(node.Value),
					style: st,
				})
			}
		case *ast.CodeSpan:
			codeText := collectPlainText(node, r.src)
			codeStyle := st
			codeStyle.mono = true
			codeStyle.bold = false
			codeStyle.italic = false
			codeStyle.sizePt = st.sizePt * 0.90
			*out = append(*out, inlineItem{
				kind:  itemText,
				text:  codeText,
				style: codeStyle,
			})
		case *ast.Emphasis:
			childStyle := st
			if node.Level >= 2 {
				childStyle.bold = true
			} else {
				childStyle.italic = true
			}
			if err := r.walkInlines(node, childStyle, out); err != nil {
				return err
			}
		case *ast.Link:
			linkStyle := st
			linkStyle.link = true
			linkStyle.color = colorLink
			if err := r.walkInlines(node, linkStyle, out); err != nil {
				return err
			}
		case *ast.AutoLink:
			linkStyle := st
			linkStyle.link = true
			linkStyle.color = colorLink
			*out = append(*out, inlineItem{
				kind:  itemText,
				text:  string(node.Label(r.src)),
				style: linkStyle,
			})
		case *ast.RawHTML:
			var raw strings.Builder
			for i := 0; i < node.Segments.Len(); i++ {
				seg := node.Segments.At(i)
				raw.Write(seg.Value(r.src))
			}
			s := strings.TrimSpace(raw.String())
			switch {
			case isPageBreakComment(s):
				*out = append(*out, inlineItem{kind: itemPageBreak})
			case isHTMLComment(s):
				// Ignore HTML comments.
			case strings.EqualFold(s, "<br>") || strings.EqualFold(s, "<br/>") || strings.EqualFold(s, "<br />"):
				*out = append(*out, inlineItem{kind: itemBreak})
			}
		case *fieldTokenNode:
			if node.err != nil {
				return node.err
			}
			*out = append(*out, inlineItem{
				kind:  itemField,
				field: node.spec,
			})
		default:
			if c.HasChildren() {
				if err := r.walkInlines(c, st, out); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func collectPlainText(n ast.Node, src []byte) string {
	var b strings.Builder
	_ = ast.Walk(n, func(curr ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch t := curr.(type) {
		case *ast.Text:
			b.Write(t.Segment.Value(src))
			if t.SoftLineBreak() || t.HardLineBreak() {
				b.WriteByte(' ')
			}
		case *ast.String:
			b.Write(t.Value)
		}
		return ast.WalkContinue, nil
	})
	return b.String()
}

func (r *renderer) renderPageNumbers() {
	total := r.pdf.PageCount()
	footerSizePt := r.opts.fontSizePt * 0.80
	if footerSizePt < 7.5 {
		footerSizePt = 7.5
	}
	footerH := footerSizePt * ptToMM * 1.4
	footerY := r.opts.pageH - r.opts.margins.Bottom*0.55
	if footerY+footerH > r.opts.pageH-4 {
		footerY = r.opts.pageH - 4 - footerH
	}
	if footerY < r.pageBottom()+1 {
		footerY = r.pageBottom() + 1
	}

	for p := 1; p <= total; p++ {
		r.pdf.SetPage(p)
		r.pdf.SetFont(fontKeyBody, "", footerSizePt)
		r.pdf.SetTextColor(colorMuted.r, colorMuted.g, colorMuted.b)
		label := fmt.Sprintf("Page %d of %d", p, total)
		w := r.pdf.GetStringWidth(label)
		x := (r.opts.pageW - w) / 2
		r.pdf.SetXY(x, footerY)
		r.pdf.CellFormat(w, footerH, label, "", 0, "L", false, 0, "")
	}
	r.pdf.SetPage(total)
}
