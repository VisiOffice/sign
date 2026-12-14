package certificate

import (
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-pdf/fpdf"
)

type rgb struct {
	r, g, b int
}

var (
	colorNavy        = rgb{30, 58, 95}
	colorInk         = rgb{17, 24, 39}
	colorMuted       = rgb{75, 85, 99}
	colorBorder      = rgb{209, 213, 219}
	colorTableHeader = rgb{30, 58, 95}
	colorLabelBg     = rgb{243, 244, 246}
	colorRowAlt      = rgb{249, 250, 251}
	colorWhite       = rgb{255, 255, 255}
	colorSigned      = rgb{22, 101, 52}
	colorDeclined    = rgb{153, 27, 27}
)

type textStyle struct {
	family string
	style  string
	size   float64
	lineH  float64
	color  rgb
}

type styledLine struct {
	text  string
	style textStyle
}

type tableColumn struct {
	header string
	width  float64
	align  string
}

const (
	marginL      = 14.0
	marginR      = 14.0
	marginBottom = 8.0
	headerTop    = 8.0
	cellPadX     = 2.0
	cellPadY     = 1.6
)

type renderer struct {
	pdf        *fpdf.Fpdf
	data       Data
	title      string
	envelopeID string

	pageW    float64
	pageH    float64
	contentW float64

	headerTitleLines []string
	headerIDLines    []string
	headerTitleW     float64
	headerIDW        float64
	headerBottom     float64

	footerIntroLines []string
	footerHashLines  []string
	footerTop        float64

	bodyTop    float64
	bodyBottom float64
	curY       float64
}

var (
	styleBrand       = textStyle{family: fontSans, style: "B", size: 8.0, lineH: 3.8, color: colorNavy}
	stylePageNum     = textStyle{family: fontSans, style: "B", size: 8.0, lineH: 3.8, color: colorMuted}
	styleHeaderTitle = textStyle{family: fontSans, style: "B", size: 9.5, lineH: 4.3, color: colorInk}
	styleHeaderID    = textStyle{family: fontMono, style: "", size: 7.2, lineH: 3.6, color: colorMuted}

	styleSectionTitle = textStyle{family: fontSans, style: "B", size: 10.5, lineH: 5.0, color: colorNavy}
	styleSectionSub   = textStyle{family: fontSans, style: "", size: 7.8, lineH: 3.8, color: colorMuted}

	styleTableHeader = textStyle{family: fontSans, style: "B", size: 7.5, lineH: 3.8, color: colorWhite}
	styleLabel       = textStyle{family: fontSans, style: "B", size: 7.8, lineH: 3.9, color: colorInk}
	styleBody        = textStyle{family: fontSans, style: "", size: 7.8, lineH: 3.9, color: colorInk}
	styleBodyBold    = textStyle{family: fontSans, style: "B", size: 7.8, lineH: 3.9, color: colorInk}
	styleBodyMuted   = textStyle{family: fontSans, style: "", size: 7.2, lineH: 3.6, color: colorMuted}
	styleMono        = textStyle{family: fontMono, style: "", size: 7.2, lineH: 3.6, color: colorInk}
	styleMonoSmall   = textStyle{family: fontMono, style: "", size: 6.6, lineH: 3.3, color: colorInk}
	styleAuditBody   = textStyle{family: fontSans, style: "", size: 7.2, lineH: 3.5, color: colorInk}
	styleAuditBold   = textStyle{family: fontSans, style: "B", size: 7.2, lineH: 3.5, color: colorInk}
	styleAuditMono   = textStyle{family: fontMono, style: "", size: 6.7, lineH: 3.4, color: colorInk}

	styleFooterTitle = textStyle{family: fontSans, style: "B", size: 6.8, lineH: 3.2, color: colorNavy}
	styleFooterText  = textStyle{family: fontSans, style: "", size: 6.6, lineH: 3.1, color: colorMuted}
	styleFooterHash  = textStyle{family: fontMono, style: "", size: 6.4, lineH: 3.1, color: colorInk}
)

func newRenderer(pdf *fpdf.Fpdf, data Data, title, envelopeID string) *renderer {
	pageW, pageH := pdf.GetPageSize()
	r := &renderer{
		pdf:        pdf,
		data:       data,
		title:      title,
		envelopeID: envelopeID,
		pageW:      pageW,
		pageH:      pageH,
		contentW:   pageW - marginL - marginR,
	}
	r.measureChrome()
	return r
}

func (r *renderer) measureChrome() {
	// Measure header layout once so every page shares identical header/body geometry.
	gutter := 4.0
	r.headerTitleW = r.contentW*0.60 - gutter/2
	r.headerIDW = r.contentW*0.40 - gutter/2

	r.applyStyle(styleHeaderTitle)
	r.headerTitleLines = wrapText(r.pdf, r.title, r.headerTitleW)
	// Cap repeated header title lines only if extraordinarily long so every page still
	// retains ample body space; the full untruncated title is always printed in Summary.
	const maxHeaderTitleLines = 4
	if len(r.headerTitleLines) > maxHeaderTitleLines {
		r.headerTitleLines = r.headerTitleLines[:maxHeaderTitleLines]
	}

	r.applyStyle(styleHeaderID)
	r.headerIDLines = wrapText(r.pdf, "Envelope ID: "+r.envelopeID, r.headerIDW)
	const maxHeaderIDLines = 3
	if len(r.headerIDLines) > maxHeaderIDLines {
		r.headerIDLines = r.headerIDLines[:maxHeaderIDLines]
	}

	titleH := float64(len(r.headerTitleLines)) * styleHeaderTitle.lineH
	idH := float64(len(r.headerIDLines)) * styleHeaderID.lineH
	row2H := titleH
	if idH > row2H {
		row2H = idH
	}
	// Top accent bar (1.2) + gap (2.2) + brand row + gap (1.2) + row2 + gap (2.2)
	r.headerBottom = headerTop + 1.2 + 2.2 + styleBrand.lineH + 1.2 + row2H + 2.2
	r.bodyTop = r.headerBottom + 4.0

	// Measure verification footer layout once so body pagination never collides with it.
	intro := "To verify integrity, compute SHA-256 of the original and signed PDFs and compare with the digests below, then recompute the append-only audit hash chain from event #1 to confirm the audit chain head."
	r.applyStyle(styleFooterText)
	r.footerIntroLines = wrapText(r.pdf, intro, r.contentW)

	r.applyStyle(styleFooterHash)
	r.footerHashLines = nil
	hashEntries := []string{
		"Original SHA-256: " + valueOrDash(sanitizeSingleLine(r.data.OriginalSHA256)),
		"Signed SHA-256:   " + valueOrDash(sanitizeSingleLine(r.data.SignedSHA256)),
		"Audit Chain Head: " + valueOrDash(sanitizeSingleLine(r.data.AuditChainHead)),
	}
	for _, entry := range hashEntries {
		r.footerHashLines = append(r.footerHashLines, wrapText(r.pdf, entry, r.contentW)...)
	}

	footerContentH := 2.0 + // top rule padding
		styleFooterTitle.lineH + 0.5 +
		float64(len(r.footerIntroLines))*styleFooterText.lineH + 1.0 +
		float64(len(r.footerHashLines))*styleFooterHash.lineH
	r.footerTop = r.pageH - marginBottom - footerContentH
	r.bodyBottom = r.footerTop - 3.5
}

func (r *renderer) render() {
	r.addPage()
	r.renderSummary()
	r.renderSigners()
	r.renderAuditTrail()
	r.stampHeadersAndFooters()
}

func (r *renderer) addPage() {
	r.pdf.AddPage()
	r.curY = r.bodyTop
}

func (r *renderer) usableBodyHeight() float64 {
	return r.bodyBottom - r.bodyTop
}

func (r *renderer) ensureSpace(needed float64) {
	if r.curY+needed > r.bodyBottom {
		r.addPage()
	}
}

func (r *renderer) renderSectionHeader(title, subtitle string) {
	needed := styleSectionTitle.lineH + 2.5
	if subtitle != "" {
		needed += styleSectionSub.lineH + 0.8
	}
	// Keep heading together with at least one row below it.
	r.ensureSpace(needed + 14.0)

	r.applyStyle(styleSectionTitle)
	r.pdf.SetXY(marginL, r.curY)
	r.pdf.CellFormat(r.contentW, styleSectionTitle.lineH, title, "", 0, "L", false, 0, "")
	r.curY += styleSectionTitle.lineH

	if subtitle != "" {
		r.applyStyle(styleSectionSub)
		r.pdf.SetXY(marginL, r.curY)
		r.pdf.CellFormat(r.contentW, styleSectionSub.lineH, subtitle, "", 0, "L", false, 0, "")
		r.curY += styleSectionSub.lineH + 0.8
	}

	r.setDrawColor(colorNavy)
	r.pdf.SetLineWidth(0.35)
	r.pdf.Line(marginL, r.curY+0.5, marginL+r.contentW, r.curY+0.5)
	r.curY += 2.5
}

func (r *renderer) renderSummary() {
	r.renderSectionHeader("Envelope Summary", "")

	labelW := r.contentW * 0.25
	valW := r.contentW - labelW
	cols := []tableColumn{
		{width: labelW, align: "L"},
		{width: valW, align: "L"},
	}

	type kvRow struct {
		label string
		value string
		style textStyle
	}

	rows := []kvRow{
		{label: "Document Title", value: r.title, style: styleBodyBold},
		{label: "Envelope ID", value: r.envelopeID, style: styleMono},
		{label: "Sender", value: formatSender(r.data.Sender), style: styleBody},
		{label: "Sent (UTC)", value: formatTimeUTC(r.data.SentAt), style: styleMono},
		{label: "Completed (UTC)", value: formatTimeUTC(r.data.CompletedAt), style: styleMono},
		{label: "Signers", value: formatSignerSummary(r.data.Signers), style: styleBody},
		{label: "Audit Events", value: fmt.Sprintf("%d recorded", len(r.data.Events)), style: styleBody},
		{label: "Original PDF SHA-256", value: valueOrDash(sanitizeSingleLine(r.data.OriginalSHA256)), style: styleMono},
		{label: "Signed PDF SHA-256", value: valueOrDash(sanitizeSingleLine(r.data.SignedSHA256)), style: styleMono},
		{label: "Audit Chain Head", value: valueOrDash(sanitizeSingleLine(r.data.AuditChainHead)), style: styleMono},
	}

	for _, row := range rows {
		cells := [][]styledLine{
			r.wrapStyled(row.label, labelW-2*cellPadX, styleLabel),
			r.wrapStyled(row.value, valW-2*cellPadX, row.style),
		}
		r.drawTableRow(cols, cells, []rgb{colorLabelBg, colorWhite}, nil)
	}

	r.curY += 6.0
}

func (r *renderer) renderSigners() {
	subtitle := fmt.Sprintf("%d recipient(s) recorded on this envelope.", len(r.data.Signers))
	r.renderSectionHeader("Signers", subtitle)

	cols := []tableColumn{
		{header: "Signer", width: r.contentW * 0.24, align: "L"},
		{header: "Status & Verification", width: r.contentW * 0.22, align: "L"},
		{header: "Client Evidence", width: r.contentW * 0.27, align: "L"},
		{header: "Electronic Consent", width: r.contentW * 0.27, align: "L"},
	}

	r.drawTableHeader(cols)

	if len(r.data.Signers) == 0 {
		emptyCol := []tableColumn{{width: r.contentW, align: "L"}}
		cells := [][]styledLine{
			r.wrapStyled("No signers recorded.", r.contentW-2*cellPadX, styleBodyMuted),
		}
		r.drawTableRow(emptyCol, cells, []rgb{colorWhite}, nil)
		r.curY += 6.0
		return
	}

	for i, s := range r.data.Signers {
		bg := colorWhite
		if i%2 == 1 {
			bg = colorRowAlt
		}

		// Column 1: Name and email.
		var c1 []styledLine
		name := valueOrDash(sanitizeSingleLine(s.Name))
		c1 = append(c1, r.wrapStyled(name, cols[0].width-2*cellPadX, styleBodyBold)...)
		if email := sanitizeSingleLine(s.Email); email != "" {
			c1 = append(c1, r.wrapStyled(email, cols[0].width-2*cellPadX, styleBodyMuted)...)
		}

		// Column 2: Status, signed/declined timestamp, verification method.
		var c2 []styledLine
		statusText := valueOrDash(strings.ToUpper(sanitizeSingleLine(s.Status)))
		statusStyle := styleBodyBold
		statusStyle.color = statusColor(s.Status)
		c2 = append(c2, r.wrapStyled(statusText, cols[1].width-2*cellPadX, statusStyle)...)
		if !s.SignedAt.IsZero() {
			c2 = append(c2, r.wrapStyled("Signed: "+formatTimeUTC(s.SignedAt), cols[1].width-2*cellPadX, styleMonoSmall)...)
		}
		if !s.DeclinedAt.IsZero() {
			c2 = append(c2, r.wrapStyled("Declined: "+formatTimeUTC(s.DeclinedAt), cols[1].width-2*cellPadX, styleMonoSmall)...)
		}
		if s.SignedAt.IsZero() && s.DeclinedAt.IsZero() {
			c2 = append(c2, r.wrapStyled("Time: —", cols[1].width-2*cellPadX, styleBodyMuted)...)
		}
		verif := valueOrDash(sanitizeSingleLine(s.VerificationMethod))
		c2 = append(c2, r.wrapStyled("Verification: "+verif, cols[1].width-2*cellPadX, styleBodyMuted)...)

		// Column 3: IP address and full User-Agent.
		var c3 []styledLine
		ip := valueOrDash(sanitizeSingleLine(s.IP))
		c3 = append(c3, r.wrapStyled("IP: "+ip, cols[2].width-2*cellPadX, styleMonoSmall)...)
		ua := valueOrDash(sanitizeText(s.UserAgent))
		c3 = append(c3, r.wrapStyled("User-Agent: "+ua, cols[2].width-2*cellPadX, styleBodyMuted)...)

		// Column 4: Consent time and consent text SHA-256 hash.
		var c4 []styledLine
		c4 = append(c4, r.wrapStyled("Consent: "+formatTimeUTC(s.ConsentAt), cols[3].width-2*cellPadX, styleMonoSmall)...)
		c4 = append(c4, r.wrapStyled("Text SHA-256:", cols[3].width-2*cellPadX, styleBodyMuted)...)
		consentHash := valueOrDash(sanitizeSingleLine(s.ConsentTextHash))
		c4 = append(c4, r.wrapStyled(consentHash, cols[3].width-2*cellPadX, styleMonoSmall)...)

		r.drawTableRow(cols, [][]styledLine{c1, c2, c3, c4}, []rgb{bg, bg, bg, bg}, func() {
			r.drawTableHeader(cols)
		})
	}

	r.curY += 6.0
}

func (r *renderer) renderAuditTrail() {
	subtitle := fmt.Sprintf("Complete append-only event log (%d events).", len(r.data.Events))
	r.renderSectionHeader("Audit Trail", subtitle)

	cols := []tableColumn{
		{header: "#", width: r.contentW * 0.05, align: "R"},
		{header: "Time (UTC)", width: r.contentW * 0.14, align: "L"},
		{header: "Action", width: r.contentW * 0.175, align: "L"},
		{header: "Actor", width: r.contentW * 0.225, align: "L"},
		{header: "IP", width: r.contentW * 0.135, align: "L"},
		{header: "Details", width: r.contentW * 0.275, align: "L"},
	}

	r.drawTableHeader(cols)

	if len(r.data.Events) == 0 {
		emptyCol := []tableColumn{{width: r.contentW, align: "L"}}
		cells := [][]styledLine{
			r.wrapStyled("No audit events recorded.", r.contentW-2*cellPadX, styleBodyMuted),
		}
		r.drawTableRow(emptyCol, cells, []rgb{colorWhite}, nil)
		return
	}

	for i, ev := range r.data.Events {
		bg := colorWhite
		if i%2 == 1 {
			bg = colorRowAlt
		}

		cNum := r.wrapStyled(fmt.Sprintf("%d", i+1), cols[0].width-2*cellPadX, styleAuditMono)
		cTime := r.wrapStyled(formatTimeCompactUTC(ev.Time), cols[1].width-2*cellPadX, styleAuditMono)
		cAction := r.wrapStyled(valueOrDash(sanitizeSingleLine(ev.Action)), cols[2].width-2*cellPadX, styleAuditBold)
		cActor := r.wrapStyled(valueOrDash(sanitizeSingleLine(ev.Actor)), cols[3].width-2*cellPadX, styleAuditBody)
		cIP := r.wrapStyled(valueOrDash(sanitizeSingleLine(ev.IP)), cols[4].width-2*cellPadX, styleAuditMono)
		cDetails := r.wrapStyled(valueOrDash(sanitizeText(ev.Details)), cols[5].width-2*cellPadX, styleAuditBody)

		r.drawTableRow(cols, [][]styledLine{cNum, cTime, cAction, cActor, cIP, cDetails}, []rgb{bg, bg, bg, bg, bg, bg}, func() {
			r.drawTableHeader(cols)
		})
	}
}

func (r *renderer) drawTableHeader(cols []tableColumn) {
	headerCells := make([][]styledLine, len(cols))
	maxH := 0.0
	for i, col := range cols {
		lines := r.wrapStyled(col.header, col.width-2*cellPadX, styleTableHeader)
		headerCells[i] = lines
		if h := linesHeight(lines); h > maxH {
			maxH = h
		}
	}
	rowH := maxH + 2*cellPadY
	r.ensureSpace(rowH + 6.0)

	x := marginL
	r.setFillColor(colorTableHeader)
	r.setDrawColor(colorTableHeader)
	r.pdf.SetLineWidth(0.2)
	r.pdf.Rect(x, r.curY, r.contentW, rowH, "FD")

	for i, col := range cols {
		y := r.curY + cellPadY
		for _, ln := range headerCells[i] {
			r.applyStyle(ln.style)
			r.pdf.SetXY(x+cellPadX, y)
			r.pdf.CellFormat(col.width-2*cellPadX, ln.style.lineH, ln.text, "", 0, col.align, false, 0, "")
			y += ln.style.lineH
		}
		x += col.width
	}

	r.curY += rowH
}

// drawTableRow renders one table row, advancing to a new page (and invoking repeatHeader)
// when it does not fit. If a single row is taller than an entire page body, it splits
// cleanly across pages along line boundaries so no text is ever truncated or clipped.
func (r *renderer) drawTableRow(cols []tableColumn, cells [][]styledLine, fills []rgb, repeatHeader func()) {
	totalH := maxCellsHeight(cells) + 2*cellPadY
	if r.curY+totalH <= r.bodyBottom {
		r.paintRowSlice(cols, cells, fills)
		return
	}

	// If the row fits cleanly on a fresh page, move the whole row together.
	headerAllowance := 0.0
	if repeatHeader != nil {
		headerAllowance = styleTableHeader.lineH + 2*cellPadY
	}
	if totalH+headerAllowance <= r.usableBodyHeight() {
		r.addPage()
		if repeatHeader != nil {
			repeatHeader()
		}
		r.paintRowSlice(cols, cells, fills)
		return
	}

	// Oversized row (> 1 full page): slice across pages line by line without dropping anything.
	remaining := cells
	for hasAnyLines(remaining) {
		avail := r.bodyBottom - r.curY - 2*cellPadY
		if avail < 6.0 {
			r.addPage()
			if repeatHeader != nil {
				repeatHeader()
			}
			avail = r.bodyBottom - r.curY - 2*cellPadY
		}

		chunk, rest := splitCellsByHeight(remaining, avail)
		r.paintRowSlice(cols, chunk, fills)
		remaining = rest
		if hasAnyLines(remaining) {
			r.addPage()
			if repeatHeader != nil {
				repeatHeader()
			}
		}
	}
}

func (r *renderer) paintRowSlice(cols []tableColumn, cells [][]styledLine, fills []rgb) {
	rowH := maxCellsHeight(cells) + 2*cellPadY
	if rowH < 5.0 {
		rowH = 5.0
	}

	x := marginL
	r.setDrawColor(colorBorder)
	r.pdf.SetLineWidth(0.2)
	for i, col := range cols {
		r.setFillColor(fills[i])
		r.pdf.Rect(x, r.curY, col.width, rowH, "FD")

		y := r.curY + cellPadY
		for _, ln := range cells[i] {
			r.applyStyle(ln.style)
			r.pdf.SetXY(x+cellPadX, y)
			r.pdf.CellFormat(col.width-2*cellPadX, ln.style.lineH, ln.text, "", 0, col.align, false, 0, "")
			y += ln.style.lineH
		}
		x += col.width
	}
	r.curY += rowH
}

func (r *renderer) stampHeadersAndFooters() {
	total := r.pdf.PageCount()
	for p := 1; p <= total; p++ {
		r.pdf.SetPage(p)
		r.resetPageGraphicsState()
		r.drawHeader(p, total)
		r.drawFooter()
	}
	// Ensure fpdf's active page is the final page before Output().
	r.pdf.SetPage(total)
}

// resetPageGraphicsState forces fpdf to re-emit font and color operators on the
// target page stream after SetPage(p), because fpdf caches state on the Fpdf struct.
func (r *renderer) resetPageGraphicsState() {
	r.pdf.SetFont(fontSans, "", 1)
	r.pdf.SetTextColor(1, 2, 3)
	r.pdf.SetDrawColor(1, 2, 3)
	r.pdf.SetFillColor(1, 2, 3)
	r.pdf.SetLineWidth(0.01)
}

func (r *renderer) drawHeader(pageNum, totalPages int) {
	// Top accent bar.
	r.setFillColor(colorNavy)
	r.pdf.Rect(marginL, headerTop, r.contentW, 1.2, "F")

	y := headerTop + 1.2 + 2.2
	pageText := fmt.Sprintf("Page %d of %d", pageNum, totalPages)

	r.applyStyle(styleBrand)
	r.pdf.SetXY(marginL, y)
	r.pdf.CellFormat(r.contentW*0.65, styleBrand.lineH, "VisiSign — Completion Certificate", "", 0, "L", false, 0, "")

	r.applyStyle(stylePageNum)
	r.pdf.SetXY(marginL+r.contentW*0.65, y)
	r.pdf.CellFormat(r.contentW*0.35, stylePageNum.lineH, pageText, "", 0, "R", false, 0, "")

	y += styleBrand.lineH + 1.2

	// Left: Document title.
	titleY := y
	r.applyStyle(styleHeaderTitle)
	for _, ln := range r.headerTitleLines {
		r.pdf.SetXY(marginL, titleY)
		r.pdf.CellFormat(r.headerTitleW, styleHeaderTitle.lineH, ln, "", 0, "L", false, 0, "")
		titleY += styleHeaderTitle.lineH
	}

	// Right: Envelope ID.
	idX := marginL + r.contentW - r.headerIDW
	idY := y
	r.applyStyle(styleHeaderID)
	for _, ln := range r.headerIDLines {
		r.pdf.SetXY(idX, idY)
		r.pdf.CellFormat(r.headerIDW, styleHeaderID.lineH, ln, "", 0, "R", false, 0, "")
		idY += styleHeaderID.lineH
	}

	// Bottom divider rule.
	r.setDrawColor(colorBorder)
	r.pdf.SetLineWidth(0.25)
	r.pdf.Line(marginL, r.headerBottom, marginL+r.contentW, r.headerBottom)
}

func (r *renderer) drawFooter() {
	r.setDrawColor(colorBorder)
	r.pdf.SetLineWidth(0.25)
	r.pdf.Line(marginL, r.footerTop, marginL+r.contentW, r.footerTop)

	y := r.footerTop + 2.0
	r.applyStyle(styleFooterTitle)
	r.pdf.SetXY(marginL, y)
	r.pdf.CellFormat(r.contentW, styleFooterTitle.lineH, "VERIFICATION", "", 0, "L", false, 0, "")
	y += styleFooterTitle.lineH + 0.5

	r.applyStyle(styleFooterText)
	for _, ln := range r.footerIntroLines {
		r.pdf.SetXY(marginL, y)
		r.pdf.CellFormat(r.contentW, styleFooterText.lineH, ln, "", 0, "L", false, 0, "")
		y += styleFooterText.lineH
	}
	y += 1.0

	r.applyStyle(styleFooterHash)
	for _, ln := range r.footerHashLines {
		r.pdf.SetXY(marginL, y)
		r.pdf.CellFormat(r.contentW, styleFooterHash.lineH, ln, "", 0, "L", false, 0, "")
		y += styleFooterHash.lineH
	}
}

func (r *renderer) applyStyle(st textStyle) {
	r.pdf.SetFont(st.family, st.style, st.size)
	r.pdf.SetTextColor(st.color.r, st.color.g, st.color.b)
}

func (r *renderer) setDrawColor(c rgb) {
	r.pdf.SetDrawColor(c.r, c.g, c.b)
}

func (r *renderer) setFillColor(c rgb) {
	r.pdf.SetFillColor(c.r, c.g, c.b)
}

func (r *renderer) wrapStyled(text string, maxW float64, st textStyle) []styledLine {
	r.applyStyle(st)
	raw := wrapText(r.pdf, text, maxW)
	out := make([]styledLine, len(raw))
	for i, s := range raw {
		out[i] = styledLine{text: s, style: st}
	}
	return out
}

func linesHeight(lines []styledLine) float64 {
	total := 0.0
	for _, ln := range lines {
		total += ln.style.lineH
	}
	return total
}

func maxCellsHeight(cells [][]styledLine) float64 {
	maxH := 0.0
	for _, c := range cells {
		if h := linesHeight(c); h > maxH {
			maxH = h
		}
	}
	return maxH
}

func hasAnyLines(cells [][]styledLine) bool {
	for _, c := range cells {
		if len(c) > 0 {
			return true
		}
	}
	return false
}

func splitCellsByHeight(cells [][]styledLine, maxH float64) (chunk, rest [][]styledLine) {
	chunk = make([][]styledLine, len(cells))
	rest = make([][]styledLine, len(cells))
	for i, col := range cells {
		h := 0.0
		take := 0
		for take < len(col) {
			lh := col[take].style.lineH
			if take > 0 && h+lh > maxH {
				break
			}
			h += lh
			take++
		}
		chunk[i] = col[:take]
		rest[i] = col[take:]
	}
	return chunk, rest
}

// wrapText performs UTF-8 rune-safe wrapping using the active font on pdf.
// It prefers breaking at spaces and falls back to rune-level splits for long unbroken tokens
// such as SHA-256 hashes, URLs, emails, or long single-word names.
func wrapText(pdf *fpdf.Fpdf, text string, maxW float64) []string {
	text = sanitizeText(text)
	if text == "" {
		return []string{""}
	}
	if maxW <= 0 {
		return []string{text}
	}

	paragraphs := strings.Split(text, "\n")
	var out []string
	for _, para := range paragraphs {
		if para == "" {
			out = append(out, "")
			continue
		}
		out = append(out, wrapParagraph(pdf, para, maxW)...)
	}
	return out
}

func wrapParagraph(pdf *fpdf.Fpdf, para string, maxW float64) []string {
	words := strings.Split(para, " ")
	var lines []string
	current := ""

	for _, word := range words {
		if current == "" {
			if pdf.GetStringWidth(word) <= maxW {
				current = word
				continue
			}
			parts := breakLongToken(pdf, word, maxW)
			if len(parts) > 1 {
				lines = append(lines, parts[:len(parts)-1]...)
			}
			current = parts[len(parts)-1]
			continue
		}

		candidate := current + " " + word
		if pdf.GetStringWidth(candidate) <= maxW {
			current = candidate
			continue
		}

		lines = append(lines, current)
		if pdf.GetStringWidth(word) <= maxW {
			current = word
		} else {
			parts := breakLongToken(pdf, word, maxW)
			if len(parts) > 1 {
				lines = append(lines, parts[:len(parts)-1]...)
			}
			current = parts[len(parts)-1]
		}
	}
	if current != "" || len(lines) == 0 {
		lines = append(lines, current)
	}
	return lines
}

func breakLongToken(pdf *fpdf.Fpdf, token string, maxW float64) []string {
	runes := []rune(token)
	if len(runes) == 0 {
		return []string{""}
	}
	var parts []string
	start := 0
	for start < len(runes) {
		end := start + 1
		for end < len(runes) {
			if pdf.GetStringWidth(string(runes[start:end+1])) > maxW {
				break
			}
			end++
		}
		parts = append(parts, string(runes[start:end]))
		start = end
	}
	return parts
}

// sanitizeText normalizes line endings and guarantees valid BMP UTF-8 runes,
// since fpdf's UTF-8 encoder only supports the Basic Multilingual Plane (U+0000..U+FFFF).
func sanitizeText(s string) string {
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")

	var b strings.Builder
	b.Grow(len(s))
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		s = s[size:]
		switch {
		case r == utf8.RuneError && size == 1:
			b.WriteRune(unicode.ReplacementChar)
		case r == '\n':
			b.WriteByte('\n')
		case r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7F:
			// Drop non-printable C0 control characters.
		case r > 0xFFFF:
			// fpdf encodes CIDToGIDMap as a 16-bit BMP table; map non-BMP safely.
			b.WriteRune(unicode.ReplacementChar)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func sanitizeSingleLine(s string) string {
	s = sanitizeText(s)
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func valueOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return s
}

func formatTimeUTC(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

func formatTimeCompactUTC(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	u := t.UTC()
	return u.Format("2006-01-02") + "\n" + u.Format("15:04:05 UTC")
}

func formatSender(s Sender) string {
	name := sanitizeSingleLine(s.Name)
	email := sanitizeSingleLine(s.Email)
	switch {
	case name != "" && email != "":
		return fmt.Sprintf("%s <%s>", name, email)
	case name != "":
		return name
	case email != "":
		return email
	default:
		return "—"
	}
}

func formatSignerSummary(signers []Signer) string {
	if len(signers) == 0 {
		return "0"
	}
	counts := make(map[string]int)
	for _, s := range signers {
		st := strings.ToLower(strings.TrimSpace(s.Status))
		if st == "" {
			st = "unknown"
		}
		counts[st]++
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%d %s", counts[k], k))
	}
	return fmt.Sprintf("%d total (%s)", len(signers), strings.Join(parts, ", "))
}

func statusColor(status string) rgb {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "signed", "completed":
		return colorSigned
	case "declined", "voided", "expired":
		return colorDeclined
	default:
		return colorMuted
	}
}
