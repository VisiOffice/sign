package pdfrepair

import (
	"bytes"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"
)

const (
	maxObjNumber          = 10_000_000
	maxHeaderScan         = 64 << 10
	maxObjectVisits       = 250_000
	maxRevisionCandidates = 32
)

type recoveredObj struct {
	num            int
	gen            int
	value          types.Object
	stream         bool
	raw            string
	offset         int // byte offset relative to %PDF- header
	order          int // sequential discovery order
	fromObjStm     bool
	lengthFixed    bool
	indirectLenRef *types.IndirectRef
}

type recoveredTrailer struct {
	offset       int
	dict         types.Dict
	isXRefStream bool
}

type scannedPDF struct {
	headerOffset int
	version      string
	objects      []recoveredObj
	trailers     []recoveredTrailer
	eofOffsets   []int
	issues       []string
	actions      []string
	encrypted    bool
	signed       bool
}

func isPDFWhite(b byte) bool {
	return b == 0x00 || b == '\t' || b == '\n' || b == '\f' || b == '\r' || b == ' '
}

func isPDFDelim(b byte) bool {
	switch b {
	case '(', ')', '<', '>', '[', ']', '{', '}', '/', '%':
		return true
	}
	return false
}

func isPDFSep(b byte) bool {
	return isPDFWhite(b) || isPDFDelim(b)
}

// findHeader locates the %PDF- header within the file.
func findHeader(pdf []byte) (int, string, bool) {
	limit := min(len(pdf), maxHeaderScan)
	idx := bytes.Index(pdf[:limit], []byte("%PDF-"))
	if idx < 0 {
		// Fall back to searching the whole slice if the file is larger than 64 KiB
		// and has a larger junk prefix.
		idx = bytes.Index(pdf, []byte("%PDF-"))
		if idx < 0 {
			return -1, "", false
		}
	}
	ver := "1.7"
	if idx+8 <= len(pdf) && pdf[idx+5] >= '1' && pdf[idx+5] <= '2' && pdf[idx+6] == '.' && pdf[idx+7] >= '0' && pdf[idx+7] <= '9' {
		v := string(pdf[idx+5 : idx+8])
		switch v {
		case "1.0", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "2.0":
			ver = v
		}
	}
	return idx, ver, true
}

func scanPDF(ctx context.Context, pdf []byte, budget *workBudget) (*scannedPDF, error) {
	if len(pdf) == 0 {
		return nil, fmt.Errorf("empty input: %w", ErrUnrepairable)
	}
	hdrOff, ver, ok := findHeader(pdf)
	if !ok {
		return nil, fmt.Errorf("missing PDF header: %w", ErrUnrepairable)
	}
	sp := &scannedPDF{
		headerOffset: hdrOff,
		version:      ver,
	}
	if hdrOff > 0 {
		addUnique(&sp.issues, fmt.Sprintf("leading %d junk bytes before %%PDF- header", hdrOff))
		addUnique(&sp.actions, fmt.Sprintf("stripped %d leading junk bytes before PDF header", hdrOff))
	}

	text := string(pdf[hdrOff:])
	pos := 0
	order := 0

	for pos < len(text) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		// Skip whitespace.
		for pos < len(text) && isPDFWhite(text[pos]) {
			pos++
		}
		if pos >= len(text) {
			break
		}

		// Handle comments and %%EOF markers.
		if text[pos] == '%' {
			if strings.HasPrefix(text[pos:], "%%EOF") {
				if len(sp.eofOffsets) >= maxRevisionCandidates {
					return nil, ErrBudget
				}
				sp.eofOffsets = append(sp.eofOffsets, pos)
			}
			pos = skipToEOL(text, pos)
			continue
		}

		// Check for indirect object header: <num> <gen> obj
		if text[pos] >= '0' && text[pos] <= '9' {
			if obj, nextPos, parsed, issue := tryParseIndirectObject(text, pos); parsed {
				if err := budget.visit(1); err != nil {
					return nil, err
				}
				if issue != "" {
					addUnique(&sp.issues, issue)
				}
				if obj != nil {
					obj.offset = pos
					obj.order = order
					order++
					sp.objects = append(sp.objects, *obj)
					if obj.stream {
						if d, ok := obj.value.(types.Dict); ok && d["Type"] == types.Name("XRef") {
							sp.trailers = append(sp.trailers, recoveredTrailer{
								offset:       pos,
								dict:         d,
								isXRefStream: true,
							})
						}
					}
				}
				if nextPos > pos {
					pos = nextPos
					continue
				}
			}
		}

		// Check for trailer dictionary.
		if strings.HasPrefix(text[pos:], "trailer") && (pos+7 == len(text) || isPDFSep(text[pos+7])) {
			after := skipWSAndComments(text, pos+7)
			if after < len(text) && strings.HasPrefix(text[after:], "<<") {
				rem := text[after:]
				v, err := safeParseObject(&rem, model.ValidationRelaxed)
				if err == nil {
					if d, ok := v.(types.Dict); ok {
						sp.trailers = append(sp.trailers, recoveredTrailer{
							offset: pos,
							dict:   d,
						})
						consumed := len(text[after:]) - len(rem)
						pos = after + consumed
						continue
					}
				}
			}
			pos += 7
			continue
		}

		// Advance past unrecognized token or single delimiter byte.
		start := pos
		if isPDFDelim(text[pos]) {
			pos++
		} else {
			for pos < len(text) && !isPDFSep(text[pos]) {
				pos++
			}
		}
		if pos == start {
			pos++
		}
	}

	// Unpack all valid /Type /ObjStm object streams so compressed objects are
	// recovered even when xref streams are damaged or truncated.
	if err := sp.unpackObjectStreams(ctx, budget); err != nil {
		return nil, err
	}

	// Check indirect /Length mismatches for reporting.
	sp.checkIndirectLengths()

	// Inspect all trailers and all recovered objects across all revisions for
	// encryption and existing digital signatures.
	sp.detectEncryptionAndSignatures()

	if sp.encrypted {
		return sp, ErrEncrypted
	}
	if sp.signed {
		return sp, ErrSigned
	}
	return sp, nil
}

func skipToEOL(text string, pos int) int {
	for pos < len(text) && text[pos] != '\n' && text[pos] != '\r' {
		pos++
	}
	if pos < len(text) {
		if text[pos] == '\r' && pos+1 < len(text) && text[pos+1] == '\n' {
			return pos + 2
		}
		return pos + 1
	}
	return pos
}

func skipWSAndComments(text string, pos int) int {
	for pos < len(text) {
		for pos < len(text) && isPDFWhite(text[pos]) {
			pos++
		}
		if pos < len(text) && text[pos] == '%' {
			pos = skipToEOL(text, pos)
			continue
		}
		break
	}
	return pos
}

func readUintAt(text string, pos int) (int, int, bool) {
	pos = skipWSAndComments(text, pos)
	start := pos
	for pos < len(text) && text[pos] >= '0' && text[pos] <= '9' {
		pos++
	}
	if pos == start || (pos < len(text) && !isPDFSep(text[pos])) {
		return 0, pos, false
	}
	n, err := strconv.ParseUint(text[start:pos], 10, 31)
	if err != nil {
		return 0, pos, false
	}
	return int(n), pos, true
}

func readTokenAt(text string, pos int) (string, int) {
	pos = skipWSAndComments(text, pos)
	start := pos
	for pos < len(text) && !isPDFSep(text[pos]) {
		pos++
	}
	return text[start:pos], pos
}

func looksLikeObjectHeader(text string, pos int) bool {
	if pos >= len(text) || text[pos] < '0' || text[pos] > '9' {
		return false
	}
	num, p1, ok1 := readUintAt(text, pos)
	if !ok1 || num == 0 || num > maxObjNumber {
		return false
	}
	gen, p2, ok2 := readUintAt(text, p1)
	if !ok2 || gen > 65535 {
		return false
	}
	tok, _ := readTokenAt(text, p2)
	return tok == "obj"
}

func looksLikeSectionBoundary(text string, pos int) bool {
	pos = skipWSAndComments(text, pos)
	if pos >= len(text) {
		return true
	}
	if looksLikeObjectHeader(text, pos) {
		return true
	}
	for _, kw := range []string{"xref", "trailer", "startxref"} {
		if strings.HasPrefix(text[pos:], kw) && (pos+len(kw) == len(text) || isPDFSep(text[pos+len(kw)])) {
			return true
		}
	}
	return false
}

// tryParseIndirectObject attempts to parse `<num> <gen> obj ... endobj` at pos.
// Returns (obj, nextPos, matchedHeader, issueMessage).
// If matchedHeader is true and obj is nil, the object was truncated/corrupt and skipped.
func tryParseIndirectObject(text string, pos int) (*recoveredObj, int, bool, string) {
	num, p1, ok1 := readUintAt(text, pos)
	if !ok1 || num == 0 || num > maxObjNumber {
		return nil, pos, false, ""
	}
	gen, p2, ok2 := readUintAt(text, p1)
	if !ok2 || gen > 65535 {
		return nil, pos, false, ""
	}
	tok, p3 := readTokenAt(text, p2)
	if tok != "obj" {
		return nil, pos, false, ""
	}

	valStart := skipWSAndComments(text, p3)
	if valStart >= len(text) {
		return nil, len(text), true, fmt.Sprintf("ignored truncated object %d", num)
	}
	// Empty indirect object `N G obj endobj` -> treat as null object.
	if tokNext, afterEnd := readTokenAt(text, valStart); tokNext == "endobj" {
		return &recoveredObj{num: num, gen: gen, value: nil}, afterEnd, true, ""
	}

	rem := text[valStart:]
	v, err := safeParseObject(&rem, model.ValidationRelaxed)
	if err != nil {
		return nil, p3, true, fmt.Sprintf("ignored unparseable object %d", num)
	}
	afterVal := valStart + (len(text[valStart:]) - len(rem))

	nextTok, afterTok := readTokenAt(text, afterVal)
	switch nextTok {
	case "endobj":
		return &recoveredObj{num: num, gen: gen, value: v}, afterTok, true, ""

	case "stream":
		dic, ok := v.(types.Dict)
		if !ok {
			return nil, afterTok, true, fmt.Sprintf("ignored malformed stream object %d", num)
		}
		// Consume optional horizontal whitespace, then stream EOL.
		spos := afterTok
		for spos < len(text) && (text[spos] == ' ' || text[spos] == '\t') {
			spos++
		}
		switch {
		case spos+1 < len(text) && text[spos] == '\r' && text[spos+1] == '\n':
			spos += 2
		case spos < len(text) && (text[spos] == '\n' || text[spos] == '\r'):
			spos++
		default:
			return nil, afterTok, true, fmt.Sprintf("ignored stream object %d with missing EOL after stream keyword", num)
		}

		obj := &recoveredObj{
			num:    num,
			gen:    gen,
			value:  dic,
			stream: true,
		}

		// 1. Check declared direct integer /Length first so literal "endstream"
		// inside a valid stream's payload is never misread.
		if declLen, ok := dic["Length"].(types.Integer); ok && declLen >= 0 && spos+int(declLen) <= len(text) {
			endCand := spos + int(declLen)
			etok, afterEndStream := readTokenAt(text, endCand)
			if etok == "endstream" {
				otok, afterEndObj := readTokenAt(text, afterEndStream)
				if otok == "endobj" {
					obj.raw = text[spos:endCand]
					return obj, afterEndObj, true, ""
				}
				if looksLikeSectionBoundary(text, afterEndStream) {
					obj.raw = text[spos:endCand]
					return obj, afterEndStream, true, fmt.Sprintf("recovered stream object %d with missing endobj", num)
				}
			}
		}

		// Track if /Length was an indirect reference so we can check later whether
		// it was accurate or broken.
		if ref, ok := dic["Length"].(types.IndirectRef); ok {
			refCopy := ref
			obj.indirectLenRef = &refCopy
		}

		// 2. Scan for the real endstream marker.
		raw, nextPos, found, missingEndObj := findEndStream(text, spos, dic)
		if !found {
			return nil, len(text), true, fmt.Sprintf("ignored truncated stream object %d", num)
		}
		obj.raw = raw
		var issue string
		if obj.indirectLenRef == nil {
			obj.lengthFixed = true
			issue = fmt.Sprintf("stream /Length mismatch on object %d", num)
		} else if missingEndObj {
			issue = fmt.Sprintf("recovered stream object %d with missing endobj", num)
		}
		return obj, nextPos, true, issue

	default:
		// Missing endobj: only recover if the next token clearly begins a new
		// object or file section (avoids accepting half-written objects).
		if looksLikeSectionBoundary(text, afterVal) {
			return &recoveredObj{num: num, gen: gen, value: v}, afterVal, true, fmt.Sprintf("recovered object %d with missing endobj", num)
		}
		return nil, p3, true, fmt.Sprintf("ignored truncated object %d", num)
	}
}

// findEndStream scans forward from streamStart to locate the matching endstream
// marker and returns the recovered raw stream bytes and cursor position after endobj.
func findEndStream(text string, streamStart int, dic types.Dict) (raw string, nextPos int, found bool, missingEndObj bool) {
	fallbackEnd := -1
	fallbackNext := -1
	search := streamStart
	for search < len(text) {
		rel := strings.Index(text[search:], "endstream")
		if rel < 0 {
			break
		}
		idx := search + rel
		afterES := idx + len("endstream")
		// Ensure "endstream" is not part of a longer token.
		if afterES < len(text) && !isPDFSep(text[afterES]) {
			search = afterES
			continue
		}
		otok, afterEO := readTokenAt(text, afterES)
		if otok == "endobj" {
			return trimStreamEOL(text[streamStart:idx], dic), afterEO, true, false
		}
		if fallbackEnd < 0 && looksLikeSectionBoundary(text, afterES) {
			fallbackEnd = idx
			fallbackNext = afterES
		}
		search = afterES
	}
	if fallbackEnd >= 0 {
		return trimStreamEOL(text[streamStart:fallbackEnd], dic), fallbackNext, true, true
	}
	return "", streamStart, false, false
}

// trimStreamEOL strips the single spec-recommended EOL before endstream,
// checking zlib integrity for FlateDecode streams so a stream ending in 0x0a
// without a trailing EOL is never corrupted.
func trimStreamEOL(raw string, dic types.Dict) string {
	trimmed := raw
	switch {
	case strings.HasSuffix(raw, "\r\n"):
		trimmed = raw[:len(raw)-2]
	case strings.HasSuffix(raw, "\n"), strings.HasSuffix(raw, "\r"):
		trimmed = raw[:len(raw)-1]
	default:
		return raw
	}
	if isSingleFlate(dic) && !validZlib(trimmed) && validZlib(raw) {
		return raw
	}
	return trimmed
}

func isSingleFlate(dic types.Dict) bool {
	if dic == nil {
		return false
	}
	if n, ok := dic["Filter"].(types.Name); ok && n == "FlateDecode" {
		return true
	}
	if a, ok := dic["Filter"].(types.Array); ok && len(a) == 1 {
		if n, ok := a[0].(types.Name); ok && n == "FlateDecode" {
			return true
		}
	}
	return false
}

func validZlib(data string) bool {
	r, err := zlib.NewReader(strings.NewReader(data))
	if err != nil {
		return false
	}
	defer r.Close()
	_, err = io.Copy(io.Discard, io.LimitReader(r, maxStreamDecode+1))
	return err == nil
}

func (sp *scannedPDF) unpackObjectStreams(ctx context.Context, work *workBudget) error {
	// Build a quick lookup map of top-level objects so indirect /N, /First,
	// /Filter, and /DecodeParms on ObjStm can be resolved.
	topByNum := make(map[int]recoveredObj, len(sp.objects))
	for _, o := range sp.objects {
		topByNum[o.num] = o
	}
	resolveTop := func(v types.Object) types.Object {
		for range maxNestDepth {
			r, ok := v.(types.IndirectRef)
			if !ok {
				return v
			}
			target, exists := topByNum[int(r.ObjectNumber)]
			if !exists || target.stream {
				return nil
			}
			v = target.value
		}
		return nil
	}

	budget := maxTotalDecode
	var unpacked []recoveredObj
	nextOrder := len(sp.objects)

	for _, o := range sp.objects {
		if !o.stream {
			continue
		}
		meta, ok := o.value.(types.Dict)
		if !ok || meta["Type"] != types.Name("ObjStm") {
			continue
		}
		decoded, err := decodeStreamBytes(meta, o.raw, resolveTop, &budget)
		if err != nil {
			addUnique(&sp.issues, fmt.Sprintf("could not decode object stream %d", o.num))
			continue
		}
		nVal, okN := resolveTop(meta["N"]).(types.Integer)
		firstVal, okF := resolveTop(meta["First"]).(types.Integer)
		if !okN || !okF || nVal < 1 || int(nVal) > maxXRefEntries || firstVal < 0 || int(firstVal) > len(decoded) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := work.visit(int(nVal)); err != nil {
			return err
		}
		c := cursor(decoded[:firstVal])
		body := decoded[firstVal:]
		type entry struct {
			num int
			at  int
		}
		entries := make([]entry, 0, nVal)
		valid := true
		for i := range int(nVal) {
			num, ok1 := c.uint()
			at, ok2 := c.uint()
			if !ok1 || num == 0 || num > maxObjNumber || !ok2 || at < 0 || at >= len(body) {
				valid = false
				break
			}
			if i > 0 && at < entries[i-1].at {
				valid = false
				break
			}
			entries = append(entries, entry{num: num, at: at})
		}
		if !valid || len(entries) == 0 {
			continue
		}
		for i, ent := range entries {
			end := len(body)
			if i+1 < len(entries) {
				end = entries[i+1].at
			}
			if end < ent.at {
				continue
			}
			chunk := body[ent.at:end]
			v, err := safeParseObject(&chunk, model.ValidationRelaxed)
			if err != nil {
				continue
			}
			unpacked = append(unpacked, recoveredObj{
				num:        ent.num,
				gen:        0,
				value:      v,
				stream:     false,
				offset:     o.offset,
				order:      nextOrder,
				fromObjStm: true,
			})
			nextOrder++
		}
	}
	sp.objects = append(sp.objects, unpacked...)
	return nil
}

func decodeStreamBytes(meta types.Dict, raw string, resolve func(types.Object) types.Object, budget *int) (string, error) {
	fl := resolve(meta["Filter"])
	if fl == nil {
		return raw, nil
	}
	filters, ok := fl.(types.Array)
	if !ok {
		filters = types.Array{fl}
	}
	p := resolve(meta["DecodeParms"])
	params, ok := p.(types.Array)
	if !ok && p != nil {
		params = types.Array{p}
	}
	if len(params) != 0 && len(params) != len(filters) {
		return "", errors.New("mismatched decode params")
	}
	s := types.StreamDict{Dict: meta, Raw: []byte(raw)}
	for i, f := range filters {
		fn, ok := resolve(f).(types.Name)
		if !ok {
			return "", errors.New("invalid filter name")
		}
		switch fn {
		case "FlateDecode", "LZWDecode", "ASCII85Decode", "ASCIIHexDecode", "RunLengthDecode":
		default:
			return "", fmt.Errorf("unsupported filter %q", fn)
		}
		var dp types.Dict
		if len(params) > 0 && params[i] != nil {
			var okDP bool
			dp, okDP = resolve(params[i]).(types.Dict)
			if !okDP {
				return "", errors.New("invalid decode params")
			}
		}
		s.FilterPipeline = append(s.FilterPipeline, types.PDFFilter{Name: string(fn), DecodeParms: dp})
	}
	limit := min(*budget, maxStreamDecode)
	if limit <= 0 {
		return "", errors.New("decode budget exhausted")
	}
	if err := safeDecodeStream(&s, int64(limit)); err != nil || len(s.Content) > limit {
		return "", errors.New("stream decode failed")
	}
	*budget -= len(s.Content)
	return string(s.Content), nil
}

func (sp *scannedPDF) checkIndirectLengths() {
	byNum := make(map[int]recoveredObj, len(sp.objects))
	for _, o := range sp.objects {
		byNum[o.num] = o
	}
	for i := range sp.objects {
		o := &sp.objects[i]
		if o.indirectLenRef == nil {
			continue
		}
		target, ok := byNum[int(o.indirectLenRef.ObjectNumber)]
		if !ok || target.stream {
			o.lengthFixed = true
			addUnique(&sp.issues, fmt.Sprintf("stream /Length references missing object %d", o.indirectLenRef.ObjectNumber))
			continue
		}
		n, ok := target.value.(types.Integer)
		if !ok || int(n) != len(o.raw) {
			o.lengthFixed = true
			addUnique(&sp.issues, fmt.Sprintf("stream /Length mismatch on object %d", o.num))
		}
	}
}

func (sp *scannedPDF) detectEncryptionAndSignatures() {
	for _, tr := range sp.trailers {
		if tr.dict["Encrypt"] != nil {
			sp.encrypted = true
			return
		}
	}
	byNum := make(map[int]recoveredObj, len(sp.objects))
	for _, o := range sp.objects {
		byNum[o.num] = o
	}
	var walk func(types.Object, int) bool
	walk = func(v types.Object, depth int) bool {
		if depth > maxNestDepth {
			return false
		}
		switch v := v.(type) {
		case types.Dict:
			if isSignatureDict(v) {
				return true
			}
			if permsObj := v["Perms"]; permsObj != nil {
				switch p := permsObj.(type) {
				case types.Dict:
					if hasSignaturePerms(p) {
						return true
					}
				case types.IndirectRef:
					if target, ok := byNum[int(p.ObjectNumber)]; ok {
						if pd, ok := target.value.(types.Dict); ok && hasSignaturePerms(pd) {
							return true
						}
					}
				}
			}
			for _, item := range v {
				if walk(item, depth+1) {
					return true
				}
			}
		case types.Array:
			for _, item := range v {
				if walk(item, depth+1) {
					return true
				}
			}
		}
		return false
	}
	for _, o := range sp.objects {
		if isEncryptionObject(o.value) {
			sp.encrypted = true
			return
		}
		if walk(o.value, 0) {
			sp.signed = true
		}
	}
}
