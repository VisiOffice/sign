package pdfrepair

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"strconv"
	"strings"

	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/validate"
)

const (
	pdfWhite        = "\x00\t\n\f\r "
	pdfDelimiters   = "()<>[]{}/%"
	maxXRefEntries  = 1_000_000
	maxNestDepth    = 128
	maxStreamDecode = 32 << 20
	maxTotalDecode  = 128 << 20
)

var (
	errStrictDamaged = errors.New("strict structural error")
)

// safeParseObject wraps pdfcpu's object parser with panic recovery so
// adversarial or fuzzed inputs can never crash the caller.
func safeParseObject(s *string, mode int) (res types.Object, err error) {
	defer func() {
		if r := recover(); r != nil {
			res = nil
			err = fmt.Errorf("pdf parser panic: %v", r)
		}
	}()
	before := len(*s)
	v, err := model.ParseObjectWithPolicy(context.Background(), s, 0, mode, maxNestDepth)
	if err != nil || len(*s) >= before {
		if err == nil {
			err = errStrictDamaged
		}
		return nil, err
	}
	return v.Object, nil
}

// safeDecodeStream wraps pdfcpu's stream decoding with panic recovery and memory limits.
func safeDecodeStream(sd *types.StreamDict, limit int64) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("pdf decode panic: %v", r)
		}
	}()
	return sd.DecodeWithLimit(limit)
}

// safePDFCPURead wraps pdfcpu.Read with panic recovery.
func safePDFCPURead(ctx context.Context, data []byte, conf *model.Configuration) (doc *model.Context, err error) {
	defer func() {
		if r := recover(); r != nil {
			doc = nil
			err = fmt.Errorf("pdfcpu read panic: %v", r)
		}
	}()
	return pdfcpu.Read(ctx, bytes.NewReader(data), conf)
}

// safePDFCPUValidate wraps validate.XRefTable with panic recovery.
func safePDFCPUValidate(ctx context.Context, doc *model.Context) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("pdfcpu validate panic: %v", r)
		}
	}()
	return validate.XRefTable(ctx, doc)
}

// safePDFCPUPageBoundaries wraps doc.PageBoundaries with panic recovery.
func safePDFCPUPageBoundaries(ctx context.Context, doc *model.Context) (boxes []model.PageBoundaries, err error) {
	defer func() {
		if r := recover(); r != nil {
			boxes = nil
			err = fmt.Errorf("pdfcpu page boundaries panic: %v", r)
		}
	}()
	return doc.PageBoundaries(ctx, nil)
}

// cursor scans PDF framing tokens while delegating values to pdfcpu.
type cursor string

func (c *cursor) trim() {
	s := strings.TrimLeft(string(*c), pdfWhite)
	for strings.HasPrefix(s, "%") {
		i := strings.IndexAny(s, "\r\n")
		if i < 0 {
			s = ""
			break
		}
		s = strings.TrimLeft(s[i:], pdfWhite)
	}
	*c = cursor(s)
}

func (c *cursor) token() string {
	c.trim()
	s := string(*c)
	i := strings.IndexAny(s, pdfWhite+pdfDelimiters)
	if i < 0 {
		i = len(s)
	}
	*c = cursor(s[i:])
	return s[:i]
}

func (c *cursor) uint() (int, bool) {
	s := c.token()
	n, err := strconv.ParseUint(s, 10, 31)
	return int(n), err == nil
}

func (c *cursor) value(mode int) (types.Object, error) {
	s := string(*c)
	v, err := safeParseObject(&s, mode)
	if err != nil {
		return nil, err
	}
	*c = cursor(s)
	return v, nil
}

type xentry struct {
	kind int // 0=free, 1=ordinary, 2=compressed
	pos  int // byte offset or object stream number
	aux  int // generation or member index
}

func (e xentry) generation() int {
	if e.kind == 2 {
		return 0
	}
	return e.aux
}

type strictIndirect struct {
	value  types.Object
	stream bool
	raw    string
}

type objStmMember struct {
	number int
	body   string
}

type strictDoc struct {
	src          string
	prev         int
	streamXRef   bool
	trailer      types.Dict
	size         int
	entries      map[int]xentry
	objects      map[types.IndirectRef]strictIndirect
	groups       map[int][]objStmMember
	loading      map[types.IndirectRef]bool
	decodeBudget int
}

func makeRef(n, gen int) types.IndirectRef {
	return *types.NewIndirectRef(n, gen)
}

func hasValidHeaderAtStart(src []byte) bool {
	return len(src) >= 9 &&
		bytes.HasPrefix(src, []byte("%PDF-")) &&
		src[5] >= '0' && src[5] <= '9' &&
		src[6] == '.' &&
		src[7] >= '0' && src[7] <= '9' &&
		strings.ContainsRune(pdfWhite, rune(src[8]))
}

// strictCheck mirrors internal/pdfsign's strict structural rules plus
// encryption and digital signature detection. It returns:
//   - pageCount, issue message (empty if sound), or a sentinel error (ErrEncrypted/ErrSigned).
func strictCheck(ctx context.Context, pdf []byte, budget *workBudget) (int, string, error) {
	if !hasValidHeaderAtStart(pdf) {
		if idx := bytes.Index(pdf, []byte("%PDF-")); idx > 0 {
			return 0, fmt.Sprintf("leading %d junk bytes before %%PDF- header", idx), nil
		}
		return 0, "invalid or missing PDF header at start of file", nil
	}
	d := &strictDoc{
		src:          string(pdf),
		trailer:      types.Dict{},
		decodeBudget: maxTotalDecode,
		entries:      make(map[int]xentry),
		objects:      make(map[types.IndirectRef]strictIndirect),
		groups:       make(map[int][]objStmMember),
		loading:      make(map[types.IndirectRef]bool),
	}

	tail := strings.TrimRight(d.src, pdfWhite)
	tail, hasEOF := strings.CutSuffix(tail, "%%EOF")
	if !hasEOF {
		if strings.Contains(d.src, "%%EOF") {
			return 0, "trailing data found after %%EOF", nil
		}
		return 0, "missing %%EOF marker at end of file", nil
	}
	startIdx := strings.LastIndex(tail, "startxref")
	if startIdx < 0 {
		return 0, "missing startxref marker", nil
	}
	n, err := strconv.ParseUint(strings.Trim(tail[startIdx+len("startxref"):], pdfWhite), 10, 31)
	if err != nil {
		return 0, "invalid startxref offset", nil
	}
	d.prev = int(n)
	seen := map[int]bool{}
	for at := d.prev; ; {
		if err := ctx.Err(); err != nil {
			return 0, "", err
		}
		if len(seen) >= maxRevisionCandidates {
			return 0, "", ErrBudget
		}
		if at <= 0 || at >= len(pdf) || seen[at] {
			return 0, "invalid cross-reference offset or cycle in xref chain", nil
		}
		seen[at] = true
		meta, entries, stream, err := d.section(at, budget)
		if errors.Is(err, ErrBudget) || errors.Is(err, ErrEncrypted) {
			return 0, "", err
		}
		if err != nil {
			return 0, "corrupt or truncated cross-reference section", nil
		}
		size, ok := meta["Size"].(types.Integer)
		if !ok || size <= 0 || size >= math.MaxInt32 {
			return 0, "invalid or missing trailer /Size", nil
		}
		if at == d.prev {
			d.size = int(size)
			d.streamXRef = stream
		}
		if extra := meta["XRefStm"]; extra != nil {
			offset, ok := extra.(types.Integer)
			if stream || !ok || offset <= 0 || int(offset) >= len(pdf) || seen[int(offset)] {
				return 0, "invalid hybrid /XRefStm offset", nil
			}
			seen[int(offset)] = true
			_, more, isStream, err := d.section(int(offset), budget)
			if errors.Is(err, ErrBudget) || errors.Is(err, ErrEncrypted) {
				return 0, "", err
			}
			if err != nil || !isStream {
				return 0, "corrupt hybrid /XRefStm section", nil
			}
			maps.Copy(entries, more)
		}
		for id, e := range entries {
			if id >= int(size) || id >= d.size {
				return 0, "cross-reference entry exceeds trailer /Size", nil
			}
			if _, exists := d.entries[id]; !exists {
				d.entries[id] = e
			}
		}
		if len(d.entries) > maxXRefEntries {
			return 0, "cross-reference table exceeds object limit", nil
		}
		for k, v := range meta {
			switch k {
			case "Prev", "XRefStm", "Size":
				continue
			case "Type", "W", "Index", "Length", "Filter", "DecodeParms", "DL":
				if stream {
					continue
				}
			}
			if _, exists := d.trailer[k]; !exists {
				d.trailer[k] = v
			}
		}
		if meta["Prev"] == nil {
			break
		}
		p, ok := meta["Prev"].(types.Integer)
		if !ok {
			return 0, "invalid /Prev pointer in trailer", nil
		}
		at = int(p)
	}

	if d.trailer["Encrypt"] != nil {
		return 0, "", ErrEncrypted
	}

	// Check trailer references and load every live object.
	if err := d.checkRefs(d.trailer, 0); err != nil {
		return 0, "trailer references a missing or invalid object", nil
	}
	for id, e := range d.entries {
		if e.kind == 0 {
			continue
		}
		r := makeRef(id, e.generation())
		o, err := d.load(r)
		if err != nil {
			return 0, fmt.Sprintf("object %d could not be read at its cross-reference location", id), nil
		}
		if isEncryptionObject(o.value) {
			return 0, "", ErrEncrypted
		}
		if d.containsSignature(o.value, 0) {
			return 0, "", ErrSigned
		}
		if err := d.checkRefs(o.value, 0); err != nil {
			return 0, fmt.Sprintf("object %d references a missing or mismatched object", id), nil
		}
	}

	pageCount, err := d.validatePages()
	if err != nil {
		return 0, "page tree is invalid or incomplete", nil
	}
	if pageCount == 0 {
		return 0, "document has no pages", nil
	}

	// Check pdfcpu compatibility (matching internal/pdfsign/seal and internal/envelope).
	if err := checkPDFCPUCompat(ctx, pdf); err != nil {
		if errors.Is(err, ErrEncrypted) || errors.Is(err, ErrSigned) {
			return 0, "", err
		}
		return 0, err.Error(), nil
	}

	return pageCount, "", nil
}

func checkPDFCPUCompat(ctx context.Context, pdf []byte) error {

	// 1. Strict read matching internal/pdfsign/seal.openRevision.
	strictConf := model.NewStatelessConfiguration()
	strictConf.Offline = true
	strictConf.Cmd = model.ADDSIGNATURE
	strictConf.ValidationMode = model.ValidationStrict
	strictConf.WriteObjectStream = false
	doc, err := safePDFCPURead(ctx, pdf, strictConf)
	if errors.Is(err, pdfcpu.ErrEncrypted) || (doc != nil && doc.Encrypt != nil) {
		return ErrEncrypted
	}
	if err != nil {
		return errors.New("PDF failed strict cross-reference or object parsing")
	}
	if hasSignedPDFCPUSignature(doc) {
		return ErrSigned
	}
	prev := doc.Write.OffsetPrevXRef
	if prev == nil || *prev <= 0 || *prev >= int64(len(pdf)) || doc.Read.RepairOffset != 0 {
		return errors.New("cross-reference offset required parser repair")
	}
	cat, err := doc.Catalog()
	if err != nil || cat == nil {
		return errors.New("missing PDF document catalog")
	}
	if err := doc.EnsurePageCount(); err != nil || doc.PageCount <= 0 {
		return errors.New("PDF page count could not be determined")
	}

	// 2. Relaxed validation and page boundaries matching internal/envelope/documents.go.
	relConf := model.NewStatelessConfiguration()
	relConf.Offline = true
	relConf.Cmd = model.ADDSIGNATURE
	docRel, err := safePDFCPURead(ctx, pdf, relConf)
	if errors.Is(err, pdfcpu.ErrEncrypted) || (docRel != nil && docRel.Encrypt != nil) {
		return ErrEncrypted
	}
	if err != nil {
		return errors.New("PDF failed parser validation")
	}
	if hasSignedPDFCPUSignature(docRel) {
		return ErrSigned
	}
	if err := safePDFCPUValidate(ctx, docRel); err != nil {
		return errors.New("PDF structure failed validation")
	}
	if hasSignedPDFCPUSignature(docRel) {
		return ErrSigned
	}
	boxes, err := safePDFCPUPageBoundaries(ctx, docRel)
	if err != nil || len(boxes) == 0 {
		return errors.New("PDF page boundaries could not be read")
	}
	for _, b := range boxes {
		r := b.CropBox()
		if r == nil {
			return errors.New("PDF has a missing page box")
		}
		w, h := r.Width(), r.Height()
		if b.Rot%180 != 0 {
			w, h = h, w
		}
		if !(w > 0 && h > 0) || math.IsInf(w, 0) || math.IsInf(h, 0) || math.IsNaN(w) || math.IsNaN(h) {
			return errors.New("PDF has invalid page dimensions")
		}
	}
	return nil
}

func (d *strictDoc) section(at int, budget *workBudget) (types.Dict, map[int]xentry, bool, error) {
	entries := map[int]xentry{}
	if !strings.HasPrefix(d.src[at:], "xref") {
		_, s, err := d.readIndirect(at)
		if err != nil {
			return nil, nil, true, err
		}
		meta, ok := s.value.(types.Dict)
		if !ok || !s.stream || meta["Type"] != types.Name("XRef") {
			return nil, nil, true, errStrictDamaged
		}
		if meta["Encrypt"] != nil {
			return nil, nil, true, ErrEncrypted
		}
		raw, err := d.decode(s)
		if err != nil {
			return nil, nil, true, err
		}
		err = readXRefStream(meta, raw, entries, budget)
		return meta, entries, true, err
	}
	c := cursor(d.src[at:])
	if c.token() != "xref" {
		return nil, nil, false, errStrictDamaged
	}
	for {
		c.trim()
		if strings.HasPrefix(string(c), "trailer") {
			break
		}
		start, ok := c.uint()
		count, valid := c.uint()
		if !ok || !valid || count > math.MaxInt32-start || count > maxXRefEntries-len(entries) {
			return nil, nil, false, errStrictDamaged
		}
		if err := budget.visit(count); err != nil {
			return nil, nil, false, err
		}
		for id := start; id < start+count; id++ {
			p, ok := c.uint()
			g, valid := c.uint()
			e := xentry{pos: p, aux: g}
			switch c.token() {
			case "f":
			case "n":
				e.kind = 1
			default:
				return nil, nil, false, errStrictDamaged
			}
			if _, dup := entries[id]; dup || !ok || !valid || g > 65535 || (id == 0 && e.kind != 0) {
				return nil, nil, false, errStrictDamaged
			}
			entries[id] = e
		}
	}
	if c.token() != "trailer" {
		return nil, nil, false, errStrictDamaged
	}
	v, err := c.value(model.ValidationStrict)
	meta, ok := v.(types.Dict)
	if !ok || err != nil {
		return nil, nil, false, errStrictDamaged
	}
	if meta["Encrypt"] != nil {
		return nil, nil, false, ErrEncrypted
	}
	return meta, entries, false, nil
}

func readXRefStream(meta types.Dict, raw string, entries map[int]xentry, budget *workBudget) error {
	limits := model.DefaultResourceLimits()
	limits.MaxXRefEntries = min(len(raw), maxXRefEntries)
	limits.MaxObjectCount = math.MaxInt32 - 1
	if v := meta["Index"]; v != nil {
		if _, ok := v.(types.Array); !ok {
			return errStrictDamaged
		}
	}
	x, err := model.ParseXRefStreamDictWithLimits(&types.StreamDict{Dict: meta}, limits)
	if err != nil {
		return errStrictDamaged
	}
	stride := 0
	for _, w := range x.W {
		if w > 8 {
			return errStrictDamaged
		}
		stride += w
	}
	if stride == 0 || len(raw)%stride != 0 || len(raw)/stride != len(x.Objects) {
		return errStrictDamaged
	}
	if err := budget.visit(len(x.Objects)); err != nil {
		return err
	}
	for _, id := range x.Objects {
		var fields [3]int
		if x.W[0] == 0 {
			fields[0] = 1
		}
		for k, width := range x.W {
			for _, b := range []byte(raw[:width]) {
				if fields[k] > math.MaxInt32>>8 {
					return errStrictDamaged
				}
				fields[k] = fields[k]<<8 | int(b)
			}
			raw = raw[width:]
		}
		e := xentry{fields[0], fields[1], fields[2]}
		if _, dup := entries[id]; dup || e.kind > 2 || (e.kind != 2 && e.aux > 65535) || (id == 0 && e.kind != 0) {
			return errStrictDamaged
		}
		entries[id] = e
	}
	return nil
}

func (d *strictDoc) readIndirect(offset int) (types.IndirectRef, strictIndirect, error) {
	if offset < 0 || offset >= len(d.src) || d.src[offset] < '0' || d.src[offset] > '9' {
		return types.IndirectRef{}, strictIndirect{}, errStrictDamaged
	}
	c := cursor(d.src[offset:])
	n, ok := c.uint()
	gen, okGen := c.uint()
	if !ok || n == 0 || !okGen || gen > 65535 || c.token() != "obj" {
		return types.IndirectRef{}, strictIndirect{}, errStrictDamaged
	}
	v, err := c.value(model.ValidationStrict)
	if err != nil {
		return types.IndirectRef{}, strictIndirect{}, err
	}
	o := strictIndirect{value: v}
	end := c.token()
	if end == "stream" {
		dic, ok := v.(types.Dict)
		if !ok {
			return types.IndirectRef{}, strictIndirect{}, errStrictDamaged
		}
		s := string(c)
		switch {
		case strings.HasPrefix(s, "\r\n"):
			s = s[2:]
		case strings.HasPrefix(s, "\n"), strings.HasPrefix(s, "\r"):
			s = s[1:]
		default:
			return types.IndirectRef{}, strictIndirect{}, errStrictDamaged
		}
		length, err := d.resolve(dic["Length"])
		i, ok := length.(types.Integer)
		if err != nil || !ok || i < 0 || int(i) > len(s) {
			return types.IndirectRef{}, strictIndirect{}, errStrictDamaged
		}
		o.stream, o.raw = true, s[:i]
		c = cursor(s[i:])
		if c.token() != "endstream" {
			return types.IndirectRef{}, strictIndirect{}, errStrictDamaged
		}
		end = c.token()
	}
	if end != "endobj" {
		return types.IndirectRef{}, strictIndirect{}, errStrictDamaged
	}
	return makeRef(n, gen), o, nil
}

func (d *strictDoc) resolve(o types.Object) (types.Object, error) {
	for range maxNestDepth {
		r, ok := o.(types.IndirectRef)
		if !ok {
			return o, nil
		}
		v, err := d.load(r)
		if err != nil {
			return nil, err
		}
		if v.stream {
			return nil, errStrictDamaged
		}
		o = v.value
	}
	return nil, errStrictDamaged
}

func (d *strictDoc) dictionary(o types.Object) (types.Dict, error) {
	v, err := d.resolve(o)
	dic, ok := v.(types.Dict)
	if err != nil || !ok {
		return nil, errStrictDamaged
	}
	return dic, nil
}

func (d *strictDoc) load(r types.IndirectRef) (strictIndirect, error) {
	e, ok := d.entries[int(r.ObjectNumber)]
	if !ok || e.kind == 0 || e.generation() != int(r.GenerationNumber) {
		return strictIndirect{}, errStrictDamaged
	}
	if obj, ok := d.objects[r]; ok {
		return obj, nil
	}
	if d.loading[r] || len(d.loading) >= maxNestDepth {
		return strictIndirect{}, errStrictDamaged
	}
	d.loading[r] = true
	defer delete(d.loading, r)
	var v strictIndirect
	var err error
	if e.kind == 1 {
		var id types.IndirectRef
		id, v, err = d.readIndirect(e.pos)
		if id != r {
			return strictIndirect{}, errStrictDamaged
		}
	} else {
		v.value, err = d.compressedObject(int(r.ObjectNumber), e)
	}
	if err != nil {
		return strictIndirect{}, err
	}
	d.objects[r] = v
	return v, nil
}

func (d *strictDoc) compressedObject(n int, e xentry) (types.Object, error) {
	members, ok := d.groups[e.pos]
	if !ok {
		if d.entries[e.pos].kind != 1 {
			return nil, errStrictDamaged
		}
		group, err := d.load(makeRef(e.pos, 0))
		if err != nil {
			return nil, err
		}
		meta, ok := group.value.(types.Dict)
		if !ok || !group.stream || meta["Type"] != types.Name("ObjStm") {
			return nil, errStrictDamaged
		}
		raw, err := d.decode(group)
		if err != nil {
			return nil, err
		}
		nValue, err := d.resolve(meta["N"])
		if err != nil {
			return nil, err
		}
		firstValue, err := d.resolve(meta["First"])
		if err != nil {
			return nil, err
		}
		count, ok := nValue.(types.Integer)
		first, okFirst := firstValue.(types.Integer)
		if !ok || !okFirst || first < 0 || int(first) > len(raw) || count < 1 || count > maxXRefEntries || count > first/3+1 {
			return nil, errStrictDamaged
		}
		c := cursor(raw[:first])
		body := raw[first:]
		members = make([]objStmMember, 0, count)
		last := 0
		for i := range int(count) {
			num, ok := c.uint()
			at, valid := c.uint()
			if !ok || num == 0 || !valid || at >= len(body) || (i > 0 && at <= last) {
				return nil, errStrictDamaged
			}
			if i > 0 {
				members[i-1].body = body[last:at]
			}
			members = append(members, objStmMember{number: num})
			last = at
		}
		c.trim()
		if c != "" {
			return nil, errStrictDamaged
		}
		members[len(members)-1].body = body[last:]
		d.groups[e.pos] = members
	}
	if e.aux >= len(members) || members[e.aux].number != n {
		return nil, errStrictDamaged
	}
	c := cursor(members[e.aux].body)
	v, err := c.value(model.ValidationStrict)
	c.trim()
	if err != nil || c != "" {
		return nil, errStrictDamaged
	}
	return v, nil
}

func (d *strictDoc) decode(o strictIndirect) (string, error) {
	meta := o.value.(types.Dict)
	fl, err := d.resolve(meta["Filter"])
	if err != nil {
		return "", err
	}
	if fl == nil {
		return o.raw, nil
	}
	filters, ok := fl.(types.Array)
	if !ok {
		filters = types.Array{fl}
	}
	p, err := d.resolve(meta["DecodeParms"])
	if err != nil {
		return "", err
	}
	params, ok := p.(types.Array)
	if !ok && p != nil {
		params = types.Array{p}
	}
	if len(params) != 0 && len(params) != len(filters) {
		return "", errStrictDamaged
	}
	s := types.StreamDict{Dict: meta, Raw: []byte(o.raw)}
	for i, f := range filters {
		resolved, err := d.resolve(f)
		if err != nil {
			return "", err
		}
		fn, _ := resolved.(types.Name)
		switch fn {
		case "FlateDecode", "LZWDecode", "ASCII85Decode", "ASCIIHexDecode", "RunLengthDecode":
		default:
			return "", errStrictDamaged
		}
		var dp types.Dict
		if len(params) > 0 && params[i] != nil {
			dp, err = d.dictionary(params[i])
			if err != nil {
				return "", err
			}
		}
		s.FilterPipeline = append(s.FilterPipeline, types.PDFFilter{Name: string(fn), DecodeParms: dp})
	}
	limit := min(d.decodeBudget, maxStreamDecode)
	if limit <= 0 || safeDecodeStream(&s, int64(limit)) != nil || len(s.Content) > limit {
		return "", errStrictDamaged
	}
	d.decodeBudget -= len(s.Content)
	return string(s.Content), nil
}

func (d *strictDoc) checkRefs(v types.Object, depth int) error {
	if depth > maxNestDepth {
		return errStrictDamaged
	}
	switch v := v.(type) {
	case types.IndirectRef:
		e, ok := d.entries[int(v.ObjectNumber)]
		if !ok || e.kind == 0 || e.generation() != int(v.GenerationNumber) {
			return errStrictDamaged
		}
	case types.Dict:
		for _, item := range v {
			if err := d.checkRefs(item, depth+1); err != nil {
				return err
			}
		}
	case types.Array:
		for _, item := range v {
			if err := d.checkRefs(item, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func (d *strictDoc) containsSignature(v types.Object, depth int) bool {
	if depth > maxNestDepth {
		return false
	}
	switch v := v.(type) {
	case types.Dict:
		if isSignatureDict(v) {
			return true
		}
		if permsObj := v["Perms"]; permsObj != nil {
			if perms, err := d.dictionary(permsObj); err == nil && hasSignaturePerms(perms) {
				return true
			}
		}
		for _, item := range v {
			if d.containsSignature(item, depth+1) {
				return true
			}
		}
	case types.Array:
		for _, item := range v {
			if d.containsSignature(item, depth+1) {
				return true
			}
		}
	}
	return false
}

type strictPageAttrs struct {
	media, crop, rotate, resources types.Object
}

func (d *strictDoc) validatePages() (int, error) {
	rootID, ok := d.trailer["Root"].(types.IndirectRef)
	if !ok {
		return 0, errStrictDamaged
	}
	root, err := d.dictionary(rootID)
	if err != nil || root["Type"] != types.Name("Catalog") {
		return 0, errStrictDamaged
	}
	count := 0
	seen := map[types.IndirectRef]bool{}
	var walk func(types.Object, types.IndirectRef, strictPageAttrs, int) error
	walk = func(o types.Object, parent types.IndirectRef, a strictPageAttrs, depth int) error {
		id, ok := o.(types.IndirectRef)
		if !ok || seen[id] || depth > maxNestDepth {
			return errStrictDamaged
		}
		seen[id] = true
		v, err := d.dictionary(id)
		if err != nil || (depth > 0 && v["Parent"] != parent) {
			return errStrictDamaged
		}
		if v["MediaBox"] != nil {
			a.media = v["MediaBox"]
		}
		if v["CropBox"] != nil {
			a.crop = v["CropBox"]
		}
		if v["Rotate"] != nil {
			a.rotate = v["Rotate"]
		}
		if v["Resources"] != nil {
			a.resources = v["Resources"]
		}
		switch v["Type"] {
		case types.Name("Pages"):
			k, err := d.resolve(v["Kids"])
			kids, ok := k.(types.Array)
			if err != nil || !ok {
				return errStrictDamaged
			}
			before := count
			for _, kid := range kids {
				if err := walk(kid, id, a, depth+1); err != nil {
					return err
				}
			}
			declared, err := d.resolve(v["Count"])
			if err != nil || declared != types.Integer(count-before) {
				return errStrictDamaged
			}
		case types.Name("Page"):
			if depth == 0 {
				return errStrictDamaged
			}
			if err := d.checkGeometry(a); err != nil {
				return err
			}
			if a.resources != nil {
				if _, err := d.dictionary(a.resources); err != nil {
					return err
				}
			}
			if err := d.checkContents(v["Contents"]); err != nil {
				return err
			}
			count++
		default:
			return errStrictDamaged
		}
		return nil
	}
	if err := walk(root["Pages"], types.IndirectRef{}, strictPageAttrs{}, 0); err != nil {
		return 0, err
	}
	return count, nil
}

func (d *strictDoc) checkBox(o types.Object) ([4]float64, error) {
	var r [4]float64
	v, err := d.resolve(o)
	a, ok := v.(types.Array)
	if err != nil || !ok || len(a) != 4 {
		return r, errStrictDamaged
	}
	for i, item := range a {
		v, err := d.resolve(item)
		if err != nil {
			return r, err
		}
		switch n := v.(type) {
		case types.Integer:
			r[i] = float64(n)
		case types.Float:
			r[i] = float64(n)
		default:
			return r, errStrictDamaged
		}
		if math.IsNaN(r[i]) || math.IsInf(r[i], 0) {
			return r, errStrictDamaged
		}
	}
	if r[0] > r[2] {
		r[0], r[2] = r[2], r[0]
	}
	if r[1] > r[3] {
		r[1], r[3] = r[3], r[1]
	}
	return r, nil
}

func (d *strictDoc) checkGeometry(a strictPageAttrs) error {
	b, err := d.checkBox(a.media)
	if err != nil || b[0] >= b[2] || b[1] >= b[3] {
		return errStrictDamaged
	}
	if a.crop != nil {
		c, err := d.checkBox(a.crop)
		if err != nil {
			return err
		}
		clip := [4]float64{max(b[0], c[0]), max(b[1], c[1]), min(b[2], c[2]), min(b[3], c[3])}
		if clip[0] < clip[2] && clip[1] < clip[3] {
			b = clip
		}
	}
	w, h := b[2]-b[0], b[3]-b[1]
	if w <= 0 || h <= 0 || math.IsInf(w+h, 0) {
		return errStrictDamaged
	}
	if a.rotate != nil {
		v, err := d.resolve(a.rotate)
		n, ok := v.(types.Integer)
		if err != nil || !ok {
			return errStrictDamaged
		}
		rot := (int(n)%360 + 360) % 360
		if rot%90 != 0 {
			return errStrictDamaged
		}
	}
	return nil
}

func (d *strictDoc) checkContents(o types.Object) error {
	if o == nil {
		return nil
	}
	if id, ok := o.(types.IndirectRef); ok {
		v, err := d.load(id)
		if err != nil {
			return err
		}
		if v.stream {
			return nil
		}
		o = v.value
		if o == nil {
			return nil
		}
	}
	items, ok := o.(types.Array)
	if !ok {
		return errStrictDamaged
	}
	for _, s := range items {
		id, ok := s.(types.IndirectRef)
		if !ok {
			return errStrictDamaged
		}
		v, err := d.load(id)
		if err != nil || !v.stream {
			return errStrictDamaged
		}
	}
	return nil
}

// isSignatureDict reports whether d represents a populated digital signature
// dictionary or a signed signature form field (an unsigned placeholder field
// with /FT /Sig and no /V is NOT treated as an existing signature).
func isSignatureDict(d types.Dict) bool {
	if d == nil {
		return false
	}
	if t, ok := d["Type"].(types.Name); ok {
		if t == "Sig" || t == "DocTimeStamp" {
			return true
		}
	}
	if d["ByteRange"] != nil && d["Contents"] != nil {
		return true
	}
	if sf, ok := d["SubFilter"].(types.Name); ok && d["Contents"] != nil {
		switch sf {
		case "adbe.pkcs7.detached", "adbe.pkcs7.sha1", "adbe.x509.rsa_sha1",
			"ETSI.CAdES.detached", "ETSI.RFC3161":
			return true
		}
	}
	if ft, ok := d["FT"].(types.Name); ok && ft == "Sig" && d["V"] != nil {
		return true
	}
	return false
}

func hasSignaturePerms(perms types.Dict) bool {
	if perms == nil {
		return false
	}
	return perms["DocMDP"] != nil || perms["UR"] != nil || perms["UR3"] != nil
}

func hasSignedPDFCPUSignature(doc *model.Context) bool {
	if doc == nil {
		return false
	}
	if doc.URSignature != nil {
		return true
	}
	for _, sigs := range doc.Signatures {
		for _, sig := range sigs {
			if sig.Signed {
				return true
			}
		}
	}
	return false
}

func isEncryptionObject(v types.Object) bool {
	d, ok := v.(types.Dict)
	if !ok || d == nil {
		return false
	}
	if f, ok := d["Filter"].(types.Name); ok {
		if f == "Standard" || f == "Adobe.PubSec" {
			if _, hasV := d["V"].(types.Integer); hasV && (d["O"] != nil || d["U"] != nil || d["CF"] != nil) {
				return true
			}
		}
	}
	return false
}
