package pdfsign

import (
	"fmt"
	"maps"
	"math"
	"strconv"
	"strings"

	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"
)

const maxEntries = 1_000_000

type xentry struct {
	kind int // free, ordinary, or compressed
	pos  int // byte offset or object stream number
	aux  int // generation or member index
}

func (e xentry) generation() int {
	if e.kind == 2 {
		return 0
	}
	return e.aux
}

type document struct {
	src          string
	prev         int
	streamXRef   bool
	trailer      dict
	size         int
	entries      map[int]xentry
	objects      map[ref]indirect
	groups       map[int][]member
	loading      map[ref]bool
	decodeBudget int
}

func readDocument(src []byte) (*document, error) {
	d := &document{
		src: string(src), trailer: dict{}, decodeBudget: 256 << 20,
		entries: make(map[int]xentry), objects: make(map[ref]indirect),
		groups: make(map[int][]member), loading: make(map[ref]bool),
	}
	if len(src) < 9 || !strings.HasPrefix(d.src, "%PDF-") || src[5] < '0' || src[5] > '9' || src[6] != '.' || src[7] < '0' || src[7] > '9' || !strings.ContainsRune(white, rune(src[8])) {
		return nil, fmt.Errorf("reading PDF header: %w", ErrDamaged)
	}
	tail := strings.TrimRight(d.src, white)
	tail, ok := strings.CutSuffix(tail, "%%EOF")
	i := strings.LastIndex(tail, "startxref")
	if !ok || i < 0 {
		return nil, fmt.Errorf("reading final startxref: %w", ErrDamaged)
	}
	n, err := strconv.ParseUint(strings.Trim(tail[i+len("startxref"):], white), 10, 31)
	if err != nil {
		return nil, fmt.Errorf("reading final offset: %w", ErrDamaged)
	}
	d.prev = int(n)
	seen := map[int]bool{}
	for at := d.prev; ; {
		if at <= 0 || at >= len(src) || seen[at] {
			return nil, fmt.Errorf("following xref chain: %w", ErrDamaged)
		}
		seen[at] = true
		meta, entries, stream, err := d.section(at)
		if err != nil {
			return nil, fmt.Errorf("reading xref at %d: %w", at, err)
		}

		size, ok := meta["Size"].(integer)
		if !ok || size <= 0 || size >= math.MaxInt32 {
			return nil, ErrDamaged
		}
		if at == d.prev {
			d.size = int(size)
			d.streamXRef = stream
		}
		// In a hybrid file, entries in the supplemental stream override
		// placeholders in the same revision's table.
		if extra := meta["XRefStm"]; extra != nil {
			offset, ok := extra.(integer)
			if stream || !ok || offset <= 0 || int(offset) >= len(src) || seen[int(offset)] {
				return nil, ErrDamaged
			}
			seen[int(offset)] = true
			_, more, isStream, err := d.section(int(offset))
			if err != nil {
				return nil, err
			}
			if !isStream {
				return nil, ErrDamaged
			}

			maps.Copy(entries, more)
		}
		for id, e := range entries {
			if id >= int(size) || id >= d.size {
				return nil, ErrDamaged
			}
			if _, exists := d.entries[id]; !exists {
				d.entries[id] = e
			}
		}
		if len(d.entries) > maxEntries {
			return nil, ErrDamaged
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
		p, ok := meta["Prev"].(integer)
		if !ok {
			return nil, ErrDamaged
		}
		at = int(p)
	}
	if err := d.checkRefs(d.trailer); err != nil {
		return nil, fmt.Errorf("checking trailer references: %w", err)
	}
	for id, e := range d.entries {
		if e.kind == 0 {
			continue
		}
		o, err := d.load(reference(id, e.generation()))
		if err != nil {
			return nil, fmt.Errorf("reading object %d: %w", id, err)
		}
		if err := d.checkRefs(o.value); err != nil {
			return nil, fmt.Errorf("checking references in object %d: %w", id, err)
		}
	}
	return d, nil
}

func (d *document) section(at int) (dict, map[int]xentry, bool, error) {
	entries := map[int]xentry{}
	if !strings.HasPrefix(d.src[at:], "xref") {
		_, s, err := d.readIndirect(at)
		meta, ok := s.value.(dict)
		if err != nil || !ok || !s.stream || meta["Type"] != name("XRef") {
			return nil, nil, true, ErrDamaged
		}
		if meta["Encrypt"] != nil {
			return nil, nil, true, ErrEncrypted
		}
		raw, err := d.decode(s)
		if err != nil {
			return nil, nil, true, err
		}
		err = readXRefStream(meta, raw, entries)
		return meta, entries, true, err
	}
	c := cursor(d.src[at:])
	if c.token() != "xref" {
		return nil, nil, false, ErrDamaged
	}
	for {
		c.trim()
		if strings.HasPrefix(string(c), "trailer") {
			break
		}
		start, ok := c.uint()
		count, valid := c.uint()
		if !ok || !valid || count > math.MaxInt32-start || count > maxEntries-len(entries) {
			return nil, nil, false, ErrDamaged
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
				return nil, nil, false, ErrDamaged
			}
			if _, dup := entries[id]; dup || !ok || !valid || g > 65535 || (id == 0 && e.kind != 0) {
				return nil, nil, false, ErrDamaged
			}
			entries[id] = e
		}
	}
	if c.token() != "trailer" {
		return nil, nil, false, ErrDamaged
	}
	v, err := c.value()
	meta, ok := v.(dict)
	if !ok || err != nil {
		return nil, nil, false, ErrDamaged
	}
	if meta["Encrypt"] != nil {
		return nil, nil, false, ErrEncrypted
	}
	return meta, entries, false, nil
}

func readXRefStream(meta dict, raw string, entries map[int]xentry) error {
	limits := model.DefaultResourceLimits()
	limits.MaxXRefEntries = min(len(raw), maxEntries)
	limits.MaxObjectCount = math.MaxInt32 - 1
	if v := meta["Index"]; v != nil {
		if _, ok := v.(array); !ok {
			return ErrDamaged
		}
	}
	x, err := model.ParseXRefStreamDictWithLimits(&types.StreamDict{Dict: meta}, limits)
	if err != nil {
		return ErrDamaged
	}
	stride := 0
	for _, w := range x.W {
		if w > 8 {
			return ErrDamaged
		}
		stride += w
	}
	if stride == 0 || len(raw)%stride != 0 || len(raw)/stride != len(x.Objects) {
		return ErrDamaged
	}
	for _, id := range x.Objects {
		var fields [3]int
		if x.W[0] == 0 {
			fields[0] = 1
		}
		for k, width := range x.W {
			for _, b := range []byte(raw[:width]) {
				if fields[k] > math.MaxInt32>>8 {
					return ErrDamaged
				}
				fields[k] = fields[k]<<8 | int(b)
			}
			raw = raw[width:]
		}

		e := xentry{fields[0], fields[1], fields[2]}
		if _, dup := entries[id]; dup || e.kind > 2 || (e.kind != 2 && e.aux > 65535) || (id == 0 && e.kind != 0) {
			return ErrDamaged
		}
		entries[id] = e
	}
	return nil
}
