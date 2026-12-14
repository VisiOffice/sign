package pdfsign

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"maps"
	"math"
	"slices"
	"unicode/utf16"

	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"
)

// revision tracks only changed and new objects. Existing object numbers keep
// their generation; fresh numbers are allocated beyond the original /Size.
type revision struct {
	bytes.Buffer // appended bytes only
	original     []byte
	next         int
	offsets      map[int]xentry
}

func newRevision(src []byte, size int) *revision {
	r := &revision{original: src, next: size, offsets: map[int]xentry{}}
	r.WriteByte('\n')
	return r
}

func (r *revision) alloc() ref {
	id := reference(r.next, 0)
	r.next++
	return id
}

func (r *revision) offset() int { return len(r.original) + r.Len() }

func (r *revision) header(id ref) {
	r.offsets[int(id.ObjectNumber)] = xentry{1, r.offset(), int(id.GenerationNumber)}
	fmt.Fprintf(&r.Buffer, "%d %d obj\n", id.ObjectNumber, id.GenerationNumber)
}

func (r *revision) put(id ref, v object) {
	r.header(id)
	r.WriteString(v.PDFString())
	r.WriteString("\nendobj\n")
}

func (r *revision) add(v object) ref {
	id := r.alloc()
	r.put(id, v)
	return id
}

func (r *revision) writeStream(id ref, meta dict, data []byte) {
	r.header(id)
	meta["Length"] = integer(len(data))
	r.WriteString(meta.PDFString())
	r.WriteString("\nstream\n")
	r.Write(data)
	r.WriteString("\nendstream\nendobj\n")
}

func (r *revision) stream(meta dict, data []byte, compress bool) ref {
	if compress {
		var b bytes.Buffer
		z := zlib.NewWriter(&b)
		z.Write(data)
		z.Close()
		data = b.Bytes()
		meta["Filter"] = name("FlateDecode")
	}
	id := r.alloc()
	r.writeStream(id, meta, data)
	return id
}

func pdfText(s string) types.HexLiteral {
	units := utf16.Encode([]rune(s))
	data := []byte{0xfe, 0xff}
	for _, u := range units {
		data = binary.BigEndian.AppendUint16(data, u)
	}
	return types.NewHexLiteral(data)
}

func (r *revision) finish(d *document, producer string) ([]byte, error) {
	trailer := maps.Clone(d.trailer)
	info := dict{}
	if old := trailer["Info"]; old != nil {
		v, err := d.dictionary(old)
		if err != nil {
			return nil, err
		}
		info = maps.Clone(v)
	}
	if producer == "" {
		producer = "VisiSign"
	}
	info["Producer"] = pdfText(producer)
	trailer["Info"] = r.add(info)
	trailer["Prev"] = integer(d.prev)
	if v := trailer["ID"]; v != nil {
		ids, ok := v.(array)
		if !ok || len(ids) != 2 {
			return nil, ErrDamaged
		}
		h := sha256.New()
		h.Write(r.original)
		h.Write(r.Bytes())
		trailer["ID"] = array{ids[0], types.NewHexLiteral(h.Sum(nil)[:16])}
	}
	at := r.offset()
	var streamID ref
	if d.streamXRef {
		streamID = r.alloc()
		r.offsets[int(streamID.ObjectNumber)] = xentry{kind: 1, pos: at}
	} else {
		r.WriteString("xref\n")
	}
	if r.next >= math.MaxInt32 || len(d.entries)+(r.next-d.size) > maxEntries || at > math.MaxInt32 {
		return nil, fmt.Errorf("incremental revision exceeds PDF reader limits: %w", ErrDamaged)
	}
	trailer["Size"] = integer(r.next)
	var index array
	var data []byte
	ids := slices.Sorted(maps.Keys(r.offsets))
	for len(ids) > 0 {
		n := 1
		for n < len(ids) && ids[n] == ids[0]+n {
			n++
		}
		if d.streamXRef {
			index = append(index, integer(ids[0]), integer(n))
		} else {
			fmt.Fprintf(&r.Buffer, "%d %d\n", ids[0], n)
		}
		for _, id := range ids[:n] {
			e := r.offsets[id]
			if d.streamXRef {
				data = append(data, 1)
				data = binary.BigEndian.AppendUint64(data, uint64(e.pos))
				data = binary.BigEndian.AppendUint16(data, uint16(e.aux))
			} else {
				fmt.Fprintf(&r.Buffer, "%010d %05d n \n", e.pos, e.aux)
			}
		}
		ids = ids[n:]
	}
	if d.streamXRef {
		trailer["Type"] = name("XRef")
		trailer["W"] = array{integer(1), integer(8), integer(2)}
		trailer["Index"] = index
		r.writeStream(streamID, trailer, data)
	} else {
		fmt.Fprintf(&r.Buffer, "trailer\n%s\n", trailer.PDFString())
	}
	fmt.Fprintf(&r.Buffer, "startxref\n%d\n%%%%EOF\n", at)
	out := make([]byte, 0, r.offset())
	out = append(out, r.original...)
	return append(out, r.Bytes()...), nil
}
