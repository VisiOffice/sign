// PDF values are parsed and serialized by pdfcpu. Only structural streams
// (xref and object streams) need decoding; page content and images stay opaque.
package pdfsign

import (
	"context"
	"strconv"
	"strings"

	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"
)

type (
	object  = types.Object
	dict    = types.Dict
	array   = types.Array
	ref     = types.IndirectRef
	integer = types.Integer
	name    = types.Name
)

func reference(n, gen int) ref { return *types.NewIndirectRef(n, gen) }

const white = "\x00\t\n\f\r "

// cursor scans only the framing around PDF values (object headers, stream
// boundaries and xref records). PDF strings, arrays and dictionaries are
// consumed as complete values, so their contents never become framing.
type cursor string

func (c *cursor) trim() {
	s := strings.TrimLeft(string(*c), white)
	for strings.HasPrefix(s, "%") {
		i := strings.IndexAny(s, "\r\n")
		if i < 0 {
			s = ""
			break
		}
		s = strings.TrimLeft(s[i:], white)
	}
	*c = cursor(s)
}

func (c *cursor) token() string {
	c.trim()
	s := string(*c)
	i := strings.IndexAny(s, white+"()<>[]{}/%")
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

func (c *cursor) value() (object, error) {
	s := string(*c)
	v, err := model.ParseObjectWithPolicy(context.Background(), &s, 0, model.ValidationStrict, 128)
	if err != nil || len(s) >= len(*c) {
		return nil, ErrDamaged
	}
	*c = cursor(s)
	return v.Object, nil
}

type indirect struct {
	value object
	// stream distinguishes a zero-length stream from a plain dictionary.
	stream bool
	raw    string
}

func (d *document) readIndirect(offset int) (ref, indirect, error) {
	if offset < 0 || offset >= len(d.src) || d.src[offset] < '0' || d.src[offset] > '9' {
		return ref{}, indirect{}, ErrDamaged
	}
	c := cursor(d.src[offset:])
	n, ok := c.uint()
	gen, okGen := c.uint()
	if !ok || n == 0 || !okGen || gen > 65535 || c.token() != "obj" {
		return ref{}, indirect{}, ErrDamaged
	}
	v, err := c.value()
	if err != nil {
		return ref{}, indirect{}, err
	}
	o := indirect{value: v}
	end := c.token()
	if end == "stream" {
		dic, ok := v.(dict)
		if !ok {
			return ref{}, indirect{}, ErrDamaged
		}
		s := string(c)
		switch {
		case strings.HasPrefix(s, "\r\n"):
			s = s[2:]
		case strings.HasPrefix(s, "\n"), strings.HasPrefix(s, "\r"):
			s = s[1:]
		default:
			return ref{}, indirect{}, ErrDamaged
		}
		length, err := d.resolve(dic["Length"])
		i, ok := length.(integer)
		if err != nil || !ok || i < 0 || int(i) > len(s) {
			return ref{}, indirect{}, ErrDamaged
		}
		o.stream, o.raw = true, s[:i]
		c = cursor(s[i:])
		if c.token() != "endstream" {
			return ref{}, indirect{}, ErrDamaged
		}
		end = c.token()
	}
	if end != "endobj" {
		return ref{}, indirect{}, ErrDamaged
	}
	return reference(n, gen), o, nil
}

func (d *document) resolve(o object) (object, error) {
	for range 128 {
		r, ok := o.(ref)
		if !ok {
			return o, nil
		}
		v, err := d.load(r)
		if err != nil {
			return nil, err
		}
		if v.stream {
			return nil, ErrDamaged
		}
		o = v.value
	}
	return nil, ErrDamaged
}

func (d *document) dictionary(o object) (dict, error) {
	v, err := d.resolve(o)
	dic, ok := v.(dict)
	if err != nil || !ok {
		return nil, ErrDamaged
	}
	return dic, nil
}

func (d *document) load(r ref) (indirect, error) {
	e, ok := d.entries[int(r.ObjectNumber)]
	if !ok || e.kind == 0 || e.generation() != int(r.GenerationNumber) {
		return indirect{}, ErrDamaged
	}
	if obj, ok := d.objects[r]; ok {
		return obj, nil
	}
	if d.loading[r] || len(d.loading) >= 128 {
		return indirect{}, ErrDamaged
	}
	d.loading[r] = true
	defer delete(d.loading, r)
	var v indirect
	var err error
	if e.kind == 1 {
		var id ref
		id, v, err = d.readIndirect(e.pos)
		if id != r {
			return indirect{}, ErrDamaged
		}
	} else {
		v.value, err = d.compressedObject(int(r.ObjectNumber), e)
	}
	if err != nil {
		return indirect{}, err
	}
	d.objects[r] = v
	return v, nil
}

type member struct {
	number int
	body   string
}

func (d *document) compressedObject(n int, e xentry) (object, error) {
	members, ok := d.groups[e.pos]
	if !ok {
		if d.entries[e.pos].kind != 1 {
			return nil, ErrDamaged
		}
		group, err := d.load(reference(e.pos, 0))
		if err != nil {
			return nil, err
		}
		meta, ok := group.value.(dict)
		if !ok || !group.stream || meta["Type"] != name("ObjStm") {
			return nil, ErrDamaged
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
		count, ok := nValue.(integer)
		first, okFirst := firstValue.(integer)
		if !ok || !okFirst || first < 0 || int(first) > len(raw) || count < 1 || count > maxEntries || count > first/3+1 {
			return nil, ErrDamaged
		}
		c := cursor(raw[:first])
		body := raw[first:]
		members = make([]member, 0, count)
		last := 0
		for i := range int(count) {
			num, ok := c.uint()
			at, valid := c.uint()
			if !ok || num == 0 || !valid || at >= len(body) || (i > 0 && at <= last) {
				return nil, ErrDamaged
			}
			if i > 0 {
				members[i-1].body = body[last:at]
			}
			members = append(members, member{number: num})
			last = at
		}
		c.trim()
		if c != "" {
			return nil, ErrDamaged
		}
		members[len(members)-1].body = body[last:]
		d.groups[e.pos] = members
	}
	if e.aux >= len(members) || members[e.aux].number != n {
		return nil, ErrDamaged
	}
	c := cursor(members[e.aux].body)
	v, err := c.value()
	c.trim()
	if err != nil || c != "" {
		return nil, ErrDamaged
	}
	return v, nil
}

func (d *document) decode(o indirect) (string, error) {
	meta := o.value.(dict)
	fl, err := d.resolve(meta["Filter"])
	if err != nil {
		return "", err
	}
	if fl == nil {
		return o.raw, nil
	}
	filters, ok := fl.(array)
	if !ok {
		filters = array{fl}
	}
	p, err := d.resolve(meta["DecodeParms"])
	if err != nil {
		return "", err
	}
	params, ok := p.(array)
	if !ok && p != nil {
		params = array{p}
	}
	if len(params) != 0 && len(params) != len(filters) {
		return "", ErrDamaged
	}
	s := types.StreamDict{Dict: meta, Raw: []byte(o.raw)}
	for i, f := range filters {
		resolved, err := d.resolve(f)
		if err != nil {
			return "", err
		}
		fn, _ := resolved.(name)
		switch fn {
		case "FlateDecode", "LZWDecode", "ASCII85Decode", "ASCIIHexDecode", "RunLengthDecode":
		default:
			return "", ErrDamaged
		}
		var dp dict
		if len(params) > 0 && params[i] != nil {
			dp, err = d.dictionary(params[i])
			if err != nil {
				return "", err
			}
		}
		s.FilterPipeline = append(s.FilterPipeline, types.PDFFilter{Name: string(fn), DecodeParms: dp})
	}
	limit := min(d.decodeBudget, 64<<20)
	if limit <= 0 || s.DecodeWithLimit(int64(limit)) != nil || len(s.Content) > limit {
		return "", ErrDamaged
	}
	d.decodeBudget -= len(s.Content)
	return string(s.Content), nil
}

func (d *document) checkRefs(v object) error {
	switch v := v.(type) {
	case ref:
		e, ok := d.entries[int(v.ObjectNumber)]
		if !ok || e.kind == 0 || e.generation() != int(v.GenerationNumber) {
			return ErrDamaged
		}
	case dict:
		for _, item := range v {
			if err := d.checkRefs(item); err != nil {
				return err
			}
		}
	case array:
		for _, item := range v {
			if err := d.checkRefs(item); err != nil {
				return err
			}
		}
	}
	return nil
}
