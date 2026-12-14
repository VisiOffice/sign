package pdfsign

import (
	"fmt"
	"maps"
	"math"
	"strings"

	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"
)

type page struct {
	id              ref
	meta, resources dict
	width, height   float64
	transform       string
	contents        array
	ops             strings.Builder
	// Categories are copied before the first change on this page. Siblings
	// can inherit the same dictionary and keep all of its original names.
	categories map[string]dict
	font       string
	images     map[ref]string
}

type attributes struct{ media, crop, rotate, resources object }

func (d *document) pages() ([]*page, error) {
	rootID, ok := d.trailer["Root"].(ref)
	if !ok {
		return nil, ErrDamaged
	}
	root, err := d.dictionary(rootID)
	if err != nil || root["Type"] != name("Catalog") {
		return nil, ErrDamaged
	}
	var pages []*page
	seen := map[ref]bool{}
	var walk func(object, ref, attributes, int) error
	walk = func(o object, parent ref, a attributes, depth int) error {
		id, ok := o.(ref)
		if !ok || seen[id] || depth > 128 {
			return ErrDamaged
		}
		seen[id] = true
		v, err := d.dictionary(id)
		if err != nil || (depth > 0 && v["Parent"] != parent) {
			return ErrDamaged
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
		case name("Pages"):
			k, err := d.resolve(v["Kids"])
			kids, ok := k.(array)
			if err != nil || !ok {
				return ErrDamaged
			}
			before := len(pages)
			for _, kid := range kids {
				if err := walk(kid, id, a, depth+1); err != nil {
					return err
				}
			}
			count, err := d.resolve(v["Count"])
			if err != nil || count != integer(len(pages)-before) {
				return ErrDamaged
			}
		case name("Page"):
			if depth == 0 {
				return ErrDamaged
			}
			p := &page{id: id, meta: maps.Clone(v), resources: dict{}, categories: map[string]dict{}, images: map[ref]string{}}
			if err := p.geometry(d, a); err != nil {
				return err
			}
			if a.resources != nil {
				res, err := d.dictionary(a.resources)
				if err != nil {
					return err
				}
				p.resources = maps.Clone(res)
			}
			p.contents, err = d.contents(v["Contents"])
			if err != nil {
				return err
			}
			pages = append(pages, p)
		default:
			return ErrDamaged
		}
		return nil
	}
	if err := walk(root["Pages"], ref{}, attributes{}, 0); err != nil {
		return nil, err
	}
	return pages, nil
}

func (d *document) contents(o object) (array, error) {
	if o == nil {
		return nil, nil
	}
	if id, ok := o.(ref); ok {
		v, err := d.load(id)
		if err != nil {
			return nil, err
		}
		if v.stream {
			return array{id}, nil
		}
		o = v.value
		if o == nil {
			return nil, nil
		}
	}
	items, ok := o.(array)
	if !ok {
		return nil, ErrDamaged
	}
	for _, s := range items {
		id, ok := s.(ref)
		if !ok {
			return nil, ErrDamaged
		}
		v, err := d.load(id)
		if err != nil || !v.stream {
			return nil, ErrDamaged
		}
	}
	return items, nil
}

func (d *document) box(o object) ([4]float64, error) {
	var r [4]float64
	v, err := d.resolve(o)
	a, ok := v.(array)
	if err != nil || !ok || len(a) != 4 {
		return r, ErrDamaged
	}
	for i, item := range a {
		v, err := d.resolve(item)
		if err != nil {
			return r, err
		}
		switch n := v.(type) {
		case integer:
			r[i] = float64(n)
		case types.Float:
			r[i] = float64(n)
		default:
			return r, ErrDamaged
		}
		if math.IsNaN(r[i]) || math.IsInf(r[i], 0) {
			return r, ErrDamaged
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

func (p *page) geometry(d *document, a attributes) error {
	b, err := d.box(a.media)
	if err != nil {
		return err
	}
	if b[0] >= b[2] || b[1] >= b[3] {
		return ErrDamaged
	}
	if a.crop != nil {
		c, err := d.box(a.crop)
		if err != nil {
			return err
		}
		clip := [4]float64{max(b[0], c[0]), max(b[1], c[1]), min(b[2], c[2]), min(b[3], c[3])}
		if clip[0] < clip[2] && clip[1] < clip[3] {
			b = clip
		}
	}
	p.width, p.height = b[2]-b[0], b[3]-b[1]
	if p.width <= 0 || p.height <= 0 || math.IsInf(p.width+p.height, 0) {
		return ErrDamaged
	}
	var rot integer
	if a.rotate != nil {
		v, err := d.resolve(a.rotate)
		n, ok := v.(integer)
		if err != nil || !ok {
			return ErrDamaged
		}
		rot = (n%360 + 360) % 360
	}
	switch rot {
	case 0:
		p.transform = fmt.Sprintf("1 0 0 1 %s %s", num(b[0]), num(b[1]))
	case 90:
		p.transform = fmt.Sprintf("0 1 -1 0 %s %s", num(b[2]), num(b[1]))
	case 180:
		p.transform = fmt.Sprintf("-1 0 0 -1 %s %s", num(b[2]), num(b[3]))
	case 270:
		p.transform = fmt.Sprintf("0 -1 1 0 %s %s", num(b[0]), num(b[3]))
	default:
		return ErrDamaged
	}
	if rot%180 != 0 {
		p.width, p.height = p.height, p.width
	}
	return nil
}

func (p *page) resource(d *document, category, prefix string, id ref) (string, error) {
	items := p.categories[category]
	if items == nil {
		items = dict{}
		if old := p.resources[category]; old != nil {
			v, err := d.dictionary(old)
			if err != nil {
				return "", err
			}
			items = maps.Clone(v)
		}
		p.resources[category] = items
		p.categories[category] = items
	}
	for i := len(items); ; i++ {
		key := fmt.Sprintf("%s%d", prefix, i)
		if _, exists := items[key]; !exists {
			items[key] = id
			return key, nil
		}
	}
}

func (p *page) write(r *revision) {
	if p.ops.Len() == 0 {
		return
	}
	a := array{r.stream(dict{}, []byte("q\n"), false)}
	a = append(a, p.contents...)
	// The current path is separate from the saved graphics state. End any
	// pending path (and clipping operation) before restoring that state.
	ops := "\nn\nQ\nq\n" + p.transform + " cm\n" + p.ops.String() + "Q\n"
	p.meta["Contents"] = append(a, r.stream(dict{}, []byte(ops), true))
	if len(p.categories) > 0 {
		p.meta["Resources"] = p.resources
	}
	r.put(p.id, p.meta)
}
