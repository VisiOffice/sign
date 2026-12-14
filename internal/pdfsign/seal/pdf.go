// Incremental PDF updates. All offsets are supplied by the writer of this
// revision. Never search earlier revisions or caller-controlled text for a
// placeholder: either may already contain a signature dictionary.
package seal

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/rand"

	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"
)

type revision struct {
	*model.Context
	catalog types.Dict
}

func openRevision(ctx context.Context, src []byte) (*revision, error) {
	conf := model.NewStatelessConfiguration()
	conf.Offline = true
	conf.ValidationMode = model.ValidationStrict
	conf.WriteObjectStream = false
	doc, err := pdfcpu.Read(ctx, bytes.NewReader(src), conf)
	if err != nil {
		return nil, errors.New("reading PDF cross-reference or objects")
	}
	if doc.Encrypt != nil {
		return nil, errors.New("encrypted PDF")
	}
	prev := doc.Write.OffsetPrevXRef
	if prev == nil || *prev <= 0 || *prev >= int64(len(src)) || doc.Read.RepairOffset != 0 {
		return nil, errors.New("missing or invalid previous cross-reference offset")
	}
	cat, err := doc.Catalog()
	if err != nil || cat == nil {
		return nil, errors.New("missing PDF catalog")
	}
	doc.WriteXRefStream = doc.Read.UsingXRefStreams
	doc.Write.Increment = true
	return &revision{doc, cat}, nil
}

func (r *revision) add(obj types.Object) types.IndirectRef {
	n := r.InsertNew(*model.NewXRefTableEntryGen0(obj))
	r.Write.IncrementWithObjNr(n)
	return *types.NewIndirectRef(n, 0)
}

// Keep the identity of an existing indirect form or DSS dictionary.
func (r *revision) catalogDict(key string) (types.Dict, error) {
	obj := r.catalog[key]
	d, err := r.DereferenceDict(obj)
	if err != nil || (obj != nil && d == nil) {
		return nil, fmt.Errorf("invalid PDF /%s dictionary", key)
	}
	if ref, ok := obj.(types.IndirectRef); ok {
		r.Write.IncrementWithObjNr(ref.ObjectNumber.Value())
		return d, nil
	}
	if d == nil {
		d = types.NewDict()
	}
	r.catalog[key] = r.add(d)
	r.Write.IncrementWithObjNr(r.Root.ObjectNumber.Value())
	return d, nil
}

// For PDF 1.x, declare the PAdES features used by this revision (ETSI
// EN 319 142-1, section 5.6). PDF 2.0 already defines them.
func (r *revision) declareExtensions() error {
	if r.XRefTable.Version() >= model.V20 {
		return nil
	}
	if r.XRefTable.Version() < model.V17 {
		r.catalog["Version"] = types.Name("1.7")
		r.Write.IncrementWithObjNr(r.Root.ObjectNumber.Value())
	}
	obj := r.catalog["Extensions"]
	ext, err := r.DereferenceDict(obj)
	if err != nil || obj != nil && ext == nil {
		return errors.New("invalid PDF Extensions dictionary")
	}
	if ext == nil {
		ext = types.NewDict()
	}
	if existing := ext["ADBE"]; existing != nil {
		adbe, err := r.DereferenceDict(existing)
		if err != nil || adbe == nil {
			return errors.New("invalid ADBE extension dictionary")
		}
		level := adbe.IntEntry("ExtensionLevel")
		if adbe["BaseVersion"] == types.Name("1.7") && level != nil && *level >= 8 {
			return nil
		}
		// Retain any other entries in the original developer dictionary.
		adbe = adbe.Clone().(types.Dict)
		adbe["BaseVersion"], adbe["ExtensionLevel"] = types.Name("1.7"), types.Integer(8)
		ext["ADBE"] = adbe
	} else {
		ext["ADBE"] = types.Dict{"BaseVersion": types.Name("1.7"), "ExtensionLevel": types.Integer(8)}
	}
	if ref, ok := obj.(types.IndirectRef); ok {
		r.Write.IncrementWithObjNr(ref.ObjectNumber.Value())
	} else {
		r.catalog["Extensions"] = ext
		r.Write.IncrementWithObjNr(r.Root.ObjectNumber.Value())
	}
	return nil
}

func (r *revision) appendArray(d types.Dict, key string, values types.Array) error {
	obj := d[key]
	a, err := r.DereferenceArray(obj)
	if err != nil || (obj != nil && a == nil) {
		return fmt.Errorf("invalid PDF /%s array", key)
	}
	a = append(a, values...)
	if ref, ok := obj.(types.IndirectRef); ok {
		r.Table[ref.ObjectNumber.Value()].Object = a
		r.Write.IncrementWithObjNr(ref.ObjectNumber.Value())
	} else {
		d[key] = a
	}
	return nil
}

func (r *revision) write(ctx context.Context, src []byte) ([]byte, error) {
	var b bytes.Buffer
	b.Write(src)
	b.WriteByte('\n')
	r.Write.Offset = int64(b.Len())
	r.Write.Writer = bufio.NewWriter(&b)
	if err := pdfcpu.WriteIncrement(ctx, r.Context); err != nil {
		return nil, errors.New("writing incremental PDF objects")
	}
	if err := r.Write.Flush(); err != nil {
		return nil, fmt.Errorf("flushing PDF: %w", err)
	}
	return b.Bytes(), nil
}

func (r *revision) addField(ctx context.Context, signature types.IndirectRef, prefix string) error {
	if err := r.EnsurePageCount(); err != nil {
		return errors.New("reading PDF page count")
	}
	page, pageRef, _, err := r.PageDict(ctx, 1, false)
	if err != nil {
		return errors.New("reading first PDF page")
	}
	form, err := r.catalogDict("AcroForm")
	if err != nil {
		return err
	}
	field := r.add(types.Dict{
		"Type": types.Name("Annot"), "Subtype": types.Name("Widget"),
		"FT": types.Name("Sig"), "T": types.StringLiteral(prefix + rand.Text()),
		"F": types.Integer(132), "Rect": types.NewIntegerArray(0, 0, 0, 0),
		"P": *pageRef, "V": signature,
	})
	form["SigFlags"] = types.Integer(3)
	if err := r.appendArray(form, "Fields", types.Array{field}); err != nil {
		return err
	}
	r.Write.IncrementWithObjNr(pageRef.ObjectNumber.Value())
	return r.appendArray(page, "Annots", types.Array{field})
}

type prepared struct {
	pdf       []byte
	open, end int // index of '<', index after '>'
}

func prepare(ctx context.Context, src []byte, o Options, now time.Time, docTime bool, size int) (prepared, error) {
	r, err := openRevision(ctx, src)
	if err != nil {
		return prepared{}, err
	}
	sig := types.Dict{
		"Type": types.Name("Sig"), "Filter": types.Name("Adobe.PPKLite"),
		"SubFilter": types.Name("ETSI.CAdES.detached"),
		"ByteRange": types.NewIntegerArray(0, 0, 0, 0),
		"Contents":  types.HexLiteral(strings.Repeat("00", size)),
	}
	prefix := "VisiSign Seal "
	if docTime {
		sig["Type"], sig["SubFilter"] = types.Name("DocTimeStamp"), types.Name("ETSI.RFC3161")
		prefix = "VisiSign Timestamp "
	} else {
		if err := r.declareExtensions(); err != nil {
			return prepared{}, err
		}
		sig["M"] = types.StringLiteral(now.UTC().Format("D:20060102150405Z"))
		for k, value := range map[string]string{"Name": o.Name, "Reason": o.Reason, "Location": o.Location} {
			if value != "" {
				s, err := types.EscapedUTF16String(value)
				if err != nil {
					return prepared{}, fmt.Errorf("invalid PDF /%s text", k)
				}
				sig[k] = types.StringLiteral(*s)
			}
		}
	}
	signature := r.add(sig)
	if err := r.addField(ctx, signature, prefix); err != nil {
		return prepared{}, err
	}
	out, err := r.write(ctx, src)
	if err != nil {
		return prepared{}, err
	}
	br, open := int(r.Write.OffsetSigByteRange), int(r.Write.OffsetSigContents)
	end := open + 2 + 2*size
	slotEnd := open - len("/Contents")
	// A different dictionary written later in the revision could also have
	// signature-like keys. Tie the offsets to our allocated indirect object.
	obj := int(r.Write.Table[signature.ObjectNumber.Value()])
	header := fmt.Sprintf("%d 0 obj%s<</ByteRange", signature.ObjectNumber.Value(), r.Write.Eol)
	if obj < len(src) || br != obj+len(header) || br > len(out) || !bytes.Equal(out[obj:br], []byte(header)) ||
		slotEnd <= br || open >= len(out) || end > len(out) ||
		out[br] != '[' || !bytes.Equal(out[slotEnd:open], []byte("/Contents")) ||
		out[open] != '<' || out[end-1] != '>' {
		return prepared{}, errors.New("invalid signature placeholder offsets")
	}
	ranges := fmt.Sprintf("[0 %d %d %d]", open, end, len(out)-end)
	if len(ranges) > slotEnd-br {
		return prepared{}, errors.New("PDF exceeds ByteRange capacity")
	}
	copy(out[br:slotEnd], ranges+strings.Repeat(" ", slotEnd-br-len(ranges)))
	return prepared{out, open, end}, nil
}

func (p prepared) digest(hash crypto.Hash) []byte {
	h := hash.New()
	h.Write(p.pdf[:p.open])
	h.Write(p.pdf[p.end:])
	return h.Sum(nil)
}

func addDSS(ctx context.Context, src []byte, e *evidence) ([]byte, error) {
	r, err := openRevision(ctx, src)
	if err != nil {
		return nil, err
	}
	d, err := r.catalogDict("DSS")
	if err != nil {
		return nil, err
	}
	d["Type"] = types.Name("DSS")
	for _, group := range []struct {
		key   string
		items [][]byte
	}{{"Certs", e.certs}, {"OCSPs", e.ocsps}, {"CRLs", e.crls}} {
		var refs types.Array
		for _, der := range group.items {
			s, err := r.NewStreamDictForBuf(der)
			if err != nil {
				return nil, fmt.Errorf("creating evidence stream: %w", err)
			}
			if err := s.Encode(); err != nil {
				return nil, fmt.Errorf("encoding evidence stream: %w", err)
			}
			refs = append(refs, r.add(*s))
		}
		if len(refs) > 0 {
			if err := r.appendArray(d, group.key, refs); err != nil {
				return nil, err
			}
		}
	}
	return r.write(ctx, src)
}
