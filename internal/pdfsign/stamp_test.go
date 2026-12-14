package pdfsign

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"math"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"
)

func checkedStamp(t *testing.T, src []byte, req Request) ([]byte, *document, []*page, Report) {
	t.Helper()
	initial := bytes.Clone(src)
	out, rep, err := Stamp(src, req)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(initial, src) || !bytes.HasPrefix(out, initial) {
		t.Fatal("original bytes changed")
	}
	if got := bytes.Count(out[len(src):], []byte("startxref")); got != 1 {
		t.Fatalf("appended %d startxref markers", got)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(out)); rep.SHA256 != got {
		t.Fatalf("digest %s, want %s", rep.SHA256, got)
	}
	d, err := readDocument(out)
	if err != nil {
		t.Fatal(err)
	}
	old, err := readDocument(src)
	if err != nil {
		t.Fatal(err)
	}
	meta, _, _, err := d.section(d.prev)
	if err != nil || meta["Prev"] != integer(old.prev) || d.streamXRef != old.streamXRef || d.prev < len(src) {
		t.Fatal("invalid incremental xref chain")
	}
	pages, err := d.pages()
	if err != nil {
		t.Fatal(err)
	}
	checkQPDF(t, out)
	return out, d, pages, rep
}

func content(t *testing.T, d *document, r object) string {
	t.Helper()
	v, err := d.load(r.(ref))
	if err != nil || !v.stream {
		t.Fatalf("expected stream: %v", err)
	}
	raw, err := d.decode(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustDict(t *testing.T, d *document, v object) dict {
	t.Helper()
	if r, ok := v.(ref); ok {
		obj, err := d.load(r)
		if err != nil {
			t.Fatal(err)
		}
		v = obj.value
	}
	m, err := d.dictionary(v)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func decimal(t *testing.T, s string) float64 {
	t.Helper()
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func closeTo(t *testing.T, got, want float64) {
	t.Helper()
	if math.Abs(got-want) > 1e-7 {
		t.Fatalf("got %.8f, want %.8f", got, want)
	}
}

func TestPlacementAndRevisions(t *testing.T) {
	for _, streams := range []bool{false, true} {
		t.Run(fmt.Sprintf("xrefStream=%t", streams), func(t *testing.T) {
			src := makePDF(fixture{pages: 4, stream: streams})
			var fields []Field
			for i := range 4 {
				fields = append(fields, Field{Checkbox, i + 1, .1, .2, .3, .4, "true"})
			}
			out, d, pages, rep := checkedStamp(t, src, Request{Producer: "Signer Ω", Fields: fields})
			if rep.Drawn != 4 || len(rep.Skipped) != 0 {
				t.Fatal(rep)
			}
			if content(t, d, reference(8, 0)) != xmp {
				t.Fatal("XMP changed")
			}
			info := mustDict(t, d, d.trailer["Info"])
			if info["Title"] != types.StringLiteral("Before") || info["Custom"] != types.StringLiteral("keep") || !strings.EqualFold(info["Producer"].PDFString(), pdfText("Signer Ω").PDFString()) {
				t.Fatal("Info lost metadata")
			}
			// The three vertices of the check mark in unrotated PDF user space.
			want := [][6]float64{{46, 90, 64, 76, 94, 104}, {100, 43, 128, 52, 72, 67}, {194, 70, 176, 84, 146, 56}, {140, 117, 112, 108, 168, 93}}
			for i, p := range pages {
				old := []array{{reference(3, 0)}, {reference(3, 0), reference(9, 0)}, {reference(3, 0), reference(9, 0)}, nil}[i]
				a := p.contents
				if !slices.Equal(a[1:len(a)-1], old) || content(t, d, a[0]) != "q\n" {
					t.Fatal("original contents not wrapped")
				}
				ops := strings.Fields(content(t, d, a[len(a)-1]))
				if ops[0] != "n" || ops[1] != "Q" || ops[2] != "q" || ops[9] != "cm" || ops[len(ops)-1] != "Q" {
					t.Fatal(ops)
				}
				var m [6]float64
				for j := range m {
					m[j] = decimal(t, ops[j+3])
				}
				var vertices []float64
				for j, op := range ops {
					if op != "m" && op != "l" {
						continue
					}
					x, y := decimal(t, ops[j-2]), decimal(t, ops[j-1])
					vertices = append(vertices, m[0]*x+m[2]*y+m[4], m[1]*x+m[3]*y+m[5])
				}
				if len(vertices) != 6 {
					t.Fatal(ops)
				}
				for j, v := range vertices {
					closeTo(t, v, want[i][j])
				}
			}
			_, d2, p2, _ := checkedStamp(t, out, Request{Fields: []Field{{Text, 2, .1, .1, .5, .1, "Second revision"}}})
			if len(p2[1].contents) != len(pages[1].contents)+2 || d2.streamXRef != streams {
				t.Fatal("restamp lost previous revision")
			}
		})
	}
}

func TestMediaBoxFallback(t *testing.T) {
	_, d, pages, _ := checkedStamp(t, makePDF(fixture{pages: 1, mediaOnly: true}), Request{Fields: []Field{{Checkbox, 1, 0, 0, 1, 1, "true"}}})
	ops := content(t, d, pages[0].contents[2])
	if !strings.Contains(ops, "1 0 0 1 10 10 cm") || !strings.Contains(ops, "24 70 m") {
		t.Fatal(ops)
	}
}

func TestRejectsUnusableBase(t *testing.T) {
	src := makePDF(fixture{pages: 1})
	at := bytes.LastIndex(src, []byte("startxref"))
	badOffset := bytes.Replace(src, []byte(fmt.Sprintf("%010d 00000 n", bytes.Index(src, []byte("3 0 obj")))), []byte("0000000001 00000 n"), 1)
	for _, tc := range []struct {
		name string
		src  []byte
		err  error
	}{
		{"encrypted table", makePDF(fixture{pages: 1, trailer: "/Encrypt 999 0 R"}), ErrEncrypted},
		{"encrypted stream", makePDF(fixture{pages: 1, stream: true, trailer: "/Encrypt 999 0 R"}), ErrEncrypted},
		{"missing startxref", src[:at], ErrDamaged}, {"wrong offset", badOffset, ErrDamaged},
		{"startxref at catalog", append(bytes.Clone(src[:at]), []byte("startxref\n15\n%%EOF")...), ErrDamaged},
		{"dangling page entry", makePDF(fixture{pages: 1, extraPage: "/Annots [901 0 R]"}), ErrDamaged},
		{"missing compressed reference", makePDF(fixture{pages: 1, stream: true, extraPage: "/Foo 901 0 R"}), ErrDamaged},
		{"bad Prev", makePDF(fixture{pages: 1, trailer: "/Prev 1"}), ErrDamaged},
		{"wrong generation", makePDF(fixture{pages: 1, extraPage: "/Foo 1 2 R"}), ErrDamaged},
		{"not a PDF", []byte("secret-token"), ErrDamaged},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, rep, err := Stamp(tc.src, Request{})
			if !errors.Is(err, tc.err) || out != nil || rep.SHA256 != "" || strings.Contains(err.Error(), "secret-token") {
				t.Fatalf("out=%d, rep=%+v, err=%v", len(out), rep, err)
			}
		})
	}
}

func signatureURL(t *testing.T, format string) string {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 4, 2))
	for i := range 8 {
		img.SetNRGBA(i%4, i/4, color.NRGBA{128, 64, 32, 128})
	}
	var buf bytes.Buffer
	var err error
	if format == "png" {
		err = png.Encode(&buf, img)
	} else {
		err = jpeg.Encode(&buf, img, nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	return "data:image/" + format + ";base64," + base64.StdEncoding.EncodeToString(buf.Bytes())
}

func TestImages(t *testing.T) {
	pngURL, jpgURL := signatureURL(t, "png"), signatureURL(t, "jpeg")
	_, d, pages, rep := checkedStamp(t, makePDF(fixture{pages: 2}), Request{Fields: []Field{
		{Signature, 1, .1, .2, .3, .4, pngURL}, {Initials, 1, .1, .2, .3, .4, jpgURL}, {Initials, 2, 0, 0, 1, 1, pngURL}}})
	if rep.Drawn != 3 {
		t.Fatal(rep)
	}
	res := mustDict(t, d, pages[0].resources["XObject"])
	if len(res) != 2 {
		t.Fatal(res)
	}
	for _, v := range res {
		im := mustDict(t, d, v)
		if im["Width"] != integer(4) || im["Height"] != integer(2) {
			t.Fatal(im)
		}
		if im["Filter"] == name("DCTDecode") {
			o, _ := d.load(v.(ref))
			if !strings.HasSuffix(jpgURL, base64.StdEncoding.EncodeToString([]byte(o.raw))) {
				t.Fatal("JPEG changed")
			}
		} else {
			if content(t, d, im["SMask"]) != strings.Repeat("\x80", 8) || content(t, d, v) != strings.Repeat("\x80\x40\x20", 8) {
				t.Fatal("wrong PNG planes")
			}
			for _, other := range mustDict(t, d, pages[1].resources["XObject"]) {
				if v != other {
					t.Fatal("duplicate PNG")
				}
			}
		}
	}
	ops := content(t, d, pages[0].contents[2])
	transforms := regexp.MustCompile(`q (\S+) 0 0 (\S+) (\S+) (\S+) cm /\w+ Do Q`).FindAllStringSubmatch(ops, -1)
	if len(transforms) != 2 {
		t.Fatal(ops)
	}
	for _, m := range transforms {
		for j, want := range []float64{60, 30, 20, 45} {
			closeTo(t, decimal(t, m[j+1]), want)
		}
	}
}

// Extract the stamped Tj strings through the font's actual ToUnicode map.
// This check also runs on systems without Poppler.
func extractText(t *testing.T, d *document, p *page) (string, dict) {
	t.Helper()
	ops := content(t, d, p.contents[len(p.contents)-1])
	tag := regexp.MustCompile(`BT /(\w+) `).FindStringSubmatch(ops)[1]
	f := mustDict(t, d, mustDict(t, d, p.resources["Font"])[tag])
	cmap := content(t, d, f["ToUnicode"])
	table := map[string]string{}
	for _, group := range regexp.MustCompile(`(?s)beginbfchar(.*?)endbfchar`).FindAllStringSubmatch(cmap, -1) {
		for _, pair := range regexp.MustCompile(`<([A-F0-9]+)> <([A-F0-9]+)>`).FindAllStringSubmatch(group[1], -1) {
			b, err := hex.DecodeString(pair[2])
			if err != nil || len(b)%2 != 0 {
				t.Fatal("invalid Unicode mapping")
			}
			var units []uint16
			for len(b) > 0 {
				units = append(units, binary.BigEndian.Uint16(b))
				b = b[2:]
			}
			table[pair[1]] = string(utf16.Decode(units))
		}
	}
	var text strings.Builder
	for _, s := range regexp.MustCompile(`<([A-F0-9]+)> Tj`).FindAllStringSubmatch(ops, -1) {
		text.WriteString(table[s[1]])
	}
	return text.String(), f
}

func TestExtractableTextAndSubset(t *testing.T) {
	t.Parallel()
	value := "José Αθήνα София"
	out, d, pages, rep := checkedStamp(t, makePDF(fixture{pages: 2, stream: true}), Request{Fields: []Field{{Text, 1, .1, .15, .8, .3, value}}})
	if rep.Drawn != 1 || len(rep.Skipped) != 0 {
		t.Fatal(rep)
	}
	got, f := extractText(t, d, pages[0])
	if got != value {
		t.Fatalf("extracted %q, want %q", got, value)
	}
	cid := mustDict(t, d, f["DescendantFonts"].(array)[0])
	desc := mustDict(t, d, cid["FontDescriptor"])
	fontData := content(t, d, desc["FontFile2"])
	if !strings.HasPrefix(fontData, "\x00\x01\x00\x00") || len(fontData) >= len(noto)/4 {
		t.Fatalf("subset size %d, source %d", len(fontData), len(noto))
	}
	orig := mustDict(t, d, pages[1].resources["Font"])
	if len(orig) != 1 || orig["VSF1"] != reference(7, 0) || mustDict(t, d, pages[0].resources["Font"])["VSF1"] != orig["VSF1"] {
		t.Fatal("original font resource overwritten")
	}
	if _, ok := pages[1].meta["Resources"]; ok {
		t.Fatal("sibling's inherited resources changed")
	}
	t.Run("pdftotext", func(t *testing.T) {
		path, err := exec.LookPath("pdftotext")
		if err != nil {
			t.Skip("pdftotext unavailable")
		}
		cmd := exec.Command(path, "-enc", "UTF-8", "-", "-")
		cmd.Stdin = bytes.NewReader(out)
		got, err := cmd.CombinedOutput()
		if err != nil || strings.TrimSpace(string(got)) != value {
			t.Fatalf("Poppler extracted %q (%v)", got, err)
		}
	})
}

func TestFieldReportAndFit(t *testing.T) {
	t.Parallel()
	valid := Field{Text, 1, 0, 0, .01, .01, "a very long field value that needs to shrink"}
	fields := []Field{valid}
	for _, k := range []FieldKind{Signature, Initials, Date, Email, Phone, Number} {
		f := valid
		f.Kind = k
		f.Value = "A"
		fields = append(fields, f)
	}
	for _, mutate := range []func(*Field){
		func(f *Field) { f.Value = "" }, func(f *Field) { f.Kind = "other" }, func(f *Field) { f.Page = 0 },
		func(f *Field) { f.Page = 2 }, func(f *Field) { f.X = math.NaN() }, func(f *Field) { f.H = math.Inf(1) },
		func(f *Field) { f.W = 0 }, func(f *Field) { f.Kind = Checkbox; f.Value = "false" },
		func(f *Field) { f.Kind = Signature; f.Value = "data:image/png;base64,bad-secret" },
		func(f *Field) { f.Value = "🙂" }, func(f *Field) { f.Value = " \n" },
	} {
		f := valid
		mutate(&f)
		fields = append(fields, f)
	}
	_, d, pages, rep := checkedStamp(t, makePDF(fixture{pages: 1}), Request{Fields: fields})
	if rep.Drawn != 7 || len(rep.Skipped) != len(fields)-7 {
		t.Fatal(rep)
	}
	for i, s := range rep.Skipped {
		if s.Index != i+7 || s.Reason == "" || strings.Contains(s.Reason, "bad-secret") {
			t.Fatal(s)
		}
	}
	ops := content(t, d, pages[0].contents[2])
	first := strings.Split(ops, "ET")[0]
	tf := regexp.MustCompile(`/VSF\d+ (\S+) Tf`).FindStringSubmatch(first)
	if size := decimal(t, tf[1]); size <= 0 || size >= .2 {
		t.Fatalf("long field font size %g", size)
	}
	for _, m := range regexp.MustCompile(`1 0 0 1 (\S+) (\S+) Tm`).FindAllStringSubmatch(first, -1) {
		x, y := decimal(t, m[1]), decimal(t, m[2])
		if x < 0 || x >= 2 || y < 99 || y > 100 {
			t.Fatalf("text origin %g, %g outside field", x, y)
		}
	}
}

func TestEmptyRequest(t *testing.T) {
	_, d, pg, rep := checkedStamp(t, makePDF(fixture{pages: 1}), Request{})
	if rep.Drawn != 0 || len(rep.Skipped) != 0 || len(pg[0].contents) != 1 || !strings.EqualFold(mustDict(t, d, d.trailer["Info"])["Producer"].PDFString(), pdfText("VisiSign").PDFString()) {
		t.Fatal("empty revision changed page content or lost producer")
	}
}
