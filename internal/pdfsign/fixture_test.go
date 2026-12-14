package pdfsign

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// makePDF is independent of the incremental writer. Pages and their enclosing
// Pages nodes can live entirely in a Flate-compressed object stream.
type fixture struct {
	pages              int
	stream, mediaOnly  bool
	trailer, extraPage string
}

func fixtureStream(meta string, data []byte) string {
	return fmt.Sprintf("<< %s /Length %d >>\nstream\n%s\nendstream", meta, len(data), data)
}

func deflate(data []byte) []byte {
	var b bytes.Buffer
	z := zlib.NewWriter(&b)
	z.Write(data)
	z.Close()
	return b.Bytes()
}

const originalOps = "2 0 0 2 10 20 cm\n0 0 1 rg\n0 0 9 9 re f"
const xmp = "<?xpacket begin=''?><x:xmpmeta xmlns:x='adobe:ns:meta/'/><?xpacket end='w'?>"

func makePDF(f fixture) []byte {
	kids := make([]string, f.pages)
	objects := []string{"", // Objects 1..10 are shared by every fixture.
		"<< /Type /Catalog /Pages 2 0 R /Metadata 8 0 R >>", "",
		fixtureStream("", []byte(originalOps)), "[3 0 R 9 0 R]",
		"<< /Font 6 0 R /XObject << >> >>", "<< /VSF1 7 0 R >>",
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		fixtureStream("/Type /Metadata /Subtype /XML", []byte(xmp)), fixtureStream("", []byte("% endstream /Encrypt\n")),
		"<< /Title (Before) /Producer (old) /Custom (keep) >>"}
	var pack []int
	for i := range f.pages {
		node := len(objects)
		page := node + 1
		gen := 0
		if !f.stream && i == 0 {
			gen = 3
		}
		kids[i] = fmt.Sprintf("%d 0 R", node)
		pageKids := fmt.Sprintf("<< /Type /Pages /Parent 2 0 R /Kids [%d %d R] /Count 1 /Rotate %d >>", page, gen, 90*(i%4))
		content := []string{" /Contents 3 0 R", " /Contents [3 0 R 9 0 R]", " /Contents 4 0 R", ""}[i%4]
		objects = append(objects, pageKids, fmt.Sprintf("<< /Type /Page /Parent %d 0 R%s %s >>", node, content, f.extraPage))
		pack = append(pack, node, page)
	}
	crop := " /CropBox [20 30 220 130]"
	if f.mediaOnly {
		crop = ""
	}
	objects[2] = fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d /MediaBox [10 10 250 150]%s /Resources 5 0 R >>", strings.Join(kids, " "), f.pages, crop)
	var group int
	compressed := map[int]int{}
	if f.stream {
		var header, body bytes.Buffer
		for j, id := range pack {
			fmt.Fprintf(&header, "%d %d ", id, body.Len())
			body.WriteString(objects[id] + "\n")
			compressed[id] = j
		}
		group = len(objects)
		objects = append(objects, fixtureStream(fmt.Sprintf("/Type /ObjStm /N %d /First %d /Filter /FlateDecode", len(pack), header.Len()), deflate(append(header.Bytes(), body.Bytes()...))))
	}
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
	offsets := make([]int, len(objects))
	for id := 1; id < len(objects); id++ {
		if _, ok := compressed[id]; ok {
			continue
		}
		gen := 0
		if !f.stream && id == 12 {
			gen = 3
		}
		offsets[id] = b.Len()
		fmt.Fprintf(&b, "%d %d obj\n%s\nendobj\n", id, gen, objects[id])
	}
	trailer := "/Root 1 0 R /Info 10 0 R /ID [<0123456789abcdef0123456789abcdef> <0123456789abcdef0123456789abcdef>] " + f.trailer
	start := b.Len()
	if f.stream {
		self := len(objects)
		offsets = append(offsets, start)
		var rows []byte
		for id, off := range offsets {
			k, p, g := byte(1), off, 0
			if id == 0 {
				k, g = 0, 65535
			}
			if j, ok := compressed[id]; ok {
				k, p, g = 2, group, j
			}
			rows = append(rows, k)
			rows = binary.BigEndian.AppendUint32(rows, uint32(p))
			rows = binary.BigEndian.AppendUint16(rows, uint16(g))
		}
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", self, fixtureStream(fmt.Sprintf("/Type /XRef /W [1 4 2] /Size %d /Filter /FlateDecode %s", self+1, trailer), deflate(rows)))
	} else {
		fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objects))
		for id, off := range offsets[1:] {
			gen := 0
			if id+1 == 12 {
				gen = 3
			}
			fmt.Fprintf(&b, "%010d %05d n \n", off, gen)
		}
		fmt.Fprintf(&b, "trailer\n<< /Size %d %s >>\n", len(objects), trailer)
	}
	fmt.Fprintf(&b, "startxref\n%d\n%%%%EOF", start)
	return b.Bytes()
}

func checkQPDF(t *testing.T, data []byte) {
	t.Helper()
	t.Run("qpdf", func(t *testing.T) {
		q, err := exec.LookPath("qpdf")
		if err != nil {
			t.Skip("qpdf unavailable")
		}
		path := filepath.Join(t.TempDir(), "stamped.pdf")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if output, err := exec.Command(q, "--check", path).CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, output)
		}
	})
}

// A hybrid revision has a classic table for PDF 1.4 readers and a companion
// xref stream for the compressed objects. The table marks the page as free.
func TestHybridAndMixedRevisions(t *testing.T) {
	src := makePDF(fixture{pages: 1, stream: true})
	cut := bytes.LastIndex(src, []byte("startxref"))
	var streamAt int
	if _, err := fmt.Sscanf(string(src[cut:]), "startxref\n%d", &streamAt); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	b.Write(src[:cut])
	tableAt := b.Len()
	fmt.Fprintf(&b, "xref\n0 1\n0000000000 65535 f \n12 1\n0000000000 00000 f \ntrailer\n<< /Size 15 /Root 1 0 R /Info 10 0 R /XRefStm %d >>\nstartxref\n%d\n%%%%EOF\n", streamAt, tableAt)
	out, d, _, rep := checkedStamp(t, b.Bytes(), Request{Fields: []Field{{Text, 1, 0, 0, .8, .1, "Hybrid"}}})
	if d.streamXRef || rep.Drawn != 1 {
		t.Fatal("expected classic update of hybrid input")
	}
	// The newest table now follows an older hybrid section via /Prev.
	checkedStamp(t, out, Request{})
}

func TestQPDFGeneratedInputs(t *testing.T) {
	q, err := exec.LookPath("qpdf")
	if err != nil {
		t.Skip("qpdf unavailable")
	}
	src := filepath.Join(t.TempDir(), "source.pdf")
	if err := os.WriteFile(src, makePDF(fixture{pages: 3}), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		label string
		args  []string
	}{
		{"object-streams", []string{"--object-streams=generate"}},
		{"linearized", []string{"--linearize"}},
		{"encrypted", []string{"--encrypt", "", "", "256", "--"}},
	} {
		t.Run(tc.label, func(t *testing.T) {
			dst := filepath.Join(t.TempDir(), "generated.pdf")
			if b, err := exec.Command(q, append(tc.args, src, dst)...).CombinedOutput(); err != nil {
				t.Fatalf("generating PDF: %v, %s", err, b)
			}
			b, err := os.ReadFile(dst)
			if err != nil {
				t.Fatal(err)
			}
			if tc.label == "encrypted" {
				_, _, err := Stamp(b, Request{})
				if !errors.Is(err, ErrEncrypted) {
					t.Fatalf("got %v", err)
				}
				return
			}
			checkedStamp(t, b, Request{Fields: []Field{{Signature, 2, .2, .3, .5, .1, "Élodie"}}})
		})
	}
}
