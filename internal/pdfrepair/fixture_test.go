package pdfrepair_test

import (
	"bytes"
	"compress/zlib"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/pdfsign/seal"
)

type richFixtureOpts struct {
	pages            int
	compressContents bool
	objectStreams    bool
	extraCatalog     string
	extraTrailer     string
	extraPage1       string
	extraAnnots1     string
	extraContents1   string
	extraKids        string
	overrideInfoRef  string
	contentLength    int // if > 0, overrides stream /Length on page 1 content
	indirectLenRef   string
	unsignedSigField bool
}

const sampleXMP = `<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>VisiSign Repair Test</dc:title></rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end="w"?>`

func deflateBytes(data []byte) []byte {
	var b bytes.Buffer
	z := zlib.NewWriter(&b)
	_, _ = z.Write(data)
	_ = z.Close()
	return b.Bytes()
}

func makeStreamObj(extraDict string, data []byte, overrideLen int, indirectLen string) string {
	var lenExpr string
	switch {
	case indirectLen != "":
		lenExpr = "/Length " + indirectLen
	case overrideLen != 0:
		lenExpr = fmt.Sprintf("/Length %d", overrideLen)
	default:
		lenExpr = fmt.Sprintf("/Length %d", len(data))
	}
	if extraDict != "" {
		return fmt.Sprintf("<< %s %s >>\nstream\n%s\nendstream", extraDict, lenExpr, data)
	}
	return fmt.Sprintf("<< %s >>\nstream\n%s\nendstream", lenExpr, data)
}

func pageText(pageNum int) string {
	return fmt.Sprintf("VisiSign Page %d Marker Text", pageNum)
}

// buildRichPDF constructs a valid PDF with readable text, annotations, AcroForm
// fields, XMP metadata, Info metadata, and a tricky content stream containing
// "% endstream /Encrypt\n". Options can inject specific structural anomalies.
func buildRichPDF(opts richFixtureOpts) []byte {
	if opts.pages <= 0 {
		opts.pages = 2
	}

	// Object layout:
	// 1: Catalog
	// 2: Pages
	// 3: Font (Helvetica)
	// 4: Resources
	// 5: XMP Metadata stream
	// 6: Info dict
	// 7: Text annotation on page 1
	// 8: AcroForm text field widget on page 1
	// 9: AcroForm dict
	// 10: Tricky content stream containing "% endstream /Encrypt\n"
	// 11: Optional unsigned signature placeholder widget (if opts.unsignedSigField)
	// Then per page: content stream object + page object
	objs := make([]string, 11)
	objs[1] = fmt.Sprintf("<< /Type /Catalog /Pages 2 0 R /Metadata 5 0 R /AcroForm 9 0 R %s >>", opts.extraCatalog)
	objs[3] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"
	objs[4] = "<< /Font << /F1 3 0 R >> >>"
	objs[5] = makeStreamObj("/Type /Metadata /Subtype /XML", []byte(sampleXMP), 0, "")
	objs[6] = "<< /Title (Repair Fixture Title) /Author (VisiSign Test) /Producer (FixtureGen) /Custom (KeepMe) >>"
	objs[7] = "<< /Type /Annot /Subtype /Text /Rect [72 600 92 620] /Contents (Review Note) >>"
	objs[10] = makeStreamObj("", []byte("% endstream /Encrypt\n"), 0, "")

	formFields := []string{"8 0 R"}
	page1Annots := []string{"7 0 R", "8 0 R"}
	if opts.unsignedSigField {
		objs = append(objs, "") // obj 11
		formFields = append(formFields, "11 0 R")
		page1Annots = append(page1Annots, "11 0 R")
	}
	if opts.extraAnnots1 != "" {
		page1Annots = append(page1Annots, opts.extraAnnots1)
	}

	var kids []string
	var pack []int
	firstPageObjNum := 0

	for i := 1; i <= opts.pages; i++ {
		contentOps := fmt.Sprintf("BT /F1 14 Tf 72 720 Td (%s) Tj ET\n", pageText(i))
		raw := []byte(contentOps)
		extraMeta := ""
		if opts.compressContents {
			raw = deflateBytes(raw)
			extraMeta = "/Filter /FlateDecode"
		}
		overrideLen := 0
		indirectLen := ""
		if i == 1 {
			overrideLen = opts.contentLength
			indirectLen = opts.indirectLenRef
		}
		contentID := len(objs)
		objs = append(objs, makeStreamObj(extraMeta, raw, overrideLen, indirectLen))

		pageID := len(objs)
		if i == 1 {
			firstPageObjNum = pageID
		}
		kids = append(kids, fmt.Sprintf("%d 0 R", pageID))

		var pageExtras strings.Builder
		if i == 1 {
			if opts.extraContents1 != "" {
				fmt.Fprintf(&pageExtras, " /Contents [%d 0 R 10 0 R %s]", contentID, opts.extraContents1)
			} else {
				fmt.Fprintf(&pageExtras, " /Contents [%d 0 R 10 0 R]", contentID)
			}
			fmt.Fprintf(&pageExtras, " /Annots [%s]", strings.Join(page1Annots, " "))
			if opts.extraPage1 != "" {
				pageExtras.WriteString(" " + opts.extraPage1)
			}
		} else {
			fmt.Fprintf(&pageExtras, " /Contents %d 0 R", contentID)
		}
		objs = append(objs, fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources 4 0 R%s >>", pageExtras.String()))
		pack = append(pack, pageID)
	}

	objs[8] = fmt.Sprintf("<< /Type /Annot /Subtype /Widget /FT /Tx /T (SignerName) /V (Alice) /Rect [72 520 260 544] /P %d 0 R >>", firstPageObjNum)
	if opts.unsignedSigField {
		objs[11] = fmt.Sprintf("<< /Type /Annot /Subtype /Widget /FT /Sig /T (UnsignedPlaceholder) /Rect [72 450 260 490] /P %d 0 R >>", firstPageObjNum)
	}
	objs[9] = fmt.Sprintf("<< /Fields [%s] /DR 4 0 R /DA (/F1 12 Tf 0 g) >>", strings.Join(formFields, " "))

	if opts.extraKids != "" {
		kids = append(kids, opts.extraKids)
	}
	objs[2] = fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), opts.pages)

	var objStmNum int
	compressed := map[int]int{}
	if opts.objectStreams {
		// Pack Catalog, Pages, and Page objects into an /ObjStm stream.
		pack = append([]int{1, 2}, pack...)
		var hdr, body bytes.Buffer
		for idx, id := range pack {
			fmt.Fprintf(&hdr, "%d %d ", id, body.Len())
			body.WriteString(objs[id])
			body.WriteByte('\n')
			compressed[id] = idx
		}
		objStmNum = len(objs)
		payload := deflateBytes(append(hdr.Bytes(), body.Bytes()...))
		objs = append(objs, makeStreamObj(fmt.Sprintf("/Type /ObjStm /N %d /First %d /Filter /FlateDecode", len(pack), hdr.Len()), payload, 0, ""))
	}

	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
	offsets := make([]int, len(objs))
	for id := 1; id < len(objs); id++ {
		if _, isComp := compressed[id]; isComp {
			continue
		}
		offsets[id] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", id, objs[id])
	}

	infoRef := "6 0 R"
	if opts.overrideInfoRef != "" {
		infoRef = opts.overrideInfoRef
	}
	trailerBody := fmt.Sprintf("/Root 1 0 R /Info %s /ID [<0123456789abcdef0123456789abcdef> <0123456789abcdef0123456789abcdef>] %s", infoRef, opts.extraTrailer)
	xrefStart := b.Len()

	if opts.objectStreams {
		self := len(objs)
		offsets = append(offsets, xrefStart)
		var rows []byte
		for id, off := range offsets {
			k, p, g := byte(1), off, 0
			if id == 0 {
				k, g = 0, 65535
			}
			if idx, ok := compressed[id]; ok {
				k, p, g = 2, objStmNum, idx
			}
			rows = append(rows, k)
			rows = binary.BigEndian.AppendUint32(rows, uint32(p))
			rows = binary.BigEndian.AppendUint16(rows, uint16(g))
		}
		meta := fmt.Sprintf("/Type /XRef /W [1 4 2] /Size %d /Filter /FlateDecode %s", self+1, trailerBody)
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", self, makeStreamObj(meta, deflateBytes(rows), 0, ""))
	} else {
		fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objs))
		for id := 1; id < len(objs); id++ {
			fmt.Fprintf(&b, "%010d 00000 n \n", offsets[id])
		}
		fmt.Fprintf(&b, "trailer\n<< /Size %d %s >>\n", len(objs), trailerBody)
	}
	fmt.Fprintf(&b, "startxref\n%d\n%%%%EOF\n", xrefStart)
	return b.Bytes()
}

// buildBrokenFixtures returns named damaged PDF fixtures alongside the expected
// page count and text markers that must survive repair.
type brokenFixture struct {
	name          string
	data          []byte
	expectedPages int
	expectedTexts []string
}

func makeBrokenFixtures() []brokenFixture {
	sound := buildRichPDF(richFixtureOpts{pages: 2, unsignedSigField: true})
	defaultTexts := []string{pageText(1), pageText(2)}

	replaceStartXRef := func(src []byte, replacement string) []byte {
		idx := bytes.LastIndex(src, []byte("startxref"))
		out := append([]byte(nil), src[:idx]...)
		return append(out, []byte(replacement)...)
	}

	// Truncated xref mid-table.
	xrefIdx := bytes.LastIndex(sound, []byte("\nxref\n")) + 1
	truncMidXRef := append([]byte(nil), sound[:xrefIdx+45]...)

	// Truncated before trailer.
	trailerIdx := bytes.LastIndex(sound, []byte("\ntrailer\n")) + 1
	truncNoTrailer := append([]byte(nil), sound[:trailerIdx]...)

	// Duplicated object 6 (/Info) with an updated title in the duplicate.
	dupBase := buildRichPDF(richFixtureOpts{pages: 2})
	dupXRefIdx := bytes.LastIndex(dupBase, []byte("\nxref\n")) + 1
	var dupBuf bytes.Buffer
	dupBuf.Write(dupBase[:dupXRefIdx])
	dupBuf.WriteString("6 0 obj\n<< /Title (Updated Duplicate Title) /Author (VisiSign Test) /Producer (FixtureGen) /Custom (KeepMe) >>\nendobj\n")
	dupBuf.Write(dupBase[dupXRefIdx:])

	// Broken incremental update 1: truncated revision 2 cut mid-object.
	var brokenIncTrunc bytes.Buffer
	brokenIncTrunc.Write(sound)
	brokenIncTrunc.WriteString("\n99 0 obj\n<< /Type /Annot /Subtype /Text /Contents (half-written")

	// Broken incremental update 2: revision 2 updates page 1 text cleanly,
	// but writes a broken startxref & broken /Prev.
	var brokenIncBadXRef bytes.Buffer
	brokenIncBadXRef.Write(sound)
	// Page 1 content stream in sound (with unsignedSigField=true) is object 12.
	updatedPage1Text := "VisiSign Page 1 Incremental Update Text"
	updatedOps := fmt.Sprintf("BT /F1 14 Tf 72 720 Td (%s) Tj ET\n", updatedPage1Text)
	fmt.Fprintf(&brokenIncBadXRef, "\n12 0 obj\n%s\nendobj\n", makeStreamObj("", []byte(updatedOps), 0, ""))
	brokenIncBadXRef.WriteString("xref\n12 1\n0000000001 00000 n \ntrailer\n<< /Size 20 /Root 1 0 R /Info 6 0 R /Prev 999999 >>\nstartxref\n999999\n%%EOF\n")

	// Broken incremental update 3: revision 2 corrupts Catalog (/Pages -> missing 999 0 R).
	var brokenIncCorruptRoot bytes.Buffer
	brokenIncCorruptRoot.Write(sound)
	brokenIncCorruptRoot.WriteString("\n1 0 obj\n<< /Type /Catalog /Pages 999 0 R >>\nendobj\nstartxref\n123456\n%%EOF\n")

	// Damaged object-stream PDF (PDF 1.5+ /ObjStm with truncated xref stream).
	objStmSound := buildRichPDF(richFixtureOpts{pages: 2, objectStreams: true})
	objStmBroken := replaceStartXRef(objStmSound, "startxref\n0\n%%EOF\n")

	return []brokenFixture{
		{
			name:          "wrong-startxref-zero",
			data:          replaceStartXRef(sound, "startxref\n0\n%%EOF\n"),
			expectedPages: 2,
			expectedTexts: defaultTexts,
		},
		{
			name:          "wrong-startxref-out-of-bounds",
			data:          replaceStartXRef(sound, "startxref\n9999999\n%%EOF\n"),
			expectedPages: 2,
			expectedTexts: defaultTexts,
		},
		{
			name:          "wrong-startxref-mid-object",
			data:          replaceStartXRef(sound, "startxref\n25\n%%EOF\n"),
			expectedPages: 2,
			expectedTexts: defaultTexts,
		},
		{
			name:          "missing-startxref-and-eof",
			data:          replaceStartXRef(sound, ""),
			expectedPages: 2,
			expectedTexts: defaultTexts,
		},
		{
			name:          "offsets-shifted-by-junk-prefix",
			data:          append([]byte("JUNK-PREFIX-BEFORE-HEADER\r\n\x00\x01\x02"), sound...),
			expectedPages: 2,
			expectedTexts: defaultTexts,
		},
		{
			name:          "trailing-junk-after-eof",
			data:          append(append([]byte(nil), sound...), []byte("\nTRAILING JUNK BYTES\x00\xff\xfe")...),
			expectedPages: 2,
			expectedTexts: defaultTexts,
		},
		{
			name:          "truncated-xref-mid-table",
			data:          truncMidXRef,
			expectedPages: 2,
			expectedTexts: defaultTexts,
		},
		{
			name:          "truncated-xref-missing-trailer",
			data:          truncNoTrailer,
			expectedPages: 2,
			expectedTexts: defaultTexts,
		},
		{
			name:          "wrong-length-too-short",
			data:          buildRichPDF(richFixtureOpts{pages: 2, contentLength: 4}),
			expectedPages: 2,
			expectedTexts: defaultTexts,
		},
		{
			name:          "wrong-length-too-long",
			data:          buildRichPDF(richFixtureOpts{pages: 2, contentLength: 99999}),
			expectedPages: 2,
			expectedTexts: defaultTexts,
		},
		{
			name:          "wrong-length-flate-compressed",
			data:          buildRichPDF(richFixtureOpts{pages: 2, compressContents: true, contentLength: 5}),
			expectedPages: 2,
			expectedTexts: defaultTexts,
		},
		{
			name:          "wrong-length-missing-indirect-object",
			data:          buildRichPDF(richFixtureOpts{pages: 2, indirectLenRef: "999 0 R"}),
			expectedPages: 2,
			expectedTexts: defaultTexts,
		},
		{
			name:          "missing-object-metadata",
			data:          buildRichPDF(richFixtureOpts{pages: 2, extraCatalog: "/StructTreeRoot 999 0 R"}),
			expectedPages: 2,
			expectedTexts: defaultTexts,
		},
		{
			name:          "missing-object-contents-array-entry",
			data:          buildRichPDF(richFixtureOpts{pages: 2, extraContents1: "999 0 R"}),
			expectedPages: 2,
			expectedTexts: defaultTexts,
		},
		{
			name:          "missing-object-annots-entry",
			data:          buildRichPDF(richFixtureOpts{pages: 2, extraAnnots1: "999 0 R"}),
			expectedPages: 2,
			expectedTexts: defaultTexts,
		},
		{
			name:          "missing-object-info",
			data:          buildRichPDF(richFixtureOpts{pages: 2, overrideInfoRef: "999 0 R"}),
			expectedPages: 2,
			expectedTexts: defaultTexts,
		},
		{
			name:          "missing-object-page-kid",
			data:          buildRichPDF(richFixtureOpts{pages: 2, extraKids: "999 0 R"}),
			expectedPages: 2,
			expectedTexts: defaultTexts,
		},
		{
			name:          "duplicated-object-in-body",
			data:          dupBuf.Bytes(),
			expectedPages: 2,
			expectedTexts: defaultTexts,
		},
		{
			name:          "broken-incremental-update-truncated",
			data:          brokenIncTrunc.Bytes(),
			expectedPages: 2,
			expectedTexts: defaultTexts,
		},
		{
			name:          "broken-incremental-update-bad-xref",
			data:          brokenIncBadXRef.Bytes(),
			expectedPages: 2,
			expectedTexts: []string{updatedPage1Text, pageText(2)},
		},
		{
			name:          "broken-incremental-update-corrupt-root",
			data:          brokenIncCorruptRoot.Bytes(),
			expectedPages: 2,
			expectedTexts: defaultTexts,
		},
		{
			name:          "damaged-object-stream-pdf",
			data:          objStmBroken,
			expectedPages: 2,
			expectedTexts: defaultTexts,
		},
	}
}

// makeRealSealedPDF generates an ephemeral self-signed ECDSA signing cert at
// test time and applies a real PAdES B-B seal using internal/pdfsign/seal.
func makeRealSealedPDF(t *testing.T, src []byte) []byte {
	t.Helper()
	now := time.Now().UTC()

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating signing key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "VisiSign Repair Test Signer"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, leafTmpl, &leafKey.PublicKey, leafKey)
	if err != nil {
		t.Fatalf("creating signing cert: %v", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("parsing signing cert: %v", err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(leafCert)

	sealed, _, err := seal.Seal(t.Context(), src, seal.Options{
		Signer: leafKey,
		Chain:  []*x509.Certificate{leafCert},
		Level:  seal.BB,
		Roots:  roots,
		Name:   "Test Signer",
		Reason: "Testing signature refusal",
	})
	if err != nil {
		t.Fatalf("sealing test PDF: %v", err)
	}
	return sealed
}
