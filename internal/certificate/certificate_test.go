package certificate

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"
)

const (
	sampleOriginalSHA256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	sampleSignedSHA256   = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	sampleAuditChainHead = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
	sampleConsentHash    = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
)

func fixedTime(offsetSec int) time.Time {
	return time.Date(2026, 3, 15, 14, 30, 0, 0, time.UTC).Add(time.Duration(offsetSec) * time.Second)
}

func sampleSingleSignerData() Data {
	return Data{
		DocumentTitle:  "Master Services Agreement — 2026",
		EnvelopeID:     "env_01JNV8X2K4M9P3Q7R5S6T8V0W1",
		Sender:         Sender{Name: "Claire Moreau", Email: "claire@visioffice.example"},
		SentAt:         fixedTime(0),
		CompletedAt:    fixedTime(3600),
		OriginalSHA256: sampleOriginalSHA256,
		SignedSHA256:   sampleSignedSHA256,
		AuditChainHead: sampleAuditChainHead,
		Signers: []Signer{
			{
				Name:               "David Chen",
				Email:              "david.chen@acme.example",
				Status:             "signed",
				SignedAt:           fixedTime(3540),
				IP:                 "203.0.113.42",
				UserAgent:          "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/134.0.0.0 Safari/537.36",
				VerificationMethod: "email_link",
				ConsentAt:          fixedTime(3500),
				ConsentTextHash:    sampleConsentHash,
			},
		},
		Events: []AuditEvent{
			{
				Time:    fixedTime(0),
				Action:  "envelope.created",
				Actor:   "Claire Moreau <claire@visioffice.example>",
				IP:      "198.51.100.10",
				Details: "Created envelope with 1 document and 1 signer.",
			},
			{
				Time:    fixedTime(5),
				Action:  "envelope.sent",
				Actor:   "Claire Moreau <claire@visioffice.example>",
				IP:      "198.51.100.10",
				Details: "Dispatched signing invitation to david.chen@acme.example.",
			},
			{
				Time:    fixedTime(3480),
				Action:  "signer.viewed",
				Actor:   "David Chen <david.chen@acme.example>",
				IP:      "203.0.113.42",
				Details: "Opened signing session via single-use token.",
			},
			{
				Time:    fixedTime(3500),
				Action:  "signer.consented",
				Actor:   "David Chen <david.chen@acme.example>",
				IP:      "203.0.113.42",
				Details: "Accepted electronic signature disclosure (sha256=" + sampleConsentHash + ").",
			},
			{
				Time:    fixedTime(3540),
				Action:  "signer.signed",
				Actor:   "David Chen <david.chen@acme.example>",
				IP:      "203.0.113.42",
				Details: "Completed 3 required fields and submitted signature.",
			},
			{
				Time:    fixedTime(3600),
				Action:  "envelope.completed",
				Actor:   "system",
				IP:      "127.0.0.1",
				Details: "Stamped signed PDF and finalized completion certificate.",
			},
		},
	}
}

func TestSingleSigner_A4AndLetter(t *testing.T) {
	tests := []struct {
		name     string
		pageSize PageSize
		wantBox  string
	}{
		{name: "default A4", pageSize: "", wantBox: "/MediaBox [0 0 595.28 841.89]"},
		{name: "explicit A4", pageSize: PageSizeA4, wantBox: "/MediaBox [0 0 595.28 841.89]"},
		{name: "US Letter", pageSize: PageSizeLetter, wantBox: "/MediaBox [0 0 612.00 792.00]"},
	}

	data := sampleSingleSignerData()
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pdfBytes, err := Generate(data, Options{PageSize: tc.pageSize})
			if err != nil {
				t.Fatalf("Generate failed: %v", err)
			}

			assertValidPDFStructure(t, pdfBytes, tc.wantBox)
			pages := extractPageTexts(t, pdfBytes)
			if len(pages) == 0 {
				t.Fatalf("expected at least 1 page")
			}

			// Verify header & verification footer on every page.
			for i, pageText := range pages {
				wantPageNum := fmt.Sprintf("Page %d of %d", i+1, len(pages))
				if !strings.Contains(pageText, wantPageNum) {
					t.Errorf("page %d missing %q", i+1, wantPageNum)
				}
				if !strings.Contains(pageText, data.EnvelopeID) {
					t.Errorf("page %d missing envelope id %q", i+1, data.EnvelopeID)
				}
				if !strings.Contains(pageText, "VERIFICATION") {
					t.Errorf("page %d missing VERIFICATION footer", i+1)
				}
				if !strings.Contains(pageText, data.AuditChainHead) {
					t.Errorf("page %d missing audit chain head in footer", i+1)
				}
			}

			// Verify all core fields appear in extracted text.
			joined := normalizeCompact(strings.Join(pages, "\n"))
			mustContain := []string{
				data.DocumentTitle,
				data.EnvelopeID,
				data.Sender.Name,
				data.Sender.Email,
				data.OriginalSHA256,
				data.SignedSHA256,
				data.AuditChainHead,
				data.Signers[0].Name,
				data.Signers[0].Email,
				"SIGNED",
				data.Signers[0].IP,
				data.Signers[0].VerificationMethod,
				sampleConsentHash,
				"Chrome/134.0.0.0",
				"envelope.created",
				"envelope.completed",
			}
			for _, want := range mustContain {
				if !strings.Contains(joined, normalizeCompact(want)) {
					t.Errorf("extracted text missing %q", want)
				}
			}
		})
	}
}

func TestTwelveSigners(t *testing.T) {
	data := sampleSingleSignerData()
	data.DocumentTitle = "Board Resolution — Multi-Party Consent (12 Signers)"
	data.Signers = make([]Signer, 12)
	for i := range 12 {
		status := "signed"
		var signedAt, declinedAt time.Time
		if i == 10 {
			status = "declined"
			declinedAt = fixedTime(1000 + i*60)
		} else {
			signedAt = fixedTime(1000 + i*60)
		}
		ip := fmt.Sprintf("203.0.113.%d", 10+i)
		if i%3 == 0 {
			ip = fmt.Sprintf("2001:db8:85a3::8a2e:370:%x", 0x7330+i)
		}
		h := sha256.Sum256([]byte(fmt.Sprintf("consent-text-v1-signer-%02d", i+1)))
		data.Signers[i] = Signer{
			Name:               fmt.Sprintf("Signer Person %02d", i+1),
			Email:              fmt.Sprintf("signer%02d@organization.example", i+1),
			Status:             status,
			SignedAt:           signedAt,
			DeclinedAt:         declinedAt,
			IP:                 ip,
			UserAgent:          fmt.Sprintf("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_%d) AppleWebKit/605.1.15 Safari/605.1.15", i),
			VerificationMethod: []string{"email_link", "access_code", "email_otp"}[i%3],
			ConsentAt:          fixedTime(950 + i*60),
			ConsentTextHash:    hex.EncodeToString(h[:]),
		}
	}

	pdfBytes, err := Generate(data, Options{PageSize: PageSizeA4})
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	pages := extractPageTexts(t, pdfBytes)
	if len(pages) < 2 {
		t.Fatalf("expected 12 signers to span multiple pages, got %d page(s)", len(pages))
	}

	// Verify every signer's details appear completely.
	joined := normalizeCompact(strings.Join(pages, "\n"))
	for i, s := range data.Signers {
		for _, want := range []string{s.Name, s.Email, s.IP, s.VerificationMethod, s.ConsentTextHash} {
			if !strings.Contains(joined, normalizeCompact(want)) {
				t.Errorf("signer %d missing %q in extracted PDF text", i+1, want)
			}
		}
	}
	if !strings.Contains(joined, normalizeCompact("DECLINED")) {
		t.Errorf("expected DECLINED status for declined signer")
	}

	// Verify every page has Page X of Y header.
	for i, pt := range pages {
		want := fmt.Sprintf("Page %d of %d", i+1, len(pages))
		if !strings.Contains(pt, want) {
			t.Errorf("page %d missing header %q", i+1, want)
		}
	}
}

func TestFiveHundredAuditEvents_NoTruncationOrDrops(t *testing.T) {
	data := sampleSingleSignerData()
	data.DocumentTitle = "High-Volume Audit Trail Verification Document"
	data.Events = make([]AuditEvent, 500)
	for i := range 500 {
		data.Events[i] = AuditEvent{
			Time:    fixedTime(i * 17),
			Action:  []string{"signer.viewed", "field.updated", "signer.verified", "reminder.sent", "signer.signed"}[i%5],
			Actor:   fmt.Sprintf("participant-%03d@example.org", (i%25)+1),
			IP:      fmt.Sprintf("198.51.100.%d", (i%250)+1),
			Details: fmt.Sprintf("EVT-%04d recorded audit payload for page verification step %d with extra wrapping text.", i+1, i+1),
		}
	}

	pdfBytes, err := Generate(data, Options{PageSize: PageSizeA4})
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	assertValidPDFStructure(t, pdfBytes, "/MediaBox [0 0 595.28 841.89]")
	pages := extractPageTexts(t, pdfBytes)
	if len(pages) < 10 {
		t.Fatalf("expected 500 events to span many pages (>=10), got %d", len(pages))
	}

	fullText := strings.Join(pages, "\n")
	found := 0
	for i := 1; i <= 500; i++ {
		marker := fmt.Sprintf("EVT-%04d", i)
		if strings.Contains(fullText, marker) {
			found++
		} else {
			t.Errorf("missing audit event marker %s", marker)
		}
	}
	if found != 500 {
		t.Fatalf("extracted %d/500 audit events", found)
	}

	// Verify headers and footers on every single page.
	for i, pt := range pages {
		want := fmt.Sprintf("Page %d of %d", i+1, len(pages))
		if !strings.Contains(pt, want) {
			t.Errorf("page %d missing %q", i+1, want)
		}
		if !strings.Contains(pt, "VERIFICATION") {
			t.Errorf("page %d missing footer", i+1)
		}
	}
}

func TestLongAndNonLatinUnicodeNames(t *testing.T) {
	longUnbrokenName := "MaximilianBartholomewConstantinopleAlexandrovichVonSchwarzenbergUndHohenzollernFuerstenberg"
	longDetails := strings.Repeat("Detailed compliance clause verification — Έλεγχος συμμόρφωσης — Проверка соответствия. ", 45)

	data := sampleSingleSignerData()
	data.DocumentTitle = "Σύμβαση Συνεργασίας / Договор о сотрудничестве — Łukasz & Renée"
	data.Sender = Sender{
		Name:  "Ελένη Κωνσταντινίδου",
		Email: "eleni@athens.example",
	}
	data.Signers = []Signer{
		{
			Name:               "Αλέξανδρος Παπαδόπουλος-Κωνσταντινίδης",
			Email:              "alexandros.papadopoulos@hellas.example",
			Status:             "signed",
			SignedAt:           fixedTime(120),
			IP:                 "203.0.113.71",
			UserAgent:          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/136.0",
			VerificationMethod: "email_otp",
			ConsentAt:          fixedTime(100),
			ConsentTextHash:    sampleConsentHash,
		},
		{
			Name:               "Александра Константиновна Рождественская-Щедрина",
			Email:              "alexandra.rozhdestvenskaya@example.org",
			Status:             "signed",
			SignedAt:           fixedTime(240),
			IP:                 "203.0.113.72",
			UserAgent:          "Mozilla/5.0 (X11; Linux x86_64) Chrome/135.0",
			VerificationMethod: "access_code",
			ConsentAt:          fixedTime(220),
			ConsentTextHash:    sampleConsentHash,
		},
		{
			Name:               "Łukasz Żółć-Brzęczyszczykiewicz & Søren Ångström-Østergaard — " + longUnbrokenName,
			Email:              "lukasz.very.long.email.address.for.wrapping.test@subdomain.organization.example",
			Status:             "signed",
			SignedAt:           fixedTime(360),
			IP:                 "2001:db8:0:1:2:3:4:5",
			UserAgent:          "CustomClient/2.0 (with emoji 🚀 and invalid \xff utf8)",
			VerificationMethod: "email_link",
			ConsentAt:          fixedTime(340),
			ConsentTextHash:    sampleConsentHash,
		},
	}
	data.Events = []AuditEvent{
		{
			Time:    fixedTime(10),
			Action:  "signer.signed",
			Actor:   "Αλέξανδρος Παπαδόπουλος",
			IP:      "203.0.113.71",
			Details: "Υπέγραψε το έγγραφο επιτυχώς.",
		},
		{
			Time:    fixedTime(20),
			Action:  "signer.signed",
			Actor:   "Александра Рождественская",
			IP:      "203.0.113.72",
			Details: "Документ подписан электронной подписью.",
		},
		{
			Time:    fixedTime(30),
			Action:  "audit.oversized_row",
			Actor:   "Łukasz Żółć",
			IP:      "203.0.113.73",
			Details: longDetails + "END_OF_OVERSIZED_DETAIL_MARKER",
		},
	}

	pdfBytes, err := Generate(data, Options{PageSize: PageSizeLetter})
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	assertValidPDFStructure(t, pdfBytes, "/MediaBox [0 0 612.00 792.00]")
	pages := extractPageTexts(t, pdfBytes)
	joined := normalizeCompact(strings.Join(pages, "\n"))

	mustContain := []string{
		"Σύμβαση Συνεργασίας",
		"Договор о сотрудничестве",
		"Ελένη Κωνσταντινίδου",
		"Αλέξανδρος Παπαδόπουλος-Κωνσταντινίδης",
		"Александра Константиновна Рождественская-Щедрина",
		"Łukasz Żółć-Brzęczyszczykiewicz",
		"Søren Ångström-Østergaard",
		longUnbrokenName,
		"Υπέγραψε το έγγραφο επιτυχώς.",
		"Документ подписан электронной подписью.",
		"END_OF_OVERSIZED_DETAIL_MARKER",
	}
	for _, want := range mustContain {
		if !strings.Contains(joined, normalizeCompact(want)) {
			t.Errorf("extracted text missing Unicode/long string %q", want)
		}
	}
}

func TestDeterministicOutputAndGoldenSHA256(t *testing.T) {
	data := sampleSingleSignerData()
	opts := Options{
		PageSize:    PageSizeA4,
		GeneratedAt: fixedTime(3600),
	}

	first, err := Generate(data, opts)
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	firstSum := sha256.Sum256(first)
	firstHex := hex.EncodeToString(firstSum[:])

	// Verify Write matches Generate byte-for-byte.
	var written bytes.Buffer
	if err := Write(&written, data, opts); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	if !bytes.Equal(first, written.Bytes()) {
		t.Fatalf("Write output differs from Generate output")
	}

	// Run concurrently across goroutines to catch shared mutable state or map order issues.
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := Generate(data, opts)
			if err != nil {
				t.Errorf("concurrent Generate failed: %v", err)
				return
			}
			if !bytes.Equal(first, got) {
				t.Errorf("non-deterministic output detected across concurrent runs")
			}
		}()
	}
	wg.Wait()

	// Verify changing GeneratedAt or EnvelopeID changes the PDF CreationDate / ID and output hash.
	otherTime, err := Generate(data, Options{PageSize: PageSizeA4, GeneratedAt: fixedTime(7200)})
	if err != nil {
		t.Fatalf("Generate with other time failed: %v", err)
	}
	if bytes.Equal(first, otherTime) {
		t.Errorf("expected different output when GeneratedAt changes")
	}

	otherData := data
	otherData.EnvelopeID = "env_DIFFERENT_ID"
	otherID, err := Generate(otherData, opts)
	if err != nil {
		t.Fatalf("Generate with other ID failed: %v", err)
	}
	if bytes.Equal(first, otherID) {
		t.Errorf("expected different output when EnvelopeID changes")
	}

	// Golden SHA-256 for sampleSingleSignerData() + A4 + fixedTime(3600).
	const goldenA4SHA256 = "a63bb446955ed833cc132caf51be354861f0f336a64727e1b27ef58c7ba68cd1"
	if firstHex != goldenA4SHA256 {
		t.Fatalf("golden A4 SHA-256 mismatch:\n got: %s\nwant: %s", firstHex, goldenA4SHA256)
	}

	// Golden SHA-256 for US Letter as well.
	letterBytes, err := Generate(data, Options{PageSize: PageSizeLetter, GeneratedAt: fixedTime(3600)})
	if err != nil {
		t.Fatalf("Generate Letter failed: %v", err)
	}
	letterSum := sha256.Sum256(letterBytes)
	letterHex := hex.EncodeToString(letterSum[:])
	const goldenLetterSHA256 = "54c60c55c5ba1216d18dc335dad1519501f2f8bcbe023c8b3cc1c1644141da1d"
	if letterHex != goldenLetterSHA256 {
		t.Fatalf("golden Letter SHA-256 mismatch:\n got: %s\nwant: %s", letterHex, goldenLetterSHA256)
	}
}

func TestValidationAndMinimalData(t *testing.T) {
	if _, err := Generate(Data{}, Options{}); err == nil {
		t.Errorf("expected error when EnvelopeID is empty")
	}
	if _, err := Generate(Data{EnvelopeID: "env_1"}, Options{PageSize: "Legal"}); err == nil {
		t.Errorf("expected error for unsupported PageSize")
	}

	// Minimal data with zero timestamps and empty slices must still be deterministic and valid.
	minData := Data{EnvelopeID: "env_minimal"}
	b1, err := Generate(minData, Options{})
	if err != nil {
		t.Fatalf("Generate minimal failed: %v", err)
	}
	b2, err := Generate(minData, Options{})
	if err != nil {
		t.Fatalf("Generate minimal second call failed: %v", err)
	}
	if !bytes.Equal(b1, b2) {
		t.Errorf("minimal certificate with zero timestamps was not deterministic")
	}
	if !bytes.Contains(b1, []byte("/CreationDate (D:19700101000000)")) {
		t.Errorf("expected deterministic epoch CreationDate when all timestamps are zero")
	}
}

// --- Pure-Go PDF structure checker & UTF-16BE content stream text extractor ---

var (
	reTrailerID    = regexp.MustCompile(`/ID \[<[0-9a-f]{32}> <[0-9a-f]{32}>\]`)
	reCreationDate = regexp.MustCompile(`/CreationDate \(D:\d{14}\)`)
	reModDate      = regexp.MustCompile(`/ModDate \(D:\d{14}\)`)
	rePageContents = regexp.MustCompile(`/Type /Page\b[\s\S]*?/Contents (\d+) 0 R>>`)
)

func assertValidPDFStructure(t *testing.T, pdfBytes []byte, wantMediaBox string) {
	t.Helper()
	if !bytes.HasPrefix(pdfBytes, []byte("%PDF-")) {
		t.Errorf("missing %%PDF- header")
	}
	if !bytes.Contains(pdfBytes, []byte("%%EOF")) {
		t.Errorf("missing %%%%EOF marker")
	}
	if !bytes.Contains(pdfBytes, []byte(wantMediaBox)) {
		t.Errorf("missing expected MediaBox %q", wantMediaBox)
	}
	if !reTrailerID.Match(pdfBytes) {
		t.Errorf("missing deterministic /ID [<hex> <hex>] in trailer")
	}
	if !reCreationDate.Match(pdfBytes) {
		t.Errorf("missing /CreationDate in info dict")
	}
	if !reModDate.Match(pdfBytes) {
		t.Errorf("missing /ModDate in info dict")
	}
	if !bytes.Contains(pdfBytes, []byte("/ToUnicode ")) {
		t.Errorf("missing /ToUnicode CMap for extractable text")
	}
	if !bytes.Contains(pdfBytes, []byte("/FontFile2 ")) {
		t.Errorf("missing embedded TrueType font stream (/FontFile2)")
	}
}

// extractPageTexts parses all /Page objects in pdfBytes, decompresses each page's
// FlateDecode content stream, and decodes the UTF-16BE PDF literal strings emitted
// by fpdf's UTF-8 Identity-H font writer into Go UTF-8 strings (one per page).
func extractPageTexts(t *testing.T, pdfBytes []byte) []string {
	t.Helper()

	matches := rePageContents.FindAllSubmatch(pdfBytes, -1)
	if len(matches) == 0 {
		t.Fatalf("no /Page objects found in PDF")
	}

	pages := make([]string, 0, len(matches))
	for idx, m := range matches {
		objNum, err := strconv.Atoi(string(m[1]))
		if err != nil {
			t.Fatalf("invalid content object number %q: %v", m[1], err)
		}
		stream := readObjectStream(t, pdfBytes, objNum)
		text := decodeUTF16ContentStream(stream)
		if text == "" {
			t.Errorf("page %d extracted empty text", idx+1)
		}
		pages = append(pages, text)
	}
	return pages
}

func readObjectStream(t *testing.T, pdfBytes []byte, objNum int) []byte {
	t.Helper()
	header := []byte(fmt.Sprintf("\n%d 0 obj\n", objNum))
	start := bytes.Index(pdfBytes, header)
	if start == -1 {
		header = []byte(fmt.Sprintf("%d 0 obj\n", objNum))
		start = bytes.Index(pdfBytes, header)
	}
	if start == -1 {
		t.Fatalf("object %d not found in PDF", objNum)
	}
	objBody := pdfBytes[start+len(header):]
	endObj := bytes.Index(objBody, []byte("\nendobj"))
	if endObj == -1 {
		t.Fatalf("endobj not found for object %d", objNum)
	}
	objBody = objBody[:endObj]

	streamMarker := []byte("stream\n")
	sIdx := bytes.Index(objBody, streamMarker)
	if sIdx == -1 {
		t.Fatalf("stream marker not found in object %d", objNum)
	}
	dict := objBody[:sIdx]
	raw := objBody[sIdx+len(streamMarker):]
	endStream := bytes.LastIndex(raw, []byte("\nendstream"))
	if endStream == -1 {
		t.Fatalf("endstream not found in object %d", objNum)
	}
	raw = raw[:endStream]

	if bytes.Contains(dict, []byte("/FlateDecode")) {
		zr, err := zlib.NewReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("zlib.NewReader on object %d failed: %v", objNum, err)
		}
		defer zr.Close()
		out, err := io.ReadAll(zr)
		if err != nil {
			t.Fatalf("zlib decompress on object %d failed: %v", objNum, err)
		}
		return out
	}
	return raw
}

// decodeUTF16ContentStream extracts every PDF literal string (...) followed by Tj
// in a page content stream and decodes its UTF-16BE payload into UTF-8 text.
func decodeUTF16ContentStream(stream []byte) string {
	var out strings.Builder
	i := 0
	n := len(stream)
	for i < n {
		if stream[i] != '(' {
			i++
			continue
		}
		// Parse PDF literal string with balanced parens and backslash escapes.
		i++ // skip '('
		var raw []byte
		depth := 1
		for i < n && depth > 0 {
			c := stream[i]
			if c == '\\' && i+1 < n {
				i++
				next := stream[i]
				switch next {
				case 'n':
					raw = append(raw, '\n')
				case 'r':
					raw = append(raw, '\r')
				case 't':
					raw = append(raw, '\t')
				case 'b':
					raw = append(raw, '\b')
				case 'f':
					raw = append(raw, '\f')
				case '(', ')', '\\':
					raw = append(raw, next)
				default:
					if next >= '0' && next <= '7' {
						oct := int(next - '0')
						for k := 0; k < 2 && i+1 < n && stream[i+1] >= '0' && stream[i+1] <= '7'; k++ {
							i++
							oct = oct*8 + int(stream[i]-'0')
						}
						raw = append(raw, byte(oct))
					} else {
						raw = append(raw, next)
					}
				}
				i++
				continue
			}
			if c == '(' {
				depth++
				raw = append(raw, c)
				i++
				continue
			}
			if c == ')' {
				depth--
				if depth > 0 {
					raw = append(raw, c)
				}
				i++
				continue
			}
			raw = append(raw, c)
			i++
		}

		// Confirm this literal string is followed by Tj.
		j := i
		for j < n && (stream[j] == ' ' || stream[j] == '\t' || stream[j] == '\r' || stream[j] == '\n') {
			j++
		}
		if j+1 < n && stream[j] == 'T' && stream[j+1] == 'j' {
			if len(raw)%2 == 0 && len(raw) > 0 {
				u16 := make([]uint16, len(raw)/2)
				for k := range u16 {
					u16[k] = uint16(raw[2*k])<<8 | uint16(raw[2*k+1])
				}
				out.WriteString(string(utf16.Decode(u16)))
				out.WriteByte('\n')
			}
		}
	}
	return out.String()
}

// normalizeCompact removes whitespace so assertions match text even when wrapped across table lines.
func normalizeCompact(s string) string {
	return strings.Join(strings.Fields(s), "")
}
