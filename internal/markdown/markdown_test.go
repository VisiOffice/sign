package markdown

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

const sampleLeaseMarkdown = `# Residential Lease Agreement

This Residential Lease Agreement ("Agreement") is made between **Acme Properties LLC** ("Landlord") and the Tenant identified below for the premises located at *42 Elm Street, Apt 3B, Zürich*.

> Note: Please review all financial terms and initial the lease summary before executing on page 2.

## 1. Lease Terms

| Term | Value | Verification |
| :--- | :---: | ---: |
| Monthly Rent | €1,500.00 | Initials: {{initials:TENANT}} |
| Security Deposit | €3,000.00 | Confirmed: {{checkbox:TENANT}} |
| Occupants | Max 2 | Count: {{number:TENANT}} |

## 2. General Covenants

1. Rent is due on the **1st** of each month via wire transfer or ` + "`SEPA`" + `.
2. Tenant shall maintain the premises in clean condition:
   - No unauthorized structural alterations.
   - Prompt notice of water leaks or hazards.
3. Contact details for notices:
   - Tenant Email: {{email:TENANT}}
   - Tenant Phone: {{phone:TENANT}}

---

<!-- pagebreak -->

## 3. Execution

By signing below, both parties agree to the terms of this Agreement.

| Role | Name | Signature | Date |
| :--- | :--- | :--- | :--- |
| Tenant | {{text:TENANT:Full Legal Name}} | {{signature:TENANT}} | {{date:TENANT}} |
| Landlord | {{text:LANDLORD:Authorized Signatory}} | {{signature:LANDLORD}} | {{date:LANDLORD}} |
`

func assertValidPDF(t *testing.T, pdf []byte, wantPages int) {
	t.Helper()
	if !bytes.HasPrefix(pdf, []byte("%PDF-")) {
		t.Fatalf("PDF missing %%PDF- header (got prefix %q)", string(pdf[:min(16, len(pdf))]))
	}
	if !bytes.Contains(pdf, []byte("%%EOF")) {
		t.Fatalf("PDF missing %q trailer", "%%EOF")
	}
	// Count individual page objects (/Type /Page not followed by 's' for /Pages).
	pageRe := regexp.MustCompile(`/Type\s*/Page\b`)
	matches := pageRe.FindAll(pdf, -1)
	if len(matches) != wantPages {
		t.Fatalf("PDF contains %d /Type /Page objects, want %d", len(matches), wantPages)
	}
}

func assertFieldInsideMargins(t *testing.T, f FieldBox, opts Options) {
	t.Helper()
	resolved, err := resolveOptions(opts)
	if err != nil {
		t.Fatalf("resolveOptions: %v", err)
	}
	const eps = 1e-6
	minX := resolved.margins.Left/resolved.pageW - eps
	maxX := (resolved.pageW-resolved.margins.Right)/resolved.pageW + eps
	minY := resolved.margins.Top/resolved.pageH - eps
	maxY := (resolved.pageH-resolved.margins.Bottom)/resolved.pageH + eps

	if f.X < 0 || f.Y < 0 || f.W <= 0 || f.H <= 0 || f.X+f.W > 1+eps || f.Y+f.H > 1+eps {
		t.Errorf("field %+v outside normalized [0,1] page bounds", f)
	}
	if f.X < minX || f.X+f.W > maxX || f.Y < minY || f.Y+f.H > maxY {
		t.Errorf("field %+v outside printable margins x=[%.4f,%.4f] y=[%.4f,%.4f]", f, minX, maxX, minY, maxY)
	}
}

func assertNoFieldOverlap(t *testing.T, fields []FieldBox) {
	t.Helper()
	const eps = 1e-6
	for i := 0; i < len(fields); i++ {
		for j := i + 1; j < len(fields); j++ {
			a, b := fields[i], fields[j]
			if a.Page != b.Page {
				continue
			}
			overlapX := a.X < b.X+b.W-eps && b.X < a.X+a.W-eps
			overlapY := a.Y < b.Y+b.H-eps && b.Y < a.Y+a.H-eps
			if overlapX && overlapY {
				t.Errorf("fields %d (%+v) and %d (%+v) overlap on page %d", i, a, j, b, a.Page)
			}
		}
	}
}

func TestLeaseAgreement(t *testing.T) {
	opts := Options{
		PageSize: PageA4,
		Font:     FontSans,
		Title:    "Residential Lease Agreement",
	}
	res, err := Render([]byte(sampleLeaseMarkdown), opts)
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}

	if res.Pages != 2 {
		t.Fatalf("Pages = %d, want 2", res.Pages)
	}
	assertValidPDF(t, res.PDF, 2)

	wantRoles := []string{"TENANT", "LANDLORD"}
	if len(res.Roles) != len(wantRoles) {
		t.Fatalf("Roles = %v, want %v", res.Roles, wantRoles)
	}
	for i, want := range wantRoles {
		if res.Roles[i] != want {
			t.Errorf("Roles[%d] = %q, want %q", i, res.Roles[i], want)
		}
	}

	type wantField struct {
		kind  FieldKind
		role  string
		label string
		page  int
	}
	wantFields := []wantField{
		{FieldInitials, "TENANT", "", 1},
		{FieldCheckbox, "TENANT", "", 1},
		{FieldNumber, "TENANT", "", 1},
		{FieldEmail, "TENANT", "", 1},
		{FieldPhone, "TENANT", "", 1},
		{FieldText, "TENANT", "Full Legal Name", 2},
		{FieldSignature, "TENANT", "", 2},
		{FieldDate, "TENANT", "", 2},
		{FieldText, "LANDLORD", "Authorized Signatory", 2},
		{FieldSignature, "LANDLORD", "", 2},
		{FieldDate, "LANDLORD", "", 2},
	}
	if len(res.Fields) != len(wantFields) {
		t.Fatalf("got %d fields, want %d:\n%+v", len(res.Fields), len(wantFields), res.Fields)
	}

	for i, wf := range wantFields {
		got := res.Fields[i]
		if got.Kind != wf.kind || got.Role != wf.role || got.Label != wf.label || got.Page != wf.page {
			t.Errorf("Fields[%d] = {Kind:%q Role:%q Label:%q Page:%d}, want {Kind:%q Role:%q Label:%q Page:%d}",
				i, got.Kind, got.Role, got.Label, got.Page, wf.kind, wf.role, wf.label, wf.page)
		}
		assertFieldInsideMargins(t, got, opts)
	}
	assertNoFieldOverlap(t, res.Fields)

	// On page 2, Tenant row fields should sit above Landlord row fields, and
	// within each row X should increase left-to-right (text < signature < date).
	tenantText, tenantSig, tenantDate := res.Fields[5], res.Fields[6], res.Fields[7]
	landlordText, landlordSig, landlordDate := res.Fields[8], res.Fields[9], res.Fields[10]
	if !(tenantText.X < tenantSig.X && tenantSig.X < tenantDate.X) {
		t.Errorf("expected tenant table row X ascending: text=%.4f sig=%.4f date=%.4f", tenantText.X, tenantSig.X, tenantDate.X)
	}
	if !(landlordText.X < landlordSig.X && landlordSig.X < landlordDate.X) {
		t.Errorf("expected landlord table row X ascending: text=%.4f sig=%.4f date=%.4f", landlordText.X, landlordSig.X, landlordDate.X)
	}
	if !(tenantSig.Y+tenantSig.H < landlordSig.Y) {
		t.Errorf("expected tenant row (bottom %.4f) above landlord row (top %.4f)", tenantSig.Y+tenantSig.H, landlordSig.Y)
	}
}

func TestEmptyDocument(t *testing.T) {
	res, err := Render(nil, Options{})
	if err != nil {
		t.Fatalf("Render(nil) failed: %v", err)
	}
	if res.Pages != 1 {
		t.Fatalf("Pages = %d, want 1", res.Pages)
	}
	if len(res.Fields) != 0 || len(res.Roles) != 0 {
		t.Fatalf("expected no fields or roles, got fields=%v roles=%v", res.Fields, res.Roles)
	}
	assertValidPDF(t, res.PDF, 1)
}

func TestAllFieldKindsAndInlineContext(t *testing.T) {
	md := strings.Join([]string{
		"Literal in code span must be ignored: `{{unknown:IGNORED}}` and `{{signature:IGNORED}}`.",
		"",
		"```",
		"{{unknown_in_fence:IGNORED}}",
		"```",
		"",
		"1. {{SIGNATURE:party_a}}",
		"2. **{{initials:party_a}}**",
		"3. {{ date : party_a }}",
		"4. {{text:party_a:Address: Line 1}}",
		"5. {{text:party_a}}",
		"6. {{checkbox:party_b:I Agree}}",
		"7. {{number:party_b}}",
		"8. {{email:party_b}}",
		"9. {{phone:party_b}}",
	}, "\n")

	res, err := Render([]byte(md), Options{})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}

	wantRoles := []string{"party_a", "party_b"}
	if len(res.Roles) != len(wantRoles) || res.Roles[0] != wantRoles[0] || res.Roles[1] != wantRoles[1] {
		t.Fatalf("Roles = %v, want %v", res.Roles, wantRoles)
	}

	type want struct {
		kind  FieldKind
		role  string
		label string
	}
	wants := []want{
		{FieldSignature, "party_a", ""},
		{FieldInitials, "party_a", ""},
		{FieldDate, "party_a", ""},
		{FieldText, "party_a", "Address: Line 1"},
		{FieldText, "party_a", ""},
		{FieldCheckbox, "party_b", "I Agree"},
		{FieldNumber, "party_b", ""},
		{FieldEmail, "party_b", ""},
		{FieldPhone, "party_b", ""},
	}
	if len(res.Fields) != len(wants) {
		t.Fatalf("got %d fields, want %d", len(res.Fields), len(wants))
	}
	for i, w := range wants {
		f := res.Fields[i]
		if f.Kind != w.kind || f.Role != w.role || f.Label != w.label {
			t.Errorf("Fields[%d] = {%q,%q,%q}, want {%q,%q,%q}", i, f.Kind, f.Role, f.Label, w.kind, w.role, w.label)
		}
		assertFieldInsideMargins(t, f, Options{})
	}
	assertNoFieldOverlap(t, res.Fields)
}

func TestRolesFirstAppearanceOrder(t *testing.T) {
	tests := []struct {
		name      string
		md        string
		wantRoles []string
	}{
		{
			name:      "no tokens",
			md:        "# Plain document\n\nNo fields here.\n",
			wantRoles: nil,
		},
		{
			name: "deduplicated order across blocks",
			md: strings.Join([]string{
				"First: {{initials:BUYER}}",
				"",
				"Second: {{signature:SELLER}} and {{date:BUYER}}",
				"",
				"| Party | Field |",
				"| --- | --- |",
				"| Witness | {{signature:WITNESS}} |",
				"| Seller again | {{date:SELLER}} |",
				"| Notary | {{signature:NOTARY}} |",
			}, "\n"),
			wantRoles: []string{"BUYER", "SELLER", "WITNESS", "NOTARY"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Render([]byte(tc.md), Options{})
			if err != nil {
				t.Fatalf("Render failed: %v", err)
			}
			if len(res.Roles) != len(tc.wantRoles) {
				t.Fatalf("Roles = %v, want %v", res.Roles, tc.wantRoles)
			}
			for i := range tc.wantRoles {
				if res.Roles[i] != tc.wantRoles[i] {
					t.Errorf("Roles[%d] = %q, want %q", i, res.Roles[i], tc.wantRoles[i])
				}
			}
		})
	}
}

func TestTokensInsideTables(t *testing.T) {
	t.Run("wide table clamps boxes within margins", func(t *testing.T) {
		md := strings.Join([]string{
			"| Party A | Party B | Party C | Party D |",
			"| --- | --- | --- | --- |",
			"| {{signature:A}} | {{signature:B}} | {{signature:C}} | {{signature:D}} |",
			"| {{initials:A}}<br>{{date:A}} | {{text:B:Title}} | {{email:C}} | {{checkbox:D}} {{phone:D}} |",
		}, "\n")

		res, err := Render([]byte(md), Options{PageSize: PageLetter})
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		if len(res.Fields) != 10 {
			t.Fatalf("got %d fields, want 10", len(res.Fields))
		}
		for _, f := range res.Fields {
			assertFieldInsideMargins(t, f, Options{PageSize: PageLetter})
		}
		assertNoFieldOverlap(t, res.Fields)
		// Initials and date separated by <br> in column 1 row 2 must stack vertically.
		if !(res.Fields[4].Y+res.Fields[4].H < res.Fields[5].Y) {
			t.Errorf("expected <br>-separated fields in cell to stack vertically: %+v vs %+v", res.Fields[4], res.Fields[5])
		}
	})

	t.Run("multi-page table repeats header without duplicating fields", func(t *testing.T) {
		var b strings.Builder
		b.WriteString("| Clause | Approval {{initials:REVIEWER}} |\n")
		b.WriteString("| --- | --- |\n")
		for i := 1; i <= 35; i++ {
			fmt.Fprintf(&b, "| Clause %d describing standard commercial obligations for period %d | {{checkbox:SIGNER}} |\n", i, i)
		}

		res, err := Render([]byte(b.String()), Options{})
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		if res.Pages < 2 {
			t.Fatalf("expected multi-page table, got %d page(s)", res.Pages)
		}
		// 1 header field (must NOT duplicate on continuation pages) + 35 body row fields = 36.
		if len(res.Fields) != 36 {
			t.Fatalf("got %d fields, want 36 (header field must not duplicate)", len(res.Fields))
		}
		if res.Fields[0].Page != 1 {
			t.Errorf("header field page = %d, want 1", res.Fields[0].Page)
		}
		if res.Fields[len(res.Fields)-1].Page < 2 {
			t.Errorf("last row field page = %d, want >= 2", res.Fields[len(res.Fields)-1].Page)
		}
		for _, f := range res.Fields {
			assertFieldInsideMargins(t, f, Options{})
		}
		assertNoFieldOverlap(t, res.Fields)
	})
}

func TestLongDocumentPagination(t *testing.T) {
	var b strings.Builder
	b.WriteString("# Master Services Agreement\n\n")
	b.WriteString("Initial acknowledgment: {{initials:CLIENT}}\n\n")
	for sec := 1; sec <= 18; sec++ {
		fmt.Fprintf(&b, "## Section %d. Representations and Warranties\n\n", sec)
		for p := 1; p <= 3; p++ {
			fmt.Fprintf(&b,
				"Paragraph %d.%d sets forth binding contractual terms governing delivery schedules, confidentiality, "+
					"intellectual property ownership, indemnification, and dispute resolution between the parties "+
					"in accordance with applicable commercial law.\n\n", sec, p)
		}
		if sec == 9 {
			b.WriteString("Mid-document confirmation: {{checkbox:CLIENT}} {{date:CLIENT}}\n\n")
		}
	}
	b.WriteString("## Final Execution\n\n")
	b.WriteString("Client Signature: {{signature:CLIENT}}   Provider Signature: {{signature:PROVIDER}}\n")

	res, err := Render([]byte(b.String()), Options{PageSize: PageA4, Font: FontSerif})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	if res.Pages < 4 {
		t.Fatalf("Pages = %d, want >= 4 for long document", res.Pages)
	}
	assertValidPDF(t, res.PDF, res.Pages)

	if len(res.Fields) != 5 {
		t.Fatalf("got %d fields, want 5", len(res.Fields))
	}
	if res.Fields[0].Page != 1 {
		t.Errorf("first field page = %d, want 1", res.Fields[0].Page)
	}
	midPage := res.Fields[1].Page
	lastPage := res.Fields[4].Page
	if !(1 < midPage && midPage < lastPage && lastPage == res.Pages) {
		t.Errorf("expected fields distributed across pages: first=%d mid=%d last=%d total=%d",
			res.Fields[0].Page, midPage, lastPage, res.Pages)
	}
	for _, f := range res.Fields {
		assertFieldInsideMargins(t, f, Options{PageSize: PageA4, Font: FontSerif})
	}
	assertNoFieldOverlap(t, res.Fields)
}

func TestPageBreaks(t *testing.T) {
	md := strings.Join([]string{
		"<!-- pagebreak -->", // leading pagebreak must not produce blank page 1
		"Page one {{initials:A}}",
		"",
		"<!-- pagebreak -->",
		"<!-- page-break -->", // consecutive pagebreak must not produce blank page
		"Page two {{initials:A}}",
		"",
		"Before inline break <!-- page break --> After inline break {{initials:A}}",
		"",
		"<!-- regular html comment ignored -->",
	}, "\n")

	res, err := Render([]byte(md), Options{})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	if res.Pages != 3 {
		t.Fatalf("Pages = %d, want 3", res.Pages)
	}
	if len(res.Fields) != 3 {
		t.Fatalf("got %d fields, want 3", len(res.Fields))
	}
	for i, wantPage := range []int{1, 2, 3} {
		if res.Fields[i].Page != wantPage {
			t.Errorf("Fields[%d].Page = %d, want %d", i, res.Fields[i].Page, wantPage)
		}
	}
}

func TestOptionsPageSizeFontsMargins(t *testing.T) {
	src := []byte("# Agreement\n\nSign here: {{signature:SIGNER}}\n")

	t.Run("A4 vs Letter MediaBox", func(t *testing.T) {
		a4, err := Render(src, Options{PageSize: PageA4})
		if err != nil {
			t.Fatalf("A4 Render: %v", err)
		}
		if !bytes.Contains(a4.PDF, []byte("/MediaBox [0 0 595.28 841.89]")) {
			t.Error("A4 PDF missing expected MediaBox [0 0 595.28 841.89]")
		}

		letter, err := Render(src, Options{PageSize: PageLetter})
		if err != nil {
			t.Fatalf("Letter Render: %v", err)
		}
		if !bytes.Contains(letter.PDF, []byte("/MediaBox [0 0 612.00 792.00]")) {
			t.Error("Letter PDF missing expected MediaBox [0 0 612.00 792.00]")
		}
		// Same 55mm signature box is a smaller fraction of Letter width (215.9mm) than A4 width (210mm).
		if !(letter.Fields[0].W < a4.Fields[0].W) {
			t.Errorf("expected Letter box W (%.4f) < A4 box W (%.4f)", letter.Fields[0].W, a4.Fields[0].W)
		}
	})

	t.Run("Sans vs Serif", func(t *testing.T) {
		sans, err := Render(src, Options{Font: FontSans})
		if err != nil {
			t.Fatalf("Sans Render: %v", err)
		}
		serif, err := Render(src, Options{Font: FontSerif})
		if err != nil {
			t.Fatalf("Serif Render: %v", err)
		}
		if bytes.Equal(sans.PDF, serif.PDF) {
			t.Error("expected Sans and Serif renders to differ")
		}
	})

	t.Run("Custom margins shift field coordinates", func(t *testing.T) {
		narrow, err := Render(src, Options{Margins: Margins{Top: 15, Right: 15, Bottom: 15, Left: 15}})
		if err != nil {
			t.Fatalf("narrow Render: %v", err)
		}
		wide, err := Render(src, Options{Margins: Margins{Top: 40, Right: 35, Bottom: 30, Left: 45}})
		if err != nil {
			t.Fatalf("wide Render: %v", err)
		}
		if !(wide.Fields[0].X > narrow.Fields[0].X && wide.Fields[0].Y > narrow.Fields[0].Y) {
			t.Errorf("expected wider margins to shift field right and down: narrow=%+v wide=%+v",
				narrow.Fields[0], wide.Fields[0])
		}
		assertFieldInsideMargins(t, wide.Fields[0], Options{Margins: Margins{Top: 40, Right: 35, Bottom: 30, Left: 45}})
	})

	t.Run("HidePageNumbers changes output", func(t *testing.T) {
		withNums, err := Render(src, Options{HidePageNumbers: false})
		if err != nil {
			t.Fatalf("withNums Render: %v", err)
		}
		noNums, err := Render(src, Options{HidePageNumbers: true})
		if err != nil {
			t.Fatalf("noNums Render: %v", err)
		}
		if bytes.Equal(withNums.PDF, noNums.PDF) {
			t.Error("expected HidePageNumbers to change rendered PDF")
		}
	})

	t.Run("Invalid options fail clearly", func(t *testing.T) {
		cases := []struct {
			name string
			opts Options
		}{
			{"bad page size", Options{PageSize: "legal"}},
			{"bad font", Options{Font: "comic"}},
			{"font too small", Options{FontSizePt: 3}},
			{"font too large", Options{FontSizePt: 72}},
			{"negative margin", Options{Margins: Margins{Left: -5}}},
			{"excessive horizontal margins", Options{Margins: Margins{Left: 100, Right: 100}}},
			{"excessive vertical margins", Options{Margins: Margins{Top: 150, Bottom: 150}}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := Render(src, tc.opts); err == nil {
					t.Errorf("expected error for %s, got nil", tc.name)
				}
			})
		}
	})
}

func TestUnicodeRendering(t *testing.T) {
	md := strings.Join([]string{
		"# Accord de Résidence — Συμφωνία — Договор",
		"",
		"Parties: François Müller (Zürich), Łódź Sp. z o.o., José García, Αθήνα, Москва.",
		"",
		"Symbols: § 12.4 — “Curly Quotes” ‘Single’ • €1,500.00 / £900 / © 2026.",
		"",
		"Astral rune fallback (sanitized cleanly): 📄",
		"",
		"Signature: {{signature:SIGNER:Nom et Prénom}}",
	}, "\n")

	for _, family := range []FontFamily{FontSans, FontSerif} {
		t.Run(string(family), func(t *testing.T) {
			res, err := Render([]byte(md), Options{Font: family, Title: "Accord — Συμφωνία 📄"})
			if err != nil {
				t.Fatalf("Render(%s) failed: %v", family, err)
			}
			assertValidPDF(t, res.PDF, 1)
			if len(res.Fields) != 1 {
				t.Fatalf("got %d fields, want 1", len(res.Fields))
			}
			assertFieldInsideMargins(t, res.Fields[0], Options{Font: family})
		})
	}
}

func TestInvalidTokensError(t *testing.T) {
	tests := []struct {
		name    string
		md      string
		wantSub string
	}{
		{
			name:    "unknown kind in paragraph",
			md:      "Please affix {{stamp:LANDLORD}} here.",
			wantSub: `unknown field kind "stamp"`,
		},
		{
			name:    "unknown kind in table cell",
			md:      "| Col |\n| --- |\n| {{biometric:TENANT}} |\n",
			wantSub: `unknown field kind "biometric"`,
		},
		{
			name:    "unknown kind in heading",
			md:      "# Title {{foo:BAR}}\n",
			wantSub: `unknown field kind "foo"`,
		},
		{
			name:    "unknown kind in blockquote list",
			md:      "> - Item {{dropdown:SIGNER}}\n",
			wantSub: `unknown field kind "dropdown"`,
		},
		{
			name:    "missing role after colon",
			md:      "Sign: {{signature:}}",
			wantSub: "missing role",
		},
		{
			name:    "missing colon and role",
			md:      "Sign: {{signature}}",
			wantSub: "expected {{kind:ROLE}}",
		},
		{
			name:    "empty token",
			md:      "Sign: {{}}",
			wantSub: "empty token",
		},
		{
			name:    "whitespace-only token",
			md:      "Sign: {{   }}",
			wantSub: "empty token",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Render([]byte(tc.md), Options{})
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("error = %q, want substring %q", err.Error(), tc.wantSub)
			}
		})
	}
}

// extractPDFPageRects follows each /Page's /Contents reference, decompresses
// its FlateDecode stream, and extracts drawn rectangles ("x y w h re")
// converted from PDF bottom-left points to top-left normalized [0,1] coords.
func extractPDFPageRects(t *testing.T, pdf []byte, pageWMM, pageHMM float64) map[int][][4]float64 {
	t.Helper()
	pageWPt := pageWMM / ptToMM
	pageHPt := pageHMM / ptToMM

	contentsRe := regexp.MustCompile(`/Contents (\d+) 0 R>>`)
	rectRe := regexp.MustCompile(`(-?\d+(?:\.\d+)?) (-?\d+(?:\.\d+)?) (-?\d+(?:\.\d+)?) (-?\d+(?:\.\d+)?) re\b`)

	out := make(map[int][][4]float64)
	pageNo := 0
	for _, cm := range contentsRe.FindAllSubmatch(pdf, -1) {
		objID := string(cm[1])
		hdrRe := regexp.MustCompile(fmt.Sprintf(`(?m)^%s 0 obj\n<</Filter /FlateDecode /Length (\d+)>>\nstream\n`, objID))
		loc := hdrRe.FindSubmatchIndex(pdf)
		if loc == nil {
			t.Fatalf("could not find FlateDecode stream for object %s", objID)
		}
		streamLen, err := strconv.Atoi(string(pdf[loc[2]:loc[3]]))
		if err != nil {
			t.Fatalf("invalid stream length for object %s: %v", objID, err)
		}
		rawStream := pdf[loc[1] : loc[1]+streamLen]
		zr, err := zlib.NewReader(bytes.NewReader(rawStream))
		if err != nil {
			t.Fatalf("zlib.NewReader for object %s: %v", objID, err)
		}
		plain, err := io.ReadAll(zr)
		_ = zr.Close()
		if err != nil {
			t.Fatalf("decompressing object %s: %v", objID, err)
		}

		pageNo++
		for _, rm := range rectRe.FindAllSubmatch(plain, -1) {
			xPt, _ := strconv.ParseFloat(string(rm[1]), 64)
			yPt, _ := strconv.ParseFloat(string(rm[2]), 64)
			wPt, _ := strconv.ParseFloat(string(rm[3]), 64)
			hPt, _ := strconv.ParseFloat(string(rm[4]), 64)
			// fpdf emits negative height for top-down Rect(x, y, w, h):
			// PDF y is the top edge (pageH - topY), height is -boxH.
			topPt := pageHPt - yPt
			if hPt > 0 {
				topPt = pageHPt - (yPt + hPt)
			}
			absH := math.Abs(hPt)
			out[pageNo] = append(out[pageNo], [4]float64{
				xPt / pageWPt,
				topPt / pageHPt,
				wPt / pageWPt,
				absH / pageHPt,
			})
		}
	}
	return out
}

func TestPDFRectCoordinatesMatchFieldBoxes(t *testing.T) {
	opts := Options{PageSize: PageA4, Font: FontSans}
	res, err := Render([]byte(sampleLeaseMarkdown), opts)
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}

	pageRects := extractPDFPageRects(t, res.PDF, 210.0, 297.0)
	if len(pageRects) != res.Pages {
		t.Fatalf("extracted streams for %d pages, want %d", len(pageRects), res.Pages)
	}

	const tol = 1e-4
	for i, f := range res.Fields {
		rects := pageRects[f.Page]
		found := false
		for _, r := range rects {
			if math.Abs(r[0]-f.X) < tol &&
				math.Abs(r[1]-f.Y) < tol &&
				math.Abs(r[2]-f.W) < tol &&
				math.Abs(r[3]-f.H) < tol {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("Fields[%d] (%+v) had no matching rectangle drawn on PDF page %d", i, f, f.Page)
		}
	}
}

func TestDeterminismAndGoldenSHA256(t *testing.T) {
	opts := Options{
		PageSize: PageA4,
		Font:     FontSans,
		Title:    "Residential Lease Agreement",
	}

	var firstHash string
	for i := 0; i < 5; i++ {
		res, err := Render([]byte(sampleLeaseMarkdown), opts)
		if err != nil {
			t.Fatalf("run %d: Render failed: %v", i, err)
		}
		sum := sha256.Sum256(res.PDF)
		got := hex.EncodeToString(sum[:])
		if i == 0 {
			firstHash = got
		} else if got != firstHash {
			t.Fatalf("non-deterministic PDF output on run %d: got %s, want %s", i, got, firstHash)
		}
	}

	// Custom CreationDate must produce a different, still deterministic hash.
	customOpts := opts
	customOpts.CreationDate = time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	r1, err := Render([]byte(sampleLeaseMarkdown), customOpts)
	if err != nil {
		t.Fatalf("custom CreationDate Render 1: %v", err)
	}
	r2, err := Render([]byte(sampleLeaseMarkdown), customOpts)
	if err != nil {
		t.Fatalf("custom CreationDate Render 2: %v", err)
	}
	if !bytes.Equal(r1.PDF, r2.PDF) {
		t.Fatal("custom CreationDate output was not deterministic")
	}
	if bytes.Equal(r1.PDF, mustRender(t, sampleLeaseMarkdown, opts).PDF) {
		t.Fatal("expected custom CreationDate to change PDF metadata bytes")
	}

	const goldenSHA256 = "55cb11d6f5b0349a10f8876cce0ba8b85c3c6ce22336017ffc9b884f71dadaba"
	if firstHash != goldenSHA256 {
		t.Fatalf("golden SHA-256 mismatch:\n got: %s\nwant: %s", firstHash, goldenSHA256)
	}
}

func mustRender(t *testing.T, md string, opts Options) *Result {
	t.Helper()
	res, err := Render([]byte(md), opts)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	return res
}

func TestEmbeddedFontsAreGenuineOFL(t *testing.T) {
	oflBytes, err := os.ReadFile(filepath.Join("fonts", "OFL.txt"))
	if err != nil {
		t.Fatalf("missing fonts/OFL.txt: %v", err)
	}
	ofl := string(oflBytes)
	if !strings.Contains(ofl, "SIL OPEN FONT LICENSE Version 1.1") {
		t.Error("fonts/OFL.txt missing SIL OPEN FONT LICENSE Version 1.1 header")
	}
	if !strings.Contains(ofl, "The Noto Project Authors") {
		t.Error("fonts/OFL.txt missing Noto Project Authors copyright")
	}

	fonts := map[string][]byte{
		"NotoSans-Regular":     notoSansRegular,
		"NotoSans-Bold":        notoSansBold,
		"NotoSans-Italic":      notoSansItalic,
		"NotoSans-BoldItalic":  notoSansBoldItalic,
		"NotoSerif-Regular":    notoSerifRegular,
		"NotoSerif-Bold":       notoSerifBold,
		"NotoSerif-Italic":     notoSerifItalic,
		"NotoSerif-BoldItalic": notoSerifBoldItalic,
		"NotoSansMono-Regular": notoMonoRegular,
	}
	for name, data := range fonts {
		if len(data) < 100_000 {
			t.Errorf("embedded font %s suspiciously small (%d bytes)", name, len(data))
		}
		// TrueType sfnt version must be 0x00010000.
		if len(data) < 4 || binary.BigEndian.Uint32(data[:4]) != 0x00010000 {
			t.Errorf("embedded font %s does not have a valid TrueType header", name)
		}
	}
}
