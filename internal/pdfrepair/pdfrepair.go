package pdfrepair

import (
	"bytes"
	"errors"
	"fmt"
)

// Check reports whether pdf is structurally sound enough for VisiSign to sign
// incrementally as-is, without rewriting.
//
// It returns ErrEncrypted for encrypted PDFs, ErrSigned for PDFs that already
// contain a digital signature, and ErrUnrepairable for empty or non-PDF inputs.
// For a damaged PDF that needs repair, Check returns a Report with
// NeedsRepair=true describing the issues in plain words, and a nil error.
func Check(pdf []byte) (Report, error) {
	rep, _, err := check(pdf)
	return rep, err
}

func check(pdf []byte) (Report, *scannedPDF, error) {
	rep := Report{}
	if len(pdf) == 0 {
		rep.addIssue("file is empty")
		rep.finalizeSummary()
		return rep, nil, fmt.Errorf("empty input: %w", ErrUnrepairable)
	}
	rep.OriginalSHA256 = sha256Hex(pdf)

	if _, _, ok := findHeader(pdf); !ok {
		rep.addIssue("file does not contain a %PDF- header")
		rep.finalizeSummary()
		return rep, nil, fmt.Errorf("not a PDF: %w", ErrUnrepairable)
	}

	pages, issue, err := strictCheck(pdf)
	if errors.Is(err, ErrEncrypted) {
		rep.Encrypted = true
		rep.addIssue("PDF is encrypted")
		rep.finalizeSummary()
		return rep, nil, ErrEncrypted
	}
	if errors.Is(err, ErrSigned) {
		rep.Signed = true
		rep.addIssue("PDF contains an existing digital signature")
		rep.finalizeSummary()
		return rep, nil, ErrSigned
	}

	if issue == "" {
		rep.NeedsRepair = false
		rep.Repaired = false
		rep.PageCount = pages
		rep.finalizeSummary()
		return rep, nil, nil
	}

	// The file is damaged. Scan the body before reporting that it needs repair
	// so damaged encrypted or signed PDFs are still refused rather than offered
	// for repair.
	sp, scanErr := scanPDF(pdf)
	if errors.Is(scanErr, ErrEncrypted) {
		rep.Encrypted = true
		rep.addIssue("PDF is encrypted")
		rep.finalizeSummary()
		return rep, nil, ErrEncrypted
	}
	if errors.Is(scanErr, ErrSigned) {
		rep.Signed = true
		rep.addIssue("PDF contains an existing digital signature")
		rep.finalizeSummary()
		return rep, nil, ErrSigned
	}

	rep.NeedsRepair = true
	rep.addIssue(issue)
	if sp != nil {
		for _, msg := range sp.issues {
			rep.addIssue(msg)
		}
	}
	rep.finalizeSummary()
	return rep, sp, nil
}

// Repair checks pdf and, if it is structurally damaged, rewrites it once into
// a clean, deterministic single-revision PDF preserving pages, content,
// annotations, form fields, and metadata.
//
// If pdf is already sound, Repair returns it untouched with Repaired=false and
// NeedsRepair=false. Encrypted PDFs (ErrEncrypted), PDFs with existing digital
// signatures (ErrSigned), and files that cannot be reconstructed safely
// (ErrUnrepairable) are refused without rewriting.
func Repair(pdf []byte) ([]byte, Report, error) {
	rep, sp, err := check(pdf)
	if err != nil {
		return nil, rep, err
	}
	if !rep.NeedsRepair {
		return bytes.Clone(pdf), rep, nil
	}
	if sp == nil {
		var scanErr error
		sp, scanErr = scanPDF(pdf)
		if errors.Is(scanErr, ErrEncrypted) {
			rep.Encrypted = true
			rep.NeedsRepair = false
			rep.addIssue("PDF is encrypted")
			rep.finalizeSummary()
			return nil, rep, ErrEncrypted
		}
		if errors.Is(scanErr, ErrSigned) {
			rep.Signed = true
			rep.NeedsRepair = false
			rep.addIssue("PDF contains an existing digital signature")
			rep.finalizeSummary()
			return nil, rep, ErrSigned
		}
		if scanErr != nil {
			rep.NeedsRepair = false
			rep.addIssue(scanErr.Error())
			rep.finalizeSummary()
			return nil, rep, scanErr
		}
	}

	out, pageCount, issues, actions, err := reconstruct(sp)
	if err != nil {
		rep.NeedsRepair = false
		for _, msg := range issues {
			rep.addIssue(msg)
		}
		rep.finalizeSummary()
		return nil, rep, err
	}

	for _, msg := range issues {
		rep.addIssue(msg)
	}
	for _, msg := range actions {
		rep.addAction(msg)
	}
	rep.NeedsRepair = true
	rep.Repaired = true
	rep.PageCount = pageCount
	rep.RepairedSHA256 = sha256Hex(out)
	rep.finalizeSummary()
	return out, rep, nil
}
