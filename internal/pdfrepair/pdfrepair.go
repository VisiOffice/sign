package pdfrepair

import (
	"bytes"
	"context"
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
	budget := newBudget()
	rep, _, err := check(context.Background(), pdf, &budget)
	return rep, err
}

func check(ctx context.Context, pdf []byte, budget *workBudget) (Report, *scannedPDF, error) {
	rep := Report{}
	if err := ctx.Err(); err != nil {
		return rep, nil, err
	}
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

	pages, issue, err := strictCheck(ctx, pdf, budget)
	if err := ctx.Err(); err != nil {
		return rep, nil, err
	}
	if errors.Is(err, ErrBudget) {
		return rep, nil, err
	}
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
	sp, scanErr := scanPDF(ctx, pdf, budget)
	if err := ctx.Err(); err != nil {
		return rep, nil, err
	}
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

	if scanErr != nil {
		return rep, nil, scanErr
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
	return RepairContext(context.Background(), pdf)
}

// RepairContext checks and repairs an upload within the request's lifetime.
func RepairContext(ctx context.Context, pdf []byte) ([]byte, Report, error) {
	budget := newBudget()
	rep, sp, err := check(ctx, pdf, &budget)
	if err != nil {
		return nil, rep, err
	}
	if !rep.NeedsRepair {
		return bytes.Clone(pdf), rep, nil
	}
	out, pageCount, issues, actions, err := reconstruct(ctx, sp, &budget)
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

// Charge each pass over recovered indirect objects and each xref section, including
// validation of rewritten candidates, to the same per-upload allowance.
type workBudget struct{ remaining int }

func newBudget() workBudget { return workBudget{remaining: maxObjectVisits} }

func (b *workBudget) visit(n int) error {
	if n > b.remaining {
		return ErrBudget
	}
	b.remaining -= n
	return nil
}
