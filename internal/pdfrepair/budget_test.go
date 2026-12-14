package pdfrepair

import (
	"context"
	"errors"
	"testing"
)

func TestReconstructionSharesBudgetAcrossCandidates(t *testing.T) {
	// Two small snapshots fit separately. There is no catalog, so the second
	// attempt must charge the same allowance as the first.
	sp := &scannedPDF{objects: []recoveredObj{{num: 1}, {num: 2}}, eofOffsets: []int{120}}
	budget := workBudget{remaining: 3}
	if _, _, _, _, err := reconstruct(t.Context(), sp, &budget); !errors.Is(err, ErrBudget) {
		t.Fatalf("reconstruct: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, _, _, err := reconstruct(ctx, sp, &budget); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled reconstruct: %v", err)
	}
}
