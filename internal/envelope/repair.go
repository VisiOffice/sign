package envelope

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/pdfrepair"
)

// UploadRepairNote describes the rewrite of a pinned document version for its audit
// trail and completion certificate. Sound uploads have a NULL report and no note.
func UploadRepairNote(raw []byte, pinnedSHA string) (string, error) {
	if raw == nil {
		return "", nil
	}
	var r pdfrepair.Report
	if err := json.Unmarshal(raw, &r); err != nil {
		return "", fmt.Errorf("reading PDF repair report: %w", err)
	}
	if _, err := audit.ParseHash(r.OriginalSHA256); err != nil || !r.Repaired || r.RepairedSHA256 != pinnedSHA || len(r.Actions) == 0 {
		return "", errors.New("invalid PDF repair evidence for pinned version")
	}
	// The full report can list an action for every repaired object. Keep the
	// certificate short and retain that full list on the document version.
	n := min(2, len(r.Actions))
	summary := strings.Join(r.Actions[:n], ". ")
	if n < len(r.Actions) {
		summary += fmt.Sprintf(" (+%d more)", len(r.Actions)-n)
	}
	return fmt.Sprintf("The original PDF was repaired at upload.\nOriginal upload SHA-256: %s\nRepaired PDF SHA-256: %s\nRepair actions: %s", r.OriginalSHA256, r.RepairedSHA256, summary), nil
}
