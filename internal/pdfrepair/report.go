package pdfrepair

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

var (
	// ErrBudget reports that a PDF exceeded the bounded structural repair workload.
	ErrBudget = errors.New("PDF repair work budget exhausted")
	// ErrEncrypted reports a PDF that declares encryption.
	ErrEncrypted = errors.New("pdfrepair: encrypted PDF is not supported")
	// ErrSigned reports a PDF that already contains an existing digital signature;
	// rewriting it would invalidate the signature.
	ErrSigned = errors.New("pdfrepair: PDF contains existing digital signatures")
	// ErrUnrepairable reports a PDF that is too damaged to reconstruct safely.
	ErrUnrepairable = errors.New("pdfrepair: PDF cannot be repaired")
)

// Report describes what Check or Repair found and did, in plain words suitable
// for the audit trail.
type Report struct {
	NeedsRepair    bool     `json:"needs_repair"`
	Repaired       bool     `json:"repaired"`
	Encrypted      bool     `json:"encrypted,omitempty"`
	Signed         bool     `json:"signed,omitempty"`
	PageCount      int      `json:"page_count,omitempty"`
	OriginalSHA256 string   `json:"original_sha256,omitempty"`
	RepairedSHA256 string   `json:"repaired_sha256,omitempty"`
	Issues         []string `json:"issues,omitempty"`
	Actions        []string `json:"actions,omitempty"`
	Summary        string   `json:"summary"`
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func addUnique(list *[]string, msg string) {
	if msg == "" {
		return
	}
	for _, existing := range *list {
		if existing == msg {
			return
		}
	}
	*list = append(*list, msg)
}

func (r *Report) addIssue(msg string) {
	addUnique(&r.Issues, msg)
}

func (r *Report) addAction(msg string) {
	addUnique(&r.Actions, msg)
}

func (r *Report) finalizeSummary() {
	switch {
	case r.Encrypted:
		r.Summary = "Refused: PDF is encrypted and cannot be processed."
	case r.Signed:
		r.Summary = "Refused: PDF already contains a digital signature; rewriting would invalidate it."
	case r.Repaired:
		if len(r.Issues) > 0 {
			r.Summary = fmt.Sprintf("Repaired damaged PDF into a clean single-revision document (%s).", strings.Join(r.Issues, "; "))
		} else {
			r.Summary = "Repaired damaged PDF into a clean single-revision document."
		}
	case !r.NeedsRepair && len(r.Issues) == 0:
		r.Summary = "PDF is structurally sound; no repair needed."
	case r.NeedsRepair:
		if len(r.Issues) > 0 {
			r.Summary = fmt.Sprintf("PDF needs repair: %s.", strings.Join(r.Issues, "; "))
		} else {
			r.Summary = "PDF needs structural repair before signing."
		}
	default:
		if len(r.Issues) > 0 {
			r.Summary = fmt.Sprintf("PDF cannot be repaired: %s.", strings.Join(r.Issues, "; "))
		} else {
			r.Summary = "PDF cannot be repaired."
		}
	}
}
