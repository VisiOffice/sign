// Package pdfrepair checks whether an uploaded PDF is structurally sound
// enough for VisiSign's incremental signing and sealing pipeline, and rewrites
// damaged PDFs once at upload into a clean, deterministic single-revision PDF.
//
// Encrypted PDFs and PDFs with existing digital signatures are refused with
// typed errors (ErrEncrypted, ErrSigned) rather than rewritten, because
// rewriting would invalidate existing signatures.
package pdfrepair
