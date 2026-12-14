package envelope

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/httpx"
	"github.com/VisiOffice/sign/internal/markdown"
	"github.com/VisiOffice/sign/internal/pdfrepair"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/validate"
)

const maxUpload = 25 << 20

type pageSize struct {
	Width  float64 `json:"width"`
	Height float64 `json:"height"`
}

// Document is an uploaded original: one version of a document, with its page sizes in points
// and, for Markdown, the fields its tokens suggest.
type Document struct {
	ID          string      `json:"id"`
	VersionID   string      `json:"version_id"`
	Title       string      `json:"title"`
	Kind        string      `json:"source_kind"`
	SHA         string      `json:"sha256"`
	PageCount   int         `json:"page_count"`
	Sizes       []pageSize  `json:"page_sizes"`
	Suggestions []Placement `json:"suggested_fields"`
	// Repair is set when the uploaded PDF was damaged and rewritten once at upload; the
	// rewritten file is the original everyone signs.
	Repair *pdfrepair.Report `json:"repair,omitempty"`
}

func dimensions(ctx context.Context, data []byte) ([]pageSize, error) {
	if !bytes.HasPrefix(data, []byte("%PDF-")) {
		return nil, ValidationError("file must start with %PDF-")
	}
	conf := model.NewStatelessConfiguration()
	// Signing mode rejects any encrypted trailer, including an empty user password.
	conf.Cmd = model.ADDSIGNATURE
	conf.Offline = true
	doc, err := pdfcpu.Read(ctx, bytes.NewReader(data), conf)
	if errors.Is(err, pdfcpu.ErrEncrypted) || doc != nil && doc.Encrypt != nil {
		return nil, ValidationError("encrypted PDFs are not supported")
	}
	if err != nil {
		return nil, ValidationError("invalid PDF")
	}
	if err := validate.XRefTable(ctx, doc); err != nil {
		return nil, ValidationError("invalid PDF structure")
	}
	boxes, err := doc.PageBoundaries(ctx, nil)
	if err != nil || len(boxes) == 0 {
		return nil, ValidationError("PDF has no readable pages")
	}
	sizes := make([]pageSize, len(boxes))
	for i, b := range boxes {
		r := b.CropBox()
		if r == nil {
			return nil, ValidationError("PDF has no page box")
		}
		w, h := r.Width(), r.Height()
		if b.Rot%180 != 0 {
			w, h = h, w
		}
		if !(w > 0 && h > 0) || math.IsInf(w, 0) || math.IsInf(h, 0) {
			return nil, ValidationError("invalid PDF page size")
		}
		sizes[i] = pageSize{w, h}
	}
	return sizes, nil
}

// Source is a document to upload: a PDF, or Markdown that is rendered to a PDF and whose field
// tokens become suggested fields. Set exactly one of PDF and Markdown.
type Source struct {
	Title    string
	PDF      []byte
	Markdown []byte
}

type upload struct {
	title, kind string
	data        []byte
}

func readUpload(w http.ResponseWriter, r *http.Request) (Source, bool) {
	contentType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if contentType == "application/json" {
		var req struct {
			Title    string `json:"title"`
			Markdown string `json:"markdown"`
		}
		if !httpx.ReadJSON(w, r, &req) {
			return Source{}, false
		}
		return Source{Title: req.Title, Markdown: []byte(req.Markdown)}, true
	}
	return readMultipartUpload(w, r, "title")
}

// ReadTemplatePDF reads a multipart file and its template name using the document upload limits.
func ReadTemplatePDF(w http.ResponseWriter, r *http.Request) (Source, bool) {
	src, ok := readMultipartUpload(w, r, "name")
	if ok && (src.Markdown != nil || strings.TrimSpace(src.Title) == "") {
		writeError(w, ValidationError("a template name and PDF file are required"))
		return Source{}, false
	}
	return src, ok
}

func readMultipartUpload(w http.ResponseWriter, r *http.Request, titleField string) (Source, bool) {
	var u upload
	r.Body = http.MaxBytesReader(w, r.Body, maxUpload+(1<<16))
	reader, err := r.MultipartReader()
	if err != nil {
		writeError(w, ValidationError("expected a multipart file or JSON markdown"))
		return Source{}, false
	}
	var name string
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			uploadError(w, err)
			return Source{}, false
		}
		switch part.FormName() {
		case "file", "markdown":
			if u.kind != "" {
				writeError(w, ValidationError("expected one document"))
				return Source{}, false
			}
			u.data, err = io.ReadAll(io.LimitReader(part, maxUpload+1))
			if len(u.data) > maxUpload {
				uploadError(w, &http.MaxBytesError{})
				return Source{}, false
			}
			name = part.FileName()
			u.kind = "pdf"
			ext := strings.ToLower(filepath.Ext(name))
			mt, _, _ := mime.ParseMediaType(part.Header.Get("Content-Type"))
			if part.FormName() == "markdown" || mt == "text/markdown" || ext == ".md" || ext == ".markdown" {
				u.kind = "markdown"
			}
		case titleField:
			var b []byte
			b, err = io.ReadAll(io.LimitReader(part, 4097))
			if len(b) > 4096 {
				writeError(w, ValidationError(titleField+" is too long"))
				return Source{}, false
			}
			u.title = string(b)
		}
		if err != nil {
			uploadError(w, err)
			return Source{}, false
		}
	}
	if titleField == "title" && strings.TrimSpace(u.title) == "" {
		u.title = strings.TrimSuffix(name, filepath.Ext(name))
	}
	if u.kind == "markdown" {
		return Source{Title: u.title, Markdown: u.data}, true
	}
	return Source{Title: u.title, PDF: u.data}, true
}
func uploadError(w http.ResponseWriter, err error) {
	var large *http.MaxBytesError
	if errors.As(err, &large) {
		httpx.Error(w, 413, "too_large", "document exceeds the upload limit")
		return
	}
	writeError(w, ValidationError("invalid multipart upload"))
}

// Upload stores src as a new document of a's organisation: the PDF (or the rendered Markdown)
// is checked, stored write-once under its SHA-256, and recorded with its page sizes.
func (s *Service) Upload(ctx context.Context, a actor.Actor, src Source) (Document, error) {
	return s.UploadWith(ctx, a, src, nil)
}

// UploadWith also runs attach in the transaction that inserts the document and its version.
// Blob I/O and PDF processing finish before that transaction starts.
func (s *Service) UploadWith(ctx context.Context, a actor.Actor, src Source, attach func(*store.Tx, Document) error) (Document, error) {
	if a.OrgID == "" || caller(a).ID == "" {
		return Document{}, errors.New("envelope: upload needs an authenticated caller")
	}
	d := Document{ID: store.NewID(), VersionID: store.NewID(), Title: strings.TrimSpace(src.Title), Kind: "pdf", Suggestions: []Placement{}}
	if d.Title == "" {
		d.Title = "Untitled"
	}
	data := src.PDF
	if src.Markdown != nil {
		if src.PDF != nil {
			return d, ValidationError("expected one document")
		}
		d.Kind, data = "markdown", src.Markdown
	}
	if len(data) == 0 {
		return d, ValidationError("document is empty")
	}
	if len(data) > maxUpload {
		return d, ValidationError("document exceeds the upload limit")
	}
	var source any
	if d.Kind == "markdown" {
		if !utf8.Valid(data) {
			return d, ValidationError("markdown must be UTF-8")
		}
		result, err := markdown.Render(data, markdown.Options{Title: d.Title})
		if err != nil {
			return d, ValidationError("could not render markdown or its field tokens")
		}
		source = string(data)
		data = result.PDF
		for _, b := range result.Fields {
			d.Suggestions = append(d.Suggestions, Placement{ID: store.NewID(), Type: string(b.Kind), Role: b.Role, Label: b.Label, Page: b.Page, X: b.X, Y: b.Y, Width: b.W, Height: b.H, Required: true})
		}
	}
	var repairReport any
	if d.Kind == "pdf" {
		// Signing appends an incremental update, which needs a structurally sound file, so a
		// damaged upload is rewritten once, here, and that rewrite becomes the original.
		out, r, err := repairUpload(ctx, data)
		switch {
		case errors.Is(err, pdfrepair.ErrBudget):
			return d, ValidationError(err.Error())
		case ctx.Err() != nil:
			return d, ctx.Err()
		case errors.Is(err, pdfrepair.ErrSigned):
			// Already signed: rewriting would break those signatures, and signing on top
			// appends an update without touching them. Stored as received if it is sound.
		case errors.Is(err, pdfrepair.ErrEncrypted):
			return d, ValidationError("encrypted PDFs are not supported")
		case err != nil:
			return d, ValidationError("this PDF is damaged and could not be repaired")
		case r.Repaired:
			data, d.Repair = out, &r
			report, err := json.Marshal(r)
			if err != nil {
				return d, err
			}
			repairReport = string(report)
		}
	}
	sizes, err := dimensions(ctx, data)
	if err != nil {
		return d, err
	}
	d.Sizes = sizes
	d.PageCount = len(sizes)
	d.SHA = digest(data)
	key := "documents/" + a.OrgID + "/" + d.SHA + ".pdf"
	info, err := s.blobs.Put(ctx, key, bytes.NewReader(data), "application/pdf")
	if errors.Is(err, blob.ErrExists) {
		_, err = blob.ReadAll(ctx, s.blobs, key, d.SHA)
	} else if err == nil && info.SHA256 != d.SHA {
		return d, blob.ErrIntegrity
	}
	if err != nil {
		return d, fmt.Errorf("storing original: %w", err)
	}
	if err = s.blobs.Lock(ctx, key); err != nil {
		return d, fmt.Errorf("locking original: %w", err)
	}
	dims, err := json.Marshal(sizes)
	if err != nil {
		return d, err
	}
	fields, err := json.Marshal(d.Suggestions)
	if err != nil {
		return d, err
	}
	now := store.Now()
	err = s.db.InTx(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO documents (id,org_id,title,source_kind,created_by,created_at) VALUES (?,?,?,?,?,?)`, d.ID, a.OrgID, d.Title, d.Kind, caller(a).ID, now); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO document_versions (id,document_id,blob_key,sha256,page_count,page_sizes,suggested_fields,markdown_source,repair_report,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)`, d.VersionID, d.ID, key, d.SHA, d.PageCount, string(dims), string(fields), source, repairReport, now)
		if err != nil {
			return err
		}
		if d.Repair != nil {
			// A standalone document or template upload has no envelope chain yet.
			detail, err := json.Marshal(map[string]any{
				"document_version_id": d.VersionID, "actor": caller(a), "repair": d.Repair,
			})
			if err != nil {
				return err
			}
			if _, err = tx.ExecContext(ctx, `INSERT INTO org_audit_events (id,org_id,actor_user_id,event_type,detail,created_at)
				VALUES (?,?,?,'document.repaired',?,?)`, store.NewID(), a.OrgID, nullable(a.UserID), string(detail), now); err != nil {
				return fmt.Errorf("recording upload repair: %w", err)
			}
		}
		if attach != nil {
			return attach(tx, d)
		}
		return nil
	})
	return d, err
}

// Document returns version versionID of a's organisation's document documentID, or its latest
// version when versionID is empty, with its page sizes and suggested fields. A document of
// another organisation is sql.ErrNoRows.
func (s *Service) Document(ctx context.Context, a actor.Actor, documentID, versionID string) (Document, error) {
	d := Document{Suggestions: []Placement{}}
	if a.OrgID == "" {
		return d, store.ErrNotFound
	}
	query := `SELECT d.id,v.id,d.title,d.source_kind,v.sha256,v.page_count,v.page_sizes,v.suggested_fields
		FROM documents d JOIN document_versions v ON v.document_id=d.id WHERE d.id=? AND d.org_id=?`
	args := []any{documentID, a.OrgID}
	if versionID != "" {
		query += " AND v.id=?"
		args = append(args, versionID)
	}
	var sizes, suggested []byte
	err := s.db.QueryRowContext(ctx, query+" ORDER BY v.created_at DESC,v.id DESC LIMIT 1", args...).
		Scan(&d.ID, &d.VersionID, &d.Title, &d.Kind, &d.SHA, &d.PageCount, &sizes, &suggested)
	if err != nil {
		return d, err
	}
	if err = json.Unmarshal(sizes, &d.Sizes); err != nil {
		return d, fmt.Errorf("reading page sizes: %w", err)
	}
	if err = json.Unmarshal(suggested, &d.Suggestions); err != nil {
		return d, fmt.Errorf("reading suggested fields: %w", err)
	}
	return d, nil
}

// Limit concurrent parser allocations across all upload services in this process.
var repairSlots = make(chan struct{}, 2)

func repairUpload(ctx context.Context, data []byte) ([]byte, pdfrepair.Report, error) {
	select {
	case repairSlots <- struct{}{}:
		defer func() { <-repairSlots }()
	case <-ctx.Done():
		return nil, pdfrepair.Report{}, ctx.Err()
	}
	return pdfrepair.RepairContext(ctx, data)
}
