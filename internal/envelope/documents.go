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
type document struct {
	ID          string      `json:"id"`
	VersionID   string      `json:"version_id"`
	Title       string      `json:"title"`
	Kind        string      `json:"source_kind"`
	SHA         string      `json:"sha256"`
	PageCount   int         `json:"page_count"`
	Sizes       []pageSize  `json:"page_sizes"`
	Suggestions []Placement `json:"suggested_fields"`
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

type upload struct {
	title, kind string
	data        []byte
}

func readUpload(w http.ResponseWriter, r *http.Request) (upload, bool) {
	var u upload
	contentType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if contentType == "application/json" {
		var req struct {
			Title    string `json:"title"`
			Markdown string `json:"markdown"`
		}
		if !httpx.ReadJSON(w, r, &req) {
			return u, false
		}
		return upload{req.Title, "markdown", []byte(req.Markdown)}, true
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxUpload+(1<<16))
	reader, err := r.MultipartReader()
	if err != nil {
		writeError(w, ValidationError("expected a multipart file or JSON markdown"))
		return u, false
	}
	var name string
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			uploadError(w, err)
			return u, false
		}
		switch part.FormName() {
		case "file", "markdown":
			if u.kind != "" {
				writeError(w, ValidationError("expected one document"))
				return u, false
			}
			u.data, err = io.ReadAll(io.LimitReader(part, maxUpload+1))
			if len(u.data) > maxUpload {
				uploadError(w, &http.MaxBytesError{})
				return u, false
			}
			name = part.FileName()
			u.kind = "pdf"
			ext := strings.ToLower(filepath.Ext(name))
			mt, _, _ := mime.ParseMediaType(part.Header.Get("Content-Type"))
			if part.FormName() == "markdown" || mt == "text/markdown" || ext == ".md" || ext == ".markdown" {
				u.kind = "markdown"
			}
		case "title":
			var b []byte
			b, err = io.ReadAll(io.LimitReader(part, 4097))
			if len(b) > 4096 {
				writeError(w, ValidationError("title is too long"))
				return u, false
			}
			u.title = string(b)
		}
		if err != nil {
			uploadError(w, err)
			return u, false
		}
	}
	if strings.TrimSpace(u.title) == "" {
		u.title = strings.TrimSuffix(name, filepath.Ext(name))
	}
	return u, true
}
func uploadError(w http.ResponseWriter, err error) {
	var large *http.MaxBytesError
	if errors.As(err, &large) {
		httpx.Error(w, 413, "too_large", "document exceeds the upload limit")
		return
	}
	writeError(w, ValidationError("invalid multipart upload"))
}
func (s *Service) upload(ctx context.Context, a actor.Actor, u upload) (document, error) {
	d := document{ID: store.NewID(), VersionID: store.NewID(), Title: strings.TrimSpace(u.title), Kind: u.kind, Suggestions: []Placement{}}
	if d.Title == "" {
		d.Title = "Untitled"
	}
	if len(u.data) == 0 {
		return d, ValidationError("document is empty")
	}
	data := u.data
	var source any
	if u.kind == "markdown" {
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
		_, err := tx.ExecContext(ctx, `INSERT INTO document_versions (id,document_id,blob_key,sha256,page_count,page_sizes,suggested_fields,markdown_source,created_at) VALUES (?,?,?,?,?,?,?,?,?)`, d.VersionID, d.ID, key, d.SHA, d.PageCount, string(dims), string(fields), source, now)
		return err
	})
	return d, err
}
