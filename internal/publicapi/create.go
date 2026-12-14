package publicapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/envelope"
	"github.com/VisiOffice/sign/internal/httpx"
	"github.com/VisiOffice/sign/internal/markdown"
	"github.com/VisiOffice/sign/internal/templates"
)

// recipient is a v1 signer in a request.
type recipient struct {
	Name     string          `json:"name"`
	Email    string          `json:"email"`
	Role     string          `json:"role"`
	RoleID   json.RawMessage `json:"role_id"`
	Order    *int            `json:"order"`
	Phone    string          `json:"phone_number"`
	Delivery string          `json:"delivery"` // "email" (default) or "url"
}

// byURL reports whether the signer asked for their signing link in the response instead of by email.
func (r recipient) byURL() (bool, error) {
	switch r.Delivery {
	case "", "email":
		return false, nil
	case "url":
		return true, nil
	}
	return false, validation(`Unknown signer delivery; use "email" or "url".`)
}

type field struct {
	Type       string  `json:"type"`
	Label      string  `json:"label"`
	Signer     *int    `json:"signer_index"`
	Page       int     `json:"page"`
	X          float64 `json:"x"`
	Y          float64 `json:"y"`
	Width      float64 `json:"width"`
	Height     float64 `json:"height"`
	Required   *bool   `json:"required"`
	MappingKey string  `json:"mapping_key"`
}

// input is the body of a create or send_with_template request.
type input struct {
	CC       []string                   `json:"cc_email_addresses"`
	NotifyCC bool                       `json:"notify_cc"`
	Title    string                     `json:"title"`
	Message  string                     `json:"message"`
	Content  string                     `json:"content"`
	Signers  []recipient                `json:"signers"`
	Fields   []field                    `json:"fields"`
	Order    string                     `json:"signing_order"`
	Expires  json.RawMessage            `json:"expires_at"`
	Metadata map[string]json.RawMessage `json:"metadata"`
	Test     bool                       `json:"test_mode"`
	Import   bool                       `json:"import_fields"`
	Template string                     `json:"template_id"`
	Custom   map[string]string          `json:"custom_fields"`
}

const (
	maxSigners  = 50
	maxFile     = 25 << 20
	maxMetadata = 16 << 10
)

func decodeInput(raw []byte) (input, error) {
	var wrapped struct {
		Data json.RawMessage `json:"data"`
	}
	var v input
	if json.Unmarshal(raw, &wrapped) != nil {
		return v, invalid("Invalid request data.")
	}
	if wrapped.Data != nil {
		raw = wrapped.Data
	}
	if json.Unmarshal(raw, &v) != nil {
		return v, invalid("Invalid request data.")
	}
	return v, nil
}

// parseCreate reads a JSON body (optionally {"data": {...}}) or a multipart body with a "data"
// JSON part and an optional "file" PDF part.
func parseCreate(w http.ResponseWriter, r *http.Request) (input, []byte, error) {
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if ct != "multipart/form-data" {
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, httpx.MaxJSONBody))
		if err != nil {
			return input{}, nil, invalid("Invalid request data.")
		}
		v, err := decodeInput(raw)
		return v, nil, err
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFile+httpx.MaxJSONBody+(1<<16))
	rd, err := r.MultipartReader()
	if err != nil {
		return input{}, nil, invalid("Invalid multipart request.")
	}
	var data, pdf []byte
	for {
		p, err := rd.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return input{}, nil, invalid("Invalid multipart request.")
		}
		limit, dest := int64(httpx.MaxJSONBody), &data
		switch p.FormName() {
		case "file":
			limit, dest = maxFile, &pdf
		case "data":
		default:
			continue
		}
		if *dest != nil {
			return input{}, nil, invalid("Duplicate multipart parameter.")
		}
		*dest, err = io.ReadAll(io.LimitReader(p, limit+1))
		if err != nil {
			return input{}, nil, invalid("Invalid multipart request.")
		}
		if int64(len(*dest)) > limit {
			return input{}, nil, problem{413, "invalid_request", "Document exceeds the upload limit."}
		}
	}
	if data == nil {
		return input{}, nil, invalid("The data parameter is required.")
	}
	v, err := decodeInput(data)
	return v, pdf, err
}

// common checks what create and send_with_template share and returns the metadata to store.
func (in *input) common() (json.RawMessage, error) {
	if len(in.Signers) == 0 || len(in.Signers) > maxSigners {
		return nil, validation("Provide between 1 and 50 signers.")
	}
	for _, p := range in.Signers {
		if _, err := p.byURL(); err != nil {
			return nil, err
		}
		if strings.EqualFold(strings.TrimSpace(p.Role), "cc") {
			return nil, validation("CC is reserved for non-signing recipients.")
		}
	}
	if in.Metadata == nil {
		return nil, nil
	}
	raw, err := json.Marshal(in.Metadata)
	if err != nil {
		return nil, validation("Invalid metadata.")
	}
	if len(raw) > maxMetadata {
		return nil, validation("Metadata is limited to 16 KB.")
	}
	return raw, nil
}

var pagebreak = regexp.MustCompile(`(?m)^[\t ]*\{\{[\t ]*pagebreak[\t ]*\}\}[\t ]*\r?$`)

// ref names input signer i in a Patch, for its fields.
func ref(i int) string { return "recipient-" + strconv.Itoa(i) }

func (s *Service) create(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	in, pdf, err := parseCreate(w, r)
	if err != nil {
		return err
	}
	metadata, err := in.common()
	if err != nil {
		return err
	}
	if strings.TrimSpace(in.Title) == "" {
		in.Title = "Untitled"
	}
	var fields []envelope.Placement
	if in.Content != "" {
		if pdf != nil {
			return validation("Provide either a file or content.")
		}
		result, err := markdown.Render([]byte(pagebreak.ReplaceAllString(in.Content, "<!-- pagebreak -->")), markdown.Options{Title: in.Title})
		if err != nil {
			return validation("Invalid markdown or field token.")
		}
		hasSignature := false
		for _, f := range result.Fields {
			// A token's key names a signer's role, or else their name; unmatched, the first signer.
			i := max(0, slices.IndexFunc(in.Signers, func(p recipient) bool {
				role := p.Role
				if role == "" {
					role = p.Name
				}
				return strings.EqualFold(role, f.Role)
			}))
			fields = append(fields, envelope.Placement{SignerID: ref(i), Type: string(f.Kind), Role: f.Role, Page: f.Page,
				X: f.X, Y: f.Y, Width: f.W, Height: f.H, Label: f.Label, Required: true})
			hasSignature = hasSignature || f.Kind == markdown.FieldSignature
		}
		if !hasSignature {
			return validation("Markdown needs a signature token.")
		}
		pdf = result.PDF
	}
	if len(pdf) == 0 {
		return validation("A PDF file or markdown content is required.")
	}
	ctx := r.Context()
	if in.Import {
		imported, err := importFields(ctx, pdf)
		if err != nil {
			return err
		}
		fields = append(fields, imported...)
	}
	if in.Test {
		if pdf, err = testPDF(ctx, pdf); err != nil {
			return err
		}
	}
	doc, err := s.envelopes.Upload(ctx, a, envelope.Source{Title: in.Title, PDF: pdf})
	if err != nil {
		return err
	}
	for _, f := range in.Fields {
		if f.Signer == nil || *f.Signer < 0 || *f.Signer >= len(in.Signers) || f.Page < 1 || f.Page > len(doc.Sizes) {
			return validation("Invalid signer_index or page.")
		}
		sz := doc.Sizes[f.Page-1]
		fields = append(fields, envelope.Placement{SignerID: ref(*f.Signer), Type: f.Type, Page: f.Page,
			X: f.X / sz.Width, Y: f.Y / sz.Height, Width: f.Width / sz.Width, Height: f.Height / sz.Height,
			Required: f.Required == nil || *f.Required, Label: f.Label, MappingKey: f.MappingKey})
	}
	fields = defaultSignatures(fields, len(in.Signers), len(doc.Sizes))
	p, orders, err := signerPatch(in)
	if err != nil {
		return err
	}
	p.Fields = &fields
	return s.send(w, r, a, in, metadata, func(ctx context.Context) (envelope.Envelope, error) {
		return s.envelopes.Create(ctx, a, doc.ID, doc.VersionID, p, nil)
	}, func(e envelope.Envelope, i int) string {
		// signerPatch gave every signer its own order: match on it.
		j := slices.IndexFunc(e.Signers, func(p envelope.Signer) bool { return p.Order == orders[i] })
		if j < 0 {
			return ""
		}
		return e.Signers[j].ID
	})
}

// defaultSignatures gives any signer without a signature field one on the last page: v1 lets a
// request omit placements.
func defaultSignatures(fields []envelope.Placement, n, page int) []envelope.Placement {
	has := map[string]bool{}
	for _, f := range fields {
		if f.Type == "signature" {
			has[f.SignerID] = true
		}
	}
	for i := range n {
		if !has[ref(i)] {
			col, row := i/10, i%10
			fields = append(fields, envelope.Placement{SignerID: ref(i), Type: "signature", Page: page,
				X: .03 + .19*float64(col), Y: .04 + .09*float64(row), Width: .17, Height: .06, Required: true})
		}
	}
	return fields
}

// signerPatch turns the v1 signers into a Patch. Every signer gets a distinct order: for
// one_at_a_time, 1..n by the given order; for everyone, 1..n by position. v1 shows order-1.
// orders[i] is the order of input signer i.
func signerPatch(in input) (envelope.Patch, []int, error) {
	mode := "parallel"
	switch in.Order {
	case "", "everyone":
	case "one_at_a_time":
		mode = "sequential"
	default:
		return envelope.Patch{}, nil, validation("Unknown signing_order.")
	}
	idx := make([]int, len(in.Signers))
	for i, p := range in.Signers {
		idx[i] = i
		if p.Order != nil && *p.Order < 0 || mode == "sequential" && p.Order == nil {
			return envelope.Patch{}, nil, validation("Provide an order of 0 or more for every one_at_a_time signer.")
		}
	}
	if mode == "sequential" {
		sort.SliceStable(idx, func(x, y int) bool { return *in.Signers[idx[x]].Order < *in.Signers[idx[y]].Order })
		for k := 1; k < len(idx); k++ {
			if *in.Signers[idx[k]].Order == *in.Signers[idx[k-1]].Order {
				return envelope.Patch{}, nil, validation("Duplicate signer order.")
			}
		}
	}
	orders := make([]int, len(in.Signers))
	signers := make([]envelope.SignerInput, len(in.Signers))
	for k, i := range idx {
		p := in.Signers[i]
		orders[i] = k + 1
		signers[k] = envelope.SignerInput{ID: ref(i), Name: p.Name, Email: p.Email, Role: p.Role, Order: k + 1}
	}
	return envelope.Patch{Title: &in.Title, Message: &in.Message, Order: &mode, Signers: &signers, ExpiresAt: in.Expires}, orders, nil
}

// send finishes a request whose draft draft() creates: it stores the v1 metadata, sends the
// envelope, and issues signing links to the signers who asked for one ("delivery": "url") and
// whose turn it is now. signer maps input signer i to its "sig_" id in the envelope. Anything
// that fails before the send deletes the draft again.
func (s *Service) send(w http.ResponseWriter, r *http.Request, a actor.Actor, in input, metadata json.RawMessage, draft func(context.Context) (envelope.Envelope, error), signer func(envelope.Envelope, int) string) error {
	ctx := r.Context()
	e, err := draft(ctx)
	if err != nil {
		return err
	}
	id := strings.TrimPrefix(e.ID, "sr_")
	e, err = s.sendDraft(ctx, a, id, in, metadata)
	if err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if derr := s.envelopes.DeleteDraft(cleanup, a, id); derr != nil {
			s.log.ErrorContext(ctx, "deleting an unsent v1 draft", "envelope_id", id, "err", derr)
		}
		return err
	}
	// From here the request is sent: report it even if a link cannot be issued now; the caller
	// can ask for it with GET .../signers/{id}/signing_url.
	var byURL []string
	for i, p := range in.Signers {
		if url, _ := p.byURL(); url {
			if sid := signer(e, i); sid != "" {
				byURL = append(byURL, strings.TrimPrefix(sid, "sig_"))
			}
		}
	}
	links, err := s.issue(ctx, a, id, byURL)
	if err != nil {
		s.log.ErrorContext(ctx, "issuing v1 signing links after send", "envelope_id", id, "err", err)
	}
	if e, err = s.envelopes.Get(ctx, a, id); err != nil {
		return err
	}
	v, err := s.present(ctx, e)
	if err != nil {
		return err
	}
	for i := range v.Signers {
		if l, ok := links[strings.TrimPrefix(v.Signers[i].ID, "sig_")]; ok {
			v.Signers[i].SigningURL, v.Signers[i].EmbedURL = l.signing, l.embed
		}
	}
	httpx.JSON(w, 201, object{"signature_request": v})
	return nil
}

func (s *Service) sendDraft(ctx context.Context, a actor.Actor, id string, in input, metadata json.RawMessage) (envelope.Envelope, error) {
	if in.Template != "" && in.Expires != nil {
		if _, err := s.envelopes.Update(ctx, a, id, envelope.Patch{ExpiresAt: in.Expires}); err != nil {
			return envelope.Envelope{}, err
		}
	}
	if metadata != nil || in.Test {
		if metadata == nil {
			metadata = json.RawMessage("{}")
		}
		if _, err := s.db.ExecContext(ctx, "INSERT INTO api_requests(envelope_id,metadata,test_mode) VALUES(?,?,?)", id, string(metadata), in.Test); err != nil {
			return envelope.Envelope{}, err
		}
	}
	return s.envelopes.Send(ctx, a, id, envelope.SendOptions{AddCC: copies(in.CC), NotifyCC: in.NotifyCC})
}

func (s *Service) sendTemplate(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	var in input
	if err := readJSON(w, r, &in); err != nil {
		return err
	}
	tid, ok := strings.CutPrefix(in.Template, "tmpl_")
	if !ok || tid == "" {
		return invalid("template_id is required.")
	}
	metadata, err := in.common()
	if err != nil {
		return err
	}
	if in.Test {
		return validation("test_mode is not available with templates.")
	}
	ctx := r.Context()
	t, err := s.templates.Get(ctx, a, tid)
	if notFound(err) || err == nil && t.ArchivedAt != nil {
		return missing("Template not found.")
	}
	if err != nil {
		return err
	}
	if len(t.Roles) == 0 {
		return validation("The template has no roles.")
	}
	// Each signer names a role by name or id. custom_fields prefill fields by mapping_key;
	// templates have none yet, so every key is unmatched and, as documented, ignored.
	roles := make([]string, len(in.Signers))
	mappings := make([]templates.RoleMapping, len(in.Signers))
	for i, p := range in.Signers {
		j := slices.IndexFunc(t.Roles, func(role templates.Role) bool {
			byName := p.Role == "" || strings.EqualFold(role.Name, strings.TrimSpace(p.Role))
			byID := p.RoleID == nil || strings.Trim(string(p.RoleID), `"`) == role.ID
			return (p.Role != "" || p.RoleID != nil) && byName && byID
		})
		if j < 0 && p.Role == "" && p.RoleID == nil && len(t.Roles) == 1 && len(in.Signers) == 1 {
			j = 0
		}
		if j < 0 {
			return validation("Unknown template role.")
		}
		if slices.Contains(roles, t.Roles[j].Name) {
			return validation("Duplicate template role.")
		}
		roles[i] = t.Roles[j].Name
		mappings[i] = templates.RoleMapping{Role: t.Roles[j].Name, Name: p.Name, Email: p.Email}
	}
	req := templates.EnvelopeRequest{Roles: mappings, Title: in.Title, Message: &in.Message}
	return s.send(w, r, a, in, metadata, func(ctx context.Context) (envelope.Envelope, error) {
		return s.templates.CreateEnvelope(ctx, a, tid, req)
	}, func(e envelope.Envelope, i int) string {
		// A template makes one signer per role, with the role's name.
		j := slices.IndexFunc(e.Signers, func(p envelope.Signer) bool { return strings.EqualFold(p.Role, roles[i]) })
		if j < 0 {
			return ""
		}
		return e.Signers[j].ID
	})
}
