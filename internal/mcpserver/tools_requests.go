package mcpserver

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/envelope"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func (s *Server) registerRequestTools() {
	addTool(s, &mcp.Tool{
		Name:        "list_signature_requests",
		Title:       "List Signature Requests",
		Description: "Lists signature requests in the organisation with optional status filtering, search query, and 1-based page pagination. Read-only; does not modify data or send emails.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "List Signature Requests",
			ReadOnlyHint:    true,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  true,
			OpenWorldHint:   boolPtr(false),
		},
	}, s.handleListSignatureRequests)

	addTool(s, &mcp.Tool{
		Name:        "get_signature_request",
		Title:       "Get Signature Request",
		Description: "Retrieves full details of a signature request by its sr_ ID, including status, recipients (sig_ IDs), fields, and audit events. Read-only.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Get Signature Request",
			ReadOnlyHint:    true,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  true,
			OpenWorldHint:   boolPtr(false),
		},
	}, s.handleGetSignatureRequest)

	addTool(s, &mcp.Tool{
		Name:  "send_signature_request",
		Title: "Send Signature Request",
		Description: "Creates and IMMEDIATELY SENDS a signature request, which sends real signing invitation emails to real people. " +
			"Ask the user to confirm recipients, title, and document details before calling this tool. " +
			"Supply either pdf_base64 (a base64-encoded PDF) or markdown (Markdown text optionally containing inline field tokens like {{signature:ROLE}}, {{initials:ROLE}}, {{date:ROLE}}, {{text:ROLE:label}}, {{checkbox:ROLE}}). " +
			"Optional fields specify fractional page coordinates (x, y, width, height in 0..1) and type. Every non-CC signer must have at least one signature field (either via fields or markdown tokens).",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Send Signature Request",
			ReadOnlyHint:    false,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  false,
			OpenWorldHint:   boolPtr(true),
		},
	}, s.handleSendSignatureRequest)

	addTool(s, &mcp.Tool{
		Name:        "correct_signature_request",
		Title:       "Correct Signature Request",
		Description: "Correct an active request on behalf of its sender. A changed email revokes the signer's links and sessions and sends an invitation when their turn begins. Confirm the intended recipients before calling.",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: boolPtr(true), OpenWorldHint: boolPtr(true)},
	}, s.handleCorrectSignatureRequest)

	addTool(s, &mcp.Tool{
		Name:  "cancel_signature_request",
		Title: "Cancel Signature Request",
		Description: "Permanently voids (cancels) a draft or active signature request with the supplied reason. " +
			"This revokes all active signing links and sends real cancellation notification emails to signers who were already notified. " +
			"This action cannot be undone; ask the user for confirmation before calling this tool.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Cancel Signature Request",
			ReadOnlyHint:    false,
			DestructiveHint: boolPtr(true),
			IdempotentHint:  false,
			OpenWorldHint:   boolPtr(true),
		},
	}, s.handleCancelSignatureRequest)

	addTool(s, &mcp.Tool{
		Name:  "prepare_self_sign_request",
		Title: "Prepare Self-Sign Request",
		Description: "Creates a DRAFT signature request where the API key's creator is the self-signer. Additional recipients are optional. " +
			"Returns the draft sr_ ID and edit_url for the creator to review and sign in their own browser before sending.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Prepare Self-Sign Request",
			ReadOnlyHint:    false,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  false,
			OpenWorldHint:   boolPtr(false),
		},
	}, s.handlePrepareSelfSignRequest)
}

type listSignatureRequestsInput struct {
	Status   string `json:"status,omitempty" jsonschema:"Optional status filter: draft, waiting (or sent), completed, declined, voided, or expired."`
	Page     int    `json:"page,omitempty" jsonschema:"1-based page number (default 1)."`
	PageSize int    `json:"page_size,omitempty" jsonschema:"Results per page, 1 to 100 (default 20)."`
	Query    string `json:"query,omitempty" jsonschema:"Optional search term matching document title, signer name, or signer email."`
}

type listSignatureRequestsOutput struct {
	SignatureRequests []envelope.Summary `json:"signature_requests"`
	Page              int                `json:"page"`
	PageSize          int                `json:"page_size"`
	Total             int                `json:"total"`
	HasMore           bool               `json:"has_more"`
	Counts            map[string]int     `json:"counts"`
}

func (s *Server) handleListSignatureRequests(ctx context.Context, a actor.Actor, in listSignatureRequestsInput) (*mcp.CallToolResult, any, error) {
	page := in.Page
	if page == 0 {
		page = 1
	}
	if page < 1 {
		return nil, nil, toolError("page must be at least 1")
	}
	pageSize := in.PageSize
	if pageSize == 0 {
		pageSize = 20
	}
	if pageSize < 1 || pageSize > 100 {
		return nil, nil, toolError("page_size must be between 1 and 100")
	}

	result, err := s.envelopes.List(ctx, a, envelope.ListOptions{
		Status: strings.ToLower(strings.TrimSpace(in.Status)),
		Query:  in.Query,
		Page:   page,
		Limit:  pageSize,
	})
	if err != nil {
		return nil, nil, domainError(err, "")
	}
	offset := (page - 1) * pageSize // List already validated the page bounds.
	return nil, listSignatureRequestsOutput{
		SignatureRequests: result.Envelopes,
		Counts:            result.Counts,
		Page:              page,
		PageSize:          pageSize,
		Total:             result.Total,
		HasMore:           offset+len(result.Envelopes) < result.Total,
	}, nil
}

type getSignatureRequestInput struct {
	ID string `json:"id" jsonschema:"Signature request ID (sr_...)."`
}

func (s *Server) handleGetSignatureRequest(ctx context.Context, a actor.Actor, in getSignatureRequestInput) (*mcp.CallToolResult, any, error) {
	id, err := parsePublicID(in.ID, "sr_", "signature request")
	if err != nil {
		return nil, nil, err
	}
	env, err := s.envelopes.Get(ctx, a, id)
	return nil, env, domainError(err, "signature request not found")
}

type signerArg struct {
	Name  string `json:"name" jsonschema:"Full name of the recipient."`
	Email string `json:"email" jsonschema:"Email address of the recipient."`
	Role  string `json:"role,omitempty" jsonschema:"Optional role label (used to match Markdown field tokens such as {{signature:ROLE}}, or 'cc' for carbon-copy recipients)."`
	Order int    `json:"order,omitempty" jsonschema:"Optional 1-based signing order when signing_order is 'sequential'."`
}

func (sg signerArg) input(i int) envelope.SignerInput {
	return envelope.SignerInput{
		ID:    fmt.Sprintf("signer_%d", i),
		Name:  strings.TrimSpace(sg.Name),
		Email: strings.TrimSpace(sg.Email),
		Role:  strings.TrimSpace(sg.Role),
		Order: sg.Order,
	}
}

type fieldArg struct {
	Type              string  `json:"type" jsonschema:"Field type: signature, initials, date, text, checkbox, number, email, or phone."`
	Page              int     `json:"page" jsonschema:"1-based PDF page number."`
	X                 float64 `json:"x" jsonschema:"Left coordinate as a fraction of page width (0 to 1)."`
	Y                 float64 `json:"y" jsonschema:"Top coordinate as a fraction of page height (0 to 1)."`
	Width             float64 `json:"width" jsonschema:"Field width as a fraction of page width (> 0, x + width <= 1)."`
	Height            float64 `json:"height" jsonschema:"Field height as a fraction of page height (> 0, y + height <= 1)."`
	SignerIndex       *int    `json:"signer_index,omitempty" jsonschema:"Optional 0-based index into the signers array."`
	SignerEmail       string  `json:"signer_email,omitempty" jsonschema:"Optional email matching a signer in the signers array."`
	Role              string  `json:"role,omitempty" jsonschema:"Optional role matching a signer's role."`
	ForSender         bool    `json:"for_sender,omitempty" jsonschema:"In prepare_self_sign_request, assign this field to the API key's creator."`
	Required          *bool   `json:"required,omitempty" jsonschema:"Whether the field is required (defaults to true)."`
	Label             string  `json:"label,omitempty" jsonschema:"Optional label shown to the signer."`
	ValidationPattern string  `json:"validation_pattern,omitempty" jsonschema:"Optional regex validation pattern for text fields."`
	DefaultValue      string  `json:"default_value,omitempty" jsonschema:"Optional pre-filled default value (not allowed for signature or initials)."`
}

type sendSignatureRequestInput struct {
	NotifyCC      bool        `json:"notify_cc,omitempty" jsonschema:"Email CC recipients a sent notice without a signing link."`
	Title         string      `json:"title" jsonschema:"Title of the signature request."`
	Message       string      `json:"message,omitempty" jsonschema:"Optional message included in the signing invitation email."`
	Signers       []signerArg `json:"signers" jsonschema:"Recipients who will sign (or receive a CC). At least one signing recipient is required."`
	PDFBase64     string      `json:"pdf_base64,omitempty" jsonschema:"Base64-encoded PDF document. Provide either pdf_base64 or markdown, not both."`
	Markdown      string      `json:"markdown,omitempty" jsonschema:"Markdown document text, optionally containing field tokens like {{signature:ROLE}}. Provide either pdf_base64 or markdown, not both."`
	Fields        []fieldArg  `json:"fields,omitempty" jsonschema:"Optional field placements with fractional coordinates. Omit when relying on Markdown field tokens."`
	SigningOrder  string      `json:"signing_order,omitempty" jsonschema:"Signing order: 'parallel' (default) or 'sequential'."`
	ExpiresInDays *int        `json:"expires_in_days,omitempty" jsonschema:"Optional expiration in days from now (1 to 36500; default 14)."`
	AccessCode    *string     `json:"access_code,omitempty" jsonschema:"Optional access code required for signers to view and sign."`
}

func (s *Server) handleSendSignatureRequest(ctx context.Context, a actor.Actor, in sendSignatureRequestInput) (*mcp.CallToolResult, any, error) {
	title := strings.TrimSpace(in.Title)
	if title == "" {
		return nil, nil, toolError("title is required")
	}
	if len(in.Signers) == 0 {
		return nil, nil, toolError("at least one signer is required")
	}
	order := strings.TrimSpace(in.SigningOrder)
	if order == "" {
		order = "parallel"
	}
	if order != "parallel" && order != "sequential" {
		return nil, nil, toolError("signing_order must be 'parallel' or 'sequential'")
	}

	doc, err := s.uploadDocument(ctx, a, title, in.PDFBase64, in.Markdown)
	if err != nil {
		return nil, nil, err
	}

	signerInputs := make([]envelope.SignerInput, len(in.Signers))
	for i, sg := range in.Signers {
		signerInputs[i] = sg.input(i)
		if signerInputs[i].Order == 0 {
			signerInputs[i].Order = i + 1
		}
	}

	placements, err := resolvePlacements(in.Fields, doc.Suggestions, signerInputs, "", false)
	if err != nil {
		return nil, nil, err
	}

	p := envelope.Patch{
		Title:   &title,
		Message: &in.Message,
		Order:   &order,
		Signers: &signerInputs,
		Fields:  &placements,
	}
	sendOpts := &envelope.SendOptions{
		NotifyCC:    in.NotifyCC,
		AccessCode:  in.AccessCode,
		ExpiresDays: in.ExpiresInDays,
	}
	env, err := s.envelopes.Create(ctx, a, doc.ID, doc.VersionID, p, sendOpts)
	if err != nil {
		return nil, nil, domainError(err, "document not found")
	}
	return nil, env, nil
}

type correctSignatureRequestInput struct {
	ID         string              `json:"id" jsonschema:"Signature request ID (sr_...)."`
	Correction envelope.Correction `json:"correction" jsonschema:"Changes to the signer, message, expiry, or copy recipients."`
}

func (s *Server) handleCorrectSignatureRequest(ctx context.Context, a actor.Actor, in correctSignatureRequestInput) (*mcp.CallToolResult, any, error) {
	id, err := parsePublicID(in.ID, "sr_", "signature request")
	if err != nil {
		return nil, nil, err
	}
	env, err := s.envelopes.Correct(ctx, a, id, in.Correction)
	return nil, env, domainError(err, "signature request not found")
}

type cancelSignatureRequestInput struct {
	ID     string `json:"id" jsonschema:"Signature request ID (sr_...)."`
	Reason string `json:"reason" jsonschema:"Reason for cancelling (voiding) the signature request."`
}

func (s *Server) handleCancelSignatureRequest(ctx context.Context, a actor.Actor, in cancelSignatureRequestInput) (*mcp.CallToolResult, any, error) {
	id, err := parsePublicID(in.ID, "sr_", "signature request")
	if err != nil {
		return nil, nil, err
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" {
		return nil, nil, toolError("a cancellation reason is required")
	}
	env, err := s.envelopes.Void(ctx, a, id, reason)
	return nil, env, domainError(err, "signature request not found")
}

type prepareSelfSignInput struct {
	Title        string      `json:"title" jsonschema:"Title of the draft signature request."`
	Message      string      `json:"message,omitempty" jsonschema:"Optional message for other recipients once sent."`
	PDFBase64    string      `json:"pdf_base64,omitempty" jsonschema:"Base64-encoded PDF document. Provide either pdf_base64 or markdown, not both."`
	Markdown     string      `json:"markdown,omitempty" jsonschema:"Markdown document text, optionally containing field tokens like {{signature:ROLE}}. Provide either pdf_base64 or markdown, not both."`
	Signers      []signerArg `json:"signers,omitempty" jsonschema:"Optional additional recipients besides the API key's creator."`
	SenderRole   string      `json:"sender_role,omitempty" jsonschema:"Optional role name for the API key's creator (used to match Markdown field tokens)."`
	SenderOrder  int         `json:"sender_order,omitempty" jsonschema:"Optional 1-based signing order for the sender when signing_order is 'sequential' (default 1)."`
	Fields       []fieldArg  `json:"fields,omitempty" jsonschema:"Optional field placements with fractional coordinates. Set for_sender=true to assign a field to the API key's creator."`
	SigningOrder string      `json:"signing_order,omitempty" jsonschema:"Signing order: 'parallel' (default) or 'sequential'."`
}

type prepareSelfSignOutput struct {
	Instructions string            `json:"instructions"`
	ID           string            `json:"id"`
	Status       string            `json:"status"`
	EditURL      string            `json:"edit_url"`
	Envelope     envelope.Envelope `json:"envelope"`
}

func (s *Server) handlePrepareSelfSignRequest(ctx context.Context, a actor.Actor, in prepareSelfSignInput) (*mcp.CallToolResult, any, error) {
	title := strings.TrimSpace(in.Title)
	if title == "" {
		return nil, nil, toolError("title is required")
	}
	order := strings.TrimSpace(in.SigningOrder)
	if order == "" {
		order = "parallel"
	}
	if order != "parallel" && order != "sequential" {
		return nil, nil, toolError("signing_order must be 'parallel' or 'sequential'")
	}

	sender, err := s.envelopes.Sender(ctx, a)
	if err != nil {
		return nil, nil, domainError(err, "")
	}

	doc, err := s.uploadDocument(ctx, a, title, in.PDFBase64, in.Markdown)
	if err != nil {
		return nil, nil, err
	}

	signerInputs, senderRef := in.selfSigners(sender)

	placements, err := resolvePlacements(in.Fields, doc.Suggestions, signerInputs, senderRef, true)
	if err != nil {
		return nil, nil, err
	}

	p := envelope.Patch{
		Title:   &title,
		Message: &in.Message,
		Order:   &order,
		Signers: &signerInputs,
	}
	if len(in.Fields) > 0 || len(doc.Suggestions) > 0 {
		p.Fields = &placements
	}
	env, err := s.envelopes.Create(ctx, a, doc.ID, doc.VersionID, p, nil)
	if err != nil {
		return nil, nil, domainError(err, "document not found")
	}

	editURL := fmt.Sprintf("%s/documents/%s/edit", s.baseURL, env.ID)
	return nil, prepareSelfSignOutput{
		Instructions: "Open edit_url in your own browser and sign in as the API key's creator to review and sign the draft.",
		ID:           env.ID,
		Status:       env.Status,
		EditURL:      editURL,
		Envelope:     env,
	}, nil
}

// selfSigners binds exactly one recipient to the key creator. Preserve signer_<i>
// references so explicit field indices still work when we prepend the creator.
func (in prepareSelfSignInput) selfSigners(sender envelope.Sender) ([]envelope.SignerInput, string) {
	self := envelope.SignerInput{ID: "sender", Name: sender.Name, Email: sender.Email,
		Role: strings.TrimSpace(in.SenderRole), Order: in.SenderOrder, IsMe: true}
	signers := make([]envelope.SignerInput, 0, len(in.Signers)+1)
	for i, arg := range in.Signers {
		sg := arg.input(i)
		if self.ID == "sender" && strings.EqualFold(sg.Email, self.Email) {
			self.ID = sg.ID
			if sg.Role != "" {
				self.Role = sg.Role
			}
			if sg.Order != 0 {
				self.Order = sg.Order
			}
			if self.Order == 0 {
				self.Order = i + 1
			}
			sg = self
		}
		signers = append(signers, sg)
	}
	if self.ID == "sender" {
		if self.Order <= 0 {
			self.Order = 1
		}
		signers = append([]envelope.SignerInput{self}, signers...)
	}
	used := make(map[int]bool, len(signers))
	for _, sg := range signers {
		used[sg.Order] = true
	}
	next := 1
	for i := range signers {
		if signers[i].Order <= 0 {
			for used[next] {
				next++
			}
			signers[i].Order = next
			next++
		}
	}
	return signers, self.ID
}

func (s *Server) uploadDocument(ctx context.Context, a actor.Actor, title, pdfBase64, md string) (envelope.Document, error) {
	hasPDF := strings.TrimSpace(pdfBase64) != ""
	hasMD := strings.TrimSpace(md) != ""
	if hasPDF == hasMD {
		return envelope.Document{}, toolError("provide exactly one of pdf_base64 or markdown")
	}
	src := envelope.Source{Title: title}
	if hasMD {
		src.Markdown = []byte(md)
	} else {
		pdf, err := decodePDF(pdfBase64)
		if err != nil {
			return envelope.Document{}, err
		}
		src.PDF = pdf
	}
	doc, err := s.envelopes.Upload(ctx, a, src)
	return doc, domainError(err, "")
}

func decodePDF(pdfBase64 string) ([]byte, error) {
	cleaned := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		default:
			return r
		}
	}, pdfBase64)
	if base64.StdEncoding.DecodedLen(len(cleaned)) > maxUploadBytes+3 {
		return nil, toolError("document exceeds the 25 MiB upload limit")
	}
	pdfBytes, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil {
		return nil, toolError("pdf_base64 is not valid base64")
	}
	if len(pdfBytes) == 0 {
		return nil, toolError("document is empty")
	}
	if len(pdfBytes) > maxUploadBytes {
		return nil, toolError("document exceeds the 25 MiB upload limit")
	}

	return pdfBytes, nil
}

// resolvePlacements converts explicit MCP field args or Markdown token suggestions into
// envelope.Placement entries bound to the signer references in signers.
func resolvePlacements(explicit []fieldArg, suggestions []envelope.Placement, signers []envelope.SignerInput, senderRef string, allowUnassigned bool) ([]envelope.Placement, error) {
	if len(explicit) > 0 {
		return mapExplicitFields(explicit, signers, senderRef)
	}
	if len(suggestions) == 0 {
		return []envelope.Placement{}, nil
	}
	return mapSuggestedFields(suggestions, signers, allowUnassigned)
}

func mapExplicitFields(fields []fieldArg, signers []envelope.SignerInput, senderRef string) ([]envelope.Placement, error) {
	// Explicit indices refer to the caller’s original signers array.
	byRef := make(map[string]envelope.SignerInput, len(signers))
	nonCC := make([]envelope.SignerInput, 0, len(signers))
	for _, sg := range signers {
		byRef[sg.ID] = sg
		if !strings.EqualFold(sg.Role, "cc") {
			nonCC = append(nonCC, sg)
		}
	}

	out := make([]envelope.Placement, 0, len(fields))
	for i, f := range fields {
		signerRef := ""
		switch {
		case f.ForSender:
			if senderRef == "" {
				return nil, toolError(fmt.Sprintf("field %d: for_sender is only supported in prepare_self_sign_request", i))
			}
			signerRef = senderRef
		case f.SignerIndex != nil:
			ref := fmt.Sprintf("signer_%d", *f.SignerIndex)
			if _, ok := byRef[ref]; !ok {
				return nil, toolError(fmt.Sprintf("field %d: signer_index is out of range", i))
			}
			signerRef = ref
		case strings.TrimSpace(f.SignerEmail) != "":
			target := strings.TrimSpace(f.SignerEmail)
			var matches []string
			for _, sg := range signers {
				if strings.EqualFold(sg.Email, target) {
					matches = append(matches, sg.ID)
				}
			}
			if len(matches) == 0 {
				return nil, toolError(fmt.Sprintf("field %d: signer_email does not match any signer", i))
			}
			if len(matches) > 1 {
				return nil, toolError(fmt.Sprintf("field %d: signer_email matches multiple signers; use signer_index", i))
			}
			signerRef = matches[0]
		case strings.TrimSpace(f.Role) != "":
			target := strings.TrimSpace(f.Role)
			var matches []string
			for _, sg := range signers {
				if strings.EqualFold(sg.Role, target) {
					matches = append(matches, sg.ID)
				}
			}
			if len(matches) == 0 {
				return nil, toolError(fmt.Sprintf("field %d: role does not match any signer", i))
			}
			if len(matches) > 1 {
				return nil, toolError(fmt.Sprintf("field %d: role matches multiple signers; use signer_index or signer_email", i))
			}
			signerRef = matches[0]
		case len(nonCC) == 1:
			signerRef = nonCC[0].ID
		default:
			return nil, toolError(fmt.Sprintf("field %d: specify signer_index, signer_email, or role when there are multiple signers", i))
		}

		req := true
		if f.Required != nil {
			req = *f.Required
		}
		out = append(out, envelope.Placement{
			SignerID:     signerRef,
			Type:         strings.TrimSpace(f.Type),
			Role:         strings.TrimSpace(f.Role),
			Page:         f.Page,
			X:            f.X,
			Y:            f.Y,
			Width:        f.Width,
			Height:       f.Height,
			Required:     req,
			Label:        f.Label,
			Pattern:      f.ValidationPattern,
			DefaultValue: f.DefaultValue,
		})
	}
	return out, nil
}

// mapSuggestedFields binds Markdown token suggestions to signers by explicit role match first,
// then positionally for signers that did not declare an explicit role.
func mapSuggestedFields(suggestions []envelope.Placement, signers []envelope.SignerInput, allowUnassigned bool) ([]envelope.Placement, error) {
	roleToRef := map[string]string{}
	unmatchedSigners := make([]envelope.SignerInput, 0, len(signers))
	for _, sg := range signers {
		if strings.EqualFold(sg.Role, "cc") {
			continue
		}
		if r := strings.ToLower(strings.TrimSpace(sg.Role)); r != "" {
			if _, exists := roleToRef[r]; !exists {
				roleToRef[r] = sg.ID
			}
		} else {
			unmatchedSigners = append(unmatchedSigners, sg)
		}
	}

	positionalIdx := 0
	out := make([]envelope.Placement, 0, len(suggestions))
	for _, sf := range suggestions {
		key := strings.ToLower(strings.TrimSpace(sf.Role))
		ref := ""
		if key != "" {
			if matched, ok := roleToRef[key]; ok {
				ref = matched
			} else if positionalIdx < len(unmatchedSigners) {
				ref = unmatchedSigners[positionalIdx].ID
				roleToRef[key] = ref
				positionalIdx++
			} else if !allowUnassigned {
				return nil, toolError("markdown field role does not match any signer; check signer roles against the document tokens")
			}
		}
		out = append(out, envelope.Placement{
			SignerID:     ref,
			Type:         sf.Type,
			Role:         sf.Role,
			Page:         sf.Page,
			X:            sf.X,
			Y:            sf.Y,
			Width:        sf.Width,
			Height:       sf.Height,
			Required:     sf.Required,
			Label:        sf.Label,
			Pattern:      sf.Pattern,
			DefaultValue: sf.DefaultValue,
		})
	}
	return out, nil
}
