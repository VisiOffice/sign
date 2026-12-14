package mcpserver

import (
	"context"
	"strings"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/finalize"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func (s *Server) registerSigningTools() {
	addTool(s, &mcp.Tool{
		Name:  "remind_signer",
		Title: "Remind Signer",
		Description: "Sends a real reminder email with a fresh signing link to a specific waiting signer (revoking their previous signing link). " +
			"Ask the user for confirmation before calling this tool.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Remind Signer",
			ReadOnlyHint:    false,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  false,
			OpenWorldHint:   boolPtr(true),
		},
	}, s.handleRemindSigner)

	addTool(s, &mcp.Tool{
		Name:  "resend_signature_request",
		Title: "Resend Signature Request",
		Description: "Re-sends real signing reminder emails with fresh signing links to all signers currently waiting to sign this signature request (revoking their previous links). " +
			"Ask the user for confirmation before calling this tool.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Resend Signature Request",
			ReadOnlyHint:    false,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  false,
			OpenWorldHint:   boolPtr(true),
		},
	}, s.handleResendSignatureRequest)

	addTool(s, &mcp.Tool{
		Name:  "get_signing_link",
		Title: "Get Signing Link",
		Description: "Issues and returns a fresh direct signing URL for a waiting signer without sending an email. " +
			"WARNING: Calling this tool immediately REVOKES any previously issued signing link and active signing session for this signer (including links previously sent by email). " +
			"Treat the returned URL as a secret and share it only with the intended signer.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Get Signing Link",
			ReadOnlyHint:    false,
			DestructiveHint: boolPtr(true),
			IdempotentHint:  false,
			OpenWorldHint:   boolPtr(false),
		},
	}, s.handleGetSigningLink)

	addTool(s, &mcp.Tool{
		Name:  "get_signed_file",
		Title: "Get Signed File",
		Description: "Downloads the finished signed PDF and its completion certificate as embedded PDF resources. Each resource includes its verified SHA-256 in _meta.sha256. " +
			"Only available after the signature request status is 'completed'. Read-only.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Get Signed File",
			ReadOnlyHint:    true,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  true,
			OpenWorldHint:   boolPtr(false),
		},
	}, s.handleGetSignedFile)
}

type signerTargetInput struct {
	SignerID           string `json:"signer_id" jsonschema:"Signer ID (sig_...)."`
	SignatureRequestID string `json:"signature_request_id,omitempty" jsonschema:"Optional signature request ID (sr_...); resolved automatically from signer_id when omitted."`
}

type remindSignerOutput struct {
	SignatureRequestID string `json:"signature_request_id"`
	SignerID           string `json:"signer_id"`
	Sent               int    `json:"sent"`
}

func (s *Server) handleRemindSigner(ctx context.Context, a actor.Actor, in signerTargetInput) (*mcp.CallToolResult, any, error) {
	srID, sigID, err := s.resolveSignerEnvelope(ctx, a, in.SignerID, in.SignatureRequestID)
	if err != nil {
		return nil, nil, err
	}
	sent, err := s.signing.Remind(ctx, a, srID, sigID)
	return nil, remindSignerOutput{SignatureRequestID: "sr_" + srID, SignerID: "sig_" + sigID, Sent: sent}, domainError(err, "signer not found")
}

type resendSignatureRequestInput struct {
	ID string `json:"id" jsonschema:"Signature request ID (sr_...)."`
}

type resendSignatureRequestOutput struct {
	SignatureRequestID string `json:"signature_request_id"`
	Sent               int    `json:"sent"`
}

func (s *Server) handleResendSignatureRequest(ctx context.Context, a actor.Actor, in resendSignatureRequestInput) (*mcp.CallToolResult, any, error) {
	id, err := parsePublicID(in.ID, "sr_", "signature request")
	if err != nil {
		return nil, nil, err
	}
	sent, err := s.signing.Remind(ctx, a, id, "")
	return nil, resendSignatureRequestOutput{SignatureRequestID: "sr_" + id, Sent: sent}, domainError(err, "signature request not found")
}

type getSigningLinkOutput struct {
	SignatureRequestID string `json:"signature_request_id"`
	SignerID           string `json:"signer_id"`
	URL                string `json:"url"`
}

func (s *Server) handleGetSigningLink(ctx context.Context, a actor.Actor, in signerTargetInput) (*mcp.CallToolResult, any, error) {
	srID, sigID, err := s.resolveSignerEnvelope(ctx, a, in.SignerID, in.SignatureRequestID)
	if err != nil {
		return nil, nil, err
	}
	link, err := s.signing.IssueLink(ctx, a, srID, sigID)
	return nil, getSigningLinkOutput{SignatureRequestID: "sr_" + srID, SignerID: "sig_" + sigID, URL: link.URL}, domainError(err, "signer not found")
}

type getSignedFileInput struct {
	ID string `json:"id" jsonschema:"Signature request ID (sr_...)."`
}

func (s *Server) handleGetSignedFile(ctx context.Context, a actor.Actor, in getSignedFileInput) (*mcp.CallToolResult, any, error) {
	id, err := parsePublicID(in.ID, "sr_", "signature request")
	if err != nil {
		return nil, nil, err
	}
	files, err := s.finalize.Files(ctx, a, id)
	if err != nil {
		return nil, nil, domainError(err, "completed signature request not found")
	}
	res := &mcp.CallToolResult{Content: []mcp.Content{
		&mcp.TextContent{Text: "Signed PDF SHA-256: " + files.Signed.SHA256 + "\nCompletion certificate SHA-256: " + files.Certificate.SHA256},
	}}
	for _, f := range []finalize.File{files.Signed, files.Certificate} {
		data, err := f.Bytes(ctx)
		if err != nil {
			return nil, nil, domainError(err, "signed file not found")
		}
		res.Content = append(res.Content, &mcp.EmbeddedResource{Resource: &mcp.ResourceContents{
			URI:      "visisign://signature-requests/sr_" + id + "/" + f.Name,
			MIMEType: "application/pdf",
			Blob:     data,
			Meta:     mcp.Meta{"sha256": f.SHA256},
		}})
	}
	return res, nil, nil
}

func (s *Server) resolveSignerEnvelope(ctx context.Context, a actor.Actor, rawSignerID, rawRequestID string) (string, string, error) {
	signerID, err := parsePublicID(rawSignerID, "sig_", "signer")
	if err != nil {
		return "", "", err
	}
	envelopeID, err := s.signing.SignerEnvelope(ctx, a, signerID)
	if err != nil {
		return "", "", domainError(err, "signer not found")
	}
	if req := strings.TrimSpace(rawRequestID); req != "" && req != "sr_"+envelopeID {
		return "", "", toolError("signer not found")
	}
	return envelopeID, signerID, nil
}
