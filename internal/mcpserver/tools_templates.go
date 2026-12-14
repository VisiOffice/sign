package mcpserver

import (
	"context"
	"strings"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/templates"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func (s *Server) registerTemplateTools() {
	addTool(s, &mcp.Tool{
		Name:        "list_templates",
		Title:       "List Templates",
		Description: "Lists reusable document templates in the organisation, including each template's tmpl_ ID and signing roles. Read-only.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "List Templates",
			ReadOnlyHint:    true,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  true,
			OpenWorldHint:   boolPtr(false),
		},
	}, s.handleListTemplates)

	addTool(s, &mcp.Tool{
		Name:        "get_template",
		Title:       "Get Template",
		Description: "Retrieves full details of a template by its tmpl_ ID, including its signing roles and placed fields. Read-only.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Get Template",
			ReadOnlyHint:    true,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  true,
			OpenWorldHint:   boolPtr(false),
		},
	}, s.handleGetTemplate)

	addTool(s, &mcp.Tool{
		Name:  "send_from_template",
		Title: "Send From Template",
		Description: "Creates and IMMEDIATELY SENDS a signature request from an existing template, which sends real signing invitation emails to real people. " +
			"Ask the user to confirm recipients and message before calling this tool. " +
			"Use get_template first to check the template's role names.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Send From Template",
			ReadOnlyHint:    false,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  false,
			OpenWorldHint:   boolPtr(true),
		},
	}, s.handleSendFromTemplate)
}

type listTemplatesInput struct {
	Query           string `json:"query,omitempty" jsonschema:"Optional search term matching template name or description."`
	IncludeArchived bool   `json:"include_archived,omitempty" jsonschema:"Include archived templates when true (default false)."`
	Cursor          string `json:"cursor,omitempty" jsonschema:"Pagination cursor (tmpl_...) from a previous list_templates response."`
	Limit           int    `json:"limit,omitempty" jsonschema:"Maximum number of templates to return, 1 to 100 (default 50)."`
}

type listTemplatesOutput struct {
	Templates  []templates.Summary `json:"templates"`
	NextCursor *string             `json:"next_cursor"`
}

func (s *Server) handleListTemplates(ctx context.Context, a actor.Actor, in listTemplatesInput) (*mcp.CallToolResult, any, error) {
	result, err := s.templates.List(ctx, a, templates.ListOptions{
		IncludeArchived: in.IncludeArchived,
		Query:           in.Query,
		Cursor:          strings.TrimSpace(in.Cursor),
		Limit:           in.Limit,
	})
	return nil, listTemplatesOutput{Templates: result.Templates, NextCursor: result.NextCursor}, domainError(err, "")
}

type getTemplateInput struct {
	ID string `json:"id" jsonschema:"Template ID (tmpl_...)."`
}

func (s *Server) handleGetTemplate(ctx context.Context, a actor.Actor, in getTemplateInput) (*mcp.CallToolResult, any, error) {
	id, err := parsePublicID(in.ID, "tmpl_", "template")
	if err != nil {
		return nil, nil, err
	}
	tmpl, err := s.templates.Get(ctx, a, id)
	return nil, tmpl, domainError(err, "template not found")
}

type roleMappingArg struct {
	Role  string `json:"role" jsonschema:"Template role name to assign."`
	Name  string `json:"name,omitempty" jsonschema:"Recipient full name (falls back to the role's default_name if configured)."`
	Email string `json:"email,omitempty" jsonschema:"Recipient email address (falls back to the role's default_email if configured)."`
}

type sendFromTemplateInput struct {
	TemplateID    string           `json:"template_id" jsonschema:"Template ID (tmpl_...)."`
	Roles         []roleMappingArg `json:"roles,omitempty" jsonschema:"Mapping of template role names to recipient names and emails."`
	Title         string           `json:"title,omitempty" jsonschema:"Optional title override for the signature request (defaults to template name)."`
	Message       *string          `json:"message,omitempty" jsonschema:"Optional message included in the signing invitation email."`
	ExpiresInDays *int             `json:"expires_in_days,omitempty" jsonschema:"Optional expiration in days (1 to 36500; default 14)."`
	AccessCode    *string          `json:"access_code,omitempty" jsonschema:"Optional access code required for signers."`
}

func (s *Server) handleSendFromTemplate(ctx context.Context, a actor.Actor, in sendFromTemplateInput) (*mcp.CallToolResult, any, error) {
	id, err := parsePublicID(in.TemplateID, "tmpl_", "template")
	if err != nil {
		return nil, nil, err
	}
	roles := make([]templates.RoleMapping, len(in.Roles))
	for i, r := range in.Roles {
		roles[i] = templates.RoleMapping(r)
	}
	env, err := s.templates.CreateEnvelope(ctx, a, id, templates.EnvelopeRequest{
		Roles:         roles,
		Title:         in.Title,
		Message:       in.Message,
		Send:          true,
		AccessCode:    in.AccessCode,
		ExpiresInDays: in.ExpiresInDays,
	})
	return nil, env, domainError(err, "template not found")
}
