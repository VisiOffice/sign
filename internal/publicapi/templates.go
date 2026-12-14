package publicapi

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/httpx"
	"github.com/VisiOffice/sign/internal/templates"
)

type templateSummary struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Order       string    `json:"signing_order"`
	Roles       int       `json:"roles_count"`
	Fields      int       `json:"fields_count"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

func (s *Service) listTemplates(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	p, err := page(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	res, err := s.templates.List(ctx, a, templates.ListOptions{Page: p.Page, Limit: p.PerPage})
	if err != nil {
		return err
	}
	p.total(res.Total)
	out := []templateSummary{}
	for _, t := range res.Templates {
		full, err := s.templates.Get(ctx, a, strings.TrimPrefix(t.ID, "tmpl_"))
		if err != nil {
			return err
		}
		out = append(out, templateSummary{ID: t.ID, Name: t.Name, Description: t.Description, Order: order(t.SigningOrder),
			Roles: len(full.Roles), Fields: len(full.Fields), CreatedAt: t.CreatedAt.UTC(), UpdatedAt: t.UpdatedAt.UTC()})
	}
	httpx.JSON(w, 200, object{"templates": out, "pagination": p})
	return nil
}

func (s *Service) getTemplate(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	id, err := publicID(r, "id", "tmpl_", "Template")
	if err != nil {
		return err
	}
	ctx := r.Context()
	t, err := s.templates.Get(ctx, a, id)
	if notFound(err) || err == nil && t.ArchivedAt != nil {
		return missing("Template not found.")
	}
	if err != nil {
		return err
	}
	doc, err := s.envelopes.Document(ctx, a, t.DocumentID, t.DocumentVersionID)
	if err != nil {
		return err
	}
	roles := []object{}
	for _, v := range t.Roles {
		roles = append(roles, object{"id": v.ID, "name": v.Name, "order": max(v.Order-1, 0)})
	}
	// Placements are stored as fractions of the page; v1 gives points from the top left.
	fields := []object{}
	for _, v := range t.Fields {
		if v.Page < 1 || v.Page > len(doc.Sizes) {
			return errors.New("publicapi: template field outside its document")
		}
		sz := doc.Sizes[v.Page-1]
		var roleID, roleName any
		if v.RoleID != "" {
			roleID, roleName = v.RoleID, v.Role
		}
		fields = append(fields, object{"id": v.ID, "role_id": roleID, "role_name": roleName, "field_type": v.Type,
			"label": v.Label, "mapping_key": v.MappingKey, "page": v.Page, "x": v.X * sz.Width, "y": v.Y * sz.Height,
			"width": v.Width * sz.Width, "height": v.Height * sz.Height, "required": v.Required})
	}
	httpx.JSON(w, 200, object{"template": object{"id": t.ID, "name": t.Name, "description": t.Description,
		"signing_order": order(t.SigningOrder), "created_at": t.CreatedAt.UTC(), "updated_at": t.UpdatedAt.UTC(),
		"roles": roles, "fields": fields}})
	return nil
}
