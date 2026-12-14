package templates

import (
	"context"
	"strings"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/store"
)

// ListOptions filters and pages List. Pages are newest first, either by cursor (Cursor is the
// last "tmpl_" id of the previous page) or by number (Page from 1); not both.
type ListOptions struct {
	IncludeArchived bool
	Query           string // matches the name or description, case-insensitively
	Cursor          string
	Page            int
	Limit           int // page size, 1 to 100; 0 means 50
}

// ListResult is one page of templates.
type ListResult struct {
	Templates []Summary
	// Total is the number of templates matching the filters, across all pages.
	Total int
	// NextCursor continues a cursor listing; nil on the last page.
	NextCursor *string
}

// Get returns template id (internal, without "tmpl_") of a's organisation with its roles and
// fields, archived or not.
func (s *Service) Get(ctx context.Context, a actor.Actor, id string) (Template, error) {
	var tmpl Template
	err := s.db.InTx(ctx, func(tx *store.Tx) error {
		var err error
		tmpl, err = readTemplate(ctx, tx, id, a.OrgID, false)
		if err != nil {
			return err
		}
		return tmpl.load(ctx, tx)
	})
	return tmpl, err
}

// List returns a page of a's organisation's templates with their roles, newest first.
func (s *Service) List(ctx context.Context, a actor.Actor, o ListOptions) (ListResult, error) {
	out := ListResult{Templates: []Summary{}}
	where := " WHERE t.org_id = ?"
	args := []any{a.OrgID}
	if !o.IncludeArchived {
		where += " AND t.archived_at IS NULL"
	}
	if q := strings.ToLower(strings.TrimSpace(o.Query)); q != "" {
		q = strings.NewReplacer("!", "!!", "%", "!%", "_", "!_").Replace(q)
		match := "%" + q + "%"
		where += ` AND (lower(t.name) LIKE ? ESCAPE '!' OR lower(t.description) LIKE ? ESCAPE '!')`
		args = append(args, match, match)
	}
	limit := o.Limit
	if limit == 0 {
		limit = 50
	}
	if limit < 1 || limit > 100 {
		return out, ValidationError("limit must be between 1 and 100")
	}
	if o.Page < 0 || o.Page > 0 && o.Cursor != "" {
		return out, ValidationError("invalid page")
	}
	filtered, filteredArgs := where, append([]any(nil), args...)
	page := " ORDER BY t.id DESC LIMIT ?"
	if o.Cursor != "" {
		id, ok := strings.CutPrefix(o.Cursor, publicIDPrefix)
		if !ok || id == "" {
			return out, ValidationError("invalid cursor")
		}
		where += " AND t.id < ?"
		args = append(args, id, limit+1)
	} else {
		offset := 0
		if o.Page > 1 {
			offset = (o.Page - 1) * limit
			if offset/limit != o.Page-1 {
				return out, ValidationError("invalid page")
			}
		}
		page += " OFFSET ?"
		args = append(args, limit+1, offset)
	}
	err := s.db.InTx(ctx, func(tx *store.Tx) error {
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM templates t"+filtered, filteredArgs...).Scan(&out.Total); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, selectTemplate+where+page, args...)
		if err != nil {
			return err
		}
		var found []Template
		for rows.Next() {
			t, err := scanTemplate(rows)
			if err != nil {
				rows.Close()
				return err
			}
			found = append(found, t)
		}
		rows.Close()
		if err = rows.Err(); err != nil {
			return err
		}
		if len(found) > limit {
			found = found[:limit]
			if o.Page == 0 {
				next := publicIDPrefix + found[limit-1].ID
				out.NextCursor = &next
			}
		}
		ids := make([]string, len(found))
		for i, t := range found {
			ids[i] = t.ID
		}
		roles, err := rolesByTemplate(ctx, tx, ids)
		if err != nil {
			return err
		}
		for _, t := range found {
			t.Roles = roles[t.ID]
			t.ID = publicIDPrefix + t.ID
			out.Templates = append(out.Templates, t.Summary)
		}
		return nil
	})
	return out, err
}
