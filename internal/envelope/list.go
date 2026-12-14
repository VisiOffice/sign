package envelope

import (
	"context"
	"strings"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/store"
)

// ListOptions filters and pages List. Pages are newest first, either by cursor (Cursor is the
// last "sr_" id of the previous page) or by number (Page from 1); not both.
type ListOptions struct {
	Tab    string // "", "draft", "waiting" or "completed" (completed, voided, declined, expired)
	Status string // "", "waiting", or a stored status: draft, sent, completed, declined, voided, expired
	Query  string // matches the title or a recipient's name or email, case-insensitively
	Cursor string
	Page   int
	Limit  int // page size, 1 to 100; 0 means 50
}

// ListResult is one page of envelopes.
type ListResult struct {
	Envelopes []Summary
	// Counts are the organisation's draft, waiting and completed envelopes, unfiltered.
	Counts map[string]int
	// Total is the number of envelopes matching the filters, across all pages.
	Total int
	// NextCursor continues a cursor listing; nil on the last page.
	NextCursor *string
}

// List returns a page of a's organisation's envelopes, newest first.
func (s *Service) List(ctx context.Context, a actor.Actor, o ListOptions) (ListResult, error) {
	out := ListResult{Envelopes: []Summary{}, Counts: map[string]int{}}
	where := " WHERE e.org_id=? AND e.deleted_at IS NULL"
	args := []any{a.OrgID}
	switch o.Tab {
	case "":
	case "waiting":
		where += " AND e.status='sent'"
	case "draft":
		where += " AND e.status='draft'"
	case "completed":
		where += " AND e.status IN ('completed','voided','declined','expired')"
	default:
		return out, ValidationError("invalid tab")
	}
	switch o.Status {
	case "":
	case "waiting":
		where += " AND e.status='sent'"
	case "draft", "sent", "completed", "declined", "voided", "expired":
		where += " AND e.status=?"
		args = append(args, o.Status)
	default:
		return out, ValidationError("invalid status")
	}
	if q := strings.ToLower(strings.TrimSpace(o.Query)); q != "" {
		q = strings.NewReplacer("!", "!!", "%", "!%", "_", "!_").Replace(q)
		match := "%" + q + "%"
		where += ` AND (lower(e.title) LIKE ? ESCAPE '!' OR EXISTS (SELECT 1 FROM signers s WHERE s.envelope_id=e.id AND (lower(s.name) LIKE ? ESCAPE '!' OR lower(s.email) LIKE ? ESCAPE '!')))`
		args = append(args, match, match, match)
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
	filtered := where
	filteredArgs := append([]any(nil), args...)
	page := " ORDER BY e.id DESC LIMIT ?"
	if o.Cursor != "" {
		id, ok := strings.CutPrefix(o.Cursor, "sr_")
		if !ok || id == "" {
			return out, ValidationError("invalid cursor")
		}
		where += " AND e.id<?"
		args = append(args, id)
		args = append(args, limit+1)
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
		var draft, waiting, completed int
		if err := tx.QueryRowContext(ctx, `SELECT count(CASE WHEN status='draft' THEN 1 END),count(CASE WHEN status='sent' THEN 1 END),count(CASE WHEN status NOT IN ('draft','sent') THEN 1 END) FROM envelopes WHERE org_id=? AND deleted_at IS NULL`, a.OrgID).Scan(&draft, &waiting, &completed); err != nil {
			return err
		}
		out.Counts["draft"], out.Counts["waiting"], out.Counts["completed"] = draft, waiting, completed
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM envelopes e"+filtered, filteredArgs...).Scan(&out.Total); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, selectEnvelope+where+page, args...)
		if err != nil {
			return err
		}
		var found []Envelope
		for rows.Next() {
			e, err := scanEnvelope(rows)
			if err != nil {
				rows.Close()
				return err
			}
			found = append(found, e)
		}
		rows.Close()
		if err = rows.Err(); err != nil {
			return err
		}
		if len(found) > limit {
			found = found[:limit]
			if o.Page == 0 {
				next := "sr_" + found[limit-1].ID
				out.NextCursor = &next
			}
		}
		ids := make([]string, len(found))
		for i, e := range found {
			ids[i] = e.ID
		}
		signers, err := signersByEnvelope(ctx, tx, ids)
		if err != nil {
			return err
		}
		me, err := presentedUser(ctx, tx, a)
		if err != nil {
			return err
		}
		for _, e := range found {
			e.present(me, signers[e.ID])
			out.Envelopes = append(out.Envelopes, e.Summary)
		}
		return nil
	})
	return out, err
}
