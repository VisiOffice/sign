package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/VisiOffice/sign/internal/store"
)

// SQLStore serializes appends on the owning envelope, including the first append.
type SQLStore struct {
	db *store.DB
	tx *store.Tx
}

// NewSQLStore opens an audit store on the migrated database.
func NewSQLStore(db *store.DB) *SQLStore { return &SQLStore{db: db} }

// InTx joins an existing transaction so evidence and the action it describes commit together.
func InTx(tx *store.Tx) *SQLStore { return &SQLStore{tx: tx} }

func (s *SQLStore) AppendLocked(ctx context.Context, id string, fn func(*Event) (Event, error)) error {
	appendEvent := func(tx *store.Tx) error {
		query := "SELECT id FROM envelopes WHERE id = ?"
		if tx.Dialect() == store.Postgres {
			query += " FOR UPDATE"
		}
		var locked string
		if err := tx.QueryRowContext(ctx, query, id).Scan(&locked); err != nil {
			return fmt.Errorf("locking audit envelope: %w", err)
		}
		var raw []byte
		var hash string
		var last *Event
		var seq int64
		err := tx.QueryRowContext(ctx, "SELECT seq, event,event_hash FROM audit_events WHERE envelope_id = ? ORDER BY seq DESC LIMIT 1", id).Scan(&seq, &raw, &hash)
		switch {
		case err == nil:
			head, err := decodeEvent(raw, hash)
			if err != nil {
				return err
			}
			last = &head
			if last.Seq != seq || last.EnvelopeID != id {
				return errors.New("audit head does not match its index")
			}
		case !errors.Is(err, sql.ErrNoRows):
			return fmt.Errorf("loading audit head: %w", err)
		}
		e, err := fn(last)
		if err != nil {
			return err
		}
		if e.Seq != seq+1 || e.EnvelopeID != id {
			return errors.New("audit event does not follow the chain")
		}
		// Store exactly the evidence bytes that ComputeHash consumed. In particular,
		// typed empty metadata collections must round-trip as arrays/objects.
		data, err := canonical(e)
		if err != nil {
			return fmt.Errorf("encoding audit event: %w", err)
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO audit_events (id,envelope_id,seq,event,event_hash) VALUES (?,?,?,?,?)", e.ID, id, e.Seq, string(data), e.Hash.String())
		if err != nil {
			return fmt.Errorf("inserting audit event: %w", err)
		}
		return nil
	}
	if s.tx != nil {
		return appendEvent(s.tx)
	}
	return s.db.InTx(ctx, appendEvent)
}

func (s *SQLStore) List(ctx context.Context, id string) ([]Event, error) {
	var q store.Querier = s.db
	if s.tx != nil {
		q = s.tx
	}
	rows, err := q.QueryContext(ctx, "SELECT event,event_hash FROM audit_events WHERE envelope_id = ? ORDER BY seq", id)
	if err != nil {
		return nil, fmt.Errorf("listing audit events: %w", err)
	}
	defer rows.Close()
	var events []Event
	for rows.Next() {
		var data []byte
		var hash string
		if err := rows.Scan(&data, &hash); err != nil {
			return nil, err
		}
		e, err := decodeEvent(data, hash)
		if err != nil {
			return nil, err
		}
		events = append(events, e)
	}
	return events, rows.Err()
}

func decodeEvent(data []byte, hash string) (Event, error) {
	var e Event
	if err := json.Unmarshal(data, &e); err != nil {
		return e, fmt.Errorf("decoding audit event: %w", err)
	}
	var err error
	e.Hash, err = ParseHash(hash)
	return e, err
}
