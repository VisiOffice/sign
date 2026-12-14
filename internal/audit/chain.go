package audit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// Store persists audit events. Implementations never update or delete an event.
type Store interface {
	// AppendLocked holds an exclusive per-envelope lock (for SQL: a transaction that locks the
	// envelope's chain, e.g. SELECT ... FOR UPDATE on Postgres or BEGIN IMMEDIATE on SQLite), loads
	// the envelope's event with the highest Seq (nil when there is none), calls fn with it, and
	// inserts the event fn returns. If fn returns an error nothing is written and AppendLocked
	// returns that error. The insert must also be guarded by a unique (envelope_id, seq) key.
	AppendLocked(ctx context.Context, envelopeID string, fn func(last *Event) (Event, error)) error
	// List returns all of the envelope's events ordered by Seq ascending.
	List(ctx context.Context, envelopeID string) ([]Event, error)
}

// Append records e as the next event of envelopeID and returns the stored event. Append sets
// EnvelopeID, Seq, PrevHash and Hash (values in e for these are ignored, except that a non-empty
// e.EnvelopeID must equal envelopeID), fills ID with a UUIDv7 when empty, and stores OccurredAt in
// UTC at millisecond precision, using the current time when it is zero.
func Append(ctx context.Context, store Store, envelopeID string, e Event) (Event, error) {
	if envelopeID == "" {
		return Event{}, errors.New("appending audit event: empty envelope id")
	}
	if e.EnvelopeID != "" && e.EnvelopeID != envelopeID {
		return Event{}, fmt.Errorf("appending audit event: event is for envelope %q, not %q", e.EnvelopeID, envelopeID)
	}
	if !e.Action.Valid() {
		return Event{}, fmt.Errorf("appending audit event: unknown action %q", e.Action)
	}
	if !e.Actor.Kind.Valid() {
		return Event{}, fmt.Errorf("appending audit event: unknown actor kind %q", e.Actor.Kind)
	}
	if err := checkMetadata(e.Metadata); err != nil {
		return Event{}, fmt.Errorf("appending audit event: metadata: %w", err)
	}
	e.EnvelopeID = envelopeID
	if e.ID == "" {
		id, err := newUUIDv7(time.Now())
		if err != nil {
			return Event{}, fmt.Errorf("appending audit event: %w", err)
		}
		e.ID = id
	}
	if e.OccurredAt.IsZero() {
		e.OccurredAt = time.Now()
	}
	e.OccurredAt = normalizeTime(e.OccurredAt)
	e.Metadata = cloneMap(e.Metadata)

	var stored Event
	err := store.AppendLocked(ctx, envelopeID, func(last *Event) (Event, error) {
		next := e
		if last == nil {
			next.Seq = 1
			next.PrevHash = GenesisHash(envelopeID)
		} else {
			if last.EnvelopeID != envelopeID {
				return Event{}, fmt.Errorf("store returned an event of envelope %q", last.EnvelopeID)
			}
			// Never extend a chain whose head has been altered.
			h, err := ComputeHash(*last)
			if err != nil {
				return Event{}, fmt.Errorf("checking chain head: %w", err)
			}
			if h != last.Hash {
				return Event{}, fmt.Errorf("chain head seq %d does not match its hash", last.Seq)
			}
			next.Seq = last.Seq + 1
			next.PrevHash = last.Hash
		}
		h, err := ComputeHash(next)
		if err != nil {
			return Event{}, err
		}
		next.Hash = h
		stored = next
		return next, nil
	})
	if err != nil {
		return Event{}, fmt.Errorf("appending audit event: %w", err)
	}
	return stored, nil
}

// BrokenLink is the error Verify returns: where the chain first fails and why.
type BrokenLink struct {
	Index   int    // position in the slice given to Verify
	Seq     int64  // the event's Seq as stored
	EventID string // the event's ID as stored
	Reason  string
}

func (b *BrokenLink) Error() string {
	return fmt.Sprintf("audit chain broken at index %d (seq %d, id %q): %s", b.Index, b.Seq, b.EventID, b.Reason)
}

// Verify checks events, which must be one envelope's whole trail ordered by Seq, and returns a
// *BrokenLink for the first event that fails, or nil. It detects any changed field, reordering,
// insertion and deletion, except deletion of trailing events: compare Head with the head recorded
// on the certificate to detect truncation. An empty slice verifies.
func Verify(events []Event) error {
	if len(events) == 0 {
		return nil
	}
	envelopeID := events[0].EnvelopeID
	prev := GenesisHash(envelopeID)
	for i, e := range events {
		broken := func(format string, args ...any) error {
			return &BrokenLink{Index: i, Seq: e.Seq, EventID: e.ID, Reason: fmt.Sprintf(format, args...)}
		}
		if e.EnvelopeID != envelopeID {
			return broken("envelope id %q differs from the chain's %q", e.EnvelopeID, envelopeID)
		}
		if want := int64(i) + 1; e.Seq != want {
			return broken("seq is %d, want %d (event missing, inserted or out of order)", e.Seq, want)
		}
		if e.PrevHash != prev {
			if i == 0 {
				return broken("prev_hash is not the envelope's genesis hash")
			}
			return broken("prev_hash does not match the hash of seq %d", e.Seq-1)
		}
		h, err := ComputeHash(e)
		if err != nil {
			return broken("cannot encode: %v", err)
		}
		if h != e.Hash {
			return broken("hash does not match the event's contents")
		}
		prev = e.Hash
	}
	return nil
}

// ChainHead identifies the end of a verified chain; it is printed on the completion certificate.
type ChainHead struct {
	EnvelopeID string `json:"envelope_id"`
	Seq        int64  `json:"seq"`
	Hash       Hash   `json:"hash"`
}

// Head verifies events and returns the chain head. It fails on an empty or broken chain.
func Head(events []Event) (ChainHead, error) {
	if len(events) == 0 {
		return ChainHead{}, errors.New("audit chain head: no events")
	}
	if err := Verify(events); err != nil {
		return ChainHead{}, fmt.Errorf("audit chain head: %w", err)
	}
	last := events[len(events)-1]
	return ChainHead{EnvelopeID: last.EnvelopeID, Seq: last.Seq, Hash: last.Hash}, nil
}

// newUUIDv7 returns an RFC 9562 version 7 UUID: time-ordered, so ids sort roughly by creation.
func newUUIDv7(now time.Time) (string, error) {
	var u [16]byte
	if _, err := rand.Read(u[6:]); err != nil {
		return "", fmt.Errorf("generating event id: %w", err)
	}
	ms := uint64(now.UnixMilli())
	for i := range 6 {
		u[i] = byte(ms >> (40 - 8*i))
	}
	u[6] = 0x70 | u[6]&0x0f
	u[8] = 0x80 | u[8]&0x3f
	var s [36]byte
	hex.Encode(s[0:8], u[0:4])
	s[8] = '-'
	hex.Encode(s[9:13], u[4:6])
	s[13] = '-'
	hex.Encode(s[14:18], u[6:8])
	s[18] = '-'
	hex.Encode(s[19:23], u[8:10])
	s[23] = '-'
	hex.Encode(s[24:], u[10:])
	return string(s[:]), nil
}

// cloneMap deep-copies metadata so callers cannot change a stored event through a shared map.
func cloneMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = cloneValue(v)
	}
	return out
}

func cloneValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return cloneMap(x)
	case map[string]string:
		out := make(map[string]string, len(x))
		for k, s := range x {
			out[k] = s
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, el := range x {
			out[i] = cloneValue(el)
		}
		return out
	case []string:
		return append([]string(nil), x...)
	}
	return v
}

func cloneEvent(e Event) Event {
	e.Metadata = cloneMap(e.Metadata)
	return e
}
