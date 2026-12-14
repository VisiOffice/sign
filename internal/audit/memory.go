package audit

import (
	"context"
	"fmt"
	"sync"
)

// MemoryStore is an in-memory Store for tests and tools. It is safe for concurrent use.
type MemoryStore struct {
	mu     sync.Mutex // guards chains (the map, not the chains)
	chains map[string]*memChain
}

type memChain struct {
	mu     sync.Mutex
	events []Event
}

// NewMemoryStore returns an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{chains: map[string]*memChain{}}
}

func (s *MemoryStore) chain(envelopeID string) *memChain {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.chains[envelopeID]
	if !ok {
		c = &memChain{}
		s.chains[envelopeID] = c
	}
	return c
}

// AppendLocked implements Store.
func (s *MemoryStore) AppendLocked(ctx context.Context, envelopeID string, fn func(last *Event) (Event, error)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c := s.chain(envelopeID)
	c.mu.Lock()
	defer c.mu.Unlock()
	var last *Event
	if n := len(c.events); n > 0 {
		e := cloneEvent(c.events[n-1])
		last = &e
	}
	next, err := fn(last)
	if err != nil {
		return err
	}
	// The unique (envelope_id, seq) guard a database would give.
	if next.EnvelopeID != envelopeID || next.Seq != int64(len(c.events))+1 {
		return fmt.Errorf("memory store: event (%q, seq %d) does not follow the chain", next.EnvelopeID, next.Seq)
	}
	c.events = append(c.events, cloneEvent(next))
	return nil
}

// List implements Store.
func (s *MemoryStore) List(ctx context.Context, envelopeID string) ([]Event, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	c, ok := s.chains[envelopeID]
	s.mu.Unlock()
	if !ok {
		return nil, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Event, len(c.events))
	for i, e := range c.events {
		out[i] = cloneEvent(e)
	}
	return out, nil
}
