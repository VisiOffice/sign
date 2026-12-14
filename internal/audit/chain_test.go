package audit

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

// buildChain appends n events to envelope "env-1" and returns them as listed by the store.
func buildChain(t *testing.T, n int) []Event {
	t.Helper()
	ctx := context.Background()
	s := NewMemoryStore()
	actions := []Action{ActionEnvelopeCreated, ActionEnvelopeSent, ActionSignerViewed, ActionSignerConsent,
		ActionFieldFilled, ActionSignerSigned, ActionEnvelopeFinalized}
	for i := range n {
		_, err := Append(ctx, s, "env-1", Event{
			Action:     actions[i%len(actions)],
			Actor:      Actor{Kind: ActorSigner, ID: "signer-1"},
			OccurredAt: t0.Add(time.Duration(i) * time.Minute),
			IP:         "198.51.100.7",
			UserAgent:  "Mozilla/5.0",
			Metadata:   map[string]any{"i": i, "note": fmt.Sprintf("event %d", i)},
		})
		if err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	events, err := s.List(ctx, "env-1")
	if err != nil {
		t.Fatal(err)
	}
	return events
}

func TestAppendBuildsVerifiableChain(t *testing.T) {
	events := buildChain(t, 7)
	if len(events) != 7 {
		t.Fatalf("got %d events, want 7", len(events))
	}
	if err := Verify(events); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	uuid7 := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	for i, e := range events {
		if e.Seq != int64(i+1) {
			t.Errorf("event %d seq = %d", i, e.Seq)
		}
		if e.EnvelopeID != "env-1" {
			t.Errorf("event %d envelope = %q", i, e.EnvelopeID)
		}
		if !uuid7.MatchString(e.ID) {
			t.Errorf("event %d id %q is not a UUIDv7", i, e.ID)
		}
	}
	if events[0].PrevHash != GenesisHash("env-1") {
		t.Error("first event's prev_hash is not the genesis hash")
	}
	head, err := Head(events)
	if err != nil {
		t.Fatal(err)
	}
	if head.Seq != 7 || head.Hash != events[6].Hash || head.EnvelopeID != "env-1" {
		t.Errorf("Head = %+v", head)
	}
}

func TestAppendNormalizes(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	local := time.Date(2026, 5, 1, 12, 0, 0, 123_456_789, time.FixedZone("EST", -5*3600))
	meta := map[string]any{"nested": map[string]any{"k": "v"}}
	got, err := Append(ctx, s, "env", Event{
		ID: "fixed", Action: ActionEnvelopeCreated, Actor: Actor{Kind: ActorSender, ID: "u"},
		OccurredAt: local, Seq: 99, Hash: Hash{9}, PrevHash: Hash{8}, Metadata: meta,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != "fixed" || got.Seq != 1 || got.PrevHash != GenesisHash("env") {
		t.Errorf("got %+v", got)
	}
	if want := time.Date(2026, 5, 1, 17, 0, 0, 123_000_000, time.UTC); !got.OccurredAt.Equal(want) || got.OccurredAt.Location() != time.UTC {
		t.Errorf("OccurredAt = %v, want %v", got.OccurredAt, want)
	}
	// Changing the caller's map afterwards must not change the stored event.
	meta["nested"].(map[string]any)["k"] = "changed"
	events, _ := s.List(ctx, "env")
	if err := Verify(events); err != nil {
		t.Fatalf("stored event changed through caller's map: %v", err)
	}
	// Nor may changing a listed event.
	events[0].Metadata["nested"].(map[string]any)["k"] = "changed"
	again, _ := s.List(ctx, "env")
	if err := Verify(again); err != nil {
		t.Fatalf("stored event changed through listed map: %v", err)
	}

	now, err := Append(ctx, s, "env", Event{Action: ActionEnvelopeSent, Actor: Actor{Kind: ActorSystem}})
	if err != nil {
		t.Fatal(err)
	}
	if now.OccurredAt.IsZero() || time.Since(now.OccurredAt) > time.Minute {
		t.Errorf("zero OccurredAt not filled with now: %v", now.OccurredAt)
	}
}

func TestAppendRejects(t *testing.T) {
	ok := Event{Action: ActionEnvelopeCreated, Actor: Actor{Kind: ActorSender, ID: "u"}}
	tests := []struct {
		name     string
		envelope string
		mod      func(*Event)
	}{
		{"empty envelope", "", func(*Event) {}},
		{"other envelope", "env", func(e *Event) { e.EnvelopeID = "other" }},
		{"unknown action", "env", func(e *Event) { e.Action = "envelope.deleted" }},
		{"empty action", "env", func(e *Event) { e.Action = "" }},
		{"unknown actor", "env", func(e *Event) { e.Actor.Kind = "admin" }},
		{"bad metadata", "env", func(e *Event) { e.Metadata = map[string]any{"amount": 1.5} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := NewMemoryStore()
			e := ok
			tt.mod(&e)
			if _, err := Append(context.Background(), s, tt.envelope, e); err == nil {
				t.Fatal("Append succeeded, want error")
			}
			if events, _ := s.List(context.Background(), tt.envelope); len(events) != 0 {
				t.Fatalf("rejected event was stored: %+v", events)
			}
		})
	}
}

// tamperedStore hands Append a chain head that does not match its hash.
type tamperedStore struct{ last Event }

func (s *tamperedStore) AppendLocked(_ context.Context, _ string, fn func(*Event) (Event, error)) error {
	_, err := fn(&s.last)
	return err
}
func (s *tamperedStore) List(context.Context, string) ([]Event, error) { return nil, nil }

func TestAppendRefusesTamperedHead(t *testing.T) {
	events := buildChain(t, 2)
	last := events[1]
	last.IP = "203.0.113.9"
	_, err := Append(context.Background(), &tamperedStore{last: last}, "env-1",
		Event{Action: ActionSignerViewed, Actor: Actor{Kind: ActorSigner, ID: "s"}})
	if err == nil || !strings.Contains(err.Error(), "does not match its hash") {
		t.Fatalf("Append on tampered head: err = %v", err)
	}
}

func TestAppendContextCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Append(ctx, NewMemoryStore(), "env", Event{Action: ActionEnvelopeCreated, Actor: Actor{Kind: ActorSystem}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

// wantBroken checks that Verify fails at index with a reason containing reason.
func wantBroken(t *testing.T, events []Event, index int, reason string) {
	t.Helper()
	err := Verify(events)
	var b *BrokenLink
	if !errors.As(err, &b) {
		t.Fatalf("Verify = %v, want *BrokenLink", err)
	}
	if b.Index != index || !strings.Contains(b.Reason, reason) {
		t.Fatalf("Verify broke at index %d (%q), want index %d with %q", b.Index, b.Reason, index, reason)
	}
}

func TestVerifyDetectsChangedFields(t *testing.T) {
	fields := []struct {
		name   string
		reason string
		mod    func(*Event)
	}{
		{"id", "hash does not match", func(e *Event) { e.ID += "x" }},
		{"envelope_id", "envelope id", func(e *Event) { e.EnvelopeID = "env-2" }},
		{"seq", "seq is", func(e *Event) { e.Seq++ }},
		{"action", "hash does not match", func(e *Event) { e.Action = ActionSignerDeclined }},
		{"actor kind", "hash does not match", func(e *Event) { e.Actor.Kind = ActorAPI }},
		{"actor id", "hash does not match", func(e *Event) { e.Actor.ID = "signer-2" }},
		{"occurred_at", "hash does not match", func(e *Event) { e.OccurredAt = e.OccurredAt.Add(time.Millisecond) }},
		{"ip", "hash does not match", func(e *Event) { e.IP = "198.51.100.8" }},
		{"user_agent", "hash does not match", func(e *Event) { e.UserAgent = "curl/8" }},
		{"metadata value", "hash does not match", func(e *Event) { e.Metadata["note"] = "forged" }},
		{"metadata added key", "hash does not match", func(e *Event) { e.Metadata["extra"] = true }},
		{"metadata removed", "hash does not match", func(e *Event) { e.Metadata = nil }},
		{"metadata unencodable", "cannot encode", func(e *Event) { e.Metadata["x"] = 0.5 }},
		{"prev_hash", "prev_hash", func(e *Event) { e.PrevHash[0] ^= 1 }},
		{"hash", "hash does not match", func(e *Event) { e.Hash[31] ^= 1 }},
	}
	const n = 5
	for _, f := range fields {
		for idx := range n {
			t.Run(fmt.Sprintf("%s/%d", f.name, idx), func(t *testing.T) {
				events := buildChain(t, n)
				if f.name == "envelope_id" && idx == 0 {
					// Changing the first event's envelope id changes the genesis hash it must chain from.
					f.mod(&events[0])
					wantBroken(t, events, 0, "genesis")
					return
				}
				f.mod(&events[idx])
				wantBroken(t, events, idx, f.reason)
			})
		}
	}
}

func TestVerifyDetectsStructuralChanges(t *testing.T) {
	const n = 6
	tests := []struct {
		name   string
		mod    func([]Event) []Event
		index  int
		reason string
	}{
		{"swap adjacent", func(ev []Event) []Event { ev[2], ev[3] = ev[3], ev[2]; return ev }, 2, "seq is 4, want 3"},
		{"swap distant", func(ev []Event) []Event { ev[1], ev[4] = ev[4], ev[1]; return ev }, 1, "seq is 5, want 2"},
		{"reverse", func(ev []Event) []Event { slices.Reverse(ev); return ev }, 0, "seq is 6, want 1"},
		{"delete first", func(ev []Event) []Event { return ev[1:] }, 0, "seq is 2, want 1"},
		{"delete middle", func(ev []Event) []Event { return slices.Delete(ev, 3, 4) }, 3, "seq is 5, want 4"},
		{"duplicate", func(ev []Event) []Event { return slices.Insert(ev, 3, ev[2]) }, 3, "seq is 3, want 4"},
		{"insert foreign", func(ev []Event) []Event {
			forged := ev[2]
			forged.Action = ActionSignerSigned
			return slices.Insert(ev, 3, forged)
		}, 3, "seq is 3, want 4"},
		{"insert renumbered", func(ev []Event) []Event {
			// An attacker who renumbers but cannot rewrite every later hash breaks the next link.
			forged := ev[2]
			forged.Seq = 4
			forged.PrevHash = ev[2].Hash
			forged.Hash, _ = ComputeHash(forged)
			for i := 3; i < len(ev); i++ {
				ev[i].Seq++
			}
			return slices.Insert(ev, 3, forged)
		}, 4, "prev_hash does not match the hash of seq 4"},
		{"other envelope's event", func(ev []Event) []Event {
			other := buildChain(t, 1)[0]
			other.EnvelopeID = "env-9"
			ev[2] = other
			return ev
		}, 2, "envelope id"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wantBroken(t, tt.mod(buildChain(t, n)), tt.index, tt.reason)
		})
	}
}

func TestTruncationDetectedByHead(t *testing.T) {
	events := buildChain(t, 5)
	certified, err := Head(events)
	if err != nil {
		t.Fatal(err)
	}
	truncated := events[:4]
	if err := Verify(truncated); err != nil {
		t.Fatalf("a truncated chain is still internally consistent; Verify = %v", err)
	}
	got, err := Head(truncated)
	if err != nil {
		t.Fatal(err)
	}
	if got == certified {
		t.Fatal("truncated chain has the certified head")
	}
}

func TestHeadErrors(t *testing.T) {
	if _, err := Head(nil); err == nil {
		t.Error("Head(nil) succeeded")
	}
	events := buildChain(t, 3)
	events[1].IP = "x"
	_, err := Head(events)
	var b *BrokenLink
	if !errors.As(err, &b) || b.Index != 1 {
		t.Errorf("Head on broken chain: %v", err)
	}
	if Verify(nil) != nil {
		t.Error("Verify(nil) failed")
	}
}

func TestConcurrentAppend(t *testing.T) {
	const goroutines, each = 32, 25
	ctx := context.Background()
	s := NewMemoryStore()
	var wg sync.WaitGroup
	errs := make(chan error, goroutines*each)
	for g := range goroutines {
		wg.Go(func() {
			for i := range each {
				// A second envelope interleaves to show chains are independent.
				env := "env-a"
				if i%5 == 0 {
					env = "env-b"
				}
				_, err := Append(ctx, s, env, Event{
					Action:   ActionFieldFilled,
					Actor:    Actor{Kind: ActorSigner, ID: fmt.Sprint(g)},
					Metadata: map[string]any{"g": g, "i": i},
				})
				if err != nil {
					errs <- err
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	seen := map[[2]int]bool{}
	total := 0
	for _, env := range []string{"env-a", "env-b"} {
		events, err := s.List(ctx, env)
		if err != nil {
			t.Fatal(err)
		}
		if err := Verify(events); err != nil {
			t.Fatalf("%s: %v", env, err)
		}
		for i, e := range events {
			if e.Seq != int64(i+1) {
				t.Fatalf("%s: gap at %d (seq %d)", env, i, e.Seq)
			}
			key := [2]int{int(e.Metadata["g"].(int)), int(e.Metadata["i"].(int))}
			if seen[key] {
				t.Fatalf("event %v stored twice", key)
			}
			seen[key] = true
		}
		total += len(events)
	}
	if total != goroutines*each {
		t.Fatalf("stored %d events, want %d", total, goroutines*each)
	}
}

func TestMemoryStoreRejectsNonFollowingEvent(t *testing.T) {
	s := NewMemoryStore()
	err := s.AppendLocked(context.Background(), "env", func(*Event) (Event, error) {
		return Event{EnvelopeID: "env", Seq: 2}, nil
	})
	if err == nil {
		t.Fatal("store accepted seq 2 as the first event")
	}
	sentinel := errors.New("nope")
	err = s.AppendLocked(context.Background(), "env", func(*Event) (Event, error) { return Event{}, sentinel })
	if !errors.Is(err, sentinel) {
		t.Fatalf("err = %v, want fn's error", err)
	}
	if events, _ := s.List(context.Background(), "env"); len(events) != 0 {
		t.Fatalf("events stored: %v", events)
	}
}

func TestHashText(t *testing.T) {
	h := GenesisHash("env")
	got, err := ParseHash(h.String())
	if err != nil || got != h {
		t.Fatalf("ParseHash(String()) = %v, %v", got, err)
	}
	for _, bad := range []string{"", "00", strings.Repeat("g", 64), strings.Repeat("0", 66)} {
		if _, err := ParseHash(bad); err == nil {
			t.Errorf("ParseHash(%q) succeeded", bad)
		}
	}
	if !(Hash{}).IsZero() || h.IsZero() {
		t.Error("IsZero wrong")
	}
}
