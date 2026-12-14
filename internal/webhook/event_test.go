package webhook

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestPayload(t *testing.T) {
	ev := Event{
		ID:               "evt_1",
		Type:             EventCompleted,
		CreatedAt:        time.Date(2026, 12, 13, 10, 0, 0, 500, time.FixedZone("x", 3600)),
		SignatureRequest: json.RawMessage(`{"id":"sr_1","status":"completed"}`),
	}
	b, err := Payload(ev)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"event":{"id":"evt_1","type":"signature_request.completed","created_at":"2026-12-13T09:00:00Z","timestamp":"2026-12-13T09:00:00Z"},"signature_request":{"id":"sr_1","status":"completed"}}`
	if string(b) != want {
		t.Fatalf("got  %s\nwant %s", b, want)
	}

	bad := []Event{
		{ID: "", Type: EventSent, SignatureRequest: json.RawMessage(`{}`)},
		{ID: "e", Type: "signature_request.unknown", SignatureRequest: json.RawMessage(`{}`)},
		{ID: "e", Type: EventSent, SignatureRequest: json.RawMessage(`{`)},
		{ID: "e", Type: EventSent},
	}
	for i, e := range bad {
		if _, err := Payload(e); err == nil {
			t.Errorf("case %d: want error", i)
		}
	}
}

func TestEventTypes(t *testing.T) {
	if len(EventTypes) != 7 {
		t.Fatalf("got %d event types", len(EventTypes))
	}
	for _, e := range EventTypes {
		if !e.Valid() || !strings.HasPrefix(string(e), "signature_request.") {
			t.Errorf("%q", e)
		}
	}
	// "test" is sent by POST /v1/webhooks/{id}/test only: no endpoint can subscribe to it.
	if EventTest.Valid() {
		t.Error("the test event is subscribable")
	}
	if b, err := Payload(Event{ID: "evt_1", Type: EventTest, CreatedAt: time.Unix(0, 0), SignatureRequest: []byte(`{}`)}); err != nil || !strings.Contains(string(b), `"type":"test"`) {
		t.Fatalf("test payload %s %v", b, err)
	}
	a, _ := NewEventID()
	d, _ := NewDeliveryID()
	if !strings.HasPrefix(a, "evt_") || !strings.HasPrefix(d, "dlv_") || len(a) != 36 {
		t.Fatalf("ids %q %q", a, d)
	}
}
