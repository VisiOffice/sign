package webhook

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// EventType names what happened to a signature request.
type EventType string

// The event types VisiSign sends.
const (
	EventSent      EventType = "signature_request.sent"
	EventViewed    EventType = "signature_request.viewed"
	EventSigned    EventType = "signature_request.signed"
	EventDeclined  EventType = "signature_request.declined"
	EventCompleted EventType = "signature_request.completed"
	EventExpired   EventType = "signature_request.expired"
	EventCancelled EventType = "signature_request.cancelled"
)

// EventTest is the type of a test delivery an endpoint's owner asks for. It is never a
// subscription: Valid reports false for it.
const EventTest EventType = "test"

// EventTypes lists every event type, for validating endpoint subscriptions.
var EventTypes = []EventType{
	EventSent, EventViewed, EventSigned, EventDeclined, EventCompleted, EventExpired, EventCancelled,
}

// Valid reports whether t is a known event type.
func (t EventType) Valid() bool {
	for _, e := range EventTypes {
		if t == e {
			return true
		}
	}
	return false
}

// Event is one occurrence to deliver. SignatureRequest is the API representation of the
// signature request, built by the caller, and is sent as is.
type Event struct {
	ID               string
	Type             EventType
	CreatedAt        time.Time
	SignatureRequest json.RawMessage
}

// NewEventID returns a random event id ("evt_" + 16 random bytes in hex).
func NewEventID() (string, error) { return randomID("evt_") }

// NewDeliveryID returns a random delivery id ("dlv_" + 16 random bytes in hex). Use one id per
// (event, endpoint) pair and keep it across retries, so receivers can de-duplicate.
func NewDeliveryID() (string, error) { return randomID("dlv_") }

func randomID(prefix string) (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generating id: %w", err)
	}
	return prefix + hex.EncodeToString(b), nil
}

type payloadEvent struct {
	ID        string    `json:"id"`
	Type      EventType `json:"type"`
	CreatedAt time.Time `json:"created_at"`
	// Timestamp repeats CreatedAt under the name the previous VisiSign documented.
	Timestamp time.Time `json:"timestamp"`
}

type payload struct {
	Event            payloadEvent    `json:"event"`
	SignatureRequest json.RawMessage `json:"signature_request"`
}

// Payload returns the JSON body sent for ev:
// {"event":{"id","type","created_at","timestamp"},"signature_request":{...}}.
func Payload(ev Event) ([]byte, error) {
	if ev.ID == "" {
		return nil, errors.New("building webhook payload: event id is empty")
	}
	if !ev.Type.Valid() && ev.Type != EventTest {
		return nil, fmt.Errorf("building webhook payload: unknown event type %q", ev.Type)
	}
	if !json.Valid(ev.SignatureRequest) {
		return nil, errors.New("building webhook payload: signature_request is not valid JSON")
	}
	at := ev.CreatedAt.UTC().Truncate(time.Second)
	b, err := json.Marshal(payload{
		Event:            payloadEvent{ID: ev.ID, Type: ev.Type, CreatedAt: at, Timestamp: at},
		SignatureRequest: ev.SignatureRequest,
	})
	if err != nil {
		return nil, fmt.Errorf("building webhook payload: %w", err)
	}
	return b, nil
}
