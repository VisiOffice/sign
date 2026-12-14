package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

// Action names what happened. The set is closed: Append rejects any action not listed here, so a
// new kind of event means a new constant (and a line in FORMAT.md).
type Action string

// Actions recorded in the trail.
const (
	ActionEnvelopeCreated   Action = "envelope.created"
	ActionEnvelopeSent      Action = "envelope.sent"
	ActionEnvelopeVoided    Action = "envelope.voided"
	ActionEnvelopeExpired   Action = "envelope.expired"
	ActionEnvelopeCorrected Action = "envelope.corrected"
	ActionEnvelopeFinalized Action = "envelope.finalized"
	ActionTimestampRenewed  Action = "envelope.timestamp_renewed"
	ActionSignerViewed      Action = "signer.viewed"
	ActionSignerVerified    Action = "signer.verified"
	ActionSignerConsent     Action = "signer.consent"
	ActionSignerSigned      Action = "signer.signed"
	ActionSignerDeclined    Action = "signer.declined"
	ActionSignerReminded    Action = "signer.reminded"
	ActionFieldFilled       Action = "field.filled"
	ActionEmailDelivered    Action = "email.delivered"
)

var knownActions = map[Action]bool{
	"envelope.imported":   true,
	ActionEnvelopeCreated: true, ActionEnvelopeSent: true, ActionEnvelopeVoided: true,
	ActionEnvelopeExpired: true, ActionEnvelopeCorrected: true, ActionEnvelopeFinalized: true,
	ActionSignerViewed: true, ActionSignerVerified: true, ActionSignerConsent: true,
	ActionSignerSigned: true, ActionSignerDeclined: true, ActionSignerReminded: true,
	ActionTimestampRenewed: true, ActionFieldFilled: true, ActionEmailDelivered: true,
}

// Valid reports whether a is one of the defined actions.
func (a Action) Valid() bool { return knownActions[a] }

// ActorKind says who caused an event.
type ActorKind string

// Actor kinds.
const (
	ActorSender ActorKind = "sender"
	ActorSigner ActorKind = "signer"
	ActorSystem ActorKind = "system"
	ActorAPI    ActorKind = "api"
)

// Valid reports whether k is one of the defined actor kinds.
func (k ActorKind) Valid() bool {
	switch k {
	case ActorSender, ActorSigner, ActorSystem, ActorAPI:
		return true
	}
	return false
}

// Actor is who caused an event. ID is the user, signer or API key id; it may be empty for system.
type Actor struct {
	Kind ActorKind `json:"kind"`
	ID   string    `json:"id"`
}

// Hash is a SHA-256 digest. It encodes as lowercase hex in JSON and text.
type Hash [sha256.Size]byte

// String returns the lowercase hex form.
func (h Hash) String() string { return hex.EncodeToString(h[:]) }

// IsZero reports whether h is all zero bytes (unset).
func (h Hash) IsZero() bool { return h == Hash{} }

// MarshalText implements encoding.TextMarshaler.
func (h Hash) MarshalText() ([]byte, error) { return []byte(h.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler; it accepts exactly 64 hex digits.
func (h *Hash) UnmarshalText(b []byte) error {
	if len(b) != 2*sha256.Size {
		return fmt.Errorf("parsing hash: want %d hex digits, got %d", 2*sha256.Size, len(b))
	}
	var out Hash
	if _, err := hex.Decode(out[:], b); err != nil {
		return fmt.Errorf("parsing hash: %w", err)
	}
	*h = out
	return nil
}

// ParseHash parses 64 hex digits.
func ParseHash(s string) (Hash, error) {
	var h Hash
	err := h.UnmarshalText([]byte(s))
	return h, err
}

// Event is one entry in an envelope's audit trail. Events are never updated or deleted.
//
// Metadata values are limited to what encodes deterministically: nil, bool, string, integers
// within +/-(2^53-1) (integral float64 and json.Number values are accepted, so data decoded from JSON
// round-trips), []any, []string, map[string]any and map[string]string. See FORMAT.md.
type Event struct {
	ID         string         `json:"id"`
	EnvelopeID string         `json:"envelope_id"`
	Seq        int64          `json:"seq"`
	Action     Action         `json:"action"`
	Actor      Actor          `json:"actor"`
	OccurredAt time.Time      `json:"occurred_at"`
	IP         string         `json:"ip"`
	UserAgent  string         `json:"user_agent"`
	Metadata   map[string]any `json:"metadata"`
	PrevHash   Hash           `json:"prev_hash"`
	Hash       Hash           `json:"hash"`
}

// genesisPrefix also versions the format: an incompatible change to the encoding must change it.
const genesisPrefix = "visisign-audit-v1:"

// GenesisHash is the PrevHash of an envelope's first event: SHA-256("visisign-audit-v1:" + envelopeID).
func GenesisHash(envelopeID string) Hash {
	return sha256.Sum256([]byte(genesisPrefix + envelopeID))
}

// ComputeHash returns SHA-256(PrevHash || canonical(e)), ignoring e.Hash.
func ComputeHash(e Event) (Hash, error) {
	c, err := canonical(e)
	if err != nil {
		return Hash{}, err
	}
	h := sha256.New()
	h.Write(e.PrevHash[:])
	h.Write(c)
	var out Hash
	h.Sum(out[:0])
	return out, nil
}
