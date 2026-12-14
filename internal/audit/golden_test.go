package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite testdata/vectors.json")

const vectorsPath = "testdata/vectors.json"

// vectorFile is the published test-vector format; FORMAT.md describes it for outside verifiers.
type vectorFile struct {
	Comment  string          `json:"comment"`
	Genesis  []genesisVector `json:"genesis"`
	Events   []eventVector   `json:"events"`
	HeadSeq  int64           `json:"head_seq"`
	HeadHash Hash            `json:"head_hash"`
}

type genesisVector struct {
	EnvelopeID string `json:"envelope_id"`
	Hash       Hash   `json:"hash"`
}

type eventVector struct {
	Name      string `json:"name"`
	Event     Event  `json:"event"`
	Canonical string `json:"canonical"`
	Hash      Hash   `json:"hash"`
}

// goldenInputs are the events behind the vectors. They exercise every part of the encoding.
func goldenInputs() []struct {
	name string
	e    Event
} {
	at := time.Date(2026, 12, 13, 15, 4, 5, 6_000_000, time.UTC)
	return []struct {
		name string
		e    Event
	}{
		{"created, nil metadata", Event{ID: "0193c1a0-0000-7000-8000-000000000001", Action: ActionEnvelopeCreated,
			Actor: Actor{Kind: ActorSender, ID: "user-1"}, OccurredAt: at, IP: "192.0.2.10", UserAgent: "Mozilla/5.0 (X11; Linux x86_64)"}},
		{"sent, empty metadata, api actor", Event{ID: "0193c1a0-0000-7000-8000-000000000002", Action: ActionEnvelopeSent,
			Actor: Actor{Kind: ActorAPI, ID: "key-1"}, OccurredAt: at.Add(time.Second), Metadata: map[string]any{}}},
		{"viewed, ipv6 and escapes", Event{ID: "0193c1a0-0000-7000-8000-000000000003", Action: ActionSignerViewed,
			Actor: Actor{Kind: ActorSigner, ID: "signer-1"}, OccurredAt: at.Add(2 * time.Second), IP: "2001:db8::1",
			UserAgent: "quote\" backslash\\ tab\t nl\n ctl\x01 del\x7f slash/ lt< amp&",
			Metadata:  map[string]any{"page": 1}}},
		{"consent, unicode and key order", Event{ID: "0193c1a0-0000-7000-8000-000000000004", Action: ActionSignerConsent,
			Actor: Actor{Kind: ActorSigner, ID: "signer-1"}, OccurredAt: at.Add(3 * time.Second),
			Metadata: map[string]any{
				"\u20ac": "euro", "\r": "cr", "\ufb33": "dalet", "1": "one", "\U0001F600": "grinning",
				"\u0080": "c1", "\u00f6": "o-umlaut", "line_sep": "a\u2028b\u2029c", "name": "Zo\u00eb \u00c5ngstr\u00f6m \u674e",
				"consent_text_sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
			}}},
		{"field filled, numbers and nesting", Event{ID: "0193c1a0-0000-7000-8000-000000000005", Action: ActionFieldFilled,
			Actor: Actor{Kind: ActorSigner, ID: "signer-1"}, OccurredAt: at.Add(4 * time.Second),
			Metadata: map[string]any{
				"field_id": "f-1", "zero": 0, "neg": -42, "max": int64(maxSafeInt), "min": -maxSafeInt, "float_int": 7.0,
				"yes": true, "no": false, "nothing": nil,
				"list":   []any{1, "two", []any{}, map[string]any{}, nil},
				"nested": map[string]any{"b": map[string]any{"z": 1, "a": []string{"x", "y"}}, "a": map[string]string{"k": "v"}},
			}}},
		{"signed, sub-millisecond time", Event{ID: "0193c1a0-0000-7000-8000-000000000006", Action: ActionSignerSigned,
			Actor: Actor{Kind: ActorSigner, ID: "signer-1"}, OccurredAt: time.Date(2026, 12, 13, 10, 4, 10, 999_999_999, time.FixedZone("EST", -5*3600)),
			IP: "198.51.100.23"}},
		{"finalized, system actor", Event{ID: "0193c1a0-0000-7000-8000-000000000007", Action: ActionEnvelopeFinalized,
			Actor: Actor{Kind: ActorSystem}, OccurredAt: at.Add(time.Minute),
			Metadata: map[string]any{"signed_pdf_sha256": "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"}}},
	}
}

const goldenEnvelope = "env-golden-0001"

func buildVectors(t *testing.T) vectorFile {
	t.Helper()
	ctx := context.Background()
	s := NewMemoryStore()
	vf := vectorFile{
		Comment: "VisiSign audit chain test vectors (format v1). See internal/audit/FORMAT.md. " +
			"Regenerate only with an intentional format change: go test ./internal/audit -run Golden -update",
	}
	for _, id := range []string{goldenEnvelope, "", "\u00e9"} {
		vf.Genesis = append(vf.Genesis, genesisVector{EnvelopeID: id, Hash: GenesisHash(id)})
	}
	for _, in := range goldenInputs() {
		e, err := Append(ctx, s, goldenEnvelope, in.e)
		if err != nil {
			t.Fatalf("%s: %v", in.name, err)
		}
		c, err := canonical(e)
		if err != nil {
			t.Fatal(err)
		}
		vf.Events = append(vf.Events, eventVector{Name: in.name, Event: e, Canonical: string(c), Hash: e.Hash})
		vf.HeadSeq, vf.HeadHash = e.Seq, e.Hash
	}
	return vf
}

func marshalVectors(t *testing.T, vf vectorFile) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(vf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestGoldenVectors pins the format: the checked-in vectors must match what the code produces now,
// and must verify when read back the way a store or outside tool would read them (plain JSON).
func TestGoldenVectors(t *testing.T) {
	want := marshalVectors(t, buildVectors(t))
	if *update {
		if err := os.WriteFile(filepath.FromSlash(vectorsPath), want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(filepath.FromSlash(vectorsPath))
	if err != nil {
		t.Fatalf("reading vectors (run with -update to create): %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from what the code produces: the audit format changed. "+
			"If intended, bump the genesis prefix, update FORMAT.md and run with -update.", vectorsPath)
	}

	var vf vectorFile
	if err := json.Unmarshal(got, &vf); err != nil {
		t.Fatal(err)
	}
	for _, g := range vf.Genesis {
		if GenesisHash(g.EnvelopeID) != g.Hash {
			t.Errorf("genesis %q mismatch", g.EnvelopeID)
		}
	}
	events := make([]Event, len(vf.Events))
	for i, v := range vf.Events {
		c, err := canonical(v.Event)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		if string(c) != v.Canonical {
			t.Errorf("%s: canonical after JSON round trip\n got  %s\n want %s", v.Name, c, v.Canonical)
		}
		h, err := ComputeHash(v.Event)
		if err != nil || h != v.Hash || h != v.Event.Hash {
			t.Errorf("%s: hash %v (err %v), want %v", v.Name, h, err, v.Hash)
		}
		events[i] = v.Event
	}
	head, err := Head(events)
	if err != nil {
		t.Fatal(err)
	}
	if head.Seq != vf.HeadSeq || head.Hash != vf.HeadHash {
		t.Errorf("head = %+v, want seq %d hash %v", head, vf.HeadSeq, vf.HeadHash)
	}
}
