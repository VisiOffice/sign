package audit

import (
	"bytes"
	"encoding/json"
	"math"
	"testing"
	"time"
)

func encode(t *testing.T, v any) string {
	t.Helper()
	var buf bytes.Buffer
	if err := encodeValue(&buf, v, 0); err != nil {
		t.Fatalf("encodeValue(%#v): %v", v, err)
	}
	return buf.String()
}

func TestEncodeValue(t *testing.T) {
	tests := []struct {
		name string
		in   any
		want string
	}{
		{"null", nil, `null`},
		{"bools", []any{true, false}, `[true,false]`},
		{"ints", []any{0, -1, int8(-8), uint16(16), int64(maxSafeInt), -maxSafeInt}, `[0,-1,-8,16,9007199254740991,-9007199254740991]`},
		{"integral floats", []any{1.0, -0.0, float32(3), 1e15}, `[1,0,3,1000000000000000]`},
		{"json.Number", []any{json.Number("42"), json.Number("1e3"), json.Number("-7.0")}, `[42,1000,-7]`},
		{"escapes", "q\"b\\s/\b\f\n\r\t\x00\x1f\x7f", `"q\"b\\s/\b\f\n\r\t\u0000\u001f` + "\x7f" + `"`},
		{"no html or line-separator escaping", "<a>&\u2028\u2029\u00e9\U0001F600", "\"<a>&\u2028\u2029\u00e9\U0001F600\""},
		{"empty object", map[string]any{}, `{}`},
		{"string slice and map", map[string]any{"b": []string{"x"}, "a": map[string]string{"z": "1", "y": "2"}}, `{"a":{"y":"2","z":"1"},"b":["x"]}`},
		// RFC 8785 section 3.2.3 sorting example: keys ordered by UTF-16 code units.
		{"utf16 key order", map[string]any{
			"\u20ac": "Euro Sign", "\r": "Carriage Return", "\ufb33": "Hebrew Letter Dalet With Dagesh",
			"1": "One", "\U0001F600": "Emoji: Grinning Face", "\u0080": "Control", "\u00f6": "Latin Small Letter O With Diaeresis",
		}, "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\",\"\u00f6\":\"Latin Small Letter O With Diaeresis\",\"\u20ac\":\"Euro Sign\",\"\U0001F600\":\"Emoji: Grinning Face\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := encode(t, tt.in); got != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
}

func TestEncodeValueRejects(t *testing.T) {
	tests := []struct {
		name string
		in   any
	}{
		{"fraction", 1.5},
		{"NaN", math.NaN()},
		{"Inf", math.Inf(1)},
		{"int too big", int64(maxSafeInt + 1)},
		{"int too small", int64(-maxSafeInt - 1)},
		{"uint too big", uint64(1 << 60)},
		{"float too big", 1e300},
		{"fractional json.Number", json.Number("0.1")},
		{"invalid utf-8 string", "\xff"},
		{"invalid utf-8 key", map[string]any{"\xff": 1}},
		{"unsupported type", struct{}{}},
		{"time", time.Now()},
		{"nested unsupported", map[string]any{"a": []any{map[string]any{"b": 0.5}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := encodeValue(&buf, tt.in, 0); err == nil {
				t.Errorf("encodeValue(%#v) = %q, want error", tt.in, buf.String())
			}
		})
	}
}

func TestEncodeDepthLimit(t *testing.T) {
	var v any = "leaf"
	for range maxDepth + 2 {
		v = []any{v}
	}
	var buf bytes.Buffer
	if err := encodeValue(&buf, v, 0); err == nil {
		t.Fatal("deeply nested metadata encoded, want error")
	}
}

func TestCanonicalLayout(t *testing.T) {
	e := Event{
		ID: "id1", EnvelopeID: "env1", Seq: 3, Action: ActionSignerSigned,
		Actor:      Actor{Kind: ActorSigner, ID: "s1"},
		OccurredAt: time.Date(2026, 1, 2, 3, 4, 5, 678_900_000, time.FixedZone("x", 3600)),
		IP:         "192.0.2.1", UserAgent: "UA",
		PrevHash: GenesisHash("env1"),
	}
	got, err := canonical(e)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"action":"signer.signed","actor":{"id":"s1","kind":"signer"},"envelope_id":"env1","id":"id1",` +
		`"ip":"192.0.2.1","metadata":{},"occurred_at":"2026-01-02T02:04:05.678Z",` +
		`"prev_hash":"` + GenesisHash("env1").String() + `","seq":3,"user_agent":"UA"}`
	if string(got) != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	// Hash is not part of the encoding.
	e.Hash = Hash{1}
	if got2, _ := canonical(e); string(got2) != string(got) {
		t.Error("canonical encoding depends on Hash")
	}
}
