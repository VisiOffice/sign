package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// maxSafeInt is the largest integer every JSON implementation represents exactly (2^53-1).
const maxSafeInt = 1<<53 - 1

// maxDepth bounds nesting in Metadata.
const maxDepth = 32

// timeLayout is the canonical OccurredAt form: UTC, millisecond precision.
const timeLayout = "2006-01-02T15:04:05.000Z"

// canonical returns the deterministic encoding of e without its Hash: RFC 8785 (JCS) JSON of the
// object described in FORMAT.md. Values are restricted so that every JCS implementation agrees.
func canonical(e Event) ([]byte, error) {
	t := e.OccurredAt.UTC()
	if t.Year() < 1 || t.Year() > 9999 {
		return nil, fmt.Errorf("encoding event: occurred_at year %d out of range", t.Year())
	}
	meta := e.Metadata
	if meta == nil {
		meta = map[string]any{}
	}
	obj := map[string]any{
		"id":          e.ID,
		"envelope_id": e.EnvelopeID,
		"seq":         e.Seq,
		"action":      string(e.Action),
		"actor":       map[string]any{"kind": string(e.Actor.Kind), "id": e.Actor.ID},
		"occurred_at": t.Format(timeLayout),
		"ip":          e.IP,
		"user_agent":  e.UserAgent,
		"metadata":    meta,
		"prev_hash":   e.PrevHash.String(),
	}
	var buf bytes.Buffer
	if err := encodeValue(&buf, obj, 0); err != nil {
		return nil, fmt.Errorf("encoding event: %w", err)
	}
	return buf.Bytes(), nil
}

// checkMetadata reports whether m can be encoded canonically.
func checkMetadata(m map[string]any) error {
	var buf bytes.Buffer
	return encodeValue(&buf, m, 1) // metadata sits one level inside the event
}

func encodeValue(buf *bytes.Buffer, v any, depth int) error {
	if depth > maxDepth {
		return errors.New("metadata nested too deeply")
	}
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		return encodeString(buf, x)
	case int:
		return encodeInt(buf, int64(x))
	case int8:
		return encodeInt(buf, int64(x))
	case int16:
		return encodeInt(buf, int64(x))
	case int32:
		return encodeInt(buf, int64(x))
	case int64:
		return encodeInt(buf, x)
	case uint:
		return encodeUint(buf, uint64(x))
	case uint8:
		return encodeUint(buf, uint64(x))
	case uint16:
		return encodeUint(buf, uint64(x))
	case uint32:
		return encodeUint(buf, uint64(x))
	case uint64:
		return encodeUint(buf, x)
	case float32:
		return encodeFloat(buf, float64(x))
	case float64:
		return encodeFloat(buf, x)
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return encodeInt(buf, i)
		}
		f, err := x.Float64()
		if err != nil {
			return fmt.Errorf("number %q: %w", string(x), err)
		}
		return encodeFloat(buf, f)
	case []any:
		buf.WriteByte('[')
		for i, el := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encodeValue(buf, el, depth+1); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case []string:
		buf.WriteByte('[')
		for i, el := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encodeString(buf, el); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		return encodeObject(buf, x, func(k string) error { return encodeValue(buf, x[k], depth+1) })
	case map[string]string:
		return encodeObject(buf, x, func(k string) error { return encodeString(buf, x[k]) })
	default:
		return fmt.Errorf("unsupported metadata value of type %T", v)
	}
	return nil
}

func encodeObject[V any](buf *bytes.Buffer, m map[string]V, value func(k string) error) error {
	keys := make([]string, 0, len(m))
	for k := range m {
		if !utf8.ValidString(k) {
			return errors.New("object key is not valid UTF-8")
		}
		keys = append(keys, k)
	}
	slices.SortFunc(keys, compareUTF16)
	buf.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := encodeString(buf, k); err != nil {
			return err
		}
		buf.WriteByte(':')
		if err := value(k); err != nil {
			return err
		}
	}
	buf.WriteByte('}')
	return nil
}

// compareUTF16 orders strings by their UTF-16 code units, as RFC 8785 section 3.2.3 requires.
func compareUTF16(a, b string) int {
	return slices.Compare(utf16.Encode([]rune(a)), utf16.Encode([]rune(b)))
}

func encodeInt(buf *bytes.Buffer, i int64) error {
	if i > maxSafeInt || i < -maxSafeInt {
		return fmt.Errorf("integer %d outside +/-(2^53-1)", i)
	}
	buf.WriteString(strconv.FormatInt(i, 10))
	return nil
}

func encodeUint(buf *bytes.Buffer, u uint64) error {
	if u > maxSafeInt {
		return fmt.Errorf("integer %d outside +/-(2^53-1)", u)
	}
	buf.WriteString(strconv.FormatUint(u, 10))
	return nil
}

func encodeFloat(buf *bytes.Buffer, f float64) error {
	if math.IsNaN(f) || math.IsInf(f, 0) || f != math.Trunc(f) {
		return fmt.Errorf("number %v is not an integer (store fractions as strings)", f)
	}
	if math.Abs(f) > maxSafeInt {
		return fmt.Errorf("number %v outside +/-(2^53-1)", f)
	}
	return encodeInt(buf, int64(f)) // -0 becomes 0, as in JCS
}

// encodeString writes s as ECMAScript JSON.stringify does (RFC 8785 section 3.2.2.2): only '"',
// '\\' and control characters are escaped; everything else, including U+2028 and '<', is literal.
func encodeString(buf *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return errors.New("string is not valid UTF-8")
	}
	const hexDigits = "0123456789abcdef"
	buf.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if c < 0x20 {
				buf.WriteString(`\u00`)
				buf.WriteByte(hexDigits[c>>4])
				buf.WriteByte(hexDigits[c&0xf])
			} else {
				buf.WriteByte(c)
			}
		}
	}
	buf.WriteByte('"')
	return nil
}

// normalizeTime returns t in UTC truncated to milliseconds, the precision the encoding keeps.
func normalizeTime(t time.Time) time.Time {
	return t.UTC().Truncate(time.Millisecond)
}
