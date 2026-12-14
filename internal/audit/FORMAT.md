# VisiSign audit chain format, version 1

Each envelope has its own audit trail: a list of events numbered `seq` = 1, 2, 3, ... with no gaps.
Every event carries the SHA-256 of the event before it, so changing, removing, inserting or
reordering any event breaks the chain at that point. This document is enough to re-check a trail
without VisiSign's code. Test vectors: `testdata/vectors.json`.

## Fields

| Field | Type | Meaning |
|---|---|---|
| `id` | string | event id (VisiSign generates UUIDv7) |
| `envelope_id` | string | the envelope this trail belongs to |
| `seq` | integer | 1 for the first event, then +1 each event |
| `action` | string | one of the actions below |
| `actor` | object | `{"kind": "sender" \| "signer" \| "system" \| "api", "id": string}`; `id` may be `""` |
| `occurred_at` | string | UTC time, always `YYYY-MM-DDTHH:MM:SS.mmmZ` (exactly three fraction digits) |
| `ip` | string | client IP, `""` when there is none |
| `user_agent` | string | client User-Agent, `""` when there is none |
| `metadata` | object | action-specific details; `{}` when there are none |
| `prev_hash` | string | 64 lowercase hex digits: the previous event's `hash`, or the genesis hash |
| `hash` | string | 64 lowercase hex digits: this event's hash |

Actions: `envelope.created`, `envelope.sent`, `envelope.voided`, `envelope.expired`,
`envelope.corrected`, `envelope.finalized`, `envelope.timestamp_renewed`, `signer.viewed`, `signer.verified`, `signer.consent`,
`signer.signed`, `signer.declined`, `signer.reminded`, `field.filled`, `email.delivered`.
New actions may be added; a verifier should not reject an event for an action it does not know.

## Genesis

The first event's `prev_hash` is

    SHA-256( UTF-8("visisign-audit-v1:" + envelope_id) )

The prefix is also the format version. Any incompatible change to this document changes it.

## Canonical encoding

The bytes that are hashed are the [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) (JSON
Canonicalization Scheme, JCS) serialization of this object, which is the event without `hash`:

    {"action", "actor": {"id", "kind"}, "envelope_id", "id", "ip", "metadata",
     "occurred_at", "prev_hash", "seq", "user_agent"}

All ten members are always present, with the values in the table above (`occurred_at` in the exact
string form given there, `prev_hash` as lowercase hex, `metadata` as `{}` when empty or absent).

VisiSign restricts values so that any correct JCS implementation produces the same bytes:

- Numbers are integers between -(2^53-1) and 2^53-1, written in plain decimal (`-0` is `0`).
  Fractions, NaN and infinities are not allowed; store them as strings.
- Metadata values are only null, true, false, numbers as above, strings, arrays and objects of the same,
  nested no more than 31 levels inside `metadata`.
- Strings are valid UTF-8.

The JCS rules that matter, in short:

- No whitespace anywhere.
- Object members sorted by key, comparing keys as sequences of UTF-16 code units (so U+1F600,
  which is the surrogate pair D83D DE00, sorts before U+FB33). Applies at every level.
- Strings: `"` becomes `\"`, `\` becomes `\\`; U+0008, U+0009, U+000A, U+000C, U+000D become `\b`,
  `\t`, `\n`, `\f`, `\r`; other code points below U+0020 become `\u00xx` with lowercase hex. Every
  other character, including `/`, `<`, `&`, U+007F, U+2028 and U+2029, is written as itself in UTF-8.

## Hash

    hash = SHA-256( prev_hash_bytes || canonical_bytes )

where `prev_hash_bytes` is the 32 raw bytes of `prev_hash` (not its hex) and `||` is concatenation.

## Verifying a trail

Take all of the envelope's events ordered by `seq`. With `prev` = the genesis hash, for each event
at position i (from 1):

1. `envelope_id` equals the first event's; `seq` equals i (a gap, duplicate or reorder fails here).
2. `prev_hash` equals `prev`.
3. Recompute `hash` as above; it must equal the stored `hash`.
4. Set `prev` to `hash`.

The last event's `seq` and `hash` are the chain head. VisiSign prints the head on the completion
certificate, which the PDF seal covers. A trail that verifies can still have lost events from its end;
compare its head with the certificate's to rule that out.

## Test vectors

`testdata/vectors.json` holds genesis hashes for a few envelope ids and a seven-event chain that
covers escapes, non-ASCII keys in UTF-16 order, nesting, the number limits and time rounding. For
each event it gives the event as stored, the exact canonical string and the hash. The event's own
`occurred_at` there is JSON from Go's encoder and may omit trailing zeros in the fraction; the
canonical string always has three digits. The vectors are checked by the package tests, so a
change to the format cannot go unnoticed.
