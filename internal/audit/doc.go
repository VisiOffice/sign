// Package audit records append-only, hash-chained audit events per envelope.
//
// Append adds an event under the Store's per-envelope lock, chaining it to the previous event by
// SHA-256; Verify re-checks a trail and reports the first broken link; Head gives the chain head
// printed on the completion certificate. The byte format is specified in FORMAT.md and pinned by
// testdata/vectors.json. Nothing in this package updates or deletes an event.
package audit
