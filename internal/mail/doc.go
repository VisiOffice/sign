// Package mail builds, queues, and delivers outgoing VisiSign emails.
//
// Callers construct emails with the typed template functions (SigningRequest, Reminder,
// SignerCompleted, AllCompleted, Declined, Voided, Expired, SignInLink, Invite) and either
// send them directly through a Transport or persist them atomically with Enqueue inside a
// database transaction so the Outbox job handler delivers them via internal/jobs.
//
// Three transports are provided: SMTPTransport (STARTTLS required for non-localhost hosts,
// implicit TLS on port 465, AUTH PLAIN only over TLS, compatible with Amazon SES SMTP),
// LogTransport (development only; logs recipient and subject, never the body), and
// MemoryTransport (for tests).
//
// Per-recipient-domain rate limiting is out of scope for this package.
package mail
