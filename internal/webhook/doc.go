// Package webhook delivers outgoing webhooks to customer endpoints.
//
// The client (Deliver, Sign, Verify, RetryDelay, CheckURL) is pure: no database, no queue.
// Service stores an organisation's endpoints and runs the dispatcher on the job queue: it reads
// new audit events (and finalize's completion outbox), renders the signature request through the
// Render function its owner supplies (internal/publicapi), and queues one delivery per event and
// endpoint, retried with RetryDelay. Receivers check requests with Verify; see README.md.
package webhook
