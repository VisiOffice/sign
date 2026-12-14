// Package webhook signs, delivers and safety-checks outgoing webhooks to customer endpoints.
//
// It is pure: it holds no state and knows nothing about the database or the job queue. Callers
// store endpoints and deliveries, call Deliver for each attempt, and use RetryDelay and
// ShouldDisable to decide what happens next. Receivers check requests with Verify; see README.md.
package webhook
