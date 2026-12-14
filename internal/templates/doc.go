// Package templates manages reusable signing templates with named roles and fields.
//
// Templates pin a specific document version and attach fields to roles (for example
// "Tenant" and "Landlord"). Envelopes are instantiated from a template by mapping each
// role to a concrete recipient name and email; internal/envelope creates, configures and
// optionally sends the envelope in one transaction, so a failure leaves nothing behind.
//
// Public template identifiers are prefixed with "tmpl_" at the HTTP edge. All routes
// read the caller from internal/actor and enforce strict organisation isolation
// (other organisations' identifiers return 404).
package templates
