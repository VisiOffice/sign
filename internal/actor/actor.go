// Package actor carries who is making a request through its context.
//
// Sign-in middleware (internal/auth for people, API-key middleware for programs) sets
// the Actor; handlers read it. Packages depend on this, not on each other.
package actor

import "context"

// Via says how the caller proved who they are.
type Via string

const (
	ViaSession Via = "session" // a signed-in person (built-in account or OIDC)
	ViaAPIKey  Via = "api_key" // a program using a vsk_ key
)

// Actor is the authenticated caller of an app or API request. Signers using a signing
// link are not Actors; the signing flow has its own session.
type Actor struct {
	UserID string // empty for API keys
	OrgID  string // the organisation the request acts in
	Role   string // owner, admin or member; API keys act as admin of their org
	Via    Via
	KeyID  string // the API key's id when Via is ViaAPIKey
}

type ctxKey struct{}

// With returns a context carrying a.
func With(ctx context.Context, a Actor) context.Context {
	return context.WithValue(ctx, ctxKey{}, a)
}

// From returns the Actor in ctx, if any.
func From(ctx context.Context) (Actor, bool) {
	a, ok := ctx.Value(ctxKey{}).(Actor)
	return a, ok
}

// CanManage reports whether the actor may change organisation settings and members.
func (a Actor) CanManage() bool { return a.Role == "owner" || a.Role == "admin" }
