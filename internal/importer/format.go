// Package importer reads visisign-export/1 and imports verified records by organisation.
package importer

import (
	"encoding/json"
	"time"

	"github.com/VisiOffice/sign/internal/webhook"
)

type manifest struct {
	Format     string
	Source     string
	ExportedAt time.Time `json:"exported_at"`
	Counts     map[string]int
	Files      map[string]string
}

type record struct {
	ID        string
	CreatedAt time.Time `json:"created_at"`
}

type organization struct {
	record
	Name, Slug string
}
type membership struct {
	Org  string `json:"org_id"`
	Role string
}
type user struct {
	record
	Name, Email string
	Verified    bool `json:"email_verified"`
	Memberships []membership
}
type owned struct {
	record
	Org     string `json:"org_id"`
	Creator string `json:"created_by"`
}

type fileRef struct{ File, SHA256 string }
type page struct {
	Width  float64 `json:"width"`
	Height float64 `json:"height"`
}
type documents struct {
	Original            fileRef
	Pages               []page `json:"page_sizes"`
	Signed, Certificate *fileRef
}
type signer struct {
	ID, Name, Email, Status, Role, IP string
	UserAgent                         string     `json:"user_agent"`
	ViewedAt                          *time.Time `json:"viewed_at"`
	SignedAt                          *time.Time `json:"signed_at"`
	DeclinedAt                        *time.Time `json:"declined_at"`
}
type field struct {
	ID, Type, Label string
	Signer          string `json:"signer_id"`
	Role            string `json:"role_id"`
	Page            int
	Rect            struct{ X, Y, Width, Height float64 }
	Required        bool
	Value           *string
	Mapping         *string `json:"mapping_key"`
}
type envelope struct {
	owned
	Title, Message, Status string
	Order                  string     `json:"signing_order"`
	SentAt                 *time.Time `json:"sent_at"`
	CompletedAt            *time.Time `json:"completed_at"`
	VoidedAt               *time.Time `json:"voided_at"`
	Documents              documents
	Signers                []signer
	Fields                 []field
}
type template struct {
	owned
	Name, Description string
	Order             string `json:"signing_order"`
	Documents         documents
	Roles             []struct{ ID, Name string }
	Fields            []field
}
type apiKey struct {
	owned
	Name, SHA256, Prefix, Last4 string
	LastUsed                    *time.Time `json:"last_used_at"`
	Revoked                     *time.Time `json:"revoked_at"`
}
type hook struct {
	owned
	URL, Secret string
	Events      []webhook.EventType
}
type oldEvent struct {
	Envelope string `json:"envelope_id"`
	Time     time.Time
}

// Export owns a private, verified snapshot. Close removes its temporary files.
type Export struct {
	dir       string
	manifest  manifest
	orgs      []organization
	users     []user
	envelopes []envelope
	templates []template
	keys      []apiKey
	hooks     []hook
	events    map[string][]json.RawMessage
}
