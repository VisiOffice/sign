// Package publicapi serves the public API, /v1, in the shape the previous VisiSign documented
// (see docs/public-api.md). It is a translation layer only: every operation goes through the
// exported Go APIs of internal/envelope, internal/templates, internal/signing and
// internal/finalize, which hold the rules. The only tables it writes are its own: api_requests
// (metadata and test mode) here, and the webhook tables through internal/webhook.
package publicapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/envelope"
	"github.com/VisiOffice/sign/internal/finalize"
	"github.com/VisiOffice/sign/internal/httpx"
	"github.com/VisiOffice/sign/internal/signing"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/templates"
	"github.com/VisiOffice/sign/internal/webhook"
)

// Options configure a Service.
type Options struct {
	// BaseURL is the public origin (config base_url). Required.
	BaseURL string
	// WebhookClient delivers webhooks; nil is the production client (https, public addresses).
	WebhookClient *webhook.Client
	// Shell is the web app build holding index.html, framed by /embed/sign; nil is the embedded build.
	Shell fs.FS
	// Logger records internal errors; nil is slog.Default.
	Logger *slog.Logger
}

// Service is the /v1 API and the embedded signing page.
type Service struct {
	db        *store.DB
	envelopes *envelope.Service
	templates *templates.Service
	signing   *signing.Service
	files     *finalize.Service
	hooks     *webhook.Service
	origin    string
	shell     fs.FS
	log       *slog.Logger
}

// New returns the public API over the feature services.
func New(db *store.DB, envelopes *envelope.Service, tmpl *templates.Service, sign *signing.Service, files *finalize.Service, o Options) (*Service, error) {
	u, err := url.Parse(o.BaseURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, errors.New("publicapi: invalid base URL")
	}
	s := &Service{db: db, envelopes: envelopes, templates: tmpl, signing: sign, files: files,
		origin: u.Scheme + "://" + strings.ToLower(u.Host), shell: o.Shell, log: o.Logger}
	if s.log == nil {
		s.log = slog.Default()
	}
	s.hooks = webhook.New(db, o.WebhookClient, s.renderWebhook)
	return s, nil
}

// Webhooks is the webhook service: register its jobs and Start it with the queue.
func (s *Service) Webhooks() *webhook.Service { return s.hooks }

type object = map[string]any

// problem is an error with its v1 status and type.
type problem struct {
	status        int
	kind, message string
}

func (p problem) Error() string { return p.message }

func invalid(msg string) error { return problem{400, "invalid_request", msg} }
func missing(msg string) error { return problem{404, "not_found", msg} }
func conflict(msg string) error {
	return problem{409, "conflict", msg}
}
func validation(msg string) error { return envelope.ValidationError(msg) }

func notFound(err error) bool {
	return errors.Is(err, sql.ErrNoRows) || errors.Is(err, store.ErrNotFound)
}

// writeError answers with the v1 error shape {"error":{"type","message"[,"details"]}}.
func (s *Service) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var p problem
	var ev envelope.ValidationError
	var es envelope.StateError
	var tv templates.ValidationError
	var ts templates.StateError
	switch {
	case errors.As(err, &p):
	case errors.As(err, &ev), errors.As(err, &es), errors.As(err, &tv), errors.As(err, &ts),
		errors.Is(err, webhook.ErrSubscription), errors.Is(err, webhook.ErrDisabled):
		httpx.JSON(w, 422, object{"error": object{"type": "validation_error", "message": "Validation failed.", "details": []string{err.Error()}}})
		return
	case notFound(err):
		p = problem{404, "not_found", "Resource not found."}
	default:
		s.log.ErrorContext(r.Context(), "public API request failed", "pattern", r.Pattern, "err", err)
		p = problem{500, "internal_error", "Could not complete the request."}
	}
	writeProblem(w, p)
}

func writeProblem(w http.ResponseWriter, p problem) {
	httpx.JSON(w, p.status, object{"error": object{"type": p.kind, "message": p.message}})
}

var unauthorized = problem{401, "unauthorized", "Invalid or missing API key."}

// Authenticate runs requireKey (apikey.Service.RequireAPIKey) in front of next and answers its
// refusals in the v1 error shape. requireKey is the only key check; this changes the body only.
func Authenticate(requireKey func(http.Handler) http.Handler, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		passed := false
		refused := &refusal{header: w.Header()}
		requireKey(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			passed = true
			next.ServeHTTP(w, r)
		})).ServeHTTP(refused, r)
		if passed {
			return
		}
		if refused.status == http.StatusUnauthorized {
			writeProblem(w, unauthorized)
			return
		}
		writeProblem(w, problem{500, "internal_error", "Could not authenticate the request."})
	})
}

// refusal records the status of a response the key middleware wrote and drops its body; its
// headers (WWW-Authenticate) go to the real response.
type refusal struct {
	header http.Header
	status int
}

func (f *refusal) Header() http.Header { return f.header }
func (f *refusal) WriteHeader(status int) {
	if f.status == 0 {
		f.status = status
	}
}
func (f *refusal) Write(b []byte) (int, error) {
	f.WriteHeader(http.StatusOK)
	return len(b), nil
}

type route func(http.ResponseWriter, *http.Request, actor.Actor) error

// Routes installs /v1 on mux. Mount mux behind Authenticate(apikey.RequireAPIKey).
func (s *Service) Routes(mux *http.ServeMux) {
	handle := func(pattern string, h route) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			a, ok := actor.From(r.Context())
			if !ok || a.Via != actor.ViaAPIKey || a.KeyID == "" || a.OrgID == "" {
				writeProblem(w, unauthorized)
				return
			}
			r = r.WithContext(envelope.WithClientIP(r.Context(), httpx.ClientIP(r)))
			if err := h(w, r, a); err != nil {
				s.writeError(w, r, err)
			}
		})
	}
	handle("GET /v1/signature_requests", s.list)
	handle("POST /v1/signature_requests", s.create)
	handle("POST /v1/signature_requests/send_with_template", s.sendTemplate)
	handle("GET /v1/signature_requests/{id}", s.get)
	handle("POST /v1/signature_requests/{id}/correct", s.correct)
	handle("POST /v1/signature_requests/{id}/cancel", s.cancel)
	handle("POST /v1/signature_requests/{id}/remind", s.remind)
	handle("GET /v1/signature_requests/{id}/files", s.download)
	handle("GET /v1/signature_requests/{id}/signers/{signer}/signing_url", s.signingURL)
	handle("GET /v1/templates", s.listTemplates)
	handle("GET /v1/templates/{id}", s.getTemplate)
	handle("GET /v1/webhooks", s.listWebhooks)
	handle("POST /v1/webhooks", s.createWebhook)
	handle("GET /v1/webhooks/{id}", s.getWebhook)
	handle("PATCH /v1/webhooks/{id}", s.updateWebhook)
	handle("DELETE /v1/webhooks/{id}", s.deleteWebhook)
	handle("POST /v1/webhooks/{id}/test", s.testWebhook)
	mux.HandleFunc("/v1/", func(w http.ResponseWriter, r *http.Request) {
		writeProblem(w, problem{404, "not_found", "Resource not found."})
	})
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) error {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, httpx.MaxJSONBody))
	if err != nil || json.Unmarshal(raw, v) != nil {
		return invalid("Invalid request body.")
	}
	return nil
}

// publicID returns the internal id of a prefixed path value, or a 404 problem.
func publicID(r *http.Request, name, prefix, what string) (string, error) {
	id, ok := strings.CutPrefix(r.PathValue(name), prefix)
	if !ok || id == "" || strings.ContainsAny(id, "/\\") {
		return "", missing(what + " not found.")
	}
	return id, nil
}

type pagination struct {
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	TotalPages int `json:"total_pages"`
	TotalCount int `json:"total_count"`
}

func page(r *http.Request) (pagination, error) {
	p := pagination{Page: 1, PerPage: 20}
	for k, d := range map[string]*int{"page": &p.Page, "per_page": &p.PerPage} {
		if raw := r.URL.Query().Get(k); raw != "" {
			v, err := strconv.Atoi(raw)
			if err != nil || v < 1 || v > math.MaxInt32 {
				return p, invalid("Invalid pagination parameter.")
			}
			*d = v
		}
	}
	p.PerPage = min(p.PerPage, 100)
	return p, nil
}

func (p *pagination) total(n int) {
	p.TotalCount = n
	p.TotalPages = (n + p.PerPage - 1) / p.PerPage
}

// renderWebhook is the signature_request of a webhook: the GET representation, read for the
// envelope's organisation by the dispatcher.
func (s *Service) renderWebhook(ctx context.Context, org, id string) (json.RawMessage, error) {
	v, err := s.request(ctx, actor.Actor{OrgID: org}, id)
	if err != nil {
		return nil, err
	}
	return json.Marshal(v)
}
