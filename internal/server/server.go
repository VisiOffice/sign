// Package server wires the HTTP routes: health, sign-in, the app API behind a session, the
// public API behind an API key, and the web app for everything else.
package server

import (
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/apikey"
	"github.com/VisiOffice/sign/internal/auth"
	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/config"
	"github.com/VisiOffice/sign/internal/drive"
	"github.com/VisiOffice/sign/internal/envelope"
	"github.com/VisiOffice/sign/internal/finalize"
	"github.com/VisiOffice/sign/internal/httpx"
	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/mcpserver"
	"github.com/VisiOffice/sign/internal/orgs"
	"github.com/VisiOffice/sign/internal/signing"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/templates"
	"github.com/VisiOffice/sign/internal/web"
)

// Version is set at build time with -ldflags "-X github.com/VisiOffice/sign/internal/server.Version=…".
var Version = "dev"

// Deps are everything the HTTP layer is built from. Config, DB, Auth, Envelopes and APIKeys
// are required. Queue and Blobs are carried for the features mounted on merge (signing,
// finalize, templates).
type Deps struct {
	Config *config.Config
	DB     *store.DB
	Queue  *jobs.Queue
	Blobs  blob.Store
	Logger *slog.Logger

	Auth      *auth.Auth
	Envelopes *envelope.Service
	APIKeys   *apikey.Service
	Signing   *signing.Service
	Finalize  *finalize.Service
	Templates *templates.Service
	Orgs      *orgs.Service
	Drive     *drive.Service

	// Web serves the single-page app; nil uses the embedded build (internal/web).
	Web http.Handler
}

// New returns the root handler: the routes wrapped in the middleware every request passes.
func New(d Deps) (http.Handler, error) {
	switch {
	case d.Config == nil || d.DB == nil:
		return nil, errors.New("server: Config and DB are required")
	case d.Auth == nil || d.Envelopes == nil || d.APIKeys == nil || d.Signing == nil || d.Finalize == nil || d.Templates == nil || d.Orgs == nil || d.Drive == nil:
		return nil, errors.New("server: Auth, Envelopes and APIKeys are required")
	}
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	if d.Web == nil {
		d.Web = web.Handler()
	}
	proxies, err := httpx.ParseTrustedProxies(d.Config.Server.TrustedProxies)
	if err != nil {
		return nil, err
	}

	// MCP tools for AI clients.
	tools, err := mcpserver.New(mcpserver.Deps{Envelopes: d.Envelopes, Templates: d.Templates,
		Signing: d.Signing, Finalize: d.Finalize, BaseURL: d.Config.BaseURL, Version: Version})
	if err != nil {
		return nil, err
	}
	r := newRoutes(d, tools)
	var h http.Handler = r.root
	h = limitBodies(h)
	h = securityHeaders(h)
	h = recoverPanics(d.Logger, h)
	h = accessLog(d.Logger, r.pattern, h)
	h = resolveClientIP(proxies, h)
	h = requestID(h)
	return h, nil
}

// routes holds the muxes so the access log can name the matched route pattern.
type routes struct {
	root *http.ServeMux // /up, sign-in, signing, and the SPA
	app  *http.ServeMux // the app API under /api/, behind a session
	v1   *http.ServeMux // the public API under /v1/, behind an API key
}

func newRoutes(d Deps, tools *mcpserver.Server) *routes {
	r := &routes{root: http.NewServeMux(), app: http.NewServeMux(), v1: http.NewServeMux()}

	// http.ServeMux picks the most specific pattern, which gives this precedence: /up; sign-in,
	// setup and invites (internal/auth); the signing flow; then the app API (/api/, session
	// required), the public API (/v1/, API key required) and the SPA (/).
	r.root.HandleFunc("GET /up", handleUp)
	d.Auth.Routes(r.root)
	d.Signing.PublicRoutes(r.root)  // /sign/{token} and /api/sign/*: signer session, not a user session
	d.Finalize.PublicRoutes(r.root) // /download/{token}/…: a signer's finished files, no session

	// These prefixes are never behind a session: what auth and signing do not serve is a
	// JSON 404, not a 401.
	r.root.HandleFunc("/api/auth/", apiNotFound)
	r.root.HandleFunc("/api/sign/", apiNotFound)

	d.Envelopes.Routes(r.app)
	d.APIKeys.Routes(r.app)
	d.Signing.SenderRoutes(r.app)
	d.Finalize.Routes(r.app)
	d.Templates.Routes(r.app)
	d.Orgs.Routes(r.app)
	d.Drive.Routes(r.app)
	r.app.HandleFunc("/", apiNotFound)
	r.root.Handle("/api/", d.Auth.RequireSession(r.app))

	r.v1.HandleFunc("GET /v1/ping", handlePing)
	r.v1.HandleFunc("/", apiNotFound)
	r.root.Handle("/v1/", d.APIKeys.RequireAPIKey(r.v1))
	r.root.Handle("/mcp", d.APIKeys.RequireAPIKey(tools.Handler())) // acts as the API key, never as a person

	r.root.Handle("/", d.Web)
	return r
}

// pattern names the route a request matches, for logs. It never returns the raw path, which
// may carry a token (/sign/{token}).
func (r *routes) pattern(req *http.Request) string {
	_, p := r.root.Handler(req)
	switch p {
	case "/api/":
		_, p = r.app.Handler(req)
	case "/v1/":
		_, p = r.v1.Handler(req)
	}
	if p == "" {
		return "(unmatched)"
	}
	return p
}

func handleUp(w http.ResponseWriter, _ *http.Request) {
	httpx.JSON(w, http.StatusOK, map[string]string{"status": "ok", "version": Version})
}

// handlePing lets API key holders test a key: it answers with the key's organisation.
func handlePing(w http.ResponseWriter, r *http.Request) {
	a, ok := actor.From(r.Context())
	if !ok || a.Via != actor.ViaAPIKey {
		httpx.Error(w, http.StatusUnauthorized, "unauthorized", "A valid API key is required.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]string{"org_id": a.OrgID})
}

func apiNotFound(w http.ResponseWriter, _ *http.Request) {
	httpx.Error(w, http.StatusNotFound, "not_found", "endpoint not found")
}

// NewHTTPServer returns an http.Server for h with the timeouts every listener uses.
func NewHTTPServer(h http.Handler, logger *slog.Logger) *http.Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
}
