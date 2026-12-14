package mcpserver

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/envelope"
	"github.com/VisiOffice/sign/internal/finalize"
	"github.com/VisiOffice/sign/internal/httpx"
	"github.com/VisiOffice/sign/internal/signing"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/templates"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// maxUploadBytes matches internal/envelope's 25 MiB document upload cap.
const maxUploadBytes = 25 << 20

// maxRequestBodyBytes allows a 25 MiB base64-encoded PDF (~33.4 MiB) plus JSON framing.
const maxRequestBodyBytes = 36 << 20

// Deps are the VisiSign services and settings the MCP server delegates to.
type Deps struct {
	Envelopes *envelope.Service
	Templates *templates.Service
	Signing   *signing.Service
	Finalize  *finalize.Service
	BaseURL   string // public URL of the VisiSign app, e.g. "https://sign.example.com"
	Version   string // optional server version reported in MCP initialize (defaults to "dev")
}

// Server serves VisiSign's MCP tools over Streamable HTTP.
type Server struct {
	envelopes *envelope.Service
	templates *templates.Service
	signing   *signing.Service
	finalize  *finalize.Service
	baseURL   string

	mcpServer   *mcp.Server
	httpHandler http.Handler
}

// New constructs an MCP server wired to VisiSign's domain services.
func New(d Deps) (*Server, error) {
	if d.Envelopes == nil || d.Templates == nil || d.Signing == nil || d.Finalize == nil {
		return nil, errors.New("mcpserver: Envelopes, Templates, Signing and Finalize are required")
	}
	baseURL, err := parseBaseURL(d.BaseURL)
	if err != nil {
		return nil, err
	}
	version := strings.TrimSpace(d.Version)
	if version == "" {
		version = "dev"
	}
	// SDK diagnostics may include caller-supplied protocol data.
	logger := slog.New(slog.DiscardHandler)

	s := &Server{
		envelopes: d.Envelopes,
		templates: d.Templates,
		signing:   d.Signing,
		finalize:  d.Finalize,
		baseURL:   strings.TrimRight(baseURL.String(), "/"),
	}

	s.mcpServer = mcp.NewServer(&mcp.Implementation{
		Name:    "visisign",
		Title:   "VisiSign",
		Version: version,
	}, &mcp.ServerOptions{
		Logger: logger,
		Instructions: "VisiSign e-signing MCP server. " +
			"Tools that send real emails to real people (send_signature_request, send_from_template, " +
			"remind_signer, resend_signature_request, correct_signature_request, cancel_signature_request) clearly note this in " +
			"their descriptions; confirm with the user before calling them. " +
			"All IDs use prefixed public forms: sr_ (signature requests), sig_ (signers), tmpl_ (templates).",
	})

	s.mcpServer.AddReceivingMiddleware(safeToolErrors)
	s.registerRequestTools()
	s.registerTemplateTools()
	s.registerSigningTools()

	getServer := func(*http.Request) *mcp.Server { return s.mcpServer }
	opts := mcp.StreamableHTTPOptions{
		Stateless:           true,
		JSONResponse:        true,
		MaxRequestBodyBytes: maxRequestBodyBytes,
		Logger:              logger,
	}
	standard := mcp.NewStreamableHTTPHandler(getServer, &opts)
	// A reverse proxy may forward the configured public Host over loopback.
	// Keep the SDK's localhost checks for every other Host.
	opts.DisableLocalhostProtection = true
	public := mcp.NewStreamableHTTPHandler(getServer, &opts)
	s.httpHandler = s.wrapHTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(r.Host, baseURL.Host) {
			public.ServeHTTP(w, r)
			return
		}
		standard.ServeHTTP(w, r)
	}))
	return s, nil
}

// Handler returns the Streamable HTTP handler for /mcp.
// Mount it behind apikey.RequireAPIKey so the authenticated actor is present in ctx.
func (s *Server) Handler() http.Handler {
	return s.httpHandler
}

// Routes registers the MCP Streamable HTTP endpoint at "/mcp" on mux.
func (s *Server) Routes(mux *http.ServeMux) {
	mux.Handle("/mcp", s.httpHandler)
}

func (s *Server) wrapHTTP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a, ok := actor.From(r.Context())
		if !ok || !validActor(a) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			httpx.Error(w, http.StatusUnauthorized, "unauthorized", "A valid API key is required.")
			return
		}
		w = &securityHeaderWriter{ResponseWriter: w}

		ctx := envelope.WithClientIP(r.Context(), httpx.ClientIP(r))
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// securityHeaderWriter ensures Cache-Control: no-store and Referrer-Policy: no-referrer
// cannot be overwritten by the underlying transport (which otherwise sets no-cache).
type securityHeaderWriter struct {
	http.ResponseWriter
	wrote bool
}

func (w *securityHeaderWriter) apply() {
	if w.wrote {
		return
	}
	w.wrote = true
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

func (w *securityHeaderWriter) WriteHeader(code int) {
	w.apply()
	w.ResponseWriter.WriteHeader(code)
}

func (w *securityHeaderWriter) Write(p []byte) (int, error) {
	w.apply()
	return w.ResponseWriter.Write(p)
}

func (w *securityHeaderWriter) Flush() {
	w.apply()
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *securityHeaderWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func validActor(a actor.Actor) bool {
	return a.Via == actor.ViaAPIKey && a.KeyID != "" && a.OrgID != "" && a.UserID == ""
}

func addTool[In any](s *Server, tool *mcp.Tool, run func(context.Context, actor.Actor, In) (*mcp.CallToolResult, any, error)) {
	mcp.AddTool(s.mcpServer, tool, func(ctx context.Context, _ *mcp.CallToolRequest, in In) (*mcp.CallToolResult, any, error) {
		a, ok := actor.From(ctx)
		if !ok || !validActor(a) {
			return nil, nil, toolError("authentication required")
		}
		return run(ctx, a, in)
	})
}

func parseBaseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("mcpserver: BaseURL must be an absolute http(s) URL")
	}
	return u, nil
}

func boolPtr(v bool) *bool { return &v }

// toolError contains only messages safe to return to a client.
type toolError string

func (e toolError) Error() string { return string(e) }

// The SDK validates arguments before running a tool and its errors can quote
// input values and property names. Only pass through our own tool messages.
func safeToolErrors(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		result, err := next(ctx, method, req)
		if method != "tools/call" {
			return result, err
		}
		if err != nil {
			var wire *jsonrpc.Error
			if errors.As(err, &wire) {
				return nil, &jsonrpc.Error{Code: wire.Code, Message: "invalid tool call"}
			}
			return nil, errors.New("could not complete tool call")
		}
		if r, ok := result.(*mcp.CallToolResult); ok && r.IsError {
			if _, safe := r.GetError().(toolError); !safe {
				r = &mcp.CallToolResult{}
				r.SetError(toolError("invalid tool arguments; check the tool's input schema"))
				return r, nil
			}
		}
		return result, nil
	}
}

// Service errors may contain caller input, including access codes or bearer URLs.
func domainError(err error, notFound string) error {
	var envBad envelope.ValidationError
	var envState envelope.StateError
	var tmplBad templates.ValidationError
	var tmplState templates.StateError
	switch {
	case err == nil:
		return nil
	case errors.Is(err, sql.ErrNoRows), errors.Is(err, store.ErrNotFound):
		if notFound == "" {
			return toolError("resource not found")
		}
		return toolError(notFound)
	case errors.Is(err, envelope.ErrNoSender):
		return toolError("the API key's creator must be an active member of this organisation with a verified email to prepare a self-sign request")
	case errors.Is(err, blob.ErrIntegrity):
		return toolError("document integrity check failed")
	case errors.As(err, &envBad):
		return toolError("invalid signature request; check the document, recipients, fields and options")
	case errors.As(err, &tmplBad):
		return toolError("invalid template arguments; check the template ID, role mappings and options")
	case errors.As(err, &envState), errors.As(err, &tmplState):
		return toolError("operation unavailable in the current state")
	default:
		return toolError("could not complete the request")
	}
}

func parsePublicID(raw, prefix, label string) (string, error) {
	id, ok := strings.CutPrefix(strings.TrimSpace(raw), prefix)
	if !ok || id == "" {
		return "", toolError(label + " not found")
	}
	return id, nil
}
