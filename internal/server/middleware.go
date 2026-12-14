package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/VisiOffice/sign/internal/httpx"
)

// Request body limits. Handlers may apply tighter ones (httpx.ReadJSON reads at most 1 MiB).
const (
	defaultBodyLimit = 2 << 20
	uploadBodyLimit  = 32 << 20 // documents are capped at 25 MiB by internal/envelope
	mcpBodyLimit     = 36 << 20 // a 25 MiB PDF as base64 inside a JSON-RPC message
)

// apiCSP is the Content-Security-Policy of every response that is not the web app (which sets
// its own, see internal/web): nothing may load or frame it.
const apiCSP = "default-src 'none'; frame-ancestors 'none'"

type requestIDKey struct{}

// RequestID returns the id the server gave the request, or "".
func RequestID(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

// requestID gives every request a random id, returned in X-Request-Id and written to the
// access log. An id sent by the client is ignored: it could be used to forge log lines.
func requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b [12]byte
		_, _ = rand.Read(b[:])
		id := hex.EncodeToString(b[:])
		w.Header().Set("X-Request-Id", id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), requestIDKey{}, id)))
	})
}

// resolveClientIP works out the client's address (see httpx.TrustedProxies), puts it on the
// context for httpx.ClientIP, and rewrites RemoteAddr to it so code that reads RemoteAddr
// (rate limits, session and audit records) sees the client, not the proxy.
func resolveClientIP(proxies httpx.TrustedProxies, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := proxies.Resolve(r)
		r = r.WithContext(httpx.WithClientIP(r.Context(), ip))
		if ip.IsValid() {
			var port uint16
			if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
				port = ap.Port()
			}
			r.RemoteAddr = netip.AddrPortFrom(ip, port).String()
		}
		next.ServeHTTP(w, r)
	})
}

// statusWriter records the status and size of a response.
type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (s *statusWriter) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	n, err := s.ResponseWriter.Write(b)
	s.bytes += int64(n)
	return n, err
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// accessLog writes one line per request. It names the matched route pattern, never the raw
// path or query string: those can carry tokens (/sign/{token}, /auth/link?token=…,
// /setup?token=…).
func accessLog(logger *slog.Logger, pattern func(*http.Request) string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		defer func() {
			status := sw.status
			if status == 0 {
				status = http.StatusOK
			}
			level := slog.LevelInfo
			if status >= 500 {
				level = slog.LevelWarn
			}
			logger.LogAttrs(r.Context(), level, "http request",
				slog.String("request_id", RequestID(r.Context())),
				slog.String("method", r.Method),
				slog.String("route", pattern(r)),
				slog.Int("status", status),
				slog.Int64("bytes", sw.bytes),
				slog.Int64("duration_ms", time.Since(start).Milliseconds()),
				slog.String("ip", httpx.ClientIP(r)),
			)
		}()
		next.ServeHTTP(sw, r)
	})
}

// recoverPanics turns a handler panic into a logged error and a 500 JSON response.
func recoverPanics(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusWriter{ResponseWriter: w}
		defer func() {
			v := recover()
			if v == nil {
				return
			}
			if v == http.ErrAbortHandler {
				panic(v)
			}
			// The panic value is logged by type only: it could hold request data.
			logger.ErrorContext(r.Context(), "handler panic",
				"request_id", RequestID(r.Context()), "panic_type", fmt.Sprintf("%T", v))
			if sw.status != 0 {
				return // too late to change the response
			}
			httpx.Error(sw, http.StatusInternalServerError, "internal_error", "something went wrong")
		}()
		next.ServeHTTP(sw, r)
	})
}

// noReferrerPath reports whether a path may carry a token in its URL or leads to a page that
// handles one: such responses send no Referer onwards.
func noReferrerPath(p string) bool {
	for _, prefix := range []string{"/sign", "/embed/sign", "/api/sign", "/auth", "/api/auth", "/setup"} {
		if p == prefix || strings.HasPrefix(p, prefix+"/") {
			return true
		}
	}
	return false
}

// securityHeaders sets the headers every response carries. Content-Security-Policy defaults
// to the API policy; the web app replaces it with its own. Referrer-Policy is forced to
// no-referrer on token-carrying paths even if a handler set something else.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", apiCSP)
		if noReferrerPath(r.URL.Path) {
			h.Set("Referrer-Policy", "no-referrer")
			w = &forceHeaders{ResponseWriter: w, set: map[string]string{"Referrer-Policy": "no-referrer"}}
		} else {
			h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		}
		next.ServeHTTP(w, r)
	})
}

// forceHeaders re-applies headers just before the response is written.
type forceHeaders struct {
	http.ResponseWriter
	set   map[string]string
	wrote bool
}

func (f *forceHeaders) apply() {
	if f.wrote {
		return
	}
	f.wrote = true
	for k, v := range f.set {
		f.ResponseWriter.Header().Set(k, v)
	}
}

func (f *forceHeaders) WriteHeader(code int) { f.apply(); f.ResponseWriter.WriteHeader(code) }

func (f *forceHeaders) Write(b []byte) (int, error) { f.apply(); return f.ResponseWriter.Write(b) }

func (f *forceHeaders) Unwrap() http.ResponseWriter { return f.ResponseWriter }

// limitBodies caps request bodies: uploads get uploadBodyLimit, everything else
// defaultBodyLimit. A body declared larger is refused before it is read.
func limitBodies(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body == nil || r.Body == http.NoBody {
			next.ServeHTTP(w, r)
			return
		}
		limit := int64(defaultBodyLimit)
		if isUpload(r) {
			limit = uploadBodyLimit
		}
		if r.URL.Path == "/mcp" {
			limit = mcpBodyLimit
		}
		if r.ContentLength > limit {
			httpx.Error(w, http.StatusRequestEntityTooLarge, "too_large", "request body is too large")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		next.ServeHTTP(w, r)
	})
}

// isUpload reports whether a request may carry a document.
func isUpload(r *http.Request) bool {
	if r.Method != http.MethodPost && r.Method != http.MethodPut && r.Method != http.MethodPatch {
		return false
	}
	p := r.URL.Path
	return p == "/api/documents" || p == "/api/envelopes" ||
		strings.HasPrefix(p, "/api/templates") || strings.HasPrefix(p, "/v1/")
}
