// Package server wires the HTTP routes.
package server

import (
	"encoding/json"
	"net/http"
)

// Version is set at build time with -ldflags "-X github.com/VisiOffice/sign/internal/server.Version=…".
var Version = "dev"

// New returns the root HTTP handler.
func New() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /up", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok", "version": Version})
	})
	return mux
}
