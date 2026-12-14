package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestUp(t *testing.T) {
	rec := httptest.NewRecorder()
	New().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/up", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /up = %d, want 200", rec.Code)
	}
}
