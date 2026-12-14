package httpx

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReadJSON(t *testing.T) {
	type in struct {
		Name string `json:"name"`
	}
	cases := []struct {
		body string
		ok   bool
		code int
	}{
		{`{"name":"a"}`, true, 0},
		{`{"name":"a","x":1}`, false, 400},
		{`{"name":"a"} {}`, false, 400},
		{`{"name":`, false, 400},
		{``, false, 400},
		{`{"name":"` + strings.Repeat("a", MaxJSONBody) + `"}`, false, 413},
	}
	for _, c := range cases {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(c.body))
		var v in
		if got := ReadJSON(w, r, &v); got != c.ok {
			t.Errorf("%.20q: ok=%v want %v", c.body, got, c.ok)
		}
		if !c.ok && w.Code != c.code {
			t.Errorf("%.20q: status %d want %d", c.body, w.Code, c.code)
		}
		if !c.ok && strings.Contains(w.Body.String(), "aaaa") {
			t.Errorf("error echoes request content")
		}
	}
}

func TestError(t *testing.T) {
	w := httptest.NewRecorder()
	Error(w, 404, "not_found", "no such envelope")
	if w.Code != 404 || !strings.Contains(w.Body.String(), `"code":"not_found"`) || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("got %d %s", w.Code, w.Body.String())
	}
}
