package auth

import (
	"fmt"
	"html"
	"net/http"

	"github.com/VisiOffice/sign/internal/httpx"
)

// A form without an action posts to its current URL. The token stays out of the page body.
const confirmation = `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>%[1]s</title><main><h1>%[1]s</h1><p>Account: %[2]s</p><form method="post"><button type="submit">Continue</button></form></main></html>`

func confirmPage(w http.ResponseWriter, title, account string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	fmt.Fprintf(w, confirmation, html.EscapeString(title), html.EscapeString(account))
}

func (a *Auth) confirmPost(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		noReferrer(w)
		origin := r.Header.Get("Origin")
		// Browsers can suppress Origin on a no-referrer form navigation.
		if origin != a.origin && !((origin == "" || origin == "null") && r.Header.Get("Sec-Fetch-Site") == "same-origin") {
			httpx.Error(w, http.StatusForbidden, "csrf", "same-origin confirmation required")
			return
		}
		next(w, r)
	}
}
