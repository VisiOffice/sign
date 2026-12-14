package webhook

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/httpx"
)

// Routes registers the app's webhook settings on the session-protected mux.
func (s *Service) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/webhooks", requireManager(s.list))
	mux.HandleFunc("POST /api/webhooks", requireManager(s.create))
	mux.HandleFunc("GET /api/webhooks/{id}", requireManager(s.get))
	mux.HandleFunc("PATCH /api/webhooks/{id}", requireManager(s.update))
	mux.HandleFunc("DELETE /api/webhooks/{id}", requireManager(s.remove))
	mux.HandleFunc("POST /api/webhooks/{id}/test", requireManager(s.test))
}

func requireManager(next func(http.ResponseWriter, *http.Request, string, int64) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, ok := actor.From(r.Context())
		if !ok {
			httpx.Error(w, http.StatusUnauthorized, "unauthorized", "Sign in to manage webhooks.")
			return
		}
		if a.Via != actor.ViaSession || a.UserID == "" || a.OrgID == "" || !a.CanManage() {
			httpx.Error(w, http.StatusForbidden, "forbidden", "An organization administrator session is required.")
			return
		}
		var id int64
		if raw := r.PathValue("id"); raw != "" {
			var err error
			id, err = strconv.ParseInt(raw, 10, 64)
			if err != nil || id < 1 {
				httpx.Error(w, http.StatusNotFound, "not_found", "Webhook endpoint not found.")
				return
			}
		}
		err := next(w, r, a.OrgID, id)
		switch {
		case err == nil:
			return
		case errors.Is(err, sql.ErrNoRows):
			httpx.Error(w, http.StatusNotFound, "not_found", "Webhook endpoint not found.")
		case errors.Is(err, ErrSubscription):
			httpx.Error(w, http.StatusUnprocessableEntity, "invalid_subscription", "Use a public HTTPS URL and supported events.")
		case errors.Is(err, ErrDisabled):
			httpx.Error(w, http.StatusUnprocessableEntity, "disabled", "Enable the webhook before sending a test.")
		default:
			httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not complete the webhook request.")
		}
	}
}

func (s *Service) list(w http.ResponseWriter, r *http.Request, org string, _ int64) error {
	endpoints, err := s.List(r.Context(), org)
	if err == nil {
		httpx.JSON(w, http.StatusOK, map[string]any{"webhook_endpoints": endpoints, "event_types": EventTypes})
	}
	return err
}

func (s *Service) create(w http.ResponseWriter, r *http.Request, org string, _ int64) error {
	var body struct {
		URL    string      `json:"url"`
		Events []EventType `json:"events"`
	}
	if !httpx.ReadJSON(w, r, &body) {
		return nil
	}
	endpoint, secret, err := s.Create(r.Context(), org, body.URL, body.Events)
	if err == nil {
		httpx.JSON(w, http.StatusCreated, map[string]any{"webhook_endpoint": endpoint, "signing_secret": secret})
	}
	return err
}

func (s *Service) get(w http.ResponseWriter, r *http.Request, org string, id int64) error {
	endpoint, err := s.Get(r.Context(), org, id)
	if err != nil {
		return err
	}
	deliveries, err := s.recentDeliveries(r.Context(), org, id)
	if err == nil {
		httpx.JSON(w, http.StatusOK, map[string]any{"webhook_endpoint": endpoint, "deliveries": deliveries})
	}
	return err
}

func (s *Service) update(w http.ResponseWriter, r *http.Request, org string, id int64) error {
	var changes Changes
	if !httpx.ReadJSON(w, r, &changes) {
		return nil
	}
	endpoint, err := s.Update(r.Context(), org, id, changes)
	if err == nil {
		httpx.JSON(w, http.StatusOK, map[string]any{"webhook_endpoint": endpoint})
	}
	return err
}

func (s *Service) remove(w http.ResponseWriter, r *http.Request, org string, id int64) error {
	err := s.Delete(r.Context(), org, id)
	if err == nil {
		w.WriteHeader(http.StatusNoContent)
	}
	return err
}

func (s *Service) test(w http.ResponseWriter, r *http.Request, org string, id int64) error {
	deliveryID, err := s.Test(r.Context(), org, id)
	if err == nil {
		httpx.JSON(w, http.StatusOK, map[string]any{"delivery_id": deliveryID})
	}
	return err
}
