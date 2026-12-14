package publicapi

import (
	"net/http"
	"strconv"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/httpx"
	"github.com/VisiOffice/sign/internal/webhook"
)

// Webhook endpoints of the key's organisation. The previous VisiSign served these to its
// dashboard session only; here an API key manages them (it already acts as its org's admin).

func webhookID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		return 0, missing("Webhook endpoint not found.")
	}
	return id, nil
}

func (s *Service) listWebhooks(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	out, err := s.hooks.List(r.Context(), a.OrgID)
	if err != nil {
		return err
	}
	httpx.JSON(w, 200, object{"webhook_endpoints": out})
	return nil
}

func (s *Service) createWebhook(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	var body struct {
		URL    string              `json:"url"`
		Events []webhook.EventType `json:"events"`
	}
	if err := readJSON(w, r, &body); err != nil {
		return err
	}
	if body.URL == "" {
		return invalid("url is required.")
	}
	out, secret, err := s.hooks.Create(r.Context(), a.OrgID, body.URL, body.Events)
	if err != nil {
		return err
	}
	httpx.JSON(w, 201, object{"webhook_endpoint": out, "signing_secret": secret})
	return nil
}

func (s *Service) getWebhook(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	id, err := webhookID(r)
	if err != nil {
		return err
	}
	e, err := s.hooks.Get(r.Context(), a.OrgID, id)
	if notFound(err) {
		return missing("Webhook endpoint not found.")
	}
	if err != nil {
		return err
	}
	httpx.JSON(w, 200, object{"webhook_endpoint": e})
	return nil
}

func (s *Service) updateWebhook(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	id, err := webhookID(r)
	if err != nil {
		return err
	}
	var changes webhook.Changes
	if err := readJSON(w, r, &changes); err != nil {
		return err
	}
	e, err := s.hooks.Update(r.Context(), a.OrgID, id, changes)
	if notFound(err) {
		return missing("Webhook endpoint not found.")
	}
	if err != nil {
		return err
	}
	httpx.JSON(w, 200, object{"webhook_endpoint": e})
	return nil
}

func (s *Service) deleteWebhook(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	id, err := webhookID(r)
	if err != nil {
		return err
	}
	if err := s.hooks.Delete(r.Context(), a.OrgID, id); notFound(err) {
		return missing("Webhook endpoint not found.")
	} else if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Service) testWebhook(w http.ResponseWriter, r *http.Request, a actor.Actor) error {
	id, err := webhookID(r)
	if err != nil {
		return err
	}
	delivery, err := s.hooks.Test(r.Context(), a.OrgID, id)
	if notFound(err) {
		return missing("Webhook endpoint not found.")
	}
	if err != nil {
		return err
	}
	httpx.JSON(w, 200, object{"message": "Test webhook queued", "delivery_id": delivery})
	return nil
}
