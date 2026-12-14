package webhook

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/store"
)

// Render returns the API representation of envelope envelopeID of organisation org as it is now,
// for a webhook's signature_request. A not-found error (sql.ErrNoRows or store.ErrNotFound)
// means the envelope is gone and its events are skipped.
type Render func(ctx context.Context, org, envelopeID string) (json.RawMessage, error)

// Service stores an organisation's endpoints and delivers their events through the job queue.
// The tables are this package's own (migration 0014); envelope state is read only through
// Render and the audit trail.
type Service struct {
	db     *store.DB
	client *Client
	render Render
	policy DisablePolicy
}

// Policy disables an endpoint after ten failed attempts in a row, as the previous VisiSign
// documented.
var Policy = DisablePolicy{MaxConsecutiveFailures: 10}

// New returns a Service. A nil client is the production client (https only, public addresses).
func New(db *store.DB, client *Client, render Render) *Service {
	if client == nil {
		client = NewClient(Options{})
	}
	return &Service{db: db, client: client, render: render, policy: Policy}
}

// Subscription is an endpoint as the API presents it. The secret is shown only on creation.
type Subscription struct {
	ID           int64       `json:"id"`
	URL          string      `json:"url"`
	Events       []EventType `json:"events"`
	Enabled      bool        `json:"enabled"`
	Failures     int         `json:"consecutive_failures"`
	LastDelivery *time.Time  `json:"last_delivery_at,omitempty"`
	Created      time.Time   `json:"created_at"`
}

// ErrSubscription is an endpoint URL that is not allowed or an unknown event type.
var ErrSubscription = errors.New("invalid webhook URL or event subscription")

// ErrDisabled is a test delivery asked of a disabled endpoint.
var ErrDisabled = errors.New("webhook endpoint is disabled")

func checkEvents(events []EventType) error {
	for _, t := range events {
		if !t.Valid() {
			return ErrSubscription
		}
	}
	return nil
}

// Create adds an endpoint for org and returns it with its signing secret.
func (s *Service) Create(ctx context.Context, org, url string, events []EventType) (Subscription, string, error) {
	e := Subscription{URL: url, Events: events, Enabled: true, Created: store.Now()}
	if e.Events == nil {
		e.Events = []EventType{}
	}
	if err := checkEvents(e.Events); err != nil {
		return e, "", err
	}
	if err := s.client.CheckURL(ctx, url); err != nil {
		return e, "", ErrSubscription
	}
	secret, err := NewSecret()
	if err != nil {
		return e, "", err
	}
	raw, err := json.Marshal(e.Events)
	if err != nil {
		return e, "", err
	}
	err = s.db.QueryRowContext(ctx, `INSERT INTO webhook_endpoints(org_id,url,events,secret,created_at) VALUES(?,?,?,?,?) RETURNING id`,
		org, url, string(raw), secret, e.Created).Scan(&e.ID)
	if err != nil {
		return e, "", err
	}
	return e, secret, nil
}

const subscriptionColumns = "id,url,events,enabled,consecutive_failures,last_delivery_at,created_at"

func scanSubscription(row interface{ Scan(...any) error }) (Subscription, error) {
	var e Subscription
	var raw []byte
	err := row.Scan(&e.ID, &e.URL, &raw, &e.Enabled, &e.Failures, &e.LastDelivery, &e.Created)
	if err != nil {
		return e, err
	}
	e.Created = e.Created.UTC()
	if e.LastDelivery != nil {
		t := e.LastDelivery.UTC()
		e.LastDelivery = &t
	}
	return e, json.Unmarshal(raw, &e.Events)
}

// Get returns endpoint id of org, or sql.ErrNoRows.
func (s *Service) Get(ctx context.Context, org string, id int64) (Subscription, error) {
	return scanSubscription(s.db.QueryRowContext(ctx, "SELECT "+subscriptionColumns+" FROM webhook_endpoints WHERE org_id=? AND id=?", org, id))
}

// Changes edits an endpoint; a nil member is left as it is. Re-enabling clears the failure count.
type Changes struct {
	URL     *string      `json:"url"`
	Events  *[]EventType `json:"events"`
	Enabled *bool        `json:"enabled"`
}

// Update applies c to endpoint id of org.
func (s *Service) Update(ctx context.Context, org string, id int64, c Changes) (Subscription, error) {
	if c.URL != nil {
		if err := s.client.CheckURL(ctx, *c.URL); err != nil {
			return Subscription{}, ErrSubscription
		}
	}
	var events any
	if c.Events != nil {
		list := *c.Events
		if list == nil {
			list = []EventType{}
		}
		if err := checkEvents(list); err != nil {
			return Subscription{}, err
		}
		raw, err := json.Marshal(list)
		if err != nil {
			return Subscription{}, err
		}
		events = string(raw)
	}
	reset := c.Enabled != nil && *c.Enabled
	return scanSubscription(s.db.QueryRowContext(ctx, `UPDATE webhook_endpoints SET url=coalesce(?,url),events=coalesce(?,events),enabled=coalesce(?,enabled),
		first_failure_at=CASE WHEN ? AND NOT enabled THEN NULL ELSE first_failure_at END,
		consecutive_failures=CASE WHEN ? AND NOT enabled THEN 0 ELSE consecutive_failures END
		WHERE org_id=? AND id=? RETURNING `+subscriptionColumns, c.URL, events, c.Enabled, reset, reset, org, id))
}

// List returns org's endpoints, oldest first.
func (s *Service) List(ctx context.Context, org string) ([]Subscription, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+subscriptionColumns+" FROM webhook_endpoints WHERE org_id=? ORDER BY id", org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Subscription{}
	for rows.Next() {
		e, err := scanSubscription(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// Delete removes endpoint id of org and its pending deliveries, or is sql.ErrNoRows.
func (s *Service) Delete(ctx context.Context, org string, id int64) error {
	var deleted int64
	return s.db.QueryRowContext(ctx, `DELETE FROM webhook_endpoints WHERE org_id=? AND id=? RETURNING id`, org, id).Scan(&deleted)
}

// Test queues a test delivery to endpoint id of org and returns the delivery's id.
func (s *Service) Test(ctx context.Context, org string, id int64) (int64, error) {
	var delivery int64
	err := s.db.InTx(ctx, func(tx *store.Tx) error {
		var enabled bool
		err := tx.QueryRowContext(ctx, "SELECT enabled FROM webhook_endpoints WHERE org_id=? AND id=?", org, id).Scan(&enabled)
		if err != nil {
			return err
		}
		if !enabled {
			return ErrDisabled
		}
		ev, err := NewEventID()
		if err != nil {
			return err
		}
		delivery, err = queueEvent(ctx, tx, id, Event{ID: ev, Type: EventTest, CreatedAt: store.Now(), SignatureRequest: json.RawMessage(`{"id":"sr_test","title":"Test Event"}`)})
		return err
	})
	return delivery, err
}

// queueEvent records one event for one endpoint and schedules its first attempt. An event
// already queued for the endpoint is not queued again (0 is returned).
func queueEvent(ctx context.Context, tx *store.Tx, endpoint int64, ev Event) (int64, error) {
	key, err := NewDeliveryID()
	if err != nil {
		return 0, err
	}
	var id int64
	err = tx.QueryRowContext(ctx, `INSERT INTO webhook_deliveries(delivery_key,endpoint_id,event_id,event_type,occurred_at,request_json) VALUES(?,?,?,?,?,?)
		ON CONFLICT(endpoint_id,event_id) DO NOTHING RETURNING id`, key, endpoint, ev.ID, ev.Type, ev.CreatedAt, string(ev.SignatureRequest)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return id, scheduleAttempt(ctx, tx, id, 1, time.Time{})
}

type attemptJob struct {
	ID      int64 `json:"delivery_id"`
	Attempt int   `json:"attempt"`
}

func scheduleAttempt(ctx context.Context, tx *store.Tx, id int64, num int, at time.Time) error {
	_, err := jobs.Enqueue(ctx, tx, "webhook.deliver", attemptJob{id, num}, jobs.EnqueueOptions{RunAt: at})
	return err
}
