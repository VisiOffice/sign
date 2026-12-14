package webhook

import (
	"context"
	"time"
)

type deliverySummary struct {
	ID           int64      `json:"id"`
	EventType    EventType  `json:"event_type"`
	Status       string     `json:"status"`
	Attempts     int        `json:"attempts"`
	ResponseCode *int       `json:"response_code"`
	OccurredAt   time.Time  `json:"occurred_at"`
	AttemptedAt  *time.Time `json:"attempted_at"`
}

// Only project delivery metadata and the latest attempt. A zero status means that
// the attempt received no HTTP response (e.g. a connection timeout).
func (s *Service) recentDeliveries(ctx context.Context, org string, id int64) ([]deliverySummary, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT d.id, d.event_type, d.attempts, d.occurred_at,
		a.started_at, NULLIF(a.http_status, 0),
		CASE
			WHEN d.finished AND a.http_status BETWEEN 200 AND 299 THEN 'delivered'
			WHEN d.finished THEN 'failed'
			WHEN d.attempts > 0 AND a.duration_ms IS NULL THEN 'in_progress'
			WHEN NOT e.enabled THEN 'paused'
			WHEN d.attempts > 0 THEN 'retrying'
			ELSE 'queued'
		END
		FROM webhook_deliveries d JOIN webhook_endpoints e ON e.id = d.endpoint_id
		LEFT JOIN webhook_attempts a ON a.delivery_id = d.id AND a.attempt = d.attempts
		WHERE e.org_id = ? AND e.id = ?
		ORDER BY d.occurred_at DESC, d.id DESC LIMIT 20`, org, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []deliverySummary{}
	for rows.Next() {
		var d deliverySummary
		if err := rows.Scan(&d.ID, &d.EventType, &d.Attempts, &d.OccurredAt, &d.AttemptedAt, &d.ResponseCode, &d.Status); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
