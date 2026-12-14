package webhook

import "time"

// MaxAttempts is how many times one delivery is tried in total before it is given up.
const MaxAttempts = 8

// retryBase is the wait after attempt n (index n-1) before attempt n+1, before jitter. The seven
// waits add up to about 22 hours, so a receiver that is down for most of a day still gets the event.
var retryBase = [MaxAttempts - 1]time.Duration{
	30 * time.Second,
	2 * time.Minute,
	10 * time.Minute,
	1 * time.Hour,
	3 * time.Hour,
	6 * time.Hour,
	12 * time.Hour,
}

// RetryJitter is the fraction by which RetryDelay may move a wait either way.
const RetryJitter = 0.2

// RetryDelay returns how long to wait after failed attempt number attempt (1-based) before the
// next one, and false when no attempt is left. jitter is a caller-supplied random value in [0, 1)
// (values outside are clamped); the result lies within ±RetryJitter of the base wait, so many
// deliveries failing together do not all retry at the same moment. It is a pure function.
func RetryDelay(attempt int, jitter float64) (time.Duration, bool) {
	if attempt < 1 || attempt >= MaxAttempts {
		return 0, false
	}
	switch {
	case jitter < 0 || jitter != jitter: // negative or NaN
		jitter = 0
	case jitter >= 1:
		jitter = 1
	}
	base := retryBase[attempt-1]
	factor := 1 - RetryJitter + 2*RetryJitter*jitter
	return time.Duration(float64(base) * factor), true
}

// DisablePolicy decides when an endpoint that keeps failing is switched off.
type DisablePolicy struct {
	// MaxConsecutiveFailures is how many failed attempts in a row, with no success in between,
	// it takes to disable an endpoint. Zero or less never disables.
	MaxConsecutiveFailures int
	// MinFailingFor additionally requires the failures to span at least this long, so a short
	// outage during a burst of events does not disable the endpoint. Zero means count only.
	MinFailingFor time.Duration
}

// DefaultDisablePolicy disables an endpoint after 24 consecutive failed attempts (three
// deliveries' worth of retries) spread over at least a day.
var DefaultDisablePolicy = DisablePolicy{MaxConsecutiveFailures: 24, MinFailingFor: 24 * time.Hour}

// ShouldDisable reports whether an endpoint should be disabled, given the number of consecutive
// failed attempts, when the first of them happened, and the current time. It is a pure function.
func (p DisablePolicy) ShouldDisable(consecutiveFailures int, firstFailureAt, now time.Time) bool {
	if p.MaxConsecutiveFailures <= 0 || consecutiveFailures < p.MaxConsecutiveFailures {
		return false
	}
	return now.Sub(firstFailureAt) >= p.MinFailingFor
}
