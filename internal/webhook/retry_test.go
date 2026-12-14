package webhook

import (
	"math"
	"testing"
	"time"
)

func TestRetryDelayBounds(t *testing.T) {
	var total time.Duration
	prevMax := time.Duration(0)
	for attempt := 1; attempt < MaxAttempts; attempt++ {
		base := retryBase[attempt-1]
		lo, ok1 := RetryDelay(attempt, 0)
		hi, ok2 := RetryDelay(attempt, 0.999999)
		mid, _ := RetryDelay(attempt, 0.5)
		if !ok1 || !ok2 {
			t.Fatalf("attempt %d: no retry", attempt)
		}
		if lo != time.Duration(float64(base)*0.8) || hi > time.Duration(float64(base)*1.2) || hi < lo {
			t.Fatalf("attempt %d: bounds %v..%v for base %v", attempt, lo, hi, base)
		}
		if mid != base {
			t.Fatalf("attempt %d: mid %v, want %v", attempt, mid, base)
		}
		if lo < prevMax/2 {
			t.Fatalf("attempt %d: schedule not increasing", attempt)
		}
		prevMax = hi
		total += base
		for _, j := range []float64{-1, math.NaN(), 2, math.Inf(1)} {
			d, _ := RetryDelay(attempt, j)
			if d < lo || d > time.Duration(float64(base)*1.2) {
				t.Fatalf("attempt %d jitter %v: %v out of bounds", attempt, j, d)
			}
		}
	}
	if total < 20*time.Hour || total > 24*time.Hour {
		t.Fatalf("schedule spans %v", total)
	}
	for _, a := range []int{0, -1, MaxAttempts, MaxAttempts + 1} {
		if _, ok := RetryDelay(a, 0.5); ok {
			t.Fatalf("attempt %d: want no retry", a)
		}
	}
}

func TestShouldDisable(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	p := DefaultDisablePolicy
	tests := []struct {
		name  string
		p     DisablePolicy
		fails int
		since time.Duration
		want  bool
	}{
		{"below count", p, 23, 48 * time.Hour, false},
		{"count but too soon", p, 100, time.Hour, false},
		{"count and long enough", p, 24, 24 * time.Hour, true},
		{"count only policy", DisablePolicy{MaxConsecutiveFailures: 3}, 3, 0, true},
		{"never disable", DisablePolicy{}, 1000, 1000 * time.Hour, false},
	}
	for _, tt := range tests {
		if got := tt.p.ShouldDisable(tt.fails, t0, t0.Add(tt.since)); got != tt.want {
			t.Errorf("%s: got %v", tt.name, got)
		}
	}
}
