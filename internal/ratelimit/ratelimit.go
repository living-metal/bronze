// Package ratelimit limits how many requests each tenant and environment can make.
package ratelimit

import (
	"strconv"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/living-metal/bronze/internal/db"
)

// TenantLimiter holds one token bucket per tenant and environment.
type TenantLimiter struct {
	perSecond int

	mu     sync.Mutex
	latest time.Time
	// shortcut: buckets are never removed; evict idle ones if one server hosts hundreds of thousands of tenants.
	buckets map[db.TenantContext]*rate.Limiter
}

// NewTenantLimiter allows perSecond requests per tenant and environment, with a burst of twice that.
// It returns nil when perSecond is 0 or less. A nil limiter allows everything.
func NewTenantLimiter(perSecond int) *TenantLimiter {
	if perSecond <= 0 {
		return nil
	}
	return &TenantLimiter{perSecond: perSecond, buckets: make(map[db.TenantContext]*rate.Limiter)}
}

// Allow takes one token for tc. When none is left it takes nothing and returns how long to wait.
func (l *TenantLimiter) Allow(tc db.TenantContext, now time.Time) (retryAfter time.Duration, ok bool) {
	if l == nil {
		return 0, true
	}
	// Held through CancelAt, which does not return the token once a later reservation exists.
	l.mu.Lock()
	defer l.mu.Unlock()

	// Concurrent callers arrive out of order, and rate.Limiter refills the same interval again when time goes back.
	if now.Before(l.latest) {
		now = l.latest
	}
	l.latest = now

	bucket := l.buckets[tc]
	if bucket == nil {
		bucket = rate.NewLimiter(rate.Limit(l.perSecond), 2*l.perSecond)
		l.buckets[tc] = bucket
	}
	reservation := bucket.ReserveN(now, 1)
	if delay := reservation.DelayFrom(now); delay > 0 {
		reservation.CancelAt(now)
		return delay, false
	}
	return 0, true
}

// RetryAfterSeconds formats d as a Retry-After value: whole seconds, rounded up, at least 1.
func RetryAfterSeconds(d time.Duration) string {
	return strconv.FormatInt(int64(max(1, (d+time.Second-1)/time.Second)), 10)
}
