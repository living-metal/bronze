package ratelimit

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/db"
)

func TestTenantLimiter(t *testing.T) {
	t.Parallel()

	const wait = 200 * time.Millisecond
	now := time.Unix(1772323200, 0)
	l := NewTenantLimiter(5)
	sandbox := db.TenantContext{TenantID: uuid.Must(uuid.NewV7()), Environment: db.EnvSandbox}
	live := db.TenantContext{TenantID: sandbox.TenantID, Environment: db.EnvLive}
	other := db.TenantContext{TenantID: uuid.Must(uuid.NewV7()), Environment: db.EnvSandbox}

	for i := range 10 {
		if retryAfter, ok := l.Allow(sandbox, now); !ok || retryAfter != 0 {
			t.Fatalf("burst call %d = (%v, %v), want (0s, true)", i+1, retryAfter, ok)
		}
	}
	for i := range 101 {
		if retryAfter, ok := l.Allow(sandbox, now); ok || retryAfter != wait {
			t.Fatalf("refused call %d = (%v, %v), want (%v, false)", i+1, retryAfter, ok, wait)
		}
	}

	if _, ok := l.Allow(live, now); !ok {
		t.Error("live was refused after sandbox used its burst")
	}
	if _, ok := l.Allow(other, now); !ok {
		t.Error("another tenant was refused after the first used its burst")
	}

	if _, ok := l.Allow(sandbox, now.Add(wait)); !ok {
		t.Error("call after the advertised wait was refused")
	}
	if retryAfter, ok := l.Allow(sandbox, now.Add(wait)); ok || retryAfter != wait {
		t.Errorf("second call after the wait = (%v, %v), want (%v, false)", retryAfter, ok, wait)
	}
}

func TestTenantLimiterOutOfOrderClock(t *testing.T) {
	t.Parallel()

	now := time.Unix(1772323200, 0)
	l := NewTenantLimiter(5)
	tc := db.TenantContext{TenantID: uuid.Must(uuid.NewV7()), Environment: db.EnvSandbox}
	for i := range 10 {
		if _, ok := l.Allow(tc, now); !ok {
			t.Fatalf("burst call %d was refused", i+1)
		}
	}
	for i := range 1000 {
		at := now
		if i%2 == 1 {
			at = now.Add(-5 * time.Millisecond)
		}
		if _, ok := l.Allow(tc, at); ok {
			t.Fatalf("call %d after the burst succeeded, so time that went back refilled the bucket", i+1)
		}
	}
}

func TestTenantLimiterOff(t *testing.T) {
	t.Parallel()

	for _, perSecond := range []int{0, -1} {
		l := NewTenantLimiter(perSecond)
		if l != nil {
			t.Fatalf("NewTenantLimiter(%d) = %v, want nil", perSecond, l)
		}
		if retryAfter, ok := l.Allow(db.TenantContext{}, time.Unix(1772323200, 0)); !ok || retryAfter != 0 {
			t.Fatalf("nil limiter = (%v, %v), want (0s, true)", retryAfter, ok)
		}
	}
}

func TestTenantLimiterConcurrent(t *testing.T) {
	t.Parallel()

	now := time.Unix(1772323200, 0)
	l := NewTenantLimiter(5)
	tc := db.TenantContext{TenantID: uuid.Must(uuid.NewV7()), Environment: db.EnvSandbox}

	var allowed atomic.Int64
	var wg sync.WaitGroup
	for range 200 {
		wg.Go(func() {
			for range 50 {
				if _, ok := l.Allow(tc, now); ok {
					allowed.Add(1)
				}
			}
		})
	}
	wg.Wait()

	if got := allowed.Load(); got != 10 {
		t.Errorf("allowed = %d of 10000, want 10", got)
	}
	if retryAfter, ok := l.Allow(tc, now.Add(200*time.Millisecond)); !ok {
		t.Errorf("call 200ms later was refused with retryAfter %v, so refused calls used up tokens", retryAfter)
	}
}

func TestRetryAfterSeconds(t *testing.T) {
	t.Parallel()

	for d, want := range map[time.Duration]string{
		0:                       "1",
		200 * time.Millisecond:  "1",
		time.Second:             "1",
		1001 * time.Millisecond: "2",
	} {
		if got := RetryAfterSeconds(d); got != want {
			t.Errorf("RetryAfterSeconds(%v) = %q, want %q", d, got, want)
		}
	}
}
