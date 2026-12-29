package probe

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCompositeChecker(t *testing.T) {
	t.Parallel()

	empty := NewCompositeChecker(time.Second)
	if err := empty.Ready(t.Context()); err == nil {
		t.Fatal("expected empty CompositeChecker to fail closed")
	}

	checks := []NamedCheck{
		{Name: "ingestion", Check: func(_ context.Context) error { return nil }},
		{Name: "postgres", Check: func(_ context.Context) error { return nil }},
	}
	okChecker := NewCompositeChecker(time.Second, checks...)
	checks[0].Check = func(_ context.Context) error { return errors.New("mutated") }
	if err := okChecker.Ready(t.Context()); err != nil {
		t.Fatalf("okChecker.Ready() error = %v", err)
	}

	failChecker := NewCompositeChecker(time.Second,
		NamedCheck{Name: "ingestion", Check: func(_ context.Context) error { return nil }},
		NamedCheck{Name: "postgres", Check: func(_ context.Context) error { return errors.New("down") }},
	)
	if err := failChecker.Ready(t.Context()); err == nil || !strings.Contains(err.Error(), "postgres") {
		t.Fatalf("failChecker.Ready() = %v, want postgres error", err)
	}

	sleepCheck := func(d time.Duration) func(context.Context) error {
		return func(ctx context.Context) error {
			timer := time.NewTimer(d)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-timer.C:
				return nil
			}
		}
	}
	budgetChecker := NewCompositeChecker(120*time.Millisecond,
		NamedCheck{Name: "first", Check: sleepCheck(80 * time.Millisecond)},
		NamedCheck{Name: "second", Check: sleepCheck(80 * time.Millisecond)},
	)
	if err := budgetChecker.Ready(t.Context()); err == nil || !strings.Contains(err.Error(), "second") {
		t.Fatalf("budgetChecker.Ready() = %v, want second check to exceed shared budget", err)
	}
}
