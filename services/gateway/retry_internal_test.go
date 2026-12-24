package gateway

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// The second layer behind the lock order: a call that Postgres ends as a
// deadlock victim is made again, more than once, after a short uneven pause.
func TestAgainAfterDeadlock(t *testing.T) {
	deadlock := &pgconn.PgError{Code: "40P01"}
	calls := 0
	start := time.Now()
	err := againAfterDeadlock(context.Background(), func() error {
		calls++
		if calls < deadlockAttempts {
			return deadlock
		}
		return nil
	})
	if err != nil || calls != deadlockAttempts {
		t.Fatalf("a victim %d times over: err %v after %d calls, want success on call %d", deadlockAttempts-1, err, calls, deadlockAttempts)
	}
	if deadlockAttempts < 3 {
		t.Fatalf("a deadlock victim is run %d times in all, want at least 3", deadlockAttempts)
	}
	if pause := time.Since(start); pause < 20*time.Millisecond || pause > 2*time.Second {
		t.Fatalf("paused %v between the attempts, want a short pause", pause)
	}

	calls = 0
	err = againAfterDeadlock(context.Background(), func() error { calls++; return deadlock })
	if calls != deadlockAttempts || !errors.Is(mapCheckinError(err), ErrBusy) {
		t.Fatalf("always a victim: %d calls, err %v; want %d calls and ErrBusy", calls, err, deadlockAttempts)
	}

	// Anything else is not run again: it may have been refused for a reason.
	for _, other := range []error{&pgconn.PgError{Code: "55P03"}, &pgconn.PgError{Code: "CY001"}, errors.New("network")} {
		calls = 0
		if err := againAfterDeadlock(context.Background(), func() error { calls++; return other }); err != other || calls != 1 {
			t.Fatalf("%v: %d calls, err %v; want 1 call and the same error", other, calls, err)
		}
	}

	// The pauses differ from run to run.
	pauses := map[time.Duration]bool{}
	for i := 0; i < 8; i++ {
		calls = 0
		start := time.Now()
		againAfterDeadlock(context.Background(), func() error {
			calls++
			if calls == 1 {
				return deadlock
			}
			return nil
		})
		pauses[time.Since(start).Round(5*time.Millisecond)] = true
	}
	if len(pauses) < 2 {
		t.Fatalf("eight retries all paused the same time: %v", pauses)
	}

	// A lock wait that ran out, the statement timeout and the request's
	// deadline all mean "busy".
	for _, e := range []error{&pgconn.PgError{Code: "55P03"}, &pgconn.PgError{Code: "57014"}, context.DeadlineExceeded} {
		if !errors.Is(mapCheckinError(e), ErrBusy) {
			t.Fatalf("%v is not reported as busy", e)
		}
	}
}
