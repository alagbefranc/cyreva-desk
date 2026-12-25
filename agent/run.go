package agent

import (
	"context"
	"sync"
	"time"
)

// Schedule is the timing of the agent's loop.
type Schedule struct {
	// Interval is the time between check-ins when nothing is going on.
	Interval time.Duration
	// DecoyInterval is the time between looks at the decoys.
	DecoyInterval time.Duration
	// ResultDelay is how soon the agent checks in again when it has results
	// to report: a restart may be less than a minute away.
	ResultDelay time.Duration
	// AlertCheckinDelay is how long after the gateway accepted an alert the
	// agent checks in, so that the platform's answer (an isolate command)
	// arrives within seconds instead of an Interval later. It leaves the
	// platform a moment to decide.
	AlertCheckinDelay time.Duration
	// MinCheckinGap is the least time between two check-ins. It stays above
	// the gateway's minimum check-in interval (5 seconds by default), under
	// which the gateway answers 429.
	MinCheckinGap time.Duration
	// PromptWindow is how long after an accepted alert the agent keeps
	// checking in every MinCheckinGap, in case the answer was not ready at
	// the first prompt check-in.
	PromptWindow time.Duration
}

// DefaultSchedule returns the timing the agent runs with.
func DefaultSchedule(interval, decoyInterval time.Duration) Schedule {
	return Schedule{
		Interval: interval, DecoyInterval: decoyInterval,
		ResultDelay: 10 * time.Second, AlertCheckinDelay: 3 * time.Second,
		MinCheckinGap: 6 * time.Second, PromptWindow: 30 * time.Second,
	}
}

func sleepCtx(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// RunOnce is one pass: place the decoys, look at them (which finds what was
// done to them while the agent was not running), report, and check in once.
// A decoy that cannot be read is looked at again, a moment apart, until that
// is reported as a touch or it can be read. If an alert was accepted it waits
// AlertCheckinDelay before the check-in so that the answer can come back
// with it. The error is the check-in's.
func (l *Loop) RunOnce(ctx context.Context, s Schedule) error {
	if l.Decoys != nil {
		l.Decoys.Start()
		l.Decoys.Poll(ctx)
		for i := 1; i < decoyUnreadableLooks && l.Decoys.Unsettled() && ctx.Err() == nil; i++ {
			sleepCtx(ctx, MinDecoyInterval)
			l.Decoys.Poll(ctx)
		}
		if l.Decoys.Flush(ctx) {
			sleepCtx(ctx, s.AlertCheckinDelay)
		}
	}
	return l.Cycle(ctx)
}

// notify leaves a note in a channel of size one; a note already there is enough.
func notify(ch chan<- struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// watchDecoys looks at the decoys every interval until ctx ends, and says on
// found when a look found something to send. Nothing here waits for the
// gateway.
func (l *Loop) watchDecoys(ctx context.Context, interval time.Duration, found chan<- struct{}) {
	if interval <= 0 {
		interval = DefaultDecoyInterval
	}
	for ctx.Err() == nil {
		if l.Decoys.Poll(ctx) > 0 {
			notify(found)
		}
		sleepCtx(ctx, interval)
	}
}

// sendAlerts sends the waiting reports when there is something new and when
// a pause after a failure is over, and says on accepted when the gateway
// took one.
func (l *Loop) sendAlerts(ctx context.Context, found <-chan struct{}, accepted chan<- struct{}) {
	for ctx.Err() == nil {
		if l.Decoys.Flush(ctx) {
			notify(accepted)
		}
		var retry <-chan time.Time
		var t *time.Timer
		if wait, waiting := l.Decoys.RetryIn(); waiting {
			t = time.NewTimer(max(wait, 10*time.Millisecond))
			retry = t.C
		}
		select {
		case <-ctx.Done():
		case <-found:
		case <-retry:
		}
		if t != nil {
			t.Stop()
		}
	}
}

// Run checks in every Interval and looks at the decoys every DecoyInterval
// until ctx ends. Three things run side by side, so that none waits for
// another: the looks at the decoys, the sending of alerts, and (on the
// calling goroutine) the check-ins with the commands they bring. A gateway
// that does not answer therefore delays neither the next look nor, once it
// answers again, the report of what the looks found; and decoys are looked
// at while a command is being carried out.
//
// The agent never isolates itself. After an alert is accepted it only checks
// in sooner, and whatever the platform decided arrives as a signed command.
func (l *Loop) Run(ctx context.Context, s Schedule) {
	var accepted chan struct{} // stays nil, and so never ready, without decoys
	var wg sync.WaitGroup
	defer wg.Wait()
	if l.Decoys != nil {
		l.Decoys.Start()
		accepted = make(chan struct{}, 1)
		found := make(chan struct{}, 1)
		wg.Add(2)
		go func() { defer wg.Done(); l.watchDecoys(ctx, s.DecoyInterval, found) }()
		go func() { defer wg.Done(); l.sendAlerts(ctx, found, accepted) }()
	}
	var last, promptUntil time.Time
	next := time.Now()
	for ctx.Err() == nil {
		if now := time.Now(); !now.Before(next) {
			_ = l.Cycle(ctx)
			last = time.Now()
			wait := s.Interval
			if l.Inbox.PendingResults() > 0 && wait > s.ResultDelay {
				wait = s.ResultDelay
			}
			if last.Before(promptUntil) && wait > s.MinCheckinGap {
				wait = s.MinCheckinGap
			}
			next = last.Add(wait)
		}
		t := time.NewTimer(time.Until(next))
		select {
		case <-ctx.Done():
		case <-t.C:
		case <-accepted:
			now := time.Now()
			promptUntil = now.Add(s.PromptWindow)
			soon := now.Add(s.AlertCheckinDelay)
			if !last.IsZero() && soon.Before(last.Add(s.MinCheckinGap)) {
				soon = last.Add(s.MinCheckinGap)
			}
			if soon.Before(next) {
				next = soon
			}
		}
		t.Stop()
	}
}
