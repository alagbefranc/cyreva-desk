package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// gatedStore is a MemoryStore whose batched look-ups wait for open to be
// closed, and which counts what it is asked.
type gatedStore struct {
	*MemoryStore
	open    chan struct{}
	lookups atomic.Int64
	trips   atomic.Int64
}

func newGatedStore() *gatedStore {
	return &gatedStore{MemoryStore: NewMemoryStore(), open: make(chan struct{})}
}

func (s *gatedStore) EnrolClinics(ctx context.Context, lookups []EnrolLookup) ([]string, error) {
	s.trips.Add(1)
	s.lookups.Add(int64(len(lookups)))
	select {
	case <-s.open:
	case <-ctx.Done():
		return nil, ErrBusy
	}
	out := make([]string, len(lookups))
	for i, l := range lookups {
		out[i], _ = s.MemoryStore.EnrolClinic(ctx, l.Token, l.Key)
	}
	return out, nil
}

func laneTestKey(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

// laneSource is the source address of the tests that are not about sources.
var laneSource = netip.MustParseAddr("192.0.2.1")

func laneToken(n int) string { return fmt.Sprintf("enr_%032d", n) }

// waitFor polls until ok or fails the test.
func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func (l *enrolLane) queued() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.queue)
}

var plugTokens atomic.Int64

// plug keeps every look-up place of the lane busy until store.open is closed.
func plug(t *testing.T, l *enrolLane, store *gatedStore, places int, wg *sync.WaitGroup) {
	t.Helper()
	base := store.trips.Load()
	for i := 0; i < places; i++ {
		key, token := laneTestKey(t), laneToken(int(900000+plugTokens.Add(1)))
		wg.Add(1)
		go func() {
			defer wg.Done()
			l.clinic(context.Background(), laneSource, token, key)
		}()
		waitFor(t, "a place to be taken", func() bool { return store.trips.Load() == base+int64(i+1) })
	}
}

// The reviewer's replay: one signed request sent again and again over many
// connections. Before, every copy took its own place in the queue of 1,024,
// so 3,000 copies filled it and a real enrolment arriving then was refused
// at once. Now the copies are one entry and one look-up.
func TestReplaysOfOneRequestShareOnePlaceInTheLane(t *testing.T) {
	store := newGatedStore()
	l := newEnrolLane(store, 2)
	var wg sync.WaitGroup
	plug(t, l, store, 2, &wg)

	const copies = 3000
	replayKey := laneTestKey(t)
	var refused, busy atomic.Int64
	for i := 0; i < copies; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch _, err := l.clinic(context.Background(), laneSource, laneToken(1), replayKey); {
			case errors.Is(err, ErrTokenInvalid):
				refused.Add(1)
			default:
				busy.Add(1)
			}
		}()
	}
	waitFor(t, "the replays to be waiting", func() bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		it := l.pending[laneKeyOf(hashToken(laneToken(1)), replayKey)]
		return it != nil && it.waiters == copies
	})
	if n := l.queued(); n != 1 {
		t.Fatalf("%d copies of one request hold %d places in the queue; want 1", copies, n)
	}

	live := store.IssueToken("clinic-a", time.Hour, time.Now())
	realKey := laneTestKey(t)
	type answer struct {
		clinic string
		err    error
	}
	real := make(chan answer, 1)
	go func() {
		clinic, err := l.clinic(context.Background(), laneSource, live, realKey)
		real <- answer{clinic, err}
	}()
	waitFor(t, "the real enrolment to be queued", func() bool { return l.queued() == 2 })
	before := store.lookups.Load()
	close(store.open)
	if a := <-real; a.err != nil || a.clinic != "clinic-a" {
		t.Fatalf("real enrolment behind %d replays: %q, %v; want its clinic", copies, a.clinic, a.err)
	}
	wg.Wait()
	if refused.Load() != copies || busy.Load() != 0 {
		t.Fatalf("replays: %d refused as not live, %d busy; want all %d refused", refused.Load(), busy.Load(), copies)
	}
	if n := store.lookups.Load() - before; n != 2 {
		t.Fatalf("%d look-ups for %d replays and one real enrolment; want 2", n, copies)
	}
	// And afterwards the replay is answered from memory: no look-up at all.
	if !l.justRefused(laneToken(1), replayKey) {
		t.Fatal("the refused question is not remembered")
	}
	for i := 0; i < 100; i++ {
		if _, err := l.clinic(context.Background(), laneSource, laneToken(1), replayKey); !errors.Is(err, ErrTokenInvalid) {
			t.Fatalf("replay after the refusal: %v; want ErrTokenInvalid", err)
		}
	}
	if n := store.lookups.Load() - before; n != 2 {
		t.Fatalf("replays after the refusal cost %d further look-ups; want none", n-2)
	}
	l.mu.Lock()
	left := len(l.pending) + len(l.perToken) + len(l.queue)
	l.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d entries left in the lane's books after every answer", left)
	}
}

// One token has a bounded share of the queue however many keys ask with it;
// other tokens are not held up by that.
func TestOneTokenHasABoundedShareOfTheLane(t *testing.T) {
	store := newGatedStore()
	l := newEnrolLane(store, 2)
	var wg sync.WaitGroup
	plug(t, l, store, 2, &wg)
	for i := 0; i < overPerToken; i++ {
		key := laneTestKey(t)
		wg.Add(1)
		go func() {
			defer wg.Done()
			l.clinic(context.Background(), laneSource, laneToken(7), key)
		}()
	}
	waitFor(t, "the token's share to be used", func() bool { return l.queued() == overPerToken })
	start := time.Now()
	if _, err := l.clinic(context.Background(), laneSource, laneToken(7), laneTestKey(t)); !errors.Is(err, ErrBusy) || time.Since(start) > time.Second {
		t.Fatalf("a further key with the same token: %v after %v; want ErrBusy at once", err, time.Since(start))
	}
	if n := l.queued(); n != overPerToken {
		t.Fatalf("%d places held by one token; want %d", n, overPerToken)
	}
	live := store.IssueToken("clinic-a", time.Hour, time.Now())
	got := make(chan error, 1)
	go func() {
		_, err := l.clinic(context.Background(), laneSource, live, laneTestKey(t))
		got <- err
	}()
	waitFor(t, "another token to be queued", func() bool { return l.queued() == overPerToken+1 })
	close(store.open)
	if err := <-got; err != nil {
		t.Fatalf("another token beside a token at its share: %v", err)
	}
	wg.Wait()
	// A request that gives up gives its token's place back.
	store.open = make(chan struct{})
	plug(t, l, store, 2, &wg)
	ctx, cancel := context.WithCancel(context.Background())
	gave := make(chan error, overPerToken)
	for i := 0; i < overPerToken; i++ {
		key := laneTestKey(t)
		go func() {
			_, err := l.clinic(ctx, laneSource, laneToken(8), key)
			gave <- err
		}()
	}
	waitFor(t, "the share to be used again", func() bool { return l.queued() == overPerToken })
	cancel()
	for i := 0; i < overPerToken; i++ {
		if err := <-gave; !errors.Is(err, ErrBusy) {
			t.Fatalf("a request that gave up: %v", err)
		}
	}
	again := make(chan error, 1)
	againKey := laneTestKey(t)
	go func() {
		_, err := l.clinic(context.Background(), laneSource, laneToken(8), againKey)
		again <- err
	}()
	close(store.open)
	if err := <-again; !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("the token after its earlier requests gave up: %v; want a look-up (ErrTokenInvalid)", err)
	}
	wg.Wait()
}

// What is remembered is a refusal of one question, for a short time, and a
// bounded number of them. "Live" is never remembered.
func TestTheLaneRemembersRefusalsOnlyAndNotForLong(t *testing.T) {
	store := newGatedStore()
	close(store.open)
	l := newEnrolLane(store, 2)
	clock := time.Now()
	l.now = func() time.Time { return clock }
	ctx := context.Background()

	// A used token is refused for a stranger's key and stays live for its own.
	used := store.IssueToken("clinic-a", time.Hour, clock)
	owner, stranger := laneTestKey(t), laneTestKey(t)
	if clinic, err := l.clinic(ctx, laneSource, used, owner); err != nil || clinic != "clinic-a" {
		t.Fatalf("live token: %q, %v", clinic, err)
	}
	if l.justRefused(used, owner) {
		t.Fatal("a live answer was remembered as a refusal")
	}
	if _, err := store.Enrol(ctx, used, Device{Hostname: "pc", Platform: "windows", PublicKey: owner}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.clinic(ctx, laneSource, used, stranger); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("used token, another key: %v", err)
	}
	if !l.justRefused(used, stranger) || l.justRefused(used, owner) {
		t.Fatal("the refusal of one key's question must not refuse the key that used the token")
	}
	if clinic, err := l.clinic(ctx, laneSource, used, owner); err != nil || clinic != "clinic-a" {
		t.Fatalf("the token's own key after a stranger was refused: %q, %v", clinic, err)
	}

	// Remembered for overRefusedFor, then asked again.
	before := store.lookups.Load()
	clock = clock.Add(overRefusedFor - time.Second)
	if _, err := l.clinic(ctx, laneSource, used, stranger); !errors.Is(err, ErrTokenInvalid) || store.lookups.Load() != before {
		t.Fatalf("within %v: %v, %d look-ups; want the refusal from memory", overRefusedFor, err, store.lookups.Load()-before)
	}
	clock = clock.Add(2 * time.Second)
	if l.justRefused(used, stranger) {
		t.Fatalf("still remembered after %v", overRefusedFor)
	}
	if _, err := l.clinic(ctx, laneSource, used, stranger); !errors.Is(err, ErrTokenInvalid) || store.lookups.Load() != before+1 {
		t.Fatalf("after %v: %v, %d look-ups; want one", overRefusedFor, err, store.lookups.Load()-before)
	}

	// A failed look-up is not a refusal.
	failing := &failingStore{MemoryStore: NewMemoryStore()}
	fl := newEnrolLane(failing, 2)
	k := laneTestKey(t)
	if _, err := fl.clinic(ctx, laneSource, laneToken(3), k); !errors.Is(err, ErrBusy) || fl.justRefused(laneToken(3), k) {
		t.Fatalf("a look-up that failed: %v, remembered %v; want ErrBusy and nothing remembered", err, fl.justRefused(laneToken(3), k))
	}

	// Bounded: the oldest refusal is forgotten when the memory is full.
	first := laneTestKey(t)
	if _, err := l.clinic(ctx, laneSource, laneToken(10), first); !errors.Is(err, ErrTokenInvalid) {
		t.Fatal(err)
	}
	key := laneTestKey(t)
	for i := 0; i < overRefused+10; i++ {
		l.mu.Lock()
		l.remember(laneKeyOf(hashToken(laneToken(1000+i)), key))
		l.mu.Unlock()
	}
	l.mu.Lock()
	n, ring := len(l.refused), len(l.order)
	l.mu.Unlock()
	if n != overRefused || ring != overRefused {
		t.Fatalf("%d refusals remembered (ring %d); want at most %d", n, ring, overRefused)
	}
	if l.justRefused(laneToken(10), first) {
		t.Fatal("the oldest refusal was kept past the bound")
	}
	if !l.justRefused(laneToken(1000+overRefused+9), key) {
		t.Fatal("the newest refusal is not remembered")
	}
}

type failingStore struct{ *MemoryStore }

func (s *failingStore) EnrolClinics(context.Context, []EnrolLookup) ([]string, error) {
	return nil, errors.New("database unreachable")
}

// The reviewer's flood: never-repeated signed requests from one address.
// Before, the lane was one queue for every address, so that flood filled
// the 1,024 places and an enrolment from another address that was over its
// own allowance was answered 429. Now one source holds overPerSource places
// at most, waiting or being asked, and gives them back as they are answered.
func TestOneSourceHasABoundedShareOfTheLane(t *testing.T) {
	store := newGatedStore()
	l := newEnrolLane(store, 2)
	flooder, other := netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("192.0.2.8")
	var wg sync.WaitGroup
	var busyAtOnce atomic.Int64
	// The first two are taken into look-ups that do not return (they keep
	// both look-up places busy, and still count against the source); the
	// rest wait.
	for i := 0; i < overQueue+200; i++ {
		key, token := laneTestKey(t), laneToken(100000+i)
		if i < overPerSource {
			wg.Add(1)
			go func() {
				defer wg.Done()
				l.clinic(context.Background(), flooder, token, key)
			}()
			if i < 2 {
				waitFor(t, "a look-up place to be taken", func() bool { return store.trips.Load() == int64(i+1) })
			}
			continue
		}
		waitFor(t, "the source's share to be used", func() bool {
			l.mu.Lock()
			defer l.mu.Unlock()
			return l.perSrc[flooder] == overPerSource
		})
		start := time.Now()
		if _, err := l.clinic(context.Background(), flooder, token, key); !errors.Is(err, ErrBusy) || time.Since(start) > time.Second {
			t.Fatalf("question %d of the flooding source: %v after %v; want ErrBusy at once", i, err, time.Since(start))
		}
		busyAtOnce.Add(1)
	}
	if n := l.queued(); n != overPerSource-2 {
		t.Fatalf("%d places waiting for one source; want %d (its share less the two being asked)", n, overPerSource-2)
	}
	// Another address, and another subscriber's IPv6 /64, are not held up:
	// they are queued, and served when the look-ups return.
	live := store.IssueToken("clinic-a", time.Hour, time.Now())
	live6 := store.IssueToken("clinic-a", time.Hour, time.Now())
	got := make(chan error, 2)
	go func() {
		_, err := l.clinic(context.Background(), other, live, laneTestKey(t))
		got <- err
	}()
	go func() {
		_, err := l.clinic(context.Background(), countedSource(netip.MustParseAddr("2001:db8:0:2::9")), live6, laneTestKey(t))
		got <- err
	}()
	waitFor(t, "the other sources to be queued", func() bool { return l.queued() == overPerSource })
	close(store.open)
	for i := 0; i < 2; i++ {
		if err := <-got; err != nil {
			t.Fatalf("an enrolment from another address beside a source at its share: %v", err)
		}
	}
	wg.Wait()
	// Answered, the flooding source has its share back, and nothing is left
	// in the books.
	if _, err := l.clinic(context.Background(), flooder, laneToken(999), laneTestKey(t)); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("the source after its questions were answered: %v; want a look-up (ErrTokenInvalid)", err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.perSrc) != 0 || len(l.pending) != 0 || len(l.perToken) != 0 {
		t.Fatalf("left in the books: %d sources, %d questions, %d tokens", len(l.perSrc), len(l.pending), len(l.perToken))
	}
}

// Addresses of one IPv6 /64 are one source for the share, as for the limit;
// IPv4 addresses are each their own.
func TestCountedSourceIsTheIPv6Slash64(t *testing.T) {
	a := countedSource(netip.MustParseAddr("2001:db8:0:1::1"))
	b := countedSource(netip.MustParseAddr("2001:db8:0:1:ffff::2"))
	c := countedSource(netip.MustParseAddr("2001:db8:0:2::1"))
	if a != b || a == c {
		t.Fatalf("counted sources %v %v %v; want the first two equal and the third different", a, b, c)
	}
	if countedSource(netip.MustParseAddr("192.0.2.1")) == countedSource(netip.MustParseAddr("192.0.2.2")) {
		t.Fatal("two IPv4 addresses counted as one source")
	}
}
