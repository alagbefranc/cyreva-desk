package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"net/netip"
	"regexp"
	"sync"
	"time"
)

// Enrolment requests beyond a source's limit (Limits.EnrolPerAddress).
//
// Such a request is not turned away unread: behind an unnamed reverse proxy
// or a shared office address many callers have one source, and one of them
// must not be able to stop the others enrolling. It goes ahead if its token
// is a live one. What stands in front of that look-up, in this order:
//
//  1. the body must arrive within overBodyWait in all, whatever the server's
//     ReadTimeout. No place of any kind is held while reading it;
//  2. the request must be a whole enrolment before the database is asked:
//     well-formed, a token of the shape the product issues (enrolTokenShape)
//     and the proof-of-possession signature. All of that is decided in
//     memory;
//  3. a question (this token with this key) that was answered "not a live
//     token" in the last overRefusedFor is answered so again from memory,
//     before the signature is checked;
//  4. the look-up itself (enrolLane): questions wait in arrival order in a
//     queue of at most overQueue, requests asking the same question share
//     one entry, one source address has at most overPerSource entries
//     waiting or being asked, and the look-ups of up to overBatch entries
//     travel in one database round trip, on at most Limits.OverLimitLookups
//     connections at a time.
//
// Whatever fails gets the same 429. A place in the lane is held only for the
// length of a database call that is itself bounded by overLaneWait, never
// while anything is read from or written to the caller.
const (
	// overBodyWait is how long the whole body of a request beyond the limit
	// may take to arrive.
	overBodyWait = 2 * time.Second
	// overBatch is how many look-ups travel in one round trip.
	overBatch = 64
	// overQueue is how many requests may wait for their look-up. One that
	// arrives when it is full is answered 429 at once.
	overQueue = 1024
	// overPerToken is how many of those places one token may hold at a
	// time, each for a different key asking with it.
	overPerToken = 4
	// overPerSource is how many of those places, waiting or being asked,
	// the questions first asked from one source address may hold at a time
	// (an IPv6 source is its /64, as for the limit): what the default two
	// look-ups carry in one round trip, an eighth of the queue. A source
	// whose share is full has its further new questions answered 429 at
	// once; other sources' places are not touched, and their questions wait
	// behind at most the shares of the sources ahead of them. It takes
	// overQueue/overPerSource (8) sources flooding at once to fill the
	// queue. Half this share was tried: it made no difference between
	// addresses and halved the rate at which a flood shuts out callers
	// behind its own address.
	overPerSource = DefaultOverLimitLookups * overBatch
	// overRefusedFor is how long a question answered "not a live token" is
	// answered the same from memory, and overRefused how many such questions
	// are remembered (about 5 MB when full).
	overRefusedFor = 30 * time.Second
	overRefused    = 1 << 16
	// DefaultOverLimitLookups is how many look-up round trips run at a time.
	DefaultOverLimitLookups = 2
)

// enrolTokenShape is what an enrolment token looks like: the API issues
// "enr_" and 24 random bytes in base64url (192 bits), the in-memory store
// "enr_" and 16 random bytes in hex (128 bits). Beyond the limit a token of
// another shape is refused without asking the database.
var enrolTokenShape = regexp.MustCompile(`^enr_[A-Za-z0-9_-]{32}$`)

// EnrolLookup is one question for EnrolClinics.
type EnrolLookup struct {
	Token string
	Key   ed25519.PublicKey
}

// enrolBatcher is implemented by a store that can answer many EnrolClinic
// questions in one round trip. The answer has one entry per question, in
// order: the clinic, or "" where EnrolClinic would return ErrTokenInvalid.
// Like EnrolClinic it only reads.
type enrolBatcher interface {
	EnrolClinics(ctx context.Context, lookups []EnrolLookup) ([]string, error)
}

type laneAnswer struct {
	clinic string
	err    error
}

// laneKey names one question: a token hash and the key that asks with it.
// The answer depends on both (a used token is live for the key that used it).
type laneKey [sha256.Size]byte

func laneKeyOf(tokenHash []byte, key ed25519.PublicKey) laneKey {
	h := sha256.New()
	h.Write(tokenHash)
	h.Write(key)
	var k laneKey
	h.Sum(k[:0])
	return k
}

// laneItem is one question in the lane, however many requests ask it. All
// fields but lookup, key, token, source and done are guarded by enrolLane.mu.
type laneItem struct {
	lookup  EnrolLookup
	key     laneKey
	token   laneKey       // the token's hash: whose share of the queue this is
	source  netip.Addr    // the source that asked first: whose share this is
	done    chan struct{} // closed once answer is set
	answer  laneAnswer
	waiters int // requests still waiting for the answer; 0: nobody wants it
}

// enrolLane answers token look-ups for requests beyond the limit. There is
// no goroutine of its own: a waiting request that gets a place takes the
// oldest waiting look-ups, its own or not, runs them in one call and hands
// out the answers.
//
// A sender does not need a new signature for each request: one signed
// request is accepted again and again inside the timestamp window. So the
// lane counts questions, not requests:
//
//   - requests asking the same question (same token, same key) while it is
//     waiting or being asked share one entry and one look-up;
//   - a question just answered "not a live token" is remembered for
//     overRefusedFor (at most overRefused of them, the oldest forgotten
//     first) and answered from memory, before the signature is even checked:
//     no place, no database;
//   - one token has at most overPerToken entries at a time, whatever keys
//     ask with it;
//   - one source address has at most overPerSource entries at a time,
//     waiting or being asked, so a flood of never-repeated questions from
//     one address takes no place from another address. It does take them
//     from callers behind the same address (ADR 0008, "Before a pilot").
type enrolLane struct {
	store  Store
	places chan struct{}
	batch  int
	wait   time.Duration
	now    func() time.Time

	mu       sync.Mutex
	queue    []*laneItem
	pending  map[laneKey]*laneItem // waiting or being asked
	perToken map[laneKey]int       // entries in pending, by token
	perSrc   map[netip.Addr]int    // entries in pending, by the source that asked first
	refused  map[laneKey]time.Time // until when the refusal is remembered
	order    []laneKey             // refused, oldest first (a ring)
	head     int
}

func newEnrolLane(store Store, places int) *enrolLane {
	l := &enrolLane{
		store: store, places: make(chan struct{}, places), batch: 1, wait: overLaneWait, now: time.Now,
		pending: map[laneKey]*laneItem{}, perToken: map[laneKey]int{}, perSrc: map[netip.Addr]int{}, refused: map[laneKey]time.Time{},
	}
	if _, ok := store.(enrolBatcher); ok {
		l.batch = overBatch
	}
	return l
}

// justRefused reports whether this question was answered "not a live token"
// within overRefusedFor. It asks nothing and holds nothing.
func (l *enrolLane) justRefused(token string, key ed25519.PublicKey) bool {
	k := laneKeyOf(hashToken(token), key)
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.refusedLocked(k)
}

func (l *enrolLane) refusedLocked(k laneKey) bool {
	until, ok := l.refused[k]
	return ok && l.now().Before(until)
}

// remember notes a refusal. Called with mu held.
func (l *enrolLane) remember(k laneKey) {
	until := l.now().Add(overRefusedFor)
	if _, ok := l.refused[k]; ok {
		// Still in the ring at its old place; it is forgotten a little early.
		l.refused[k] = until
		return
	}
	if len(l.order) < overRefused {
		l.order = append(l.order, k)
	} else {
		delete(l.refused, l.order[l.head])
		l.order[l.head] = k
		l.head = (l.head + 1) % overRefused
	}
	l.refused[k] = until
}

// forget takes an entry nobody is waiting for, or one that is answered, out
// of the books. Called with mu held.
func (l *enrolLane) forget(it *laneItem) {
	if l.pending[it.key] != it {
		return
	}
	delete(l.pending, it.key)
	if l.perToken[it.token]--; l.perToken[it.token] <= 0 {
		delete(l.perToken, it.token)
	}
	if l.perSrc[it.source]--; l.perSrc[it.source] <= 0 {
		delete(l.perSrc, it.source)
	}
}

// clinic returns the clinic the token enrols into, ErrTokenInvalid, or
// ErrBusy when the queue, the token's share of it or the source's share of
// it is full, ctx ends first, or the store fails. source is the address the
// request is counted under (countedSource).
func (l *enrolLane) clinic(ctx context.Context, source netip.Addr, token string, key ed25519.PublicKey) (string, error) {
	th := hashToken(token)
	k := laneKeyOf(th, key)
	l.mu.Lock()
	if l.refusedLocked(k) {
		l.mu.Unlock()
		return "", ErrTokenInvalid
	}
	it := l.pending[k]
	if it == nil {
		tk := laneKey(th)
		if l.perToken[tk] >= overPerToken || l.perSrc[source] >= overPerSource {
			l.mu.Unlock()
			return "", ErrBusy
		}
		if len(l.queue) >= overQueue {
			l.dropGone()
			if len(l.queue) >= overQueue {
				l.mu.Unlock()
				return "", ErrBusy
			}
		}
		it = &laneItem{lookup: EnrolLookup{Token: token, Key: key}, key: k, token: tk, source: source, done: make(chan struct{})}
		l.pending[k] = it
		l.perToken[tk]++
		l.perSrc[source]++
		l.queue = append(l.queue, it)
	}
	it.waiters++
	l.mu.Unlock()
	giveUp := func() (string, error) {
		// The last request to give up gives the entry's share back at once;
		// the entry itself is passed over when its turn comes.
		l.mu.Lock()
		if it.waiters--; it.waiters == 0 {
			l.forget(it)
		}
		l.mu.Unlock()
		return "", ErrBusy
	}
	for {
		select {
		case <-it.done:
			return it.answer.clinic, it.answer.err
		default:
		}
		select {
		case <-it.done:
			return it.answer.clinic, it.answer.err
		case <-ctx.Done():
			return giveUp()
		case l.places <- struct{}{}:
			batch := l.take()
			if len(batch) > 0 {
				l.run(batch)
			}
			<-l.places
			if len(batch) == 0 {
				// Not in the queue and not answered: another request is
				// running this look-up and will answer it.
				select {
				case <-it.done:
					return it.answer.clinic, it.answer.err
				case <-ctx.Done():
					return giveUp()
				}
			}
		}
	}
}

// dropGone forgets the look-ups nobody is waiting for any more. Called with mu held.
func (l *enrolLane) dropGone() {
	kept := l.queue[:0]
	for _, it := range l.queue {
		if it.waiters > 0 {
			kept = append(kept, it)
		} else {
			l.forget(it)
		}
	}
	clear(l.queue[len(kept):])
	l.queue = kept
}

// take removes the oldest look-ups still wanted from the queue, at most a batch.
func (l *enrolLane) take() []*laneItem {
	l.mu.Lock()
	defer l.mu.Unlock()
	var batch []*laneItem
	n := 0
	for n < len(l.queue) && len(batch) < l.batch {
		if it := l.queue[n]; it.waiters > 0 {
			batch = append(batch, it)
		} else {
			l.forget(it)
		}
		n++
	}
	rest := copy(l.queue, l.queue[n:])
	clear(l.queue[rest:])
	l.queue = l.queue[:rest]
	return batch
}

// run asks the store and answers every look-up of the batch. The call does
// not end with the request that happens to run it: the others' answers
// depend on it. It ends by itself after l.wait.
func (l *enrolLane) run(batch []*laneItem) {
	ctx, cancel := context.WithTimeout(context.Background(), l.wait)
	defer cancel()
	answers := make([]laneAnswer, len(batch))
	if b, ok := l.store.(enrolBatcher); !ok {
		for i, it := range batch {
			clinic, err := l.store.EnrolClinic(ctx, it.lookup.Token, it.lookup.Key)
			if err != nil && !errors.Is(err, ErrTokenInvalid) {
				err = ErrBusy
			}
			answers[i] = laneAnswer{clinic, err}
		}
	} else {
		lookups := make([]EnrolLookup, len(batch))
		for i, it := range batch {
			lookups[i] = it.lookup
		}
		clinics, err := b.EnrolClinics(ctx, lookups)
		if err == nil && len(clinics) != len(batch) {
			err = ErrBusy
		}
		for i := range batch {
			switch {
			case err != nil:
				answers[i] = laneAnswer{"", ErrBusy}
			case clinics[i] == "":
				answers[i] = laneAnswer{"", ErrTokenInvalid}
			default:
				answers[i] = laneAnswer{clinics[i], nil}
			}
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, it := range batch {
		// Only a refusal is remembered: "live" can stop being true, and a
		// failed look-up says nothing about the token.
		if errors.Is(answers[i].err, ErrTokenInvalid) {
			l.remember(it.key)
		}
		l.forget(it)
		it.answer = answers[i]
		close(it.done)
	}
}
