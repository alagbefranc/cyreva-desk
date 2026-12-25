package gateway_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/alagbefranc/cyreva-desk/agent"
	"github.com/alagbefranc/cyreva-desk/internal/protocol"
	"github.com/alagbefranc/cyreva-desk/services/gateway"
)

// A 503 says "nothing was written, send it again". The reviewer's race: one
// clinic's audit lock is held and released just before the request deadline,
// so the queue is draining when the deadline arrives. Before, a call that was
// running at that moment was given up by the gateway and answered 503, and
// then committed all the same: its nonce was spent (the resend was a 401) and
// its ticket existed. Now a call that has been sent to the database is
// waited for, so every 503 has written nothing and every other answer is the
// call's own.
func TestPGA503HasWrittenNothingWhenTheDeadlineMeetsADrainingQueue(t *testing.T) {
	const deadline = 1200 * time.Millisecond
	f := setupPGWith(t, 4, gateway.PGOptions{LockTimeout: 5 * time.Second},
		gateway.Limits{StoreTimeout: deadline, PerDevice: 1000})
	ctx := context.Background()
	f.exec(t, "update platform_settings set agent_tickets_per_hour = 100000")
	devices := []*agent.Identity{f.enrolNew(t, "enr_race_1"), f.enrolNew(t, "enr_race_2"), f.enrolNew(t, "enr_race_3")}
	holder, err := pgx.Connect(ctx, f.dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close(ctx)

	type sent struct {
		nonce, path string
		id          *agent.Identity
		body        []byte
		a           answer
		err         error
	}
	const rounds, perRound = 10, 160
	wrong, busy, done := 0, 0, 0
	for round := 0; round < rounds; round++ {
		if _, err := holder.Exec(ctx, "select pg_advisory_lock(hashtextextended($1::text, 0))", f.clinic); err != nil {
			t.Fatal(err)
		}
		reqs := make([]*sent, perRound)
		var wg sync.WaitGroup
		start := time.Now()
		for i := range reqs {
			nonce := fmt.Sprintf("race-%d-%d", round, i)
			r := &sent{nonce: nonce, path: "/v1/checkin", id: devices[i%3], body: checkinBody(nonce)}
			if i%2 == 1 {
				r.path, r.body = "/v1/tickets", ticketBody(nonce, "Subject "+nonce, "")
			}
			reqs[i] = r
			wg.Add(1)
			go func() {
				defer wg.Done()
				r.a, r.err = postSigned(f.url, r.path, r.id, r.body)
			}()
		}
		// Release between 300 and 30 ms before the deadline.
		time.Sleep(time.Until(start.Add(deadline - time.Duration(300-30*round)*time.Millisecond)))
		if _, err := holder.Exec(ctx, "select pg_advisory_unlock_all()"); err != nil {
			t.Fatal(err)
		}
		wg.Wait()
		// Let a call the gateway may have walked away from finish.
		quiet := time.Now().Add(10 * time.Second)
		for f.count(t, `select count(*) from pg_stat_activity where datname = current_database()
			and pid <> pg_backend_pid() and state <> 'idle'`) != 0 {
			if time.Now().After(quiet) {
				t.Fatal("the database did not come to rest")
			}
			time.Sleep(20 * time.Millisecond)
		}
		for _, r := range reqs {
			if r.err != nil {
				t.Fatalf("%s: %v", r.path, r.err)
			}
			stored := f.count(t, "select count(*) from device_nonces where device_id = $1 and nonce = $2", r.id.DeviceID, r.nonce)
			tickets := f.count(t, "select count(*) from tickets where subject = $1", "Subject "+r.nonce)
			switch r.a.status {
			case http.StatusServiceUnavailable:
				busy++
				if stored != 0 || tickets != 0 {
					wrong++
					t.Errorf("round %d: %s answered 503 after %v although it committed (nonce stored %d, tickets %d)",
						round, r.path, r.a.took, stored, tickets)
					continue
				}
				// So the same signed request can be sent again.
				again, err := postSigned(f.url, r.path, r.id, r.body)
				if err != nil || again.status/100 != 2 {
					t.Errorf("round %d: %s sent again after its 503: %v, status %d", round, r.path, err, again.status)
				}
			case http.StatusOK, http.StatusCreated:
				done++
				want := 0
				if r.path == "/v1/tickets" {
					want = 1
				}
				if stored != 1 || tickets != want {
					t.Errorf("round %d: %s answered %d but nonce stored %d, tickets %d", round, r.path, r.a.status, stored, tickets)
				}
			case http.StatusTooManyRequests:
				// A check-in that started before the one ahead of it
				// finished: refused, and so nothing of it is stored.
				if stored != 0 || tickets != 0 {
					t.Errorf("round %d: %s answered 429 but nonce stored %d, tickets %d", round, r.path, stored, tickets)
				}
			default:
				t.Errorf("round %d: %s answered %d", round, r.path, r.a.status)
			}
		}
	}
	if busy == 0 || done == 0 {
		t.Fatalf("the race was not run: %d answered 503, %d served", busy, done)
	}
	t.Logf("%d answered 503, %d served, %d wrong", busy, done, wrong)
	f.auditIntact(t)
}

// floodStore is a MemoryStore whose check-ins, tickets and enrolments wait
// until release is closed. Look-ups answer at once.
type floodStore struct {
	*gateway.MemoryStore
	release chan struct{}
	once    sync.Once
	inside  atomic.Int32
}

// open lets every waiting call through. A test defers it, so that a failed
// test does not leave requests hanging.
func (s *floodStore) open() { s.once.Do(func() { close(s.release) }) }

func (s *floodStore) hold() {
	s.inside.Add(1)
	<-s.release
	s.inside.Add(-1)
}

func (s *floodStore) Enrol(ctx context.Context, token string, d gateway.Device) (string, error) {
	s.hold()
	return s.MemoryStore.Enrol(ctx, token, d)
}

func (s *floodStore) Checkin(ctx context.Context, id, nonce string, facts map[string]json.RawMessage, acks []string, results []protocol.CommandResult) ([]protocol.Command, error) {
	s.hold()
	return s.MemoryStore.Checkin(ctx, id, nonce, facts, acks, results)
}

func (s *floodStore) OpenTicket(ctx context.Context, id, nonce, subject, details string) (gateway.Ticket, error) {
	s.hold()
	return s.MemoryStore.OpenTicket(ctx, id, nonce, subject, details)
}

func (s *floodStore) ReportAlert(ctx context.Context, id, nonce string, a gateway.Alert) (gateway.AlertReceipt, error) {
	s.hold()
	return s.MemoryStore.ReportAlert(ctx, id, nonce, a)
}

func newFloodStore() *floodStore {
	return &floodStore{MemoryStore: gateway.NewMemoryStore(), release: make(chan struct{})}
}

// enrolInto enrols a new device into clinic straight through the store.
func enrolInto(t *testing.T, s *gateway.MemoryStore, clinic string) *agent.Identity {
	t.Helper()
	id, err := agent.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	id.DeviceID, err = s.Enrol(context.Background(), s.IssueToken(clinic, time.Hour, time.Now()),
		gateway.Device{Hostname: "pc", Platform: "windows", PublicKey: pubOf(id)})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// The reviewer's flood: one device sends far more requests than its clinic's
// queue holds. Before, they filled the queue and the clinic's other devices
// were answered 503. Now only Limits.PerDevice of one device's requests wait
// or run; its others are turned away at once, and the other devices of the
// clinic keep their places.
func TestOneDeviceCannotFillItsClinicsQueue(t *testing.T) {
	store := newFloodStore()
	limits := gateway.Limits{StoreTimeout: 20 * time.Second, PerClinic: 2, WaitingPerClinic: 6, PerDevice: 2}
	srv := httptest.NewServer(gateway.NewServerWith(store, limits).Handler())
	defer srv.Close()
	defer store.open()
	flooder := enrolInto(t, store.MemoryStore, "clinic-a")
	quiet := []*agent.Identity{enrolInto(t, store.MemoryStore, "clinic-a"), enrolInto(t, store.MemoryStore, "clinic-a")}

	const flood = 40
	flooded := make(chan answer, flood)
	for i := 0; i < flood; i++ {
		go func() {
			path, body := "/v1/checkin", checkinBody(fmt.Sprintf("flood-%d", i))
			if i%2 == 1 {
				path, body = "/v1/tickets", ticketBody(fmt.Sprintf("flood-%d", i), "Subject", "")
			}
			a, err := postSigned(srv.URL, path, flooder, body)
			if err != nil {
				a.status = -1
			}
			flooded <- a
		}()
	}
	// All but two of the flood are turned away at once.
	for i := 0; i < flood-2; i++ {
		select {
		case a := <-flooded:
			if a.status != http.StatusServiceUnavailable || a.retryAfter != "5" {
				t.Fatalf("a request of the flooding device beyond its bound got %d, Retry-After %q; want 503 and 5", a.status, a.retryAfter)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d of %d requests beyond the device's bound were turned away", i, flood-2)
		}
	}
	if n := store.inside.Load(); n != 2 {
		t.Fatalf("%d calls in the store, want the flooding device's 2", n)
	}
	// The clinic's other devices still get a place: two requests each wait
	// behind the flood's two, none is turned away.
	others := make(chan answer, 4)
	for i, id := range quiet {
		go func() {
			a, err := postSigned(srv.URL, "/v1/checkin", id, checkinBody(fmt.Sprintf("quiet-%d", i)))
			if err != nil {
				a.status = -1
			}
			others <- a
		}()
		go func() {
			a, err := postSigned(srv.URL, "/v1/tickets", id, ticketBody(fmt.Sprintf("quiet-t-%d", i), "Subject", ""))
			if err != nil {
				a.status = -1
			}
			others <- a
		}()
	}
	select {
	case a := <-others:
		t.Fatalf("a request of another device of the clinic was answered %d while it should wait for its turn", a.status)
	case <-time.After(300 * time.Millisecond):
	}
	store.open()
	for i := 0; i < 4; i++ {
		if a := <-others; a.status/100 != 2 {
			t.Fatalf("a request of another device of the flooded clinic got %d", a.status)
		}
	}
	for i := 0; i < 2; i++ {
		if a := <-flooded; a.status/100 != 2 {
			t.Fatalf("a request of the flooding device that had a place got %d", a.status)
		}
	}
}

// The reviewer's enrolment flood: requests with a made-up token, correctly
// signed with a throwaway key, need no credential. Before, each took a place
// in the one gate all enrolments shared, and real enrolments were answered
// 503. Now such a request is refused from the token look-up and never waits,
// and the enrolments of one clinic wait apart from every other clinic's.
func TestEnrolmentsWithBadTokensTakeNoPlaceAndClinicsWaitApart(t *testing.T) {
	store := newFloodStore()
	limits := gateway.Limits{StoreTimeout: 20 * time.Second, Enrolments: 1, PerDevice: 2, EnrolPerAddress: -1}
	srv := httptest.NewServer(gateway.NewServerWith(store, limits).Handler())
	defer srv.Close()
	defer store.open()
	enrol := func(token string) (answer, error) {
		id, _ := agent.NewIdentity()
		return postSigned(srv.URL, "/v1/enrol", id, enrolBody(t, id, token))
	}
	expired := store.IssueToken("clinic-a", -time.Minute, time.Now())
	used := store.IssueToken("clinic-a", time.Hour, time.Now())
	first, _ := agent.NewIdentity()
	if _, err := store.MemoryStore.Enrol(context.Background(), used, gateway.Device{Hostname: "pc", Platform: "windows", PublicKey: pubOf(first)}); err != nil {
		t.Fatal(err)
	}

	// Clinic A's enrolments are stuck: one in the store, eight waiting, and
	// the tenth would be turned away.
	stuck := make(chan answer, 9)
	for i := 0; i < 9; i++ {
		token := store.IssueToken("clinic-a", time.Hour, time.Now())
		go func() {
			a, err := enrol(token)
			if err != nil {
				a.status = -1
			}
			stuck <- a
		}()
	}
	deadline := time.Now().Add(5 * time.Second)
	for store.inside.Load() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("no enrolment reached the store")
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)

	// 200 requests with unknown, expired and used tokens: each is a 401 at
	// once, although clinic A's queue is full.
	var wg sync.WaitGroup
	var wrong atomic.Int32
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			token := []string{fmt.Sprintf("enr_made_up_%d", i), expired, used}[i%3]
			a, err := enrol(token)
			if err != nil || a.status != http.StatusUnauthorized || a.took > 3*time.Second {
				wrong.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := wrong.Load(); n != 0 {
		t.Fatalf("%d of 200 enrolments with a bad token were not refused with 401 at once", n)
	}
	if n := store.inside.Load(); n != 1 {
		t.Fatalf("%d calls in the store after the flood, want 1", n)
	}
	// One token sent again and again takes at most PerDevice places.
	again := store.IssueToken("clinic-c", time.Hour, time.Now())
	repeated := make(chan answer, 6)
	for i := 0; i < 6; i++ {
		go func() {
			a, err := enrol(again)
			if err != nil {
				a.status = -1
			}
			repeated <- a
		}()
	}
	for i := 0; i < 4; i++ {
		select {
		case a := <-repeated:
			if a.status != http.StatusServiceUnavailable {
				t.Fatalf("an enrolment beyond the bound per token got %d, want 503", a.status)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("enrolments beyond the bound per token were not turned away")
		}
	}
	// Another clinic's enrolment is not behind clinic A's: it reaches the
	// store while clinic A's nine are still stuck. (Before, it waited in the
	// same gate, or was turned away.)
	other := make(chan answer, 1)
	go func() {
		a, err := enrol(store.IssueToken("clinic-b", time.Hour, time.Now()))
		if err != nil {
			a.status = -1
		}
		other <- a
	}()
	deadline = time.Now().Add(5 * time.Second)
	for store.inside.Load() != 3 {
		if time.Now().After(deadline) {
			t.Fatalf("%d calls in the store, want 3: one each of clinics A, B and C", store.inside.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
	store.open()
	if a := <-other; a.status != http.StatusCreated {
		t.Fatalf("another clinic's enrolment got %d", a.status)
	}
	for i := 0; i < 9; i++ {
		if a := <-stuck; a.status != http.StatusCreated {
			t.Fatalf("an enrolment of the stuck clinic that had a place or waited got %d", a.status)
		}
	}
	// The two repeats that had a place: the first enrols, the second is the
	// same token with another key.
	got := map[int]int{}
	for i := 0; i < 2; i++ {
		a := <-repeated
		got[a.status]++
	}
	if got[http.StatusCreated] != 1 || got[http.StatusUnauthorized] != 1 {
		t.Fatalf("two enrolments with one token and two keys were answered %v, want one 201 and one 401", got)
	}
}

// Each source address may make Limits.EnrolPerAddress enrolment requests in
// Limits.EnrolWindow, valid or not. The source is the connection's address;
// X-Forwarded-For is believed only from a proxy named in TrustedProxies.
func TestEnrolmentIsLimitedPerSourceAddress(t *testing.T) {
	enrolFrom := func(url, forwarded string) (int, string) {
		id, _ := agent.NewIdentity()
		body := enrolBody(t, id, "enr_made_up")
		ts, sig := protocol.Sign(ed25519.PrivateKey(id.PrivateKey), "", http.MethodPost, "/v1/enrol", body, time.Now())
		req, _ := http.NewRequest(http.MethodPost, url+"/v1/enrol", bytes.NewReader(body))
		req.Header.Set(protocol.HeaderTimestamp, ts)
		req.Header.Set(protocol.HeaderSignature, sig)
		if forwarded != "" {
			req.Header.Set("X-Forwarded-For", forwarded)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("Retry-After")
	}
	t.Run("default: the connection's address, whatever the header says", func(t *testing.T) {
		store := gateway.NewMemoryStore()
		srv := httptest.NewServer(gateway.NewServerWith(store, gateway.Limits{EnrolPerAddress: 5, EnrolWindow: time.Hour}).Handler())
		defer srv.Close()
		for i := 0; i < 5; i++ {
			if status, _ := enrolFrom(srv.URL, fmt.Sprintf("203.0.113.%d", i)); status != http.StatusUnauthorized {
				t.Fatalf("request %d got %d, want the 401 of a bad token", i, status)
			}
		}
		// The sixth is refused whatever address it claims. A real one is not:
		// behind a proxy every caller has this address, and a live token is
		// let through so that one caller cannot stop the others enrolling.
		status, retry := enrolFrom(srv.URL, "198.51.100.7")
		if seconds, err := strconv.Atoi(retry); status != http.StatusTooManyRequests || err != nil || seconds < 1 || seconds > 3600 {
			t.Fatalf("sixth request got %d, Retry-After %q; want 429 and a number of seconds", status, retry)
		}
		id, _ := agent.NewIdentity()
		a, err := postSigned(srv.URL, "/v1/enrol", id, enrolBody(t, id, store.IssueToken("clinic-a", time.Hour, time.Now())))
		if err != nil || a.status != http.StatusCreated {
			t.Fatalf("a real enrolment from the limited address: %v, %d; want 201", err, a.status)
		}
		// Beyond the limit a malformed request is 429 too, not 400.
		if resp, err := http.Post(srv.URL+"/v1/enrol", "application/json", strings.NewReader("{")); err != nil || resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("malformed request beyond the limit: %v", err)
		}
		// Other routes are not counted under it.
		dev := enrolInto(t, store, "clinic-a")
		if a, err := postSigned(srv.URL, "/v1/checkin", dev, checkinBody("n-1")); err != nil || a.status != http.StatusOK {
			t.Fatalf("check-in from the limited address: %v, %d", err, a.status)
		}
	})
	t.Run("the allowance comes back", func(t *testing.T) {
		srv := httptest.NewServer(gateway.NewServerWith(gateway.NewMemoryStore(), gateway.Limits{EnrolPerAddress: 2, EnrolWindow: 400 * time.Millisecond}).Handler())
		defer srv.Close()
		enrolFrom(srv.URL, "")
		enrolFrom(srv.URL, "")
		if status, retry := enrolFrom(srv.URL, ""); status != http.StatusTooManyRequests || retry != "1" {
			t.Fatalf("third request got %d, Retry-After %q; want 429 and 1", status, retry)
		}
		time.Sleep(450 * time.Millisecond)
		if status, _ := enrolFrom(srv.URL, ""); status != http.StatusUnauthorized {
			t.Fatalf("after the window: %d, want the 401 of a bad token", status)
		}
	})
	t.Run("behind a trusted proxy", func(t *testing.T) {
		proxies, err := gateway.ParseTrustedProxies("127.0.0.1, 10.0.0.0/8")
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(gateway.NewServerWith(gateway.NewMemoryStore(),
			gateway.Limits{EnrolPerAddress: 2, EnrolWindow: time.Hour, TrustedProxies: proxies}).Handler())
		defer srv.Close()
		want := func(forwarded string, status int) {
			t.Helper()
			if got, _ := enrolFrom(srv.URL, forwarded); got != status {
				t.Fatalf("X-Forwarded-For %q: got %d, want %d", forwarded, got, status)
			}
		}
		want("203.0.113.1", 401)
		want("203.0.113.1", 401)
		want("203.0.113.1", 429)
		// Another client behind the same proxy has its own allowance.
		want("203.0.113.2", 401)
		// What a client writes in front of the proxy's entry is not believed,
		// and a second trusted proxy in the chain is skipped.
		want("203.0.113.3, 203.0.113.1", 429)
		want("198.51.100.1, 203.0.113.1, 10.1.2.3", 429)
		want("203.0.113.1, 203.0.113.4, 10.1.2.3", 401)
		// IPv6 clients are counted by /64.
		want("2001:db8:1:2::1", 401)
		want("2001:db8:1:2:ffff::2", 401)
		want("2001:db8:1:2::3", 429)
		want("2001:db8:1:3::1", 401)
		// No usable header: the proxy's own address is what is counted.
		want("", 401)
		want("not-an-address", 401)
		want("", 429)
	})
	t.Run("proxy lists that are refused", func(t *testing.T) {
		for _, bad := range []string{"0.0.0.0/0", "::/0", "10.0.0.0/7", "::ffff:10.0.0.1", "::ffff:10.0.0.0/104", "proxy.example", "true", "1", "10.0.0.1/33", "fe80::1%eth0"} {
			if p, err := gateway.ParseTrustedProxies(bad); err == nil {
				t.Errorf("%q was accepted as %v", bad, p)
			}
		}
		for list, n := range map[string]int{"": 0, " , ": 0, "10.0.0.0/8": 1, "192.0.2.1,2001:db8::/32": 2} {
			if p, err := gateway.ParseTrustedProxies(list); err != nil || len(p) != n {
				t.Errorf("%q: %v, %v; want %d entries", list, p, err, n)
			}
		}
	})
}

// The token look-up agrees with Enrol in both stores: it names the clinic
// where Enrol would enrol or repeat, and refuses where Enrol would refuse.
func TestEnrolClinicAgreesWithEnrol(t *testing.T) {
	type harness struct {
		store  gateway.Store
		clinic string
		issue  func(ttl time.Duration) string
	}
	run := func(t *testing.T, h harness) {
		ctx := context.Background()
		key := func() ed25519.PublicKey { id, _ := agent.NewIdentity(); return pubOf(id) }
		fresh, used, expired := h.issue(time.Hour), h.issue(time.Hour), h.issue(-time.Minute)
		owner := key()
		if _, err := h.store.Enrol(ctx, used, gateway.Device{Hostname: "pc", Platform: "windows", PublicKey: owner}); err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			name, token string
			key         ed25519.PublicKey
			ok          bool
		}{
			{"unused token", fresh, key(), true},
			{"used token, same key", used, owner, true},
			{"used token, another key", used, key(), false},
			{"expired token", expired, key(), false},
			{"unknown token", "enr_look_nobody", key(), false},
			{"empty token", "", key(), false},
		} {
			clinic, err := h.store.EnrolClinic(ctx, c.token, c.key)
			if c.ok && (err != nil || clinic != h.clinic) {
				t.Errorf("%s: look-up gave %q, %v; want clinic %q", c.name, clinic, err, h.clinic)
			}
			if !c.ok && !errors.Is(err, gateway.ErrTokenInvalid) {
				t.Errorf("%s: look-up gave %q, %v; want ErrTokenInvalid", c.name, clinic, err)
			}
			// Enrol with the same token and key agrees. (Run after the
			// look-up: it uses the fresh token up.)
			_, err = h.store.Enrol(ctx, c.token, gateway.Device{Hostname: "pc", Platform: "windows", PublicKey: c.key})
			if c.ok != (err == nil) {
				t.Errorf("%s: look-up said %v but Enrol returned %v", c.name, c.ok, err)
			}
		}
	}
	t.Run("memory", func(t *testing.T) {
		s := gateway.NewMemoryStore()
		run(t, harness{s, "clinic-a", func(ttl time.Duration) string { return s.IssueToken("clinic-a", ttl, time.Now()) }})
	})
	t.Run("postgres", func(t *testing.T) {
		f := setupPG(t)
		store, err := gateway.NewPGStore(context.Background(), f.dbURL)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		n := 0
		run(t, harness{store, f.clinic, func(ttl time.Duration) string {
			n++
			token := fmt.Sprintf("enr_look_%d", n)
			f.issueToken(t, token, fmt.Sprintf("%d seconds", int(ttl.Seconds())))
			return token
		}})
		// The look-up wrote nothing and audited nothing.
		if n := f.count(t, "select count(*) from audit_log where event not in ('device.enrolled', 'device.enrolment_retried')"); n != 0 {
			t.Fatalf("%d unexpected audit entries", n)
		}
		f.auditIntact(t)
	})
}

// Through Postgres: clinic A's audit lock is held and six enrolments into
// clinic A are sent. One waits in the database, the others in the gateway.
// An enrolment into another clinic and one with a made-up token are answered
// at once. Before, all enrolments shared one gate and the other clinic's
// waited behind clinic A's (11.7 s in the reviewer's run).
func TestPGStuckEnrolmentsOfOneClinicDoNotHoldUpAnother(t *testing.T) {
	f := setupPGWith(t, 4, gateway.PGOptions{LockTimeout: 2 * time.Second}, gateway.Limits{StoreTimeout: 3 * time.Second})
	ctx := context.Background()
	other, _ := f.secondClinic(t)
	holder, err := pgx.Connect(ctx, f.dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close(ctx)
	if _, err := holder.Exec(ctx, "select pg_advisory_lock(hashtextextended($1::text, 0))", f.clinic); err != nil {
		t.Fatal(err)
	}
	enrol := func(token string) (answer, error) {
		id, _ := agent.NewIdentity()
		return postSigned(f.url, "/v1/enrol", id, enrolBody(t, id, token))
	}
	stuck := make(chan answer, 6)
	for i := 0; i < 6; i++ {
		token := fmt.Sprintf("enr_stuck_enrol_%d", i)
		f.issueToken(t, token, "1 hour")
		go func() {
			a, err := enrol(token)
			if err != nil {
				a.status = -1
			}
			stuck <- a
		}()
	}
	waiting := `select count(*) from pg_locks l join pg_database d on d.oid = l.database
		where l.locktype = 'advisory' and not l.granted and d.datname = current_database()`
	deadline := time.Now().Add(5 * time.Second)
	for f.count(t, waiting) != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("%d enrolments wait in the database, want 1", f.count(t, waiting))
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if n := f.count(t, waiting); n != 1 {
		t.Fatalf("%d enrolments wait in the database, want 1", n)
	}
	sum := sha256Of("enr_other_while_stuck")
	f.exec(t, `insert into enrolment_tokens (token_hash, clinic_id, expires_at, created_by)
		values ($1, $2, now() + interval '1 hour', 'test')`, sum, other)
	if a, err := enrol("enr_other_while_stuck"); err != nil || a.status != http.StatusCreated || a.took > time.Second {
		t.Fatalf("another clinic's enrolment while clinic A's are stuck: %v %+v", err, a)
	}
	if a, err := enrol("enr_made_up"); err != nil || a.status != http.StatusUnauthorized || a.took > time.Second {
		t.Fatalf("an enrolment with a made-up token while clinic A's are stuck: %v %+v", err, a)
	}
	for i := 0; i < 6; i++ {
		select {
		case a := <-stuck:
			if a.status != http.StatusServiceUnavailable || a.retryAfter != "5" {
				t.Errorf("an enrolment into the stuck clinic got %d, Retry-After %q; want 503 and 5", a.status, a.retryAfter)
			}
		case <-time.After(15 * time.Second):
			t.Fatalf("only %d of 6 stuck enrolments were answered", i)
		}
	}
	// A 503 wrote nothing: no token is used, no device was added.
	if n := f.count(t, "select count(*) from enrolment_tokens where clinic_id = $1 and used_at is not null", f.clinic); n != 0 {
		t.Fatalf("%d tokens of the stuck clinic were used by enrolments answered 503", n)
	}
	if _, err := holder.Exec(ctx, "select pg_advisory_unlock_all()"); err != nil {
		t.Fatal(err)
	}
	if a, err := enrol("enr_stuck_enrol_0"); err != nil || a.status != http.StatusCreated {
		t.Fatalf("enrolment with the same token after the lock was released: %v %+v", err, a)
	}
	f.auditIntact(t)
}

// madeUpToken is a token of the shape the product issues that nobody issued.
func madeUpToken(n int) string { return fmt.Sprintf("enr_%032d", n) }

// overTheLimit starts a gateway on store whose one enrolment request per
// hour and address has been used up.
func overTheLimit(t *testing.T, store gateway.Store) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(gateway.NewServerWith(store, gateway.Limits{EnrolPerAddress: 1, EnrolWindow: time.Hour}).Handler())
	t.Cleanup(srv.Close)
	id, _ := agent.NewIdentity()
	if a, err := postSigned(srv.URL, "/v1/enrol", id, enrolBody(t, id, madeUpToken(0))); err != nil || a.status != http.StatusUnauthorized {
		t.Fatalf("using the allowance up: %v, %d", err, a.status)
	}
	return srv
}

// The reviewer's slow senders: connections from an address over its limit
// send a request head and then stall in the body. Before, each took one of
// the two places for look-ups before its body was read and kept it for the
// server's ReadTimeout (30 s), so two of them answered every real enrolment
// from that address with 429. Now the body is read first, holding no place,
// and has to arrive within two seconds.
func TestStalledBodiesBeyondTheLimitHoldNoPlace(t *testing.T) {
	store := gateway.NewMemoryStore()
	srv := overTheLimit(t, store)
	const stalled = 6
	answers := make(chan string, stalled)
	for i := 0; i < stalled; i++ {
		conn, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		fmt.Fprintf(conn, "POST /v1/enrol HTTP/1.1\r\nHost: gateway\r\nContent-Type: application/json\r\nContent-Length: 2000\r\n\r\n{")
		go func() {
			conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			start := time.Now()
			line, err := bufio.NewReader(conn).ReadString('\n')
			answers <- fmt.Sprintf("%s after %d s (%v)", strings.TrimSpace(line), time.Since(start).Round(time.Second)/time.Second, err)
		}()
	}
	time.Sleep(200 * time.Millisecond) // every stalled request is in its handler
	for i := 0; i < 3; i++ {
		id, _ := agent.NewIdentity()
		a, err := postSigned(srv.URL, "/v1/enrol", id, enrolBody(t, id, store.IssueToken("clinic-a", time.Hour, time.Now())))
		if err != nil || a.status != http.StatusCreated || a.took > time.Second {
			t.Fatalf("real enrolment %d beside %d stalled bodies: %v, %d after %v; want 201 at once", i, stalled, err, a.status, a.took)
		}
	}
	// The stalled senders are let go after two seconds, not after the
	// server's read timeout (this test server has none at all).
	for i := 0; i < stalled; i++ {
		if got := <-answers; got != "HTTP/1.1 429 Too Many Requests after 2 s (<nil>)" {
			t.Fatalf("stalled sender %d: %s; want the 429 after 2 s", i, got)
		}
	}
}

// lagStore is a MemoryStore whose token look-ups take lag each, as they do
// against a database that is not on the same machine. Like the Postgres
// store it answers many look-ups in one round trip.
type lagStore struct {
	*gateway.MemoryStore
	lag     time.Duration
	lookups atomic.Int64
	trips   atomic.Int64
}

func (s *lagStore) EnrolClinic(ctx context.Context, token string, key ed25519.PublicKey) (string, error) {
	s.lookups.Add(1)
	s.trips.Add(1)
	time.Sleep(s.lag)
	return s.MemoryStore.EnrolClinic(ctx, token, key)
}

func (s *lagStore) EnrolClinics(ctx context.Context, lookups []gateway.EnrolLookup) ([]string, error) {
	s.lookups.Add(int64(len(lookups)))
	s.trips.Add(1)
	time.Sleep(s.lag)
	out := make([]string, len(lookups))
	for i, l := range lookups {
		out[i], _ = s.MemoryStore.EnrolClinic(ctx, l.Token, l.Key)
	}
	return out, nil
}

// oneAtATimeStore hides EnrolClinics: the lane as it was, one look-up a
// round trip.
type oneAtATimeStore struct{ gateway.Store }

// signedEnrolment is an enrolment request ready to send.
type signedEnrolment struct {
	body    []byte
	ts, sig string
}

func signEnrolment(t *testing.T, token string) signedEnrolment {
	t.Helper()
	id, _ := agent.NewIdentity()
	body := enrolBody(t, id, token)
	ts, sig := protocol.Sign(ed25519.PrivateKey(id.PrivateKey), "", http.MethodPost, "/v1/enrol", body, time.Now())
	return signedEnrolment{body, ts, sig}
}

func (e signedEnrolment) send(client *http.Client, url string) (int, string, string, error) {
	req, _ := http.NewRequest(http.MethodPost, url+"/v1/enrol", bytes.NewReader(e.body))
	req.Header.Set(protocol.HeaderTimestamp, e.ts)
	req.Header.Set(protocol.HeaderSignature, e.sig)
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", "", err
	}
	defer resp.Body.Close()
	text, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("Retry-After"), string(text), nil
}

// The reviewer's flood against a database 100 ms away: 80 callers behind one
// address keep sending signed enrolments with made-up tokens. Before, the
// lane did two look-ups per round trip (20 a second here), every request
// waited its two seconds, and a real enrolment was answered 429 with the
// rest. Now up to 64 look-ups share a round trip, so the queue does not
// build and the real enrolment is served in a few round trips.
func TestAFloodBeyondTheLimitDoesNotStarveLiveTokens(t *testing.T) {
	store := &lagStore{MemoryStore: gateway.NewMemoryStore(), lag: 100 * time.Millisecond}
	srv := overTheLimit(t, store)
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 100}, Timeout: 30 * time.Second}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var flooded atomic.Int64
	for w := 0; w < 80; w++ {
		e := signEnrolment(t, madeUpToken(w+1))
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if status, _, _, err := e.send(client, srv.URL); err == nil && status == http.StatusTooManyRequests {
					flooded.Add(1)
				}
			}
		}()
	}
	defer wg.Wait()
	defer close(stop)
	time.Sleep(500 * time.Millisecond) // the flood is under way
	for i := 0; i < 5; i++ {
		id, _ := agent.NewIdentity()
		a, err := postSigned(srv.URL, "/v1/enrol", id, enrolBody(t, id, store.IssueToken("clinic-a", time.Hour, time.Now())))
		if err != nil || a.status != http.StatusCreated || a.took > 1500*time.Millisecond {
			t.Fatalf("real enrolment %d during the flood: %v, %d after %v; want 201", i, err, a.status, a.took)
		}
	}
	if flooded.Load() == 0 {
		t.Fatal("the flood was not run")
	}
	t.Logf("%d flood requests answered 429; %d look-ups in %d round trips", flooded.Load(), store.lookups.Load(), store.trips.Load())
}

// Beyond the limit the database is asked only about a whole, signed
// enrolment with a token of the product's shape, and every refusal reads the
// same. Before, an unsigned request had its token looked up, and went on to
// "401 not signed" if the token was live and to 429 if it was not: anybody
// could ask whether a token was live.
func TestBeyondTheLimitOnlyASignedRequestHasItsTokenLookedAt(t *testing.T) {
	store := &lagStore{MemoryStore: gateway.NewMemoryStore()}
	srv := overTheLimit(t, &oneAtATimeStore{store})
	live := store.IssueToken("clinic-a", time.Hour, time.Now())
	client := &http.Client{Timeout: 30 * time.Second}
	type answer struct {
		status      int
		retry, body string
	}
	ask := func(e signedEnrolment) answer {
		t.Helper()
		status, retry, body, err := e.send(client, srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		return answer{status, retry, body}
	}
	before := store.lookups.Load()
	unsigned := signEnrolment(t, live)
	unsigned.sig = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	stale := signEnrolment(t, live)
	stale.ts = strconv.FormatInt(time.Now().Add(-time.Hour).Unix(), 10)
	noPlatform := signEnrolment(t, live)
	noPlatform.body = bytes.Replace(noPlatform.body, []byte(`"windows"`), []byte(`"amiga"`), 1)
	refusals := map[string]answer{
		"live token, forged signature":   ask(unsigned),
		"live token, old timestamp":      ask(stale),
		"live token, body changed":       ask(noPlatform),
		"token of another shape, signed": ask(signEnrolment(t, "enr_made_up")),
		"token too long, signed":         ask(signEnrolment(t, live+"A")),
		"not JSON":                       ask(signedEnrolment{body: []byte("{")}),
	}
	if n := store.lookups.Load() - before; n != 0 {
		t.Fatalf("%d token look-ups for requests that could not be enrolments; want none", n)
	}
	refusals["made-up token, signed"] = ask(signEnrolment(t, madeUpToken(7)))
	if n := store.lookups.Load() - before; n != 1 {
		t.Fatalf("%d look-ups for one signed request with a made-up token; want 1", n)
	}
	want := refusals["made-up token, signed"]
	if want.status != http.StatusTooManyRequests || want.retry == "" {
		t.Fatalf("made-up token beyond the limit: %+v; want 429 with Retry-After", want)
	}
	for name, got := range refusals {
		if got != want {
			t.Errorf("%s: answered %+v, but a made-up token is answered %+v", name, got, want)
		}
	}
	// The live token was not used up by any of that, and enrols with one
	// look-up, not two.
	before = store.lookups.Load()
	if got := ask(signEnrolment(t, live)); got.status != http.StatusCreated {
		t.Fatalf("the live token, signed: %+v; want 201", got)
	}
	if n := store.lookups.Load() - before; n != 1 {
		t.Fatalf("%d look-ups for one enrolment beyond the limit; want 1", n)
	}
}

// Through Postgres: the look-up of many tokens in one statement agrees with
// the look-up of each, and a flood of signed made-up tokens from an address
// over its limit leaves enrolments with live tokens served.
func TestPGLookupsBeyondTheLimitShareARoundTrip(t *testing.T) {
	f := setupPGWith(t, 0, gateway.PGOptions{}, gateway.Limits{EnrolPerAddress: 1, EnrolWindow: time.Hour})
	ctx := context.Background()
	store, err := gateway.NewPGStore(ctx, f.dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	key := func() ed25519.PublicKey { id, _ := agent.NewIdentity(); return pubOf(id) }
	fresh, used, expired := madeUpToken(1001), madeUpToken(1002), madeUpToken(1003)
	f.issueToken(t, fresh, "1 hour")
	f.issueToken(t, used, "1 hour")
	f.issueToken(t, expired, "-1 minute")
	owner := key()
	if _, err := store.Enrol(ctx, used, gateway.Device{Hostname: "pc", Platform: "windows", PublicKey: owner}); err != nil {
		t.Fatal(err)
	}
	lookups := []gateway.EnrolLookup{
		{Token: madeUpToken(1), Key: key()}, {Token: fresh, Key: key()}, {Token: used, Key: owner},
		{Token: used, Key: key()}, {Token: expired, Key: key()}, {Token: "", Key: key()}, {Token: fresh, Key: key()},
	}
	for i := 0; i < 200; i++ {
		lookups = append(lookups, gateway.EnrolLookup{Token: madeUpToken(2000 + i), Key: key()})
	}
	got, err := store.EnrolClinics(ctx, lookups)
	if err != nil || len(got) != len(lookups) {
		t.Fatalf("EnrolClinics: %d answers, %v", len(got), err)
	}
	for i, l := range lookups {
		one, err := store.EnrolClinic(ctx, l.Token, l.Key)
		if err != nil && !errors.Is(err, gateway.ErrTokenInvalid) {
			t.Fatal(err)
		}
		if got[i] != one {
			t.Errorf("look-up %d: in a batch %q, alone %q", i, got[i], one)
		}
	}
	if got[1] != f.clinic || got[2] != f.clinic || got[0] != "" || got[3] != "" || got[4] != "" {
		t.Fatalf("answers %q; want the clinic for the fresh token and the used one with its key only", got[:7])
	}
	if none, err := store.EnrolClinics(ctx, nil); err != nil || len(none) != 0 {
		t.Fatalf("no look-ups: %v, %v", none, err)
	}

	// Over HTTP, beyond the limit, during a flood.
	if a, err := postSigned(f.url, "/v1/enrol", &agent.Identity{PrivateKey: mustIdentity(t).PrivateKey}, []byte("{}")); err != nil || a.status != http.StatusBadRequest {
		t.Fatalf("using the allowance up: %v, %d", err, a.status)
	}
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 64}, Timeout: 30 * time.Second}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var flooded atomic.Int64
	for w := 0; w < 48; w++ {
		e := signEnrolment(t, madeUpToken(5000+w))
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if status, _, _, err := e.send(client, f.url); err == nil && status == http.StatusTooManyRequests {
					flooded.Add(1)
				}
			}
		}()
	}
	time.Sleep(300 * time.Millisecond)
	for i := 0; i < 20; i++ {
		token := madeUpToken(9000 + i)
		f.issueToken(t, token, "1 hour")
		id := mustIdentity(t)
		a, err := postSigned(f.url, "/v1/enrol", id, enrolBody(t, id, token))
		if err != nil || a.status != http.StatusCreated || a.took > time.Second {
			t.Fatalf("real enrolment %d during the flood: %v, %d after %v; want 201", i, err, a.status, a.took)
		}
	}
	close(stop)
	wg.Wait()
	if flooded.Load() == 0 {
		t.Fatal("the flood was not run")
	}
	// The flood wrote nothing: one audit entry per enrolment and no other.
	if n := f.count(t, "select count(*) from audit_log where event <> 'device.enrolled'"); n != 0 {
		t.Fatalf("%d unexpected audit entries", n)
	}
	if n := f.count(t, "select count(*) from audit_log where event = 'device.enrolled'"); n != 21 {
		t.Fatalf("%d enrolments audited, want 21", n)
	}
	f.auditIntact(t)
	t.Logf("%d flood requests answered 429", flooded.Load())
}

func mustIdentity(t *testing.T) *agent.Identity {
	t.Helper()
	id, err := agent.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// The reviewer's replay over HTTP: one signed enrolment with a made-up
// token, sent again and again from an address over its limit. Before, each
// copy was a look-up in the database (400 here). Now the copies in flight
// share one look-up, and once it is refused the copies that follow are
// answered from memory, with the same 429 as every other refusal.
func TestAReplayedRequestBeyondTheLimitIsLookedUpOnce(t *testing.T) {
	store := &lagStore{MemoryStore: gateway.NewMemoryStore(), lag: 50 * time.Millisecond}
	srv := overTheLimit(t, store)
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 100}, Timeout: 30 * time.Second}
	replay := signEnrolment(t, madeUpToken(31))
	before := store.lookups.Load()
	var wg sync.WaitGroup
	var wrong atomic.Int64
	for w := 0; w < 40; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				if status, retry, _, err := replay.send(client, srv.URL); err != nil || status != http.StatusTooManyRequests || retry == "" {
					wrong.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if wrong.Load() != 0 {
		t.Fatalf("%d of 400 replays were not answered 429 with Retry-After", wrong.Load())
	}
	if n := store.lookups.Load() - before; n != 1 {
		t.Fatalf("%d look-ups for 400 copies of one request; want 1", n)
	}
	// The same refusal for the same question unsigned: nothing new is learnt
	// from the memory of refusals.
	forged := replay
	forged.sig = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	s1, r1, b1, _ := replay.send(client, srv.URL)
	s2, r2, b2, _ := forged.send(client, srv.URL)
	if s1 != s2 || r1 != r2 || b1 != b2 || s1 != http.StatusTooManyRequests {
		t.Fatalf("signed replay %d %q %q, forged %d %q %q; want the same 429", s1, r1, b1, s2, r2, b2)
	}
	// A real enrolment is served meanwhile, by one look-up of its own.
	id, _ := agent.NewIdentity()
	a, err := postSigned(srv.URL, "/v1/enrol", id, enrolBody(t, id, store.IssueToken("clinic-a", time.Hour, time.Now())))
	if err != nil || a.status != http.StatusCreated {
		t.Fatalf("real enrolment after the replays: %v, %d; want 201", err, a.status)
	}
	if n := store.lookups.Load() - before; n != 2 {
		t.Fatalf("%d look-ups in all; want 2", n)
	}
}

// The reviewer's flood of never-repeated signed requests, through the
// handler: one address over its limit sends 200 different questions at once
// while the database takes 0.8 seconds to answer. Before, they all took places
// in the one queue (and 2,000 connections filled it, so that an enrolment
// from another address over its own limit was answered 429). Now the
// address has 128 places, waiting or being asked: its further questions are
// answered 429 at once, and the other address's enrolment is queued and
// served.
func TestAFloodFromOneAddressLeavesTheLaneToOtherAddresses(t *testing.T) {
	store := &lagStore{MemoryStore: gateway.NewMemoryStore(), lag: 800 * time.Millisecond}
	proxies, err := gateway.ParseTrustedProxies("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(gateway.NewServerWith(store,
		gateway.Limits{EnrolPerAddress: 1, EnrolWindow: time.Hour, TrustedProxies: proxies}).Handler())
	t.Cleanup(srv.Close)
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 300}, Timeout: 30 * time.Second}
	const flooder, other = "203.0.113.7", "203.0.113.8"
	send := func(from string, e signedEnrolment) (int, time.Duration) {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/enrol", bytes.NewReader(e.body))
		req.Header.Set(protocol.HeaderTimestamp, e.ts)
		req.Header.Set(protocol.HeaderSignature, e.sig)
		req.Header.Set("X-Forwarded-For", from)
		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			return 0, time.Since(start)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode, time.Since(start)
	}
	// Both addresses use their allowance up.
	for _, from := range []string{flooder, other} {
		if status, _ := send(from, signEnrolment(t, madeUpToken(0))); status != http.StatusUnauthorized {
			t.Fatalf("using the allowance of %s up: %d", from, status)
		}
	}
	const share, extra = 128, 72
	flood := make([]signedEnrolment, share+extra)
	for i := range flood {
		flood[i] = signEnrolment(t, madeUpToken(1000+i))
	}
	var wg sync.WaitGroup
	var atOnce atomic.Int64
	for _, e := range flood {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if status, took := send(flooder, e); status == http.StatusTooManyRequests && took < 600*time.Millisecond {
				atOnce.Add(1)
			}
		}()
	}
	time.Sleep(300 * time.Millisecond) // the flood holds its share; its look-ups have not returned
	if status, took := send(other, signEnrolment(t, store.IssueToken("clinic-a", time.Hour, time.Now()))); status != http.StatusCreated {
		t.Fatalf("an enrolment from another address during the flood: %d after %v; want 201", status, took)
	}
	wg.Wait()
	// Those beyond the share were refused before any look-up returned. (A
	// few of the 200 may arrive after the first look-ups took their batch.)
	if n := atOnce.Load(); n < extra-8 || n > extra {
		t.Fatalf("%d of the flood's requests were answered 429 at once; want about %d, those beyond its share of %d", n, extra, share)
	}
}
