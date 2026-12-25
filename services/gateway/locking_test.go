package gateway_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/alagbefranc/cyreva-desk/agent"
	"github.com/alagbefranc/cyreva-desk/internal/protocol"
	"github.com/alagbefranc/cyreva-desk/services/gateway"
)

// answer is what a test needs of a response.
type answer struct {
	status     int
	retryAfter string
	took       time.Duration
}

// postSigned sends body to path signed by id. An empty id.DeviceID sends no
// device header and signs for no device, as an enrolment does.
func postSigned(url, path string, id *agent.Identity, body []byte) (answer, error) {
	start := time.Now()
	ts, sig := protocol.Sign(ed25519.PrivateKey(id.PrivateKey), id.DeviceID, http.MethodPost, path, body, time.Now())
	req, _ := http.NewRequest(http.MethodPost, url+path, bytes.NewReader(body))
	if id.DeviceID != "" {
		req.Header.Set(protocol.HeaderDeviceID, id.DeviceID)
	}
	req.Header.Set(protocol.HeaderTimestamp, ts)
	req.Header.Set(protocol.HeaderSignature, sig)
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return answer{}, err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	return answer{resp.StatusCode, resp.Header.Get("Retry-After"), time.Since(start)}, nil
}

func pubOf(id *agent.Identity) ed25519.PublicKey {
	return ed25519.PrivateKey(id.PrivateKey).Public().(ed25519.PublicKey)
}

func enrolBody(t *testing.T, id *agent.Identity, token string) []byte {
	t.Helper()
	b, err := json.Marshal(protocol.EnrolRequest{Token: token, Hostname: "pc-lock", Platform: "windows",
		PublicKey: base64.StdEncoding.EncodeToString(pubOf(id))})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// slowStore knows one device per clinic. Calls for clinic "stuck" and every
// enrolment wait until the request's context ends or release is closed; all
// other calls return at once. It counts how many calls are inside it.
type slowStore struct {
	devices map[string]gateway.Device
	release chan struct{}
	inside  atomic.Int32
	most    atomic.Int32
}

func (s *slowStore) wait(ctx context.Context, clinic string) error {
	if clinic != "stuck" {
		return nil
	}
	n := s.inside.Add(1)
	defer s.inside.Add(-1)
	for {
		most := s.most.Load()
		if n <= most || s.most.CompareAndSwap(most, n) {
			break
		}
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.release:
		return nil
	}
}

func (s *slowStore) Device(_ context.Context, id string) (gateway.Device, error) {
	d, ok := s.devices[id]
	if !ok {
		return gateway.Device{}, gateway.ErrDeviceUnknown
	}
	return d, nil
}

func (s *slowStore) EnrolClinic(context.Context, string, ed25519.PublicKey) (string, error) {
	return "stuck", nil
}

func (s *slowStore) Enrol(ctx context.Context, _ string, _ gateway.Device) (string, error) {
	return "d-new", s.wait(ctx, "stuck")
}

func (s *slowStore) Checkin(ctx context.Context, id, _ string, _ map[string]json.RawMessage, _ []string, _ []protocol.CommandResult) ([]protocol.Command, error) {
	return nil, s.wait(ctx, s.devices[id].ClinicID)
}

func (s *slowStore) OpenTicket(ctx context.Context, id, _, _, _ string) (gateway.Ticket, error) {
	return gateway.Ticket{ID: "t", Number: 1}, s.wait(ctx, s.devices[id].ClinicID)
}

func (s *slowStore) ReportAlert(ctx context.Context, id, _ string, _ gateway.Alert) (gateway.AlertReceipt, error) {
	return gateway.AlertReceipt{}, s.wait(ctx, s.devices[id].ClinicID)
}

func newSlowStore(t *testing.T) (*slowStore, map[string]*agent.Identity) {
	t.Helper()
	s := &slowStore{devices: map[string]gateway.Device{}, release: make(chan struct{})}
	ids := map[string]*agent.Identity{}
	for _, clinic := range []string{"stuck", "free"} {
		id, err := agent.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		id.DeviceID = "device-" + clinic
		s.devices[id.DeviceID] = gateway.Device{ID: id.DeviceID, ClinicID: clinic, PublicKey: pubOf(id)}
		ids[clinic] = id
	}
	return s, ids
}

// A store call that does not come back is given up after the request's
// deadline and answered 503 with Retry-After, on all three routes. Before,
// the handler waited as long as the store did.
func TestStoreCallsHaveADeadline(t *testing.T) {
	store, ids := newSlowStore(t)
	srv := httptest.NewServer(gateway.NewServerWith(store, gateway.Limits{StoreTimeout: 300 * time.Millisecond}).Handler())
	defer srv.Close()
	defer close(store.release)
	stranger, _ := agent.NewIdentity()
	for name, send := range map[string]func() (answer, error){
		"check-in": func() (answer, error) { return postSigned(srv.URL, "/v1/checkin", ids["stuck"], checkinBody("n-1")) },
		"ticket": func() (answer, error) {
			return postSigned(srv.URL, "/v1/tickets", ids["stuck"], ticketBody("n-2", "Subject", ""))
		},
		"enrolment": func() (answer, error) {
			return postSigned(srv.URL, "/v1/enrol", stranger, enrolBody(t, stranger, "enr_x"))
		},
	} {
		a, err := send()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if a.status != http.StatusServiceUnavailable || a.retryAfter != "5" {
			t.Errorf("%s: status %d, Retry-After %q; want 503 and 5", name, a.status, a.retryAfter)
		}
		if a.took < 250*time.Millisecond || a.took > 3*time.Second {
			t.Errorf("%s: answered after %v, want about the 300 ms deadline", name, a.took)
		}
	}
}

// Requests of one clinic that cannot finish do not pile up in the store:
// only Limits.PerClinic of them are in it, the next few wait outside it, the
// rest are turned away at once, and another clinic is served meanwhile.
func TestOneClinicsWaitingRequestsAreCapped(t *testing.T) {
	store, ids := newSlowStore(t)
	// All twelve requests come from one device and all twelve enrolments
	// carry one token, so the bound per device is lifted here; it has its
	// own test.
	limits := gateway.Limits{StoreTimeout: 20 * time.Second, PerClinic: 2, WaitingPerClinic: 3, Enrolments: 1, PerDevice: 100}
	srv := httptest.NewServer(gateway.NewServerWith(store, limits).Handler())
	defer srv.Close()

	const stuck = 12
	answers := make(chan answer, stuck)
	for i := 0; i < stuck; i++ {
		go func() {
			path, body := "/v1/checkin", checkinBody(fmt.Sprintf("n-%d", i))
			if i%2 == 1 {
				path, body = "/v1/tickets", ticketBody(fmt.Sprintf("n-%d", i), "Subject", "")
			}
			a, err := postSigned(srv.URL, path, ids["stuck"], body)
			if err != nil {
				a.status = -1
			}
			answers <- a
		}()
	}
	// 2 in the store, 3 waiting for a place, 7 turned away.
	for i := 0; i < stuck-5; i++ {
		select {
		case a := <-answers:
			if a.status != http.StatusServiceUnavailable || a.retryAfter != "5" {
				t.Fatalf("a request beyond the cap got %d, Retry-After %q; want 503 and 5", a.status, a.retryAfter)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d of %d requests beyond the cap were turned away", i, stuck-5)
		}
	}
	if n := store.inside.Load(); n != 2 {
		t.Fatalf("%d calls of the stuck clinic are in the store, want 2", n)
	}
	// Another clinic's device is served at once, on both routes.
	for _, send := range []func() (answer, error){
		func() (answer, error) {
			return postSigned(srv.URL, "/v1/checkin", ids["free"], checkinBody("n-free-1"))
		},
		func() (answer, error) {
			return postSigned(srv.URL, "/v1/tickets", ids["free"], ticketBody("n-free-2", "Subject", ""))
		},
	} {
		a, err := send()
		if err != nil || a.status >= 300 || a.took > time.Second {
			t.Fatalf("another clinic's request: %v %+v", err, a)
		}
	}
	// Enrolments have a cap of their own: one in the store, the rest wait or
	// are turned away, and none takes a place of a clinic.
	enrolled := make(chan answer, 12)
	for i := 0; i < 12; i++ {
		go func() {
			id, _ := agent.NewIdentity()
			a, err := postSigned(srv.URL, "/v1/enrol", id, enrolBody(t, id, "enr_x"))
			if err != nil {
				a.status = -1
			}
			enrolled <- a
		}()
	}
	for i := 0; i < 3; i++ {
		select {
		case a := <-enrolled:
			if a.status != http.StatusServiceUnavailable {
				t.Fatalf("an enrolment beyond the cap got %d, want 503", a.status)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("enrolments beyond the cap were not turned away")
		}
	}
	if n := store.inside.Load(); n != 3 {
		t.Fatalf("%d calls in the store, want 2 of the clinic and 1 enrolment", n)
	}

	close(store.release)
	for i := 0; i < 5; i++ {
		if a := <-answers; a.status >= 300 {
			t.Fatalf("a request that had a place or waited for one got %d", a.status)
		}
	}
	for i := 0; i < 9; i++ {
		if a := <-enrolled; a.status != http.StatusCreated {
			t.Fatalf("an enrolment that had a place or waited for one got %d", a.status)
		}
	}
	if most := store.most.Load(); most > 3 {
		t.Fatalf("%d calls were in the store at once, want at most 3", most)
	}
}

// secondClinic adds a clinic to the fixture's database and enrols a device in it.
func (f *pgFixture) secondClinic(t *testing.T) (string, *agent.Identity) {
	t.Helper()
	clinic := f.text(t, `insert into clinics (provider_id, name, jurisdiction)
		select provider_id, 'Other clinic', 'CA-MB' from clinics where id = $1 returning id::text`, f.clinic)
	sum := sha256.Sum256([]byte("enr_other_clinic"))
	f.exec(t, `insert into enrolment_tokens (token_hash, clinic_id, expires_at, created_by)
		values ($1, $2, now() + interval '1 hour', 'test')`, sum[:], clinic)
	id, err := enrolWith(t, f.client, "enr_other_clinic", "pc-other", "windows")
	if err != nil {
		t.Fatal(err)
	}
	return clinic, id
}

// The reviewer's case, through the real gateway and Postgres: one clinic's
// audit lock is held by another session. That clinic's check-ins, tickets
// and enrolments are answered 503 with Retry-After once the lock wait runs
// out, and meanwhile another clinic's device checks in and opens a ticket,
// although more requests are waiting than the pool has connections.
func TestPGHeldAuditLockOfOneClinicDoesNotStopAnother(t *testing.T) {
	const lockTimeout = 1500 * time.Millisecond
	f := setupPGWith(t, 4, gateway.PGOptions{LockTimeout: lockTimeout}, gateway.Limits{StoreTimeout: 4 * time.Second})
	ctx := context.Background()
	f.exec(t, "update platform_settings set agent_tickets_per_hour = 1000")
	stuck := []*agent.Identity{f.enrolNew(t, "enr_stuck_1"), f.enrolNew(t, "enr_stuck_2"), f.enrolNew(t, "enr_stuck_3")}
	_, other := f.secondClinic(t)
	f.issueToken(t, "enr_while_stuck", "1 hour")
	newcomer, _ := agent.NewIdentity()

	holder, err := pgx.Connect(ctx, f.dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close(ctx)
	if _, err := holder.Exec(ctx, "select pg_advisory_lock(hashtextextended($1::text, 0))", f.clinic); err != nil {
		t.Fatal(err)
	}

	// Twelve requests of the stuck clinic and an enrolment into it: three
	// times the pool.
	type sent struct {
		name string
		a    answer
		err  error
	}
	results := make(chan sent, 16)
	for i := 0; i < 12; i++ {
		go func() {
			id := stuck[i%3]
			name, path, body := "check-in", "/v1/checkin", checkinBody(fmt.Sprintf("n-stuck-%d", i))
			if i%2 == 1 {
				name, path, body = "ticket", "/v1/tickets", ticketBody(fmt.Sprintf("n-stuck-%d", i), "Subject", "Details")
			}
			a, err := postSigned(f.url, path, id, body)
			results <- sent{name, a, err}
		}()
	}
	go func() {
		a, err := postSigned(f.url, "/v1/enrol", newcomer, enrolBody(t, newcomer, "enr_while_stuck"))
		results <- sent{"enrolment", a, err}
	}()
	// Two of the clinic's calls and the enrolment are in the database,
	// waiting for the lock; no more than that.
	deadline := time.Now().Add(5 * time.Second)
	waiting := `select count(*) from pg_locks l join pg_database d on d.oid = l.database
		where l.locktype = 'advisory' and not l.granted and d.datname = current_database()`
	for f.count(t, waiting) < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("%d calls wait for the audit lock, want 3", f.count(t, waiting))
		}
		time.Sleep(10 * time.Millisecond)
	}
	if n := f.count(t, waiting); n != 3 {
		t.Fatalf("%d calls wait for the audit lock, want 3: two of the clinic and the enrolment", n)
	}

	// The other clinic is served while they wait.
	for i := 0; i < 3; i++ {
		a, err := postSigned(f.url, "/v1/checkin", other, checkinBody(fmt.Sprintf("n-other-%d", i)))
		if err != nil || a.status != http.StatusOK || a.took > time.Second {
			t.Fatalf("another clinic's check-in while one clinic is stuck: %v %+v", err, a)
		}
		a, err = postSigned(f.url, "/v1/tickets", other, ticketBody(fmt.Sprintf("n-other-t-%d", i), "Subject", ""))
		if err != nil || a.status != http.StatusCreated || a.took > time.Second {
			t.Fatalf("another clinic's ticket while one clinic is stuck: %v %+v", err, a)
		}
	}
	if n := f.count(t, waiting); n > 3 {
		t.Fatalf("%d calls wait for the audit lock, want at most 3", n)
	}

	// Every stuck request is answered, 503 with Retry-After, in bounded time.
	for i := 0; i < 13; i++ {
		select {
		case r := <-results:
			if r.err != nil || r.a.status != http.StatusServiceUnavailable || r.a.retryAfter != "5" {
				t.Errorf("%s of the stuck clinic: %v, status %d, Retry-After %q; want 503 and 5", r.name, r.err, r.a.status, r.a.retryAfter)
			}
			if r.a.took > 8*time.Second {
				t.Errorf("%s of the stuck clinic was answered after %v", r.name, r.a.took)
			}
		case <-time.After(15 * time.Second):
			t.Fatalf("only %d of 13 stuck requests were answered", i)
		}
	}
	// No call is left in the database: each ended at its own lock timeout.
	deadline = time.Now().Add(lockTimeout + 2*time.Second)
	for f.count(t, "select count(*) from pg_stat_activity where datname = current_database() and wait_event_type = 'Lock'") != 0 {
		if time.Now().After(deadline) {
			t.Fatal("a backend still waits for a lock long after every request was answered")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Nothing of them was written, and nothing is spent.
	if n := f.count(t, "select count(*) from tickets where clinic_id = $1", f.clinic); n != 0 {
		t.Fatalf("%d tickets were written by requests that were answered 503", n)
	}
	if n := f.count(t, "select count(*) from device_nonces where nonce like 'n-stuck-%'"); n != 0 {
		t.Fatalf("%d nonces were stored by requests that were answered 503", n)
	}

	if _, err := holder.Exec(ctx, "select pg_advisory_unlock_all()"); err != nil {
		t.Fatal(err)
	}
	if a, err := postSigned(f.url, "/v1/checkin", stuck[0], checkinBody("n-stuck-0")); err != nil || a.status != http.StatusOK {
		t.Fatalf("check-in with the same nonce after the lock was released: %v %+v", err, a)
	}
	if a, err := postSigned(f.url, "/v1/tickets", stuck[1], ticketBody("n-stuck-1", "Subject", "Details")); err != nil || a.status != http.StatusCreated {
		t.Fatalf("ticket with the same nonce after the lock was released: %v %+v", err, a)
	}
	if a, err := postSigned(f.url, "/v1/enrol", newcomer, enrolBody(t, newcomer, "enr_while_stuck")); err != nil || a.status != http.StatusCreated {
		t.Fatalf("enrolment with the same token after the lock was released: %v %+v", err, a)
	}
	f.auditIntact(t)
}

// A first enrolment takes the audit lock before it marks the token used:
// while it waits it holds no row at all.
func TestPGEnrolTakesTheAuditLockBeforeTheTokenRow(t *testing.T) {
	f := setupPG(t)
	ctx := context.Background()
	f.issueToken(t, "enr_order_first", "1 hour")
	holder, err := pgx.Connect(ctx, f.dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close(ctx)
	if _, err := holder.Exec(ctx, "select pg_advisory_lock(hashtextextended($1::text, 0))", f.clinic); err != nil {
		t.Fatal(err)
	}
	id, _ := agent.NewIdentity()
	done := make(chan error, 1)
	go func() { done <- f.client.Enrol(ctx, id, "enr_order_first", "front-desk-1", "windows") }()
	f.waitForAuditLockWaiter(t, done)
	for _, row := range []string{
		"select 1 from enrolment_tokens where clinic_id = '" + f.clinic + "' for update nowait",
		"select 1 from clinics where id = '" + f.clinic + "' for update nowait",
	} {
		tx, err := f.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, row); err != nil {
			t.Errorf("enrolment holds a row while it waits for the audit lock: %s: %v", row, err)
		}
		tx.Rollback(ctx)
	}
	// The token is used by someone else while this enrolment waits: it must
	// notice, and not enrol a second device with it.
	rival, _ := agent.NewIdentity()
	rivalKey := pubOf(rival)
	sum := sha256.Sum256([]byte("enr_order_first"))
	if _, err := holder.Exec(ctx, "select gateway_enrol($1, 'rival', 'windows', $2)", sum[:], []byte(rivalKey)); err != nil {
		t.Fatal(err)
	}
	if _, err := holder.Exec(ctx, "select pg_advisory_unlock_all()"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a token that was used while the enrolment waited enrolled a second device")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("enrolment did not finish after the audit lock was released")
	}
	if n := f.count(t, "select count(*) from devices where clinic_id = $1", f.clinic); n != 1 {
		t.Fatalf("%d devices enrolled with one token, want 1", n)
	}
	f.auditIntact(t)
}

// The same mix as TestPGCheckinsAndTicketsTogetherDoNotDeadlock with first
// enrolments added, each with a token of its own.
func TestPGEnrolmentsWithCheckinsDoNotDeadlock(t *testing.T) {
	f := setupPG(t)
	ctx := context.Background()
	id := f.enrolNew(t, "enr_mix_e")
	before := f.deadlocks(t)
	stop := time.Now().Add(3 * time.Second)
	var wg sync.WaitGroup
	var failed atomic.Value
	var enrolled, checkins atomic.Int64
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; time.Now().Before(stop); i++ {
			token := fmt.Sprintf("enr_mix_e_%d", i)
			sum := sha256.Sum256([]byte(token))
			if _, err := f.admin.Exec(ctx, `insert into enrolment_tokens (token_hash, clinic_id, expires_at, created_by)
				values ($1, $2, now() + interval '1 hour', 'test')`, sum[:], f.clinic); err != nil {
				failed.CompareAndSwap(nil, err.Error())
				return
			}
			fresh, _ := agent.NewIdentity()
			if err := f.client.Enrol(ctx, fresh, token, "pc", "windows"); err != nil {
				failed.CompareAndSwap(nil, err.Error())
			}
			enrolled.Add(1)
		}
	}()
	go func() {
		defer wg.Done()
		for time.Now().Before(stop) {
			if _, err := f.client.Checkin(ctx, id, nil, nil); err != nil {
				failed.CompareAndSwap(nil, err.Error())
			}
			checkins.Add(1)
		}
	}()
	wg.Wait()
	if msg := failed.Load(); msg != nil {
		t.Fatalf("a call failed: %v", msg)
	}
	if enrolled.Load() < 20 || checkins.Load() < 20 {
		t.Fatalf("too little happened: %d enrolments, %d check-ins", enrolled.Load(), checkins.Load())
	}
	time.Sleep(1200 * time.Millisecond)
	if after := f.deadlocks(t); after != before {
		t.Fatalf("Postgres broke %d deadlocks", after-before)
	}
	f.auditIntact(t)
}
