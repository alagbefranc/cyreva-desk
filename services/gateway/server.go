// Package gateway is the only service endpoint agents talk to. It enrols
// devices, serves authenticated check-ins and takes support tickets.
package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/alagbefranc/cyreva-desk/internal/protocol"
)

const maxBodyBytes = 64 << 10

// How long a request beyond the enrolment limit waits for its look-up, and how long that may take.
const overLaneWait = 2 * time.Second

const (
	maxFacts        = 64
	maxFactValueLen = 1024
	maxAcks         = 256
	maxHostname     = 255
)

var factKey = regexp.MustCompile(`^[a-z0-9_.]{1,64}$`)

var allowedPlatforms = map[string]bool{"windows": true, "macos": true, "linux": true}

// plainDetail keeps printable ASCII and replaces everything else with a
// space, including bidi and line-separator characters. The detail is shown
// to people and stored as JSON, which cannot hold a NUL; a device must not be
// stuck re-sending a result because its error text contained one.
func plainDetail(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return ' '
		}
		return r
	}, s)
}

// Limits bounds what one request, one device, one clinic and one source
// address may take of the gateway. The zero value means the defaults.
//
// Every check-in, ticket and enrolment of a clinic waits for that clinic's
// audit lock in the database, and a call that waits there holds a pooled
// connection. Normally the wait is milliseconds. If the lock is stuck (a long
// or administrative session), these limits keep the clinic's waiting requests
// from taking every connection:
//
//   - at most PerClinic check-ins and tickets of one clinic are in the
//     database at a time; the rest wait here, holding no connection;
//   - at most Enrolments enrolments into one clinic are in the database at a
//     time, counted apart from its check-ins and tickets. The clinic is
//     learnt from the token by a read that takes no lock, before any place is
//     taken: an unknown, expired or used token is refused there and never
//     waits;
//   - of those that wait or are in the database, at most PerDevice come from
//     one device (or, for an enrolment, carry one token), so one device
//     cannot fill its clinic's queue;
//   - a request waits for a place, and then for a database connection, no
//     longer than StoreTimeout, and is answered 503 if it gets neither. Once
//     its call has been sent to the database it is not given up: the call
//     ends by itself, at the latest after PGOptions.LockTimeout in a lock
//     wait or PGOptions.StatementTimeout otherwise, and the answer is the
//     call's own. So a 503 always means that nothing was written.
//
// So one stuck clinic holds at most PerClinic + Enrolments connections of a
// pool of at least MinPoolConns. The bound is per clinic: that sum times the
// number of clinics stuck at the same moment must stay below the pool size
// for the others to be served without waiting. Device and token look-ups
// take no lock and are not counted.
//
// The clinic's database work runs one at a time under the audit lock anyway,
// so the caps cost no throughput.
//
// Enrolment needs no credential to attempt, so it also has a limit per
// source address; see EnrolPerAddress.
type Limits struct {
	// StoreTimeout is how long a request may wait for a place under
	// PerClinic or Enrolments and then for a database connection. It does not
	// end a call that has been sent to the database.
	StoreTimeout time.Duration
	// PerClinic is how many check-ins and tickets of one clinic may be in the
	// store at once.
	PerClinic int
	// WaitingPerClinic is how many more may wait for a place; beyond it a
	// request is answered 503 at once.
	WaitingPerClinic int
	// Enrolments is how many enrolments into one clinic may be in the store
	// at once. Eight times as many may wait.
	Enrolments int
	// PerDevice is how many requests of one device may be in the store or
	// waiting for a place at once, and how many enrolments with one token.
	// Beyond it a request is answered 503 at once.
	PerDevice int
	// EnrolPerAddress is how many enrolment requests one source address may
	// make in EnrolWindow, valid or not; further ones are answered 429 before
	// the body is read. Negative: no limit. An IPv6 source is counted by its
	// /64. At most maxEnrolSources sources are remembered; while that many
	// are active, a source not among them is not limited.
	EnrolPerAddress int
	// EnrolWindow is the time in which a source's whole allowance comes back.
	EnrolWindow time.Duration
	// TrustedProxies are the reverse proxies whose X-Forwarded-For is
	// believed when working out the source address. Empty (the default): the
	// source is the address the connection comes from. See ParseTrustedProxies.
	TrustedProxies []netip.Prefix
}

const (
	DefaultStoreTimeout     = 15 * time.Second
	DefaultPerClinic        = 2
	DefaultWaitingPerClinic = 256
	DefaultEnrolments       = 1
	DefaultPerDevice        = 4
	DefaultEnrolPerAddress  = 30
	DefaultEnrolWindow      = time.Minute
)

// busyRetryAfter is the Retry-After, in seconds, of every 503.
const busyRetryAfter = "5"

type Server struct {
	store  Store
	now    func() time.Time
	limits Limits
	gate   *gate
	enrols *addressLimiter
	// Requests beyond a source's enrolment limit are looked at this many at a time.
	overLane chan struct{}
}

func NewServer(store Store) *Server {
	return NewServerWith(store, Limits{})
}

func NewServerWith(store Store, l Limits) *Server {
	if l.StoreTimeout <= 0 {
		l.StoreTimeout = DefaultStoreTimeout
	}
	if l.PerClinic <= 0 {
		l.PerClinic = DefaultPerClinic
	}
	if l.WaitingPerClinic <= 0 {
		l.WaitingPerClinic = DefaultWaitingPerClinic
	}
	if l.Enrolments <= 0 {
		l.Enrolments = DefaultEnrolments
	}
	if l.PerDevice <= 0 {
		l.PerDevice = DefaultPerDevice
	}
	if l.EnrolPerAddress == 0 {
		l.EnrolPerAddress = DefaultEnrolPerAddress
	}
	if l.EnrolWindow <= 0 {
		l.EnrolWindow = DefaultEnrolWindow
	}
	s := &Server{store: store, now: time.Now, limits: l, gate: &gate{keys: map[string]*gateKey{}}, overLane: make(chan struct{}, 2)}
	if l.EnrolPerAddress > 0 {
		s.enrols = newAddressLimiter(l.EnrolPerAddress, l.EnrolWindow)
	}
	return s
}

// gate admits a bounded number of callers per key at a time. The others wait
// in memory, holding nothing.
type gate struct {
	mu   sync.Mutex
	keys map[string]*gateKey
}

type gateKey struct {
	slots   chan struct{}
	waiting int            // callers inside enter or holding a slot
	owners  map[string]int // the same, per owner
}

// enter waits for one of max places under key and returns the function that
// gives it back. It returns ErrBusy at once when max+waiting callers are
// already there or perOwner of them are owner's, and when ctx ends first.
func (g *gate) enter(ctx context.Context, key, owner string, max, waiting, perOwner int) (func(), error) {
	g.mu.Lock()
	k := g.keys[key]
	if k == nil {
		k = &gateKey{slots: make(chan struct{}, max), owners: map[string]int{}}
		g.keys[key] = k
	}
	if k.waiting >= max+waiting || k.owners[owner] >= perOwner {
		g.mu.Unlock()
		return nil, ErrBusy
	}
	k.waiting++
	k.owners[owner]++
	g.mu.Unlock()
	leave := func() {
		g.mu.Lock()
		k.waiting--
		if k.owners[owner]--; k.owners[owner] == 0 {
			delete(k.owners, owner)
		}
		if k.waiting == 0 {
			delete(g.keys, key)
		}
		g.mu.Unlock()
	}
	select {
	case k.slots <- struct{}{}:
		return func() { <-k.slots; leave() }, nil
	case <-ctx.Done():
		leave()
		return nil, ErrBusy
	}
}

// enrolmentsKey is the gate key of the enrolments into one clinic. A clinic
// ID is a UUID, so it cannot collide with the clinic's own key.
func enrolmentsKey(clinicID string) string { return "enrolments:" + clinicID }

// maxEnrolSources bounds the memory of the per-address limit.
const maxEnrolSources = 50_000

// addressLimiter allows each source a number of requests that comes back
// evenly over a window (a token bucket per source).
type addressLimiter struct {
	mu      sync.Mutex
	burst   float64
	window  time.Duration
	sources map[netip.Addr]*addressBucket
}

type addressBucket struct {
	left float64
	at   time.Time
}

func newAddressLimiter(burst int, window time.Duration) *addressLimiter {
	return &addressLimiter{burst: float64(burst), window: window, sources: map[netip.Addr]*addressBucket{}}
}

// allow reports whether source may make a request now and, if not, after how
// many seconds it may.
func (l *addressLimiter) allow(source netip.Addr, now time.Time) (bool, int) {
	if source.Is6() {
		// One subscriber usually holds a whole /64.
		if p, err := source.Prefix(64); err == nil {
			source = p.Addr()
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.sources[source]
	if b == nil {
		if len(l.sources) >= maxEnrolSources {
			for a, old := range l.sources {
				if now.Sub(old.at) >= l.window {
					delete(l.sources, a) // its allowance is whole again
				}
			}
			if len(l.sources) >= maxEnrolSources {
				return true, 0
			}
		}
		b = &addressBucket{left: l.burst, at: now}
		l.sources[source] = b
	}
	perSecond := l.burst / l.window.Seconds()
	if gained := now.Sub(b.at).Seconds() * perSecond; gained > 0 {
		b.left = min(l.burst, b.left+gained)
		b.at = now
	}
	if b.left < 1 {
		return false, int(math.Ceil((1 - b.left) / perSecond))
	}
	b.left--
	return true, 0
}

// minProxyPrefix is the widest range ParseTrustedProxies accepts, as the
// API's TRUST_PROXY does: a wider one names networks, not proxies.
const minProxyPrefix = 8

// ParseTrustedProxies reads a comma-separated list of the addresses or CIDR
// ranges of the reverse proxies in front of the gateway. Only a connection
// from one of them has its X-Forwarded-For read. It refuses a range wider
// than /8 and an IPv4-mapped IPv6 entry (write the IPv4 form), because either
// would let callers choose the address they are counted under. Empty means
// none: the source address is the connection's.
func ParseTrustedProxies(list string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, entry := range strings.Split(list, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		var p netip.Prefix
		if strings.Contains(entry, "/") {
			parsed, err := netip.ParsePrefix(entry)
			if err != nil {
				return nil, fmt.Errorf("trusted proxy %q is not an address or CIDR range", entry)
			}
			p = parsed.Masked()
		} else {
			a, err := netip.ParseAddr(entry)
			if err != nil || a.Zone() != "" {
				return nil, fmt.Errorf("trusted proxy %q is not an address or CIDR range", entry)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Addr().Is4In6() {
			return nil, fmt.Errorf("trusted proxy %q is an IPv4-mapped IPv6 address; write the IPv4 form", entry)
		}
		if p.Bits() < minProxyPrefix {
			return nil, fmt.Errorf("trusted proxy %q is wider than /%d; name the proxies themselves", entry, minProxyPrefix)
		}
		out = append(out, p)
	}
	if len(out) > 32 {
		return nil, errors.New("more than 32 trusted proxies")
	}
	return out, nil
}

func (s *Server) trusted(a netip.Addr) bool {
	for _, p := range s.limits.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// sourceAddress is the address a request is counted under: the connection's
// peer, unless that peer is a trusted proxy. Then it is the nearest address
// in X-Forwarded-For, read from the right, that is not itself a trusted
// proxy; what stands to the left of it is the client's own claim and is not
// believed. A header that does not parse stops the walk at the last address
// that was vouched for.
func (s *Server) sourceAddress(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	source := ap.Addr().Unmap().WithZone("")
	if !s.trusted(source) {
		return source
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		source = a.Unmap().WithZone("")
		if !s.trusted(source) {
			break
		}
	}
	return source
}

// busy reports whether err means "try again later, nothing was written": the
// store said so, or the request's deadline ran out in a store that passes
// the context's error on. A store may do that only for a call that has
// written nothing (see Store).
func busy(err error) bool {
	return errors.Is(err, ErrBusy) || errors.Is(err, context.DeadlineExceeded)
}

func failBusy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", busyRetryAfter)
	fail(w, http.StatusServiceUnavailable, "busy, try again")
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/enrol", s.handleEnrol)
	mux.HandleFunc("POST /v1/checkin", s.handleCheckin)
	mux.HandleFunc("POST /v1/tickets", s.handleTicket)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		fail(w, http.StatusRequestEntityTooLarge, "body too large")
		return nil, false
	}
	return body, true
}

func (s *Server) handleEnrol(w http.ResponseWriter, r *http.Request) {
	// Counted by source address first: enrolment is the one route anybody
	// can call. A source over its limit is not turned away unread, though:
	// behind a reverse proxy or a shared office address many callers have one
	// source, and one of them must not be able to stop the others enrolling.
	// So a request beyond the limit is still looked at, two at a time, and
	// goes ahead only if its token is a live one; anything else gets 429.
	over, after := false, 0
	if s.enrols != nil {
		if ok, wait := s.enrols.allow(s.sourceAddress(r), s.now()); !ok {
			over, after = true, wait
		}
	}
	tooMany := func() {
		w.Header().Set("Retry-After", strconv.Itoa(after))
		fail(w, http.StatusTooManyRequests, "too many enrolment requests from this address")
	}
	if over {
		select {
		case s.overLane <- struct{}{}:
		case <-time.After(overLaneWait):
			tooMany()
			return
		case <-r.Context().Done():
			tooMany()
			return
		}
		released := false
		release := func() {
			if !released {
				released = true
				<-s.overLane
			}
		}
		defer release()
		body, ok := readBody(w, r)
		if !ok {
			return
		}
		var req protocol.EnrolRequest
		pub := []byte(nil)
		if json.Unmarshal(body, &req) == nil {
			pub, _ = base64.StdEncoding.DecodeString(req.PublicKey)
		}
		if len(pub) != ed25519.PublicKeySize {
			tooMany()
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), overLaneWait)
		_, err := s.store.EnrolClinic(ctx, req.Token, ed25519.PublicKey(pub))
		cancel()
		release()
		if err != nil {
			tooMany()
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	var req protocol.EnrolRequest
	if err := json.Unmarshal(body, &req); err != nil {
		fail(w, http.StatusBadRequest, "malformed request")
		return
	}
	pub, err := base64.StdEncoding.DecodeString(req.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		fail(w, http.StatusBadRequest, "public_key must be a base64 ed25519 key")
		return
	}
	if req.Hostname == "" || len(req.Hostname) > maxHostname || !allowedPlatforms[req.Platform] {
		fail(w, http.StatusBadRequest, "hostname or platform invalid")
		return
	}
	// Proof of possession: the request must be signed with the key being
	// enrolled, so nobody can register a public key they do not hold.
	if err := protocol.Verify(ed25519.PublicKey(pub), "", r.Method, r.URL.Path,
		r.Header.Get(protocol.HeaderTimestamp), r.Header.Get(protocol.HeaderSignature),
		body, s.now()); err != nil {
		fail(w, http.StatusUnauthorized, "enrolment request is not signed with the enrolled key")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.limits.StoreTimeout)
	defer cancel()
	// Which clinic the token enrols into, by a read that takes no lock. A
	// token that is unknown, expired, or used by another key is refused here
	// and takes no place: a flood of them cannot keep real enrolments out.
	clinic, err := s.store.EnrolClinic(ctx, req.Token, ed25519.PublicKey(pub))
	if errors.Is(err, ErrTokenInvalid) {
		fail(w, http.StatusUnauthorized, "enrolment token rejected")
		return
	}
	if busy(err) {
		failBusy(w)
		return
	}
	if err != nil {
		fail(w, http.StatusInternalServerError, "could not enrol device")
		return
	}
	// Enrolments wait per clinic, as check-ins do, and per token.
	leave, err := s.gate.enter(ctx, enrolmentsKey(clinic), string(hashToken(req.Token)),
		s.limits.Enrolments, s.limits.Enrolments*8, s.limits.PerDevice)
	if err != nil {
		failBusy(w)
		return
	}
	defer leave()
	// Validate everything else first so a bad request never burns the token.
	id, err := s.store.Enrol(ctx, req.Token, Device{
		Hostname:  req.Hostname,
		Platform:  req.Platform,
		PublicKey: ed25519.PublicKey(pub),
	})
	if errors.Is(err, ErrTokenInvalid) {
		fail(w, http.StatusUnauthorized, "enrolment token rejected")
		return
	}
	if errors.Is(err, ErrKeyInUse) {
		fail(w, http.StatusConflict, "public key already enrolled")
		return
	}
	if busy(err) {
		// Nothing was written: the token is still unused.
		failBusy(w)
		return
	}
	if err != nil {
		fail(w, http.StatusInternalServerError, "could not enrol device")
		return
	}
	writeJSON(w, http.StatusCreated, protocol.EnrolResponse{DeviceID: id})
}

func (s *Server) handleCheckin(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	// One generic answer for every authentication failure, so a caller
	// cannot learn whether a device ID exists.
	deny := func() { fail(w, http.StatusUnauthorized, "not authenticated") }
	ctx, cancel := context.WithTimeout(r.Context(), s.limits.StoreTimeout)
	defer cancel()

	dev, err := s.store.Device(ctx, r.Header.Get(protocol.HeaderDeviceID))
	if err != nil {
		deny()
		return
	}
	if err := protocol.Verify(dev.PublicKey, dev.ID, r.Method, r.URL.Path,
		r.Header.Get(protocol.HeaderTimestamp), r.Header.Get(protocol.HeaderSignature),
		body, s.now()); err != nil {
		deny()
		return
	}
	var req protocol.CheckinRequest
	if err := json.Unmarshal(body, &req); err != nil || !protocol.ValidNonce(req.Nonce) {
		fail(w, http.StatusBadRequest, "malformed request")
		return
	}
	if len(req.Facts) > maxFacts {
		fail(w, http.StatusBadRequest, "too many facts")
		return
	}
	for k, v := range req.Facts {
		if !factKey.MatchString(k) || len(v) > maxFactValueLen {
			fail(w, http.StatusBadRequest, "invalid fact name or oversized value")
			return
		}
	}
	if len(req.Acks) > maxAcks {
		fail(w, http.StatusBadRequest, "too many acknowledgements")
		return
	}
	for _, a := range req.Acks {
		if a == "" || len(a) > 64 {
			fail(w, http.StatusBadRequest, "invalid acknowledgement")
			return
		}
	}
	if len(req.Results) > protocol.MaxResultsPerCheckin {
		fail(w, http.StatusBadRequest, "too many results")
		return
	}
	for i := range req.Results {
		res := &req.Results[i]
		if !uuidPattern.MatchString(res.ID) || !ValidResultStatus(res.Status) ||
			len(res.Detail) > protocol.MaxResultDetailBytes {
			fail(w, http.StatusBadRequest, "invalid result")
			return
		}
		res.Detail = plainDetail(res.Detail)
	}
	leave, err := s.gate.enter(ctx, dev.ClinicID, dev.ID, s.limits.PerClinic, s.limits.WaitingPerClinic, s.limits.PerDevice)
	if err != nil {
		failBusy(w)
		return
	}
	defer leave()
	cmds, err := s.store.Checkin(ctx, dev.ID, req.Nonce, req.Facts, req.Acks, req.Results)
	if errors.Is(err, ErrTooOften) {
		w.Header().Set("Retry-After", "10")
		fail(w, http.StatusTooManyRequests, "checking in too often")
		return
	}
	if errors.Is(err, ErrReplay) || errors.Is(err, ErrDeviceUnknown) {
		deny()
		return
	}
	if errors.Is(err, ErrNonceInvalid) {
		fail(w, http.StatusBadRequest, "malformed request")
		return
	}
	if busy(err) {
		failBusy(w)
		return
	}
	if err != nil {
		fail(w, http.StatusInternalServerError, "check-in failed")
		return
	}
	if cmds == nil {
		cmds = []protocol.Command{}
	}
	writeJSON(w, http.StatusOK, protocol.CheckinResponse{Commands: cmds})
}

// handleTicket opens a support ticket. The request is signed like a
// check-in. Subject and details are untrusted text that may hold patient
// information: they are passed to the store and nowhere else, never logged
// and never echoed in a response.
func (s *Server) handleTicket(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	deny := func() { fail(w, http.StatusUnauthorized, "not authenticated") }
	ctx, cancel := context.WithTimeout(r.Context(), s.limits.StoreTimeout)
	defer cancel()

	dev, err := s.store.Device(ctx, r.Header.Get(protocol.HeaderDeviceID))
	if err != nil {
		deny()
		return
	}
	if err := protocol.Verify(dev.PublicKey, dev.ID, r.Method, r.URL.Path,
		r.Header.Get(protocol.HeaderTimestamp), r.Header.Get(protocol.HeaderSignature),
		body, s.now()); err != nil {
		deny()
		return
	}
	req, ok := decodeTicketRequest(body)
	if !ok || !protocol.ValidNonce(req.Nonce) {
		fail(w, http.StatusBadRequest, "malformed request")
		return
	}
	if !ValidTicketText(req.Subject, req.Details) {
		fail(w, http.StatusBadRequest, "subject or details missing, too long or not plain text")
		return
	}
	leave, err := s.gate.enter(ctx, dev.ClinicID, dev.ID, s.limits.PerClinic, s.limits.WaitingPerClinic, s.limits.PerDevice)
	if err != nil {
		failBusy(w)
		return
	}
	defer leave()
	t, err := s.store.OpenTicket(ctx, dev.ID, req.Nonce, req.Subject, req.Details)
	switch {
	case errors.Is(err, ErrTicketRate):
		w.Header().Set("Retry-After", "600")
		fail(w, http.StatusTooManyRequests, "too many tickets from this device")
	case errors.Is(err, ErrTicketInvalid):
		fail(w, http.StatusBadRequest, "subject or details missing, too long or not plain text")
	case errors.Is(err, ErrNonceInvalid):
		fail(w, http.StatusBadRequest, "malformed request")
	case busy(err):
		failBusy(w)
	case errors.Is(err, ErrReplay) || errors.Is(err, ErrDeviceUnknown):
		deny()
	case err != nil:
		fail(w, http.StatusInternalServerError, "could not open ticket")
	default:
		writeJSON(w, http.StatusCreated, protocol.TicketResponse{TicketID: t.ID, Number: t.Number})
	}
}

// decodeTicketRequest reads a ticket request strictly: one JSON object whose
// members are "nonce", "subject" and "details", spelled exactly so, each at
// most once and each a string, with nothing after the object. A member this
// version does not know ("action", "approve", "SUBJECT", ...) makes the
// request malformed; it is not dropped. encoding/json alone would match names
// without regard to case and let the last of two members win.
func decodeTicketRequest(body []byte) (protocol.TicketRequest, bool) {
	var req protocol.TicketRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return req, false
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		name, isString := tok.(string)
		if err != nil || !isString || seen[name] {
			return req, false
		}
		seen[name] = true
		tok, err = dec.Token()
		value, isString := tok.(string)
		if err != nil || !isString {
			return req, false
		}
		switch name {
		case "nonce":
			req.Nonce = value
		case "subject":
			req.Subject = value
		case "details":
			req.Details = value
		default:
			return req, false
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return req, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return req, false
	}
	return req, true
}
