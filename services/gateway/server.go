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
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/alagbefranc/cyreva-desk/internal/protocol"
)

const maxBodyBytes = 64 << 10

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

// Limits bounds what one request, one clinic and enrolment may take of the
// gateway. The zero value means the defaults.
//
// Every check-in, ticket and enrolment of a clinic waits for that clinic's
// audit lock in the database, and a call that waits there holds a pooled
// connection. Normally the wait is milliseconds. If the lock is stuck (a long
// or administrative session), these limits keep the clinic's waiting requests
// from taking every connection:
//
//   - at most PerClinic check-ins and tickets of one clinic are in the
//     database at a time; the rest wait here, holding no connection;
//   - at most Enrolments enrolments are in the database at a time, whatever
//     clinic their tokens belong to (the clinic is not known beforehand);
//   - each waits for a lock no longer than PGOptions.LockTimeout, and the
//     whole request no longer than StoreTimeout, then answers 503.
//
// So one stuck clinic holds at most PerClinic connections and enrolment at
// most Enrolments, of a pool of at least MinPoolConns. The bound is per
// clinic: PerClinic times the number of clinics stuck at the same moment,
// plus Enrolments, must stay below the pool size for the others to be served
// without waiting. Device look-ups take no lock and are not counted.
//
// The clinic's database work runs one at a time under the audit lock anyway,
// so the cap costs no throughput.
type Limits struct {
	// StoreTimeout is the deadline for all store calls of one request,
	// including the wait for a place under PerClinic or Enrolments.
	StoreTimeout time.Duration
	// PerClinic is how many check-ins and tickets of one clinic may be in the
	// store at once.
	PerClinic int
	// WaitingPerClinic is how many more may wait for a place; beyond it a
	// request is answered 503 at once.
	WaitingPerClinic int
	// Enrolments is how many enrolments may be in the store at once.
	Enrolments int
}

const (
	DefaultStoreTimeout     = 15 * time.Second
	DefaultPerClinic        = 2
	DefaultWaitingPerClinic = 256
	DefaultEnrolments       = 2
)

// busyRetryAfter is the Retry-After, in seconds, of every 503.
const busyRetryAfter = "5"

type Server struct {
	store  Store
	now    func() time.Time
	limits Limits
	gate   *gate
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
	return &Server{store: store, now: time.Now, limits: l, gate: &gate{keys: map[string]*gateKey{}}}
}

// gate admits a bounded number of callers per key at a time. The others wait
// in memory, holding nothing.
type gate struct {
	mu   sync.Mutex
	keys map[string]*gateKey
}

type gateKey struct {
	slots   chan struct{}
	waiting int // callers inside enter or holding a slot
}

// enter waits for one of max places under key and returns the function that
// gives it back. It returns ErrBusy when more than max+waiting callers are
// already there, or when ctx ends first.
func (g *gate) enter(ctx context.Context, key string, max, waiting int) (func(), error) {
	g.mu.Lock()
	k := g.keys[key]
	if k == nil {
		k = &gateKey{slots: make(chan struct{}, max)}
		g.keys[key] = k
	}
	if k.waiting >= max+waiting {
		g.mu.Unlock()
		return nil, ErrBusy
	}
	k.waiting++
	g.mu.Unlock()
	leave := func() {
		g.mu.Lock()
		k.waiting--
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

// enrolmentsKey is the gate key all enrolments share. A clinic ID is a UUID,
// so it cannot collide with one.
const enrolmentsKey = "enrolments"

// busy reports whether err means "try again later": the store said so, or
// the request's deadline ran out in a store that passes the context's error
// on.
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
	leave, err := s.gate.enter(ctx, enrolmentsKey, s.limits.Enrolments, s.limits.Enrolments*8)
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
	leave, err := s.gate.enter(ctx, dev.ClinicID, s.limits.PerClinic, s.limits.WaitingPerClinic)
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
	leave, err := s.gate.enter(ctx, dev.ClinicID, s.limits.PerClinic, s.limits.WaitingPerClinic)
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
