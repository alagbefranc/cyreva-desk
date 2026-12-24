// Package gateway is the only service endpoint agents talk to. It enrols
// devices and serves authenticated check-ins.
package gateway

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/alagbefranc/cyreva-desk/internal/protocol"
)

const maxBodyBytes = 64 << 10

const (
	maxFacts        = 64
	maxFactValueLen = 1024
	maxAcks         = 256
	maxNonceLen     = 64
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

type Server struct {
	store Store
	now   func() time.Time
}

func NewServer(store Store) *Server {
	return &Server{store: store, now: time.Now}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/enrol", s.handleEnrol)
	mux.HandleFunc("POST /v1/checkin", s.handleCheckin)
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
	// Validate everything else first so a bad request never burns the token.
	id, err := s.store.Enrol(r.Context(), req.Token, Device{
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

	dev, err := s.store.Device(r.Context(), r.Header.Get(protocol.HeaderDeviceID))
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
	if err := json.Unmarshal(body, &req); err != nil || req.Nonce == "" || len(req.Nonce) > maxNonceLen {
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
	cmds, err := s.store.Checkin(r.Context(), dev.ID, req.Nonce, req.Facts, req.Acks, req.Results)
	if errors.Is(err, ErrTooOften) {
		w.Header().Set("Retry-After", "10")
		fail(w, http.StatusTooManyRequests, "checking in too often")
		return
	}
	if errors.Is(err, ErrReplay) || errors.Is(err, ErrDeviceUnknown) {
		deny()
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
