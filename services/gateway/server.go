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
	"time"

	"github.com/alagbefranc/cyreva-desk/internal/protocol"
)

const maxBodyBytes = 64 << 10

var allowedPlatforms = map[string]bool{"windows": true, "macos": true, "linux": true}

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
	if req.Hostname == "" || len(req.Hostname) > 255 || !allowedPlatforms[req.Platform] {
		fail(w, http.StatusBadRequest, "hostname or platform invalid")
		return
	}
	// Validate everything else first so a bad request never burns the token.
	clinicID, err := s.store.RedeemToken(req.Token, s.now())
	if err != nil {
		fail(w, http.StatusUnauthorized, "enrolment token rejected")
		return
	}
	dev := Device{
		ID:        randomID("dev_"),
		ClinicID:  clinicID,
		Hostname:  req.Hostname,
		Platform:  req.Platform,
		PublicKey: ed25519.PublicKey(pub),
	}
	if err := s.store.CreateDevice(dev); err != nil {
		fail(w, http.StatusInternalServerError, "could not enrol device")
		return
	}
	writeJSON(w, http.StatusCreated, protocol.EnrolResponse{DeviceID: dev.ID})
}

func (s *Server) handleCheckin(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	// One generic answer for every authentication failure, so a caller
	// cannot learn whether a device ID exists.
	deny := func() { fail(w, http.StatusUnauthorized, "not authenticated") }

	dev, err := s.store.Device(r.Header.Get(protocol.HeaderDeviceID))
	if err != nil {
		deny()
		return
	}
	if err := protocol.Verify(dev.PublicKey, r.Method, r.URL.Path,
		r.Header.Get(protocol.HeaderTimestamp), r.Header.Get(protocol.HeaderSignature),
		body, s.now()); err != nil {
		deny()
		return
	}
	var req protocol.CheckinRequest
	if err := json.Unmarshal(body, &req); err != nil || req.Nonce == "" {
		fail(w, http.StatusBadRequest, "malformed request")
		return
	}
	if err := s.store.RecordCheckin(dev.ID, req.Nonce, s.now()); err != nil {
		if errors.Is(err, ErrReplay) {
			deny()
			return
		}
		fail(w, http.StatusInternalServerError, "check-in failed")
		return
	}
	cmds, err := s.store.TakeCommands(dev.ID)
	if err != nil {
		fail(w, http.StatusInternalServerError, "check-in failed")
		return
	}
	if cmds == nil {
		cmds = []protocol.Command{}
	}
	writeJSON(w, http.StatusOK, protocol.CheckinResponse{Commands: cmds})
}
