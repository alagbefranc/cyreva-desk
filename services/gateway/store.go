package gateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/alagbefranc/cyreva-desk/internal/protocol"
)

type Device struct {
	ID        string
	ClinicID  string
	Hostname  string
	Platform  string
	PublicKey ed25519.PublicKey
	LastSeen  time.Time
}

var (
	ErrTokenInvalid  = errors.New("enrolment token invalid, expired or already used")
	ErrDeviceUnknown = errors.New("device unknown")
	ErrReplay        = errors.New("request already seen")
)

// Store is what the gateway needs from persistence. The in-memory
// implementation below backs tests and local runs; production uses Postgres.
type Store interface {
	// RedeemToken atomically consumes a single-use token and returns its clinic.
	RedeemToken(token string, now time.Time) (clinicID string, err error)
	CreateDevice(d Device) error
	Device(id string) (Device, error)
	// RecordCheckin stores last-seen and rejects a nonce it has seen before.
	RecordCheckin(deviceID, nonce string, now time.Time) error
	// TakeCommands returns and removes the commands queued for a device.
	TakeCommands(deviceID string) ([]protocol.Command, error)
}

type tokenRecord struct {
	clinicID string
	expires  time.Time
	used     bool
}

type MemoryStore struct {
	mu       sync.Mutex
	tokens   map[string]*tokenRecord // keyed by sha256(token); raw tokens are never stored
	devices  map[string]Device
	nonces   map[string]time.Time
	commands map[string][]protocol.Command
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		tokens:   map[string]*tokenRecord{},
		devices:  map[string]Device{},
		nonces:   map[string]time.Time{},
		commands: map[string][]protocol.Command{},
	}
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func randomID(prefix string) string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + hex.EncodeToString(b)
}

// IssueToken creates a single-use enrolment token for one clinic.
func (s *MemoryStore) IssueToken(clinicID string, ttl time.Duration, now time.Time) string {
	token := randomID("enr_")
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[hashToken(token)] = &tokenRecord{clinicID: clinicID, expires: now.Add(ttl)}
	return token
}

func (s *MemoryStore) RedeemToken(token string, now time.Time) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.tokens[hashToken(token)]
	if !ok || rec.used || !now.Before(rec.expires) {
		return "", ErrTokenInvalid
	}
	rec.used = true
	return rec.clinicID, nil
}

func (s *MemoryStore) CreateDevice(d Device) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.devices[d.ID] = d
	return nil
}

func (s *MemoryStore) Device(id string) (Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.devices[id]
	if !ok {
		return Device{}, ErrDeviceUnknown
	}
	return d, nil
}

func (s *MemoryStore) RecordCheckin(deviceID, nonce string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.devices[deviceID]
	if !ok {
		return ErrDeviceUnknown
	}
	// Nonces only need to outlive the signature validity window.
	for k, seen := range s.nonces {
		if now.Sub(seen) > 2*protocol.MaxClockSkew {
			delete(s.nonces, k)
		}
	}
	key := deviceID + "/" + nonce
	if _, dup := s.nonces[key]; dup {
		return ErrReplay
	}
	s.nonces[key] = now
	d.LastSeen = now
	s.devices[deviceID] = d
	return nil
}

// QueueCommand adds a command for a device to collect at its next check-in.
func (s *MemoryStore) QueueCommand(deviceID string, c protocol.Command) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.commands[deviceID] = append(s.commands[deviceID], c)
}

func (s *MemoryStore) TakeCommands(deviceID string) ([]protocol.Command, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cmds := s.commands[deviceID]
	delete(s.commands, deviceID)
	return cmds, nil
}
