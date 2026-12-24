package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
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
	ErrTooOften      = errors.New("device is checking in too often")
	ErrKeyInUse      = errors.New("public key already belongs to a device")
)

// CommandLease is how long a handed-over command may go unacknowledged
// before it is handed over again.
const CommandLease = 2 * time.Minute

// MaxCommandsPerCheckin bounds one hand-over, so the acknowledgements for it
// fit in the next request (maxAcks) and the response stays small. The same
// number is fixed in gateway_checkin.
const MaxCommandsPerCheckin = 50

// MaxFactKeysPerDevice caps how many distinct fact names one device may
// accumulate. Facts under further new names are ignored.
const MaxFactKeysPerDevice = 128

// Store is what the gateway needs from persistence. PGStore is the real
// one; MemoryStore backs unit tests and database-free local runs.
type Store interface {
	// Enrol atomically consumes a single-use token and creates the device
	// in the token's clinic. It returns the new device ID. Repeating the
	// call with the same token and key returns the same device. An unused
	// token presented with the key of a device of the same clinic that has
	// never checked in adopts that device (retry after the first token
	// expired); any other reuse of a key is ErrKeyInUse.
	Enrol(ctx context.Context, token string, d Device) (string, error)
	Device(ctx context.Context, id string) (Device, error)
	// Checkin rejects a nonce it has seen before, records last-seen and the
	// reported facts, marks acknowledged commands delivered, and returns up
	// to MaxCommandsPerCheckin commands, oldest first, that are queued or
	// whose lease has run out.
	Checkin(ctx context.Context, deviceID, nonce string, facts map[string]json.RawMessage, acks []string) ([]protocol.Command, error)
}

func hashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

func randomID(prefix string) string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + hex.EncodeToString(b)
}

type tokenRecord struct {
	clinicID string
	expires  time.Time
	used     bool
	deviceID string
}

type pendingCommand struct {
	cmd    protocol.Command
	sentAt time.Time // zero until first handed over
}

type MemoryStore struct {
	Now func() time.Time
	// MinCheckinInterval mirrors the database setting. Zero disables it.
	MinCheckinInterval time.Duration

	mu       sync.Mutex
	tokens   map[string]*tokenRecord // keyed by token hash; raw tokens are never stored
	devices  map[string]Device
	nonces   map[string]time.Time
	commands map[string][]*pendingCommand
	facts    map[string]map[string]json.RawMessage
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		Now:      time.Now,
		tokens:   map[string]*tokenRecord{},
		devices:  map[string]Device{},
		nonces:   map[string]time.Time{},
		commands: map[string][]*pendingCommand{},
		facts:    map[string]map[string]json.RawMessage{},
	}
}

// IssueToken creates a single-use enrolment token for one clinic.
func (s *MemoryStore) IssueToken(clinicID string, ttl time.Duration, now time.Time) string {
	token := randomID("enr_")
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[string(hashToken(token))] = &tokenRecord{clinicID: clinicID, expires: now.Add(ttl)}
	return token
}

func (s *MemoryStore) Enrol(_ context.Context, token string, d Device) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.tokens[string(hashToken(token))]
	if !ok || !s.Now().Before(rec.expires) {
		return "", ErrTokenInvalid
	}
	if rec.used {
		if prev, ok := s.devices[rec.deviceID]; ok && prev.PublicKey.Equal(d.PublicKey) {
			return prev.ID, nil
		}
		return "", ErrTokenInvalid
	}
	for _, other := range s.devices {
		if !other.PublicKey.Equal(d.PublicKey) {
			continue
		}
		if other.ClinicID == rec.clinicID && other.LastSeen.IsZero() {
			rec.used = true
			rec.deviceID = other.ID
			return other.ID, nil
		}
		return "", ErrKeyInUse
	}
	rec.used = true
	d.ID = randomID("dev_")
	d.ClinicID = rec.clinicID
	rec.deviceID = d.ID
	s.devices[d.ID] = d
	return d.ID, nil
}

func (s *MemoryStore) Device(_ context.Context, id string) (Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.devices[id]
	if !ok {
		return Device{}, ErrDeviceUnknown
	}
	return d, nil
}

func (s *MemoryStore) Checkin(_ context.Context, deviceID, nonce string, facts map[string]json.RawMessage, acks []string) ([]protocol.Command, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.devices[deviceID]
	if !ok {
		return nil, ErrDeviceUnknown
	}
	now := s.Now()
	if !d.LastSeen.IsZero() && now.Sub(d.LastSeen) < s.MinCheckinInterval {
		return nil, ErrTooOften
	}
	// Nonces only need to outlive the signature validity window.
	for k, seen := range s.nonces {
		if now.Sub(seen) > 3*protocol.MaxClockSkew {
			delete(s.nonces, k)
		}
	}
	key := deviceID + "/" + nonce
	if _, dup := s.nonces[key]; dup {
		return nil, ErrReplay
	}
	s.nonces[key] = now
	d.LastSeen = now
	s.devices[deviceID] = d
	if s.facts[deviceID] == nil {
		s.facts[deviceID] = map[string]json.RawMessage{}
	}
	// Known names first, then new ones in name order up to the cap, as the
	// database does.
	names := make([]string, 0, len(facts))
	for k := range facts {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		if _, known := s.facts[deviceID][k]; !known && len(s.facts[deviceID]) >= MaxFactKeysPerDevice {
			continue
		}
		s.facts[deviceID][k] = facts[k]
	}

	acked := map[string]bool{}
	for _, id := range acks {
		acked[id] = true
	}
	var keep []*pendingCommand
	var out []protocol.Command
	for _, pc := range s.commands[deviceID] {
		// Only a command that was actually handed over can be acknowledged.
		if !pc.sentAt.IsZero() && acked[pc.cmd.ID] {
			continue
		}
		if len(out) < MaxCommandsPerCheckin && (pc.sentAt.IsZero() || now.Sub(pc.sentAt) > CommandLease) {
			pc.sentAt = now
			out = append(out, pc.cmd)
		}
		keep = append(keep, pc)
	}
	s.commands[deviceID] = keep
	return out, nil
}

// QueueCommand adds a command for a device to collect at its next check-in.
func (s *MemoryStore) QueueCommand(deviceID string, c protocol.Command) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.commands[deviceID] = append(s.commands[deviceID], &pendingCommand{cmd: c})
}

// PendingCommands reports how many commands are not yet acknowledged.
func (s *MemoryStore) PendingCommands(deviceID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.commands[deviceID])
}

// Facts returns the latest facts reported by a device.
func (s *MemoryStore) Facts(deviceID string) map[string]json.RawMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]json.RawMessage{}
	for k, v := range s.facts[deviceID] {
		out[k] = v
	}
	return out
}
