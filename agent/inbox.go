package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/alagbefranc/cyreva-desk/internal/protocol"
)

const (
	// MaxAcksPerCheckin matches the gateway's limit on acks in one request.
	MaxAcksPerCheckin = 256
	// MaxPendingAcks bounds the acknowledgement backlog. Beyond it the oldest
	// are dropped; the gateway hands those commands over again after the lease.
	MaxPendingAcks = 4096
	// MaxSeenCommands bounds the de-duplication set; the oldest IDs go first.
	MaxSeenCommands = 8192

	maxInboxFileBytes = 4 << 20
	maxCommandIDBytes = 128
)

// Inbox tracks commands across check-ins: which have been received and
// still need acknowledging, and which have been seen before, so that a
// command handed over twice is only acted on once.
type Inbox struct {
	deviceID string
	seen     map[string]bool
	order    []string // seen IDs, oldest first
	pending  []string
}

func NewInbox() *Inbox { return &Inbox{seen: map[string]bool{}} }

// InboxPath returns the inbox file that belongs to an identity file:
// same directory, "<identity name without extension>.inbox.json".
func InboxPath(identityPath string) string {
	base := filepath.Base(identityPath)
	base = strings.TrimSuffix(base, filepath.Ext(base))
	return filepath.Join(filepath.Dir(identityPath), base+".inbox.json")
}

type inboxFile struct {
	DeviceID string   `json:"device_id"`
	Pending  []string `json:"pending"`
	Seen     []string `json:"seen"`
}

// LoadInbox reads the inbox saved for deviceID. It always returns a usable
// inbox: a missing file gives an empty one with a nil error; an unreadable,
// corrupt or foreign file gives an empty one and an error for the caller to
// log. The next Save replaces the file.
func LoadInbox(path, deviceID string) (*Inbox, error) {
	b := NewInbox()
	b.deviceID = deviceID
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return b, nil
	}
	if err != nil {
		return b, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxInboxFileBytes+1))
	if err != nil {
		return b, err
	}
	if len(data) > maxInboxFileBytes {
		return b, fmt.Errorf("inbox file %s is larger than %d bytes", path, maxInboxFileBytes)
	}
	var file inboxFile
	if err := json.Unmarshal(data, &file); err != nil {
		return b, fmt.Errorf("inbox file %s corrupt: %w", path, err)
	}
	if file.DeviceID != deviceID {
		return b, fmt.Errorf("inbox file %s belongs to another device", path)
	}
	for _, id := range append(file.Seen, file.Pending...) {
		if id == "" || len(id) > maxCommandIDBytes {
			return b, fmt.Errorf("inbox file %s corrupt: invalid command ID", path)
		}
	}
	for _, id := range file.Seen {
		b.markSeen(id)
	}
	for _, id := range file.Pending {
		b.addPending(id)
	}
	return b, nil
}

// Save writes the inbox atomically with mode 0600.
func (b *Inbox) Save(path string) error {
	data, err := json.Marshal(inboxFile{DeviceID: b.deviceID, Pending: b.pending, Seen: b.order})
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data)
}

// Acks returns the command IDs to acknowledge at the next check-in, oldest
// first and at most MaxAcksPerCheckin; the rest wait for later check-ins.
func (b *Inbox) Acks() []string {
	n := len(b.pending)
	if n > MaxAcksPerCheckin {
		n = MaxAcksPerCheckin
	}
	return append([]string(nil), b.pending[:n]...)
}

// PendingAcks is the number of acknowledgements not yet accepted.
func (b *Inbox) PendingAcks() int { return len(b.pending) }

// Receive records a successful check-in that carried acks and returned
// cmds. It returns only the commands not seen before.
func (b *Inbox) Receive(acked []string, cmds []protocol.Command) []protocol.Command {
	if len(acked) > 0 {
		done := make(map[string]bool, len(acked))
		for _, id := range acked {
			done[id] = true
		}
		var still []string
		for _, id := range b.pending {
			if !done[id] {
				still = append(still, id)
			}
		}
		b.pending = still
	}
	var fresh []protocol.Command
	for _, c := range cmds {
		if c.ID == "" || len(c.ID) > maxCommandIDBytes {
			continue // cannot be acknowledged or remembered
		}
		if !b.seen[c.ID] {
			b.markSeen(c.ID)
			fresh = append(fresh, c)
		}
		// Acknowledge again even if seen: the earlier ack may have been lost.
		b.addPending(c.ID)
	}
	return fresh
}

func (b *Inbox) markSeen(id string) {
	if b.seen[id] {
		return
	}
	b.seen[id] = true
	b.order = append(b.order, id)
	if over := len(b.order) - MaxSeenCommands; over > 0 {
		for _, old := range b.order[:over] {
			delete(b.seen, old)
		}
		b.order = append([]string(nil), b.order[over:]...)
	}
}

func (b *Inbox) addPending(id string) {
	for _, p := range b.pending {
		if p == id {
			return
		}
	}
	b.pending = append(b.pending, id)
	if over := len(b.pending) - MaxPendingAcks; over > 0 {
		b.pending = append([]string(nil), b.pending[over:]...)
	}
}
