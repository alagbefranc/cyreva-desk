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

	// MaxPendingResults bounds results waiting for the gateway. While the
	// backlog is full no further command is started.
	MaxPendingResults = 1024

	maxInboxFileBytes = 8 << 20
	maxCommandIDBytes = 128
	// A queued command larger than this is not stored; it is queued as a
	// marker and refused when its turn comes.
	maxQueuedCommandBytes = 4 << 10
	// maxQueueBytes bounds the stored queue. A command that does not fit is
	// left for the gateway to hand over again.
	maxQueueBytes  = 2 << 20
	maxActionBytes = 64
)

// Inbox tracks commands across check-ins: which have been received and
// still need acknowledging, and which have been seen before, so that a
// command handed over twice is only acted on once.
//
// A command moves through it in one direction: queued (received, not yet
// run), started (recorded on disk before it runs), then a result that waits
// until the gateway has accepted it. Nothing moves backwards except by
// Unstart, which is only for a start that could not be recorded.
type Inbox struct {
	deviceID   string
	seen       map[string]bool
	order      []string // seen IDs, oldest first
	pending    []string
	queue      []QueuedCommand
	queueBytes int
	started    []StartedCommand
	results    []protocol.CommandResult
	// open holds every ID that is queued, started or has a result waiting.
	// Such a command is never new, even if its seen entry has been dropped.
	open map[string]bool
}

// QueuedCommand is a received command that has not been run.
type QueuedCommand struct {
	ID     string            `json:"id"`
	Action string            `json:"action"`
	Params map[string]string `json:"params,omitempty"`
	// TooLarge marks a command whose parameters were not stored.
	TooLarge bool `json:"too_large,omitempty"`
}

// StartedCommand is a command the agent began and has no result for yet.
type StartedCommand struct {
	ID     string `json:"id"`
	Action string `json:"action"`
}

func validCommandID(id string) bool {
	if id == "" || len(id) > maxCommandIDBytes {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == ':') {
			return false
		}
	}
	return true
}

func validResultStatus(s string) bool {
	switch s {
	case protocol.ResultSucceeded, protocol.ResultFailed, protocol.ResultRefused, protocol.ResultSimulated:
		return true
	}
	return false
}

func NewInbox() *Inbox { return &Inbox{seen: map[string]bool{}, open: map[string]bool{}} }

// InboxPath returns the inbox file that belongs to an identity file:
// same directory, "<identity name without extension>.inbox.json".
func InboxPath(identityPath string) string {
	base := filepath.Base(identityPath)
	base = strings.TrimSuffix(base, filepath.Ext(base))
	return filepath.Join(filepath.Dir(identityPath), base+".inbox.json")
}

type inboxFile struct {
	DeviceID string                   `json:"device_id"`
	Pending  []string                 `json:"pending"`
	Seen     []string                 `json:"seen"`
	Queue    []QueuedCommand          `json:"queue,omitempty"`
	Started  []StartedCommand         `json:"started,omitempty"`
	Results  []protocol.CommandResult `json:"results,omitempty"`
}

// LoadInbox reads the inbox saved for deviceID. It always returns a usable
// inbox: a missing file gives an empty one with a nil error; an unreadable,
// corrupt or foreign file gives an empty one and an error for the caller to
// log. The next Save replaces the file.
// ErrInboxUnreadable means the inbox file exists but could not be read. Its
// content may be intact, so it must not be replaced: it is the record of
// which commands have already run.
var ErrInboxUnreadable = errors.New("inbox file could not be read")

func LoadInbox(path, deviceID string) (*Inbox, error) {
	b := NewInbox()
	b.deviceID = deviceID
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return b, nil
	}
	if err != nil {
		return b, fmt.Errorf("%w: %v", ErrInboxUnreadable, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxInboxFileBytes+1))
	if err != nil {
		return b, fmt.Errorf("%w: %v", ErrInboxUnreadable, err)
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
	ids := append(append([]string(nil), file.Seen...), file.Pending...)
	for _, q := range file.Queue {
		ids = append(ids, q.ID)
	}
	for _, st := range file.Started {
		ids = append(ids, st.ID)
	}
	for _, r := range file.Results {
		ids = append(ids, r.ID)
		if !validResultStatus(r.Status) || len(r.Detail) > protocol.MaxResultDetailBytes {
			return b, fmt.Errorf("inbox file %s corrupt: invalid result", path)
		}
	}
	for _, id := range ids {
		if !validCommandID(id) {
			return b, fmt.Errorf("inbox file %s corrupt: invalid command ID", path)
		}
	}
	for _, id := range file.Seen {
		b.markSeen(id)
	}
	for _, id := range file.Pending {
		b.addPending(id)
	}
	// Anything queued, started or finished has been seen, whatever the
	// seen list says: it must never be taken as new again.
	for _, q := range file.Queue {
		b.markSeen(q.ID)
		b.enqueue(q)
	}
	for _, st := range file.Started {
		b.markSeen(st.ID)
		b.started = append(b.started, st)
		b.open[st.ID] = true
	}
	for _, r := range file.Results {
		b.markSeen(r.ID)
		b.results = append(b.results, r)
		b.open[r.ID] = true
	}
	return b, nil
}

// Save writes the inbox atomically with mode 0600.
func (b *Inbox) Save(path string) error {
	data, err := json.Marshal(inboxFile{
		DeviceID: b.deviceID, Pending: b.pending, Seen: b.order,
		Queue: b.queue, Started: b.started, Results: b.results,
	})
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
// cmds. It returns only the commands not seen before; those are also queued
// to be run. A new command that does not fit in the queue is skipped
// entirely, so the gateway hands it over again after its lease.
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
		if !validCommandID(c.ID) {
			continue // cannot be acknowledged or remembered
		}
		if !b.seen[c.ID] && !b.open[c.ID] {
			if !b.enqueue(queued(c)) {
				continue
			}
			b.markSeen(c.ID)
			fresh = append(fresh, c)
		}
		// Acknowledge again even if seen: the earlier ack may have been
		// lost. A waiting result acknowledges the command by itself.
		if !b.hasResult(c.ID) {
			b.addPending(c.ID)
		}
	}
	return fresh
}

// Forget drops commands just taken in by Receive, as if they had never
// arrived. It is for when the inbox could not be saved: a command that is
// not on disk must not be acknowledged, so the gateway sends it again.
func (b *Inbox) Forget(cmds []protocol.Command) {
	drop := make(map[string]bool, len(cmds))
	for _, c := range cmds {
		drop[c.ID] = true
	}
	var queue []QueuedCommand
	for _, q := range b.queue {
		if !drop[q.ID] {
			queue = append(queue, q)
			continue
		}
		if data, err := json.Marshal(q); err == nil {
			b.queueBytes -= len(data)
		}
		delete(b.open, q.ID)
	}
	b.queue = queue
	var order, pending []string
	for _, id := range b.order {
		if drop[id] {
			delete(b.seen, id)
		} else {
			order = append(order, id)
		}
	}
	b.order = order
	for _, id := range b.pending {
		if !drop[id] {
			pending = append(pending, id)
		}
	}
	b.pending = pending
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

// queued is the form in which a command is stored until it runs.
func queued(c protocol.Command) QueuedCommand {
	q := QueuedCommand{ID: c.ID, Action: c.Action, Params: c.Params}
	if len(q.Action) > maxActionBytes {
		q.Action, q.Params, q.TooLarge = q.Action[:maxActionBytes], nil, true
	}
	if data, err := json.Marshal(q); err != nil || len(data) > maxQueuedCommandBytes {
		q.Params, q.TooLarge = nil, true
	}
	return q
}

func (b *Inbox) enqueue(q QueuedCommand) bool {
	data, err := json.Marshal(q)
	if err != nil || b.queueBytes+len(data) > maxQueueBytes {
		return false
	}
	b.queue = append(b.queue, q)
	b.queueBytes += len(data)
	b.open[q.ID] = true
	return true
}

func (b *Inbox) hasResult(id string) bool {
	for _, r := range b.results {
		if r.ID == id {
			return true
		}
	}
	return false
}

// Queued is the number of commands waiting to be run.
func (b *Inbox) Queued() int { return len(b.queue) }

// Start moves the oldest queued command to "started" and returns it. The
// caller must Save before running it and call Unstart if the save fails.
// It returns false if nothing is queued or the result backlog is full.
func (b *Inbox) Start() (QueuedCommand, bool) {
	if len(b.queue) == 0 || len(b.results) >= MaxPendingResults {
		return QueuedCommand{}, false
	}
	q := b.queue[0]
	b.queue = append([]QueuedCommand(nil), b.queue[1:]...)
	if data, err := json.Marshal(q); err == nil {
		b.queueBytes -= len(data)
	}
	b.started = append(b.started, StartedCommand{ID: q.ID, Action: q.Action})
	return q, true
}

// Unstart puts a command back at the head of the queue. It is only for a
// start that could not be written to disk, when the command has not run.
func (b *Inbox) Unstart(q QueuedCommand) {
	for i, st := range b.started {
		if st.ID == q.ID {
			b.started = append(b.started[:i:i], b.started[i+1:]...)
			break
		}
	}
	b.queue = append([]QueuedCommand{q}, b.queue...)
	if data, err := json.Marshal(q); err == nil {
		b.queueBytes += len(data)
	}
}

// Finish records the final result of a started command. The result takes
// the place of the plain acknowledgement.
func (b *Inbox) Finish(r protocol.CommandResult) {
	for i, st := range b.started {
		if st.ID == r.ID {
			b.started = append(b.started[:i:i], b.started[i+1:]...)
			break
		}
	}
	if b.hasResult(r.ID) {
		return // the first result is final
	}
	for i, p := range b.pending {
		if p == r.ID {
			b.pending = append(b.pending[:i:i], b.pending[i+1:]...)
			break
		}
	}
	if len(r.Detail) > protocol.MaxResultDetailBytes {
		r.Detail = r.Detail[:protocol.MaxResultDetailBytes]
	}
	b.results = append(b.results, r)
	b.open[r.ID] = true
}

// FailInterrupted turns every started command into a failed result. Call
// it once after loading: a command that was started and has no result was
// cut short by a crash or power loss. Whether it took effect is unknown,
// so it is reported as failed and never run again.
func (b *Inbox) FailInterrupted() []StartedCommand {
	cut := b.started
	for _, st := range cut {
		b.Finish(protocol.CommandResult{ID: st.ID, Status: protocol.ResultFailed, Detail: DetailInterrupted})
	}
	return cut
}

// Results returns the results to report at the next check-in, oldest first
// and at most protocol.MaxResultsPerCheckin.
func (b *Inbox) Results() []protocol.CommandResult {
	n := len(b.results)
	if n > protocol.MaxResultsPerCheckin {
		n = protocol.MaxResultsPerCheckin
	}
	return append([]protocol.CommandResult(nil), b.results[:n]...)
}

// PendingResults is the number of results the gateway has not accepted yet.
func (b *Inbox) PendingResults() int { return len(b.results) }

// ResultsAccepted drops results carried by a check-in the gateway accepted.
func (b *Inbox) ResultsAccepted(sent []protocol.CommandResult) {
	if len(sent) == 0 {
		return
	}
	done := make(map[string]bool, len(sent))
	for _, r := range sent {
		done[r.ID] = true
	}
	var still []protocol.CommandResult
	for _, r := range b.results {
		if !done[r.ID] {
			still = append(still, r)
		} else {
			delete(b.open, r.ID)
		}
	}
	b.results = still
}
