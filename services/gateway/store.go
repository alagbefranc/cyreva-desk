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
	"strings"
	"sync"
	"time"
	"unicode/utf8"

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
	// A hostname the database refuses: not one line of text (migration 0013).
	ErrHostnameInvalid = errors.New("hostname not acceptable")
	ErrTicketRate      = errors.New("device has opened too many tickets")
	ErrTicketInvalid   = errors.New("ticket subject or details not acceptable")
	ErrNonceInvalid    = errors.New("nonce not acceptable")
	ErrAlertInvalid    = errors.New("alert kind, severity, dedup key or detail not acceptable")
	ErrAlertRate       = errors.New("device has reported too many alerts")
	// ErrBusy: the request could not be taken now: it found no place or no
	// database connection before the request's deadline, a lock wait or the
	// statement timeout ran out, a deadlock was not cleared by retrying, or
	// too many requests of the same clinic or device are already waiting.
	// Nothing was written.
	ErrBusy = errors.New("busy, try again")
)

// DefaultTicketsPerHour is how many tickets one device may open in any hour
// unless platform_settings says otherwise.
const DefaultTicketsPerHour = 5

// DefaultAlertsPerHour is how many alert reports, repeats included, one device
// may make in an hour on its general allowance unless platform_settings says
// otherwise.
const DefaultAlertsPerHour = 30

// DefaultUrgentAlertsPerHour is the device's second allowance, for urgent
// reports only: those at high or critical that make a new alert or raise an
// existing alert's severity. Reports that lead to nothing therefore cannot
// use up the room of one that may lead to an isolation. An urgent report
// takes a general place once this allowance is used up, so a device is
// bounded by the sum of the two.
const DefaultUrgentAlertsPerHour = 10

// AlertDedupWindow is how long after an alert was created a report with the
// same kind and dedup key from the same device counts as a repeat of it.
const AlertDedupWindow = time.Hour

// Alert is what a device reports. Every member is the device's claim.
type Alert struct {
	Kind     string
	Severity string
	DedupKey string
	Detail   map[string]string
}

// AlertReceipt is what the gateway learns about an alert it recorded.
type AlertReceipt struct {
	ID string
	// Repeat: the report was counted on an alert the device had already raised.
	Repeat bool
	// Count is how often the device has reported this alert, this report included.
	Count int
}

// ValidAlert reports whether an alert may be stored; see protocol.ValidAlert.
func ValidAlert(a Alert) bool {
	return protocol.ValidAlert(a.Kind, a.Severity, a.DedupKey, a.Detail)
}

// Ticket is what the gateway learns about a ticket it opened.
type Ticket struct {
	ID     string
	Number int
}

// ValidTicketText reports whether a subject and details may be stored; see
// protocol.ValidTicketSubject and protocol.ValidTicketDetails. The handler,
// both stores and gateway_open_ticket apply the same rules. The text is
// otherwise taken as given.
func ValidTicketText(subject, details string) bool {
	return protocol.ValidTicketSubject(subject) && protocol.ValidTicketDetails(details)
}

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
//
// The context of a call carries the request's deadline. A store may give a
// call up for it, returning ErrBusy or the context's error, only while the
// call has written nothing and cannot write any more: before it is sent, or
// when the database itself reports that it ended the call. A call that may
// still commit must be waited for. The gateway answers both errors with 503,
// which tells the device that nothing was written.
type Store interface {
	// EnrolClinic returns the clinic an enrolment with this token and key
	// would go to, or ErrTokenInvalid if Enrol would refuse the token: it is
	// unknown, has expired, or was used by a device with another key. It
	// only reads and takes no lock. Enrol decides again.
	EnrolClinic(ctx context.Context, token string, key ed25519.PublicKey) (string, error)
	// Enrol atomically consumes a single-use token and creates the device
	// in the token's clinic. It returns the new device ID. Repeating the
	// call with the same token and key returns the same device. An unused
	// token presented with the key of a device of the same clinic that has
	// never checked in adopts that device (retry after the first token
	// expired); any other reuse of a key is ErrKeyInUse.
	Enrol(ctx context.Context, token string, d Device) (string, error)
	Device(ctx context.Context, id string) (Device, error)
	// Checkin refuses a nonce that fails protocol.ValidNonce (ErrNonceInvalid,
	// before anything else is looked at) and one it has seen before, records last-seen and the
	// reported facts, marks acknowledged commands delivered, records
	// results, and returns up to MaxCommandsPerCheckin commands, oldest
	// first, that are queued or whose lease has run out.
	//
	// A result is recorded only for a command of this device that has been
	// handed over and has no result yet; any other is ignored without error.
	// The first result for a command is final. A result also acknowledges
	// the command. At most protocol.MaxResultsPerCheckin results are read,
	// and a detail is cut to protocol.MaxResultDetailBytes. A succeeded
	// device.isolate or device.release sets or clears the device's
	// isolation flag.
	Checkin(ctx context.Context, deviceID, nonce string, facts map[string]json.RawMessage, acks []string, results []protocol.CommandResult) ([]protocol.Command, error)
	// OpenTicket opens a support ticket in the device's clinic, linked to the
	// device and to its assigned user if it has one. Non-empty details become
	// the ticket's first message. Subject and details are stored as given.
	// Checks run in this order in every store: the nonce (ErrNonceInvalid),
	// the text (ErrTicketInvalid), the device (ErrDeviceUnknown), replay
	// (ErrReplay; the nonce shares the check-ins' replay window), then the
	// hourly limit per device (ErrTicketRate). A refused request stores
	// nothing and does not use up its nonce. Opening a ticket is not a
	// check-in: it hands over no commands and does not move last-seen.
	OpenTicket(ctx context.Context, deviceID, nonce, subject, details string) (Ticket, error)
	// ReportAlert records an alert for the device that sent it, in that
	// device's clinic; a device cannot name another. A report with the kind
	// and dedup key of an alert the device raised within AlertDedupWindow
	// (and that nobody has dismissed or closed) is counted on that alert,
	// whose severity rises to the higher of the two and whose detail stays
	// as first reported; the detail of the latest such report is kept
	// beside it. Checks run in this order in every store: the nonce
	// (ErrNonceInvalid), the alert (ErrAlertInvalid), the device
	// (ErrDeviceUnknown), replay (ErrReplay; the nonce shares the check-ins'
	// replay window), then the hourly limit per device (ErrAlertRate): two
	// allowances, see DefaultUrgentAlertsPerHour. A refused request stores nothing and does not use up
	// its nonce. Reporting an alert is not a check-in. The store decides
	// nothing from the alert: what an alert leads to is the API's business.
	ReportAlert(ctx context.Context, deviceID, nonce string, a Alert) (AlertReceipt, error)
}

// ValidResultStatus reports whether s is a status a device may report.
func ValidResultStatus(s string) bool {
	switch s {
	case protocol.ResultSucceeded, protocol.ResultFailed, protocol.ResultRefused, protocol.ResultSimulated:
		return true
	}
	return false
}

// clipDetail cuts s to protocol.MaxResultDetailBytes without splitting a
// character, as gateway_checkin does.
func clipDetail(s string) string {
	if len(s) <= protocol.MaxResultDetailBytes {
		return s
	}
	n := protocol.MaxResultDetailBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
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
	cmd       protocol.Command
	sentAt    time.Time // zero until first handed over
	delivered bool      // acknowledged, or a result was reported
	result    *protocol.CommandResult
}

type MemoryStore struct {
	Now func() time.Time
	// MinCheckinInterval mirrors the database setting. Zero disables it.
	MinCheckinInterval time.Duration
	// TicketsPerHour mirrors platform_settings.agent_tickets_per_hour.
	TicketsPerHour int
	// AlertsPerHour mirrors platform_settings.agent_alerts_per_hour.
	AlertsPerHour int
	// UrgentAlertsPerHour mirrors platform_settings.agent_urgent_alerts_per_hour.
	UrgentAlertsPerHour int

	mu       sync.Mutex
	tokens   map[string]*tokenRecord // keyed by token hash; raw tokens are never stored
	devices  map[string]Device
	nonces   map[string]time.Time
	commands map[string][]*pendingCommand // per device; delivered ones are kept for their result
	facts    map[string]map[string]json.RawMessage
	isolated map[string]bool
	tickets  map[string][]StoredTicket // per device
	numbers  map[string]int            // last ticket number per clinic
	alerts   map[string][]*StoredAlert // per device
}

// StoredAlert is an alert as MemoryStore keeps it.
type StoredAlert struct {
	ID string
	Alert
	Count int
	// LastDetail is the detail of the latest repeat; nil until there is one.
	LastDetail map[string]string
	// Urgent is how many of those reports drew on the urgent allowance.
	Urgent       int
	CreatedAt    time.Time
	LastReported time.Time
}

// StoredTicket is a ticket as MemoryStore keeps it.
type StoredTicket struct {
	Ticket
	Subject  string
	Details  string
	OpenedAt time.Time
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		Now:                 time.Now,
		TicketsPerHour:      DefaultTicketsPerHour,
		AlertsPerHour:       DefaultAlertsPerHour,
		UrgentAlertsPerHour: DefaultUrgentAlertsPerHour,
		alerts:              map[string][]*StoredAlert{},
		tickets:             map[string][]StoredTicket{},
		numbers:             map[string]int{},
		tokens:              map[string]*tokenRecord{},
		devices:             map[string]Device{},
		nonces:              map[string]time.Time{},
		commands:            map[string][]*pendingCommand{},
		facts:               map[string]map[string]json.RawMessage{},
		isolated:            map[string]bool{},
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

func (s *MemoryStore) EnrolClinic(_ context.Context, token string, key ed25519.PublicKey) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.tokens[string(hashToken(token))]
	if !ok || !s.Now().Before(rec.expires) {
		return "", ErrTokenInvalid
	}
	if rec.used {
		if prev, ok := s.devices[rec.deviceID]; !ok || !prev.PublicKey.Equal(key) {
			return "", ErrTokenInvalid
		}
	}
	return rec.clinicID, nil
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

func (s *MemoryStore) Checkin(_ context.Context, deviceID, nonce string, facts map[string]json.RawMessage, acks []string, results []protocol.CommandResult) ([]protocol.Command, error) {
	if !protocol.ValidNonce(nonce) {
		return nil, ErrNonceInvalid
	}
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
	if !s.freshNonce(deviceID, nonce, now) {
		return nil, ErrReplay
	}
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
	byID := map[string]*pendingCommand{}
	for _, pc := range s.commands[deviceID] {
		// Only a command that was actually handed over can be acknowledged.
		if !pc.sentAt.IsZero() && acked[pc.cmd.ID] {
			pc.delivered = true
		}
		byID[pc.cmd.ID] = pc
	}
	// Results in the order listed. Only this device's commands are in byID.
	if len(results) > protocol.MaxResultsPerCheckin {
		results = results[:protocol.MaxResultsPerCheckin]
	}
	for _, res := range results {
		pc := byID[strings.ToLower(res.ID)]
		if pc == nil || pc.sentAt.IsZero() || pc.result != nil || !ValidResultStatus(res.Status) {
			continue
		}
		pc.delivered = true
		pc.result = &protocol.CommandResult{ID: res.ID, Status: res.Status, Detail: clipDetail(res.Detail)}
		if res.Status == protocol.ResultSucceeded {
			switch pc.cmd.Action {
			case "device.isolate":
				s.isolated[deviceID] = true
			case "device.release":
				s.isolated[deviceID] = false
			}
		}
	}
	var out []protocol.Command
	for _, pc := range s.commands[deviceID] {
		if pc.delivered || len(out) >= MaxCommandsPerCheckin {
			continue
		}
		if pc.sentAt.IsZero() || now.Sub(pc.sentAt) > CommandLease {
			pc.sentAt = now
			out = append(out, pc.cmd)
		}
	}
	return out, nil
}

// freshNonce records the nonce and reports whether it was new. Check-ins and
// tickets share one set per device, as in the database. The caller holds mu.
func (s *MemoryStore) freshNonce(deviceID, nonce string, now time.Time) bool {
	// Nonces only need to outlive the signature validity window.
	for k, seen := range s.nonces {
		if now.Sub(seen) > 3*protocol.MaxClockSkew {
			delete(s.nonces, k)
		}
	}
	key := deviceID + "/" + nonce
	if _, dup := s.nonces[key]; dup {
		return false
	}
	s.nonces[key] = now
	return true
}

func (s *MemoryStore) OpenTicket(_ context.Context, deviceID, nonce, subject, details string) (Ticket, error) {
	if !protocol.ValidNonce(nonce) {
		return Ticket{}, ErrNonceInvalid
	}
	if !ValidTicketText(subject, details) {
		return Ticket{}, ErrTicketInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.devices[deviceID]
	if !ok {
		return Ticket{}, ErrDeviceUnknown
	}
	now := s.Now()
	// As in the database, a refused request does not use up its nonce.
	if seen, dup := s.nonces[deviceID+"/"+nonce]; dup && now.Sub(seen) <= 3*protocol.MaxClockSkew {
		return Ticket{}, ErrReplay
	}
	recent := 0
	for _, t := range s.tickets[deviceID] {
		if now.Sub(t.OpenedAt) < time.Hour {
			recent++
		}
	}
	if recent >= s.TicketsPerHour {
		return Ticket{}, ErrTicketRate
	}
	s.freshNonce(deviceID, nonce, now)
	s.numbers[d.ClinicID]++
	t := StoredTicket{
		Ticket:  Ticket{ID: randomID("tkt_"), Number: s.numbers[d.ClinicID]},
		Subject: subject, Details: details, OpenedAt: now,
	}
	s.tickets[deviceID] = append(s.tickets[deviceID], t)
	return t.Ticket, nil
}

// Tickets returns the tickets a device has opened, oldest first.
func (s *MemoryStore) Tickets(deviceID string) []StoredTicket {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]StoredTicket(nil), s.tickets[deviceID]...)
}

var severityRank = map[string]int{
	protocol.SeverityLow: 1, protocol.SeverityMedium: 2, protocol.SeverityHigh: 3, protocol.SeverityCritical: 4,
}

func (s *MemoryStore) ReportAlert(_ context.Context, deviceID, nonce string, a Alert) (AlertReceipt, error) {
	if !protocol.ValidNonce(nonce) {
		return AlertReceipt{}, ErrNonceInvalid
	}
	if !ValidAlert(a) {
		return AlertReceipt{}, ErrAlertInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.devices[deviceID]; !ok {
		return AlertReceipt{}, ErrDeviceUnknown
	}
	now := s.Now()
	// As in the database, a refused request does not use up its nonce.
	if seen, dup := s.nonces[deviceID+"/"+nonce]; dup && now.Sub(seen) <= 3*protocol.MaxClockSkew {
		return AlertReceipt{}, ErrReplay
	}
	// The newest alert with this kind and key, if it is young enough. (The
	// database also starts a new alert when that one is contained and its
	// device has been released; this store has no contained alerts.)
	var existing *StoredAlert
	for i := len(s.alerts[deviceID]) - 1; i >= 0; i-- {
		st := s.alerts[deviceID][i]
		if st.Kind == a.Kind && st.DedupKey == a.DedupKey && now.Sub(st.CreatedAt) < AlertDedupWindow {
			existing = st
			break
		}
	}
	// As gateway_report_alert counts, over the device's alerts that were last
	// reported within the hour. A report at high or critical that makes a new
	// alert or raises one's severity is urgent and has an allowance of its
	// own; when that is used up it takes a general place like any other.
	urgent := severityRank[a.Severity] >= severityRank[protocol.SeverityHigh] &&
		(existing == nil || severityRank[a.Severity] > severityRank[existing.Severity])
	recent, recentUrgent := 0, 0
	for _, st := range s.alerts[deviceID] {
		if now.Sub(st.LastReported) < time.Hour {
			recent += st.Count - st.Urgent
			recentUrgent += st.Urgent
		}
	}
	if urgent && recentUrgent >= s.UrgentAlertsPerHour {
		urgent = false
	}
	if !urgent && recent >= s.AlertsPerHour {
		return AlertReceipt{}, ErrAlertRate
	}
	s.freshNonce(deviceID, nonce, now)
	if existing != nil {
		existing.Count++
		if urgent {
			existing.Urgent++
		}
		existing.LastReported = now
		existing.LastDetail = map[string]string{}
		for k, v := range a.Detail {
			existing.LastDetail[k] = v
		}
		if severityRank[a.Severity] > severityRank[existing.Severity] {
			existing.Severity = a.Severity
		}
		return AlertReceipt{ID: existing.ID, Repeat: true, Count: existing.Count}, nil
	}
	detail := map[string]string{}
	for k, v := range a.Detail {
		detail[k] = v
	}
	st := &StoredAlert{ID: randomID("alr_"), Alert: a, Count: 1, CreatedAt: now, LastReported: now}
	if urgent {
		st.Urgent = 1
	}
	st.Detail = detail
	s.alerts[deviceID] = append(s.alerts[deviceID], st)
	return AlertReceipt{ID: st.ID, Count: 1}, nil
}

// Alerts returns the alerts a device has raised, oldest first.
func (s *MemoryStore) Alerts(deviceID string) []StoredAlert {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]StoredAlert, 0, len(s.alerts[deviceID]))
	for _, st := range s.alerts[deviceID] {
		out = append(out, *st)
	}
	return out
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
	n := 0
	for _, pc := range s.commands[deviceID] {
		if !pc.delivered {
			n++
		}
	}
	return n
}

// Result returns the recorded result of one of the device's commands.
func (s *MemoryStore) Result(deviceID, commandID string) (protocol.CommandResult, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, pc := range s.commands[deviceID] {
		if pc.cmd.ID == commandID && pc.result != nil {
			return *pc.result, true
		}
	}
	return protocol.CommandResult{}, false
}

// Delivered reports whether a command was acknowledged or has a result.
func (s *MemoryStore) Delivered(deviceID, commandID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, pc := range s.commands[deviceID] {
		if pc.cmd.ID == commandID {
			return pc.delivered
		}
	}
	return false
}

// Isolated reports the device's isolation flag.
func (s *MemoryStore) Isolated(deviceID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.isolated[deviceID]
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
