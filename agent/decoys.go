package agent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/alagbefranc/cyreva-desk/internal/protocol"
)

// Decoy files are small documents with names an intruder or ransomware
// would go for and content that is generated here and means nothing. Nobody
// has a reason to change one, so a change is reported as an alert
// (decoy.touched). The agent only reports: whether the device is isolated is
// decided by the platform, and the isolate arrives as an ordinary signed
// command at a check-in.
//
// What this notices, by looking at each decoy every few seconds: its content
// changed, it is gone, it was renamed, something else is in its place, or it
// can no longer be read. What it cannot notice: a decoy being read or
// copied. Looking at a file from outside shows what was done to it, not who
// opened it.

const (
	// DefaultDecoyDirName is the decoy directory made next to the identity file.
	DefaultDecoyDirName = "Clinic-Records"
	// DefaultDecoyInterval is how often the decoys are looked at.
	DefaultDecoyInterval = 2 * time.Second
	// MinDecoyInterval is the shortest interval -decoy-interval accepts.
	MinDecoyInterval = 200 * time.Millisecond
	// MaxDecoyDirs bounds the directories decoys are placed in, the default
	// one included, and with it what one look costs.
	MaxDecoyDirs = 8

	// decoyIncidentWindow is how long touches are reported under one dedup
	// key. It stays inside the hour in which the platform counts a repeated
	// key on the same alert.
	decoyIncidentWindow = 45 * time.Minute
	// maxIncidentReports is how many reports that raise nothing one incident
	// sends; a report that raises the incident's severity is sent
	// regardless. Below high, a report that raises nothing is sent only if
	// it says a kind of thing the incident has not said yet (see enqueue);
	// everything else is counted in the state file. The most one incident
	// can send is eight: six below high (three kinds at low, then three at
	// medium), and then the rise to high and the rise to critical. A new
	// incident begins 45 minutes after the last one began, or when the
	// device is released (Rearm).
	maxIncidentReports = 6
	// decoyUnreadableLooks is how many looks in a row a decoy that still
	// seems to be the agent's file may fail to be read before that is
	// reported as a touch. More than one, because a virus scanner or a
	// backup can hold a file for a moment.
	decoyUnreadableLooks = 3
	// decoyDirRetry is how often a directory that could not be used is
	// tried again.
	decoyDirRetry = 30 * time.Second
	// A modification time that differs from the recorded one by less than
	// modTimeSlack, or by a whole number of hours (within the slack) up to
	// modTimeShiftMax, is the filesystem rounding or shifting it (FAT keeps
	// two seconds and local time; network shares round), not a touch.
	modTimeSlack    = 2 * time.Second
	modTimeShiftMax = 24 * time.Hour
	// maxDecoyBytes bounds how much of a path is read when it is hashed.
	// Decoys are far smaller; whatever replaced one may not be.
	maxDecoyBytes = 64 << 10
	// maxDecoyStateBytes bounds the state file.
	maxDecoyStateBytes = 1 << 20
	// maxAlertQueue bounds the reports waiting for the gateway. When it is
	// full a new touch is counted on the newest waiting report.
	maxAlertQueue = 16
	// A renamed decoy is looked for among this many entries of its
	// directory, and at most this many files of its size are read.
	maxRenameScanEntries = 1024
	maxRenameScanHashes  = 32

	alertRetryBase = 2 * time.Second
	alertRetryMax  = 5 * time.Minute
	// A longer Retry-After from the gateway is followed up to this.
	alertRetryAfterMax = 15 * time.Minute
	// A report at high or critical never waits longer than this, whatever
	// the gateway's Retry-After: it is the report an isolation hangs on.
	alertUrgentRetryMax = 30 * time.Second

	// decoyDirName is the "decoy" member of a report about a whole decoy
	// directory: with operation "other" it is gone or cannot be reached,
	// with operation "write" it came back holding other files under the
	// decoys' names and nothing says it is the directory they were placed in.
	decoyDirName = "directory"
	// sharedDecoyPrefix goes before the "decoy" member of every report about
	// a directory that other computers can write to (-decoy-shared-dir, or a
	// network filesystem). Such a report is never above medium: whatever
	// changed the file may have run on another computer, and isolating this
	// one for it would cut off the wrong one.
	sharedDecoyPrefix = "shared:"
	// decoyMarkerPrefix starts the name of the empty directory the agent
	// makes in every decoy directory; 16 random hex digits follow. See
	// lookAtDir for what it is for and why it is a directory.
	decoyMarkerPrefix = ".cyreva-decoys-"
	// decoyMarkerName is the "decoy" member of the report that the marker
	// directory was removed (operation "delete", at low).
	decoyMarkerName = "marker"
)

var decoyMarkerShape = regexp.MustCompile(`^` + regexp.QuoteMeta(decoyMarkerPrefix) + `[0-9a-f]{16}$`)

// Kinds of thing a report below high can say. One incident says each once.
const (
	classMetadata   = "metadata"
	classDirGone    = "directory-gone"
	classDirForeign = "directory-foreign"
	classShared     = "shared"
	classTidied     = "changed-file-deleted"
	classMarker     = "marker-removed"
	classRestored   = "decoy-restored"
)

// States of a decoy record.
const (
	decoyPlanting = "planting" // recorded, the file may not be written yet
	decoyPlanted  = "planted"  // in place and watched
	decoyTouched  = "touched"  // reported; no longer watched
	// decoyRearmed: reported as changed, and watched again since the device
	// was released (Rearm). The record then describes the changed file that
	// is at the path, not what the agent wrote.
	decoyRearmed = "rearmed"
)

// watchedState reports whether a record in this state is looked at.
func watchedState(state string) bool { return state == decoyPlanted || state == decoyRearmed }

// decoyTemplate is one of the fixed decoys.
type decoyTemplate struct {
	// id goes into the alert's detail as "decoy".
	id   string
	file string
	body func(token func() string) string
	// shape matches every body this template can produce and nothing else.
	// It is how a file is known to be a decoy without a record of it.
	shape *regexp.Regexp
}

// decoyNotice opens every decoy. It costs nothing against ransomware, which
// does not read what it encrypts, and it keeps a member of staff who finds
// the file from using or tidying it. A person who reads a decoy is not
// detected anyway.
const decoyNotice = "Security decoy placed by Cyreva Desk. It holds no real data. Do not open, change, move or delete it."

// decoyToken is one random value in a decoy: six bytes as hex.
const decoyToken = "[0-9a-f]{12}"

func decoyRows(header, prefix string, n int) func(func() string) string {
	return func(token func() string) string {
		var b strings.Builder
		b.WriteString(decoyNotice + "\n" + header + "\n")
		for i := 1; i <= n; i++ {
			fmt.Fprintf(&b, "%s%d,%s,%s\n", prefix, i, token(), token())
		}
		return b.String()
	}
}

func decoyRowsShape(header, prefix string, n int) *regexp.Regexp {
	return regexp.MustCompile(fmt.Sprintf(`^%s(?:%s[0-9]{1,2},%s,%s\n){%d}$`,
		regexp.QuoteMeta(decoyNotice+"\n"+header+"\n"), prefix, decoyToken, decoyToken, n))
}

// decoyTemplates is the closed list. Every value in a decoy is random hex
// made on this machine: no name, no date of birth, no working password.
var decoyTemplates = []decoyTemplate{
	{id: "patient-export", file: "Patient_Export.csv",
		body: decoyRows("record,reference,code", "R", 12), shape: decoyRowsShape("record,reference,code", "R", 12)},
	{id: "passwords", file: "Passwords.txt", body: func(token func() string) string {
		var b strings.Builder
		b.WriteString(decoyNotice + "\n\n")
		for i := 1; i <= 6; i++ {
			fmt.Fprintf(&b, "entry %d: %s\n", i, token())
		}
		return b.String()
	}, shape: regexp.MustCompile(`^` + regexp.QuoteMeta(decoyNotice+"\n\n") + `(?:entry [0-9]: ` + decoyToken + `\n){6}$`)},
	{id: "claims-backup", file: "Insurance_Claims_Backup.csv",
		body: decoyRows("claim,batch,check", "C", 12), shape: decoyRowsShape("claim,batch,check", "C", 12)},
}

// templateFor returns the template a decoy record must belong to: the one
// with the path's file name and the record's id. Anything else in a state
// file does not name a decoy.
func templateFor(rec DecoyRecord) *decoyTemplate {
	for i := range decoyTemplates {
		if t := &decoyTemplates[i]; t.file == filepath.Base(rec.Path) && t.id == rec.Decoy {
			return t
		}
	}
	return nil
}

// DecoyRecord is one decoy this agent placed.
type DecoyRecord struct {
	Decoy  string `json:"decoy"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	// ModTime is the file's modification time when placed, in nanoseconds.
	ModTime int64 `json:"mod_time"`
	// Ino and UID are the file's inode and owner when placed, where the
	// platform gives them (HasID). A file at the path with another inode or
	// owner is another file, whether or not it can be read.
	Ino   uint64 `json:"ino,omitempty"`
	UID   uint32 `json:"uid,omitempty"`
	HasID bool   `json:"has_id,omitempty"`
	State string `json:"state"`
}

// decoyDirRecord is one directory that holds decoys.
type decoyDirRecord struct {
	Path string `json:"path"`
	// Dev and Ino are the filesystem and inode of the directory when its
	// decoys were last seen in it, where the platform gives them (HasID).
	Dev   uint64 `json:"dev,omitempty"`
	Ino   uint64 `json:"ino,omitempty"`
	HasID bool   `json:"has_id,omitempty"`
	// Gone is true from the look that found the directory missing, out of
	// reach, or not the directory the decoys were placed in, until it is
	// back. It has been reported.
	Gone bool `json:"gone,omitempty"`
	// Foreign is true while Gone and what is at the path holds other files
	// under the decoys' names. That has been reported too, once.
	Foreign bool `json:"foreign,omitempty"`
	// Marker is the name of the empty directory the agent made in this one
	// (decoyMarkerShape), "" if there is none.
	Marker string `json:"marker,omitempty"`
	// Shared is true for a directory other computers can write to: one
	// given with -decoy-shared-dir, or found to be on a network filesystem.
	Shared bool `json:"shared,omitempty"`
}

// QueuedAlert is a report the gateway has not accepted yet.
type QueuedAlert struct {
	Kind     string            `json:"kind"`
	Severity string            `json:"severity"`
	DedupKey string            `json:"dedup_key"`
	Detail   map[string]string `json:"detail,omitempty"`
	// Touches is how many changes this report stands for. It is kept here
	// and never sent: the platform counts reports, not changes.
	Touches  int `json:"touches"`
	Attempts int `json:"attempts,omitempty"`

	// seq names the report while it is being sent; inFlight is true during
	// the request, when nothing may be merged into it any more.
	seq      uint64
	inFlight bool
	// retryAt is when this report may next be tried after the gateway did
	// not take it. Each report has its own: one that was refused does not
	// put its pause on another.
	retryAt time.Time
}

type decoyIncident struct {
	Key     string    `json:"key"`
	Started time.Time `json:"started"`
	// Severity is the highest severity queued or sent under this key.
	Severity string `json:"severity,omitempty"`
	// Reports is how many reports were queued under this key.
	Reports int `json:"reports,omitempty"`
	// Local is how many changes were counted here without a report of
	// their own, because a report would have told the platform nothing new.
	Local int `json:"local,omitempty"`
	// Said lists the kinds of thing (class* constants) reported below high
	// under this key.
	Said []string `json:"said,omitempty"`
}

func (inc *decoyIncident) said(class string) bool {
	for _, c := range inc.Said {
		if c == class {
			return true
		}
	}
	return false
}

// decoyState is the decoy state file. Only the running agent writes it.
type decoyState struct {
	DeviceID string `json:"device_id"`
	// CreatedDirs are directories this agent made and may remove when empty.
	CreatedDirs []string         `json:"created_dirs,omitempty"`
	Dirs        []decoyDirRecord `json:"dirs,omitempty"`
	Decoys      []DecoyRecord    `json:"decoys"`
	Incident    *decoyIncident   `json:"incident,omitempty"`
	Queue       []QueuedAlert    `json:"queue,omitempty"`
}

func stateSibling(identityPath, suffix string) string {
	base := filepath.Base(identityPath)
	base = strings.TrimSuffix(base, filepath.Ext(base))
	return filepath.Join(filepath.Dir(identityPath), base+suffix)
}

// DecoyStatePath returns the decoy state file that belongs to an identity
// file: same directory, "<identity name without extension>.decoys.json".
func DecoyStatePath(identityPath string) string { return stateSibling(identityPath, ".decoys.json") }

// DecoyMarkerPath returns the file whose presence means "decoys removed":
// while it exists the agent places and watches none.
func DecoyMarkerPath(identityPath string) string {
	return stateSibling(identityPath, ".decoys.removed")
}

// DefaultDecoyDir returns the decoy directory next to an identity file.
func DefaultDecoyDir(identityPath string) string {
	return filepath.Join(filepath.Dir(identityPath), DefaultDecoyDirName)
}

// ErrDecoyStateUnreadable means the decoy state file exists but could not be
// read. It is the only record of which files are the agent's own, so it is
// not replaced.
var ErrDecoyStateUnreadable = errors.New("decoy state file could not be read")

// ErrTooManyDecoyDirs means more directories were given than MaxDecoyDirs
// allows. The agent does not start with a part of what was asked for.
var ErrTooManyDecoyDirs = fmt.Errorf("at most %d decoy directories besides the default one", MaxDecoyDirs-1)

func readDecoyState(path string) (decoyState, bool, error) {
	var st decoyState
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return st, false, nil
	}
	if err != nil {
		return st, false, fmt.Errorf("%w: %v", ErrDecoyStateUnreadable, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxDecoyStateBytes+1))
	if err != nil {
		return st, false, fmt.Errorf("%w: %v", ErrDecoyStateUnreadable, err)
	}
	if len(data) > maxDecoyStateBytes {
		return decoyState{}, true, errors.New("decoy state file too large")
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return decoyState{}, true, errors.New("decoy state file corrupt")
	}
	kept := st.Decoys[:0]
	for _, r := range st.Decoys {
		switch r.State {
		case decoyPlanting, decoyPlanted, decoyTouched, decoyRearmed:
			if filepath.IsAbs(r.Path) && len(r.SHA256) == sha256.Size*2 {
				kept = append(kept, r)
			}
		}
	}
	st.Decoys = kept
	dirs := st.Dirs[:0]
	for _, d := range st.Dirs {
		if filepath.IsAbs(d.Path) && len(dirs) < MaxDecoyDirs {
			if !decoyMarkerShape.MatchString(d.Marker) {
				d.Marker = ""
			}
			dirs = append(dirs, d)
		}
	}
	st.Dirs = dirs
	queue := st.Queue[:0]
	for _, q := range st.Queue {
		if len(queue) < maxAlertQueue && protocol.ValidAlert(q.Kind, q.Severity, q.DedupKey, q.Detail) {
			queue = append(queue, q)
		}
	}
	st.Queue = queue
	if st.Incident != nil && !protocol.ValidAlertDedupKey(st.Incident.Key) {
		st.Incident = nil
	}
	if st.Incident != nil && len(st.Incident.Said) > 16 {
		st.Incident.Said = st.Incident.Said[:16]
	}
	return st, true, nil
}

// DecoyStatus is what the agent tells the platform about its decoys at a
// check-in, so that a device with none can be told from a quiet one.
type DecoyStatus struct {
	// State is "watching", "none" (decoys are on and none is in place) or
	// "removed" ("decoys remove" was run).
	State string
	// Watched is how many files are looked at: decoys in place, and
	// changed files that are watched again since a release.
	Watched int
	// DirsUnusable is how many of the configured directories hold no
	// watched decoy because they are missing, refused or gone.
	DirsUnusable int
	// StaffDirs is how many directories other than the default one hold a
	// watched decoy: the ones an administrator named (-decoy-dir,
	// -decoy-shared-dir) as places staff can write to. The default
	// directory is the agent's own account's alone, so with 0 here nothing
	// that runs as a member of staff can trip a decoy.
	StaffDirs int
}

// DecoyWatcher places the decoys, looks at them and reports touches. Poll
// and Flush may run on different goroutines, one of each at a time; the
// looks do not wait for the network.
type DecoyWatcher struct {
	Client   *Client
	Identity *Identity
	Logf     func(format string, args ...any)
	// Now is the clock; nil means time.Now.
	Now func() time.Time

	statePath  string
	markerPath string
	dirs       []string // absolute; the first is the default directory
	// sharedDirs holds those of dirs that were given as shared.
	sharedDirs map[string]bool

	// markerSaidKey and markerSaid count, for one incident, how often a
	// removed marker directory was made again, so that the log says it at
	// the first and then at every hundredth time. Kept in memory only.
	markerSaidKey string
	markerSaid    int

	// sendMu is held by Flush for its whole run: one sender at a time.
	sendMu sync.Mutex
	// mu guards everything below. It is not held during a request to the
	// gateway, nor while the decoys are read.
	mu sync.Mutex
	st decoyState
	// removed is true once a "decoys remove" has been seen and carried out.
	removed bool
	// notBefore is when the queue is next tried: the retryAt of the report
	// that is sent next (settle).
	notBefore time.Time
	// unreadable counts, per decoy, the looks in a row that could not read it.
	unreadable map[string]int
	// pending holds the configured directories that could not be used at
	// the last try, with the reason that was logged.
	pending map[string]string
	// netSaid holds the directories whose network filesystem was logged.
	netSaid   map[string]bool
	lastPlant time.Time
	seq       uint64
	// cancelLower ends the request of a report below high that is with the
	// gateway, nil when none is. enqueue calls it when a report at high or
	// critical is queued, so that one does not wait for the answer.
	cancelLower context.CancelFunc
	status      atomic.Pointer[DecoyStatus]
}

// LoadDecoys is LoadDecoysShared without shared directories.
func LoadDecoys(identityPath string, extraDirs []string, client *Client, id *Identity, logf func(string, ...any)) (*DecoyWatcher, error) {
	return LoadDecoysShared(identityPath, extraDirs, nil, client, id, logf)
}

// LoadDecoysShared prepares a watcher for the identity file's decoys: the
// default directory next to it, plus localDirs (storage of this device only:
// a touch there is this device's and may get it isolated) and sharedDirs
// (folders other computers can write to: a touch there is reported at medium
// and isolates nobody). A directory given as both is shared. It always
// returns a usable watcher unless more directories are given than allowed
// (ErrTooManyDecoyDirs) or the state file exists and cannot be read
// (ErrDecoyStateUnreadable). A corrupt state file gives an empty state and
// an error to log; see plant for what then becomes of the decoys placed
// under it.
func LoadDecoysShared(identityPath string, localDirs, sharedDirs []string, client *Client, id *Identity, logf func(string, ...any)) (*DecoyWatcher, error) {
	w := &DecoyWatcher{
		Client: client, Identity: id, Logf: logf,
		statePath: DecoyStatePath(identityPath), markerPath: DecoyMarkerPath(identityPath),
		unreadable: map[string]int{}, pending: map[string]string{},
		sharedDirs: map[string]bool{}, netSaid: map[string]bool{},
	}
	extraDirs := append(append([]string(nil), localDirs...), sharedDirs...)
	def, err := filepath.Abs(DefaultDecoyDir(identityPath))
	if err != nil {
		return nil, err
	}
	w.dirs = []string{def}
	for n, d := range extraDirs {
		abs, err := filepath.Abs(d)
		if err != nil {
			return nil, fmt.Errorf("decoy directory: %v", err)
		}
		if n >= len(localDirs) {
			w.sharedDirs[abs] = true
		}
		dup := false
		for _, have := range w.dirs {
			dup = dup || have == abs
		}
		if dup {
			continue
		}
		if len(w.dirs) == MaxDecoyDirs {
			return nil, ErrTooManyDecoyDirs
		}
		w.dirs = append(w.dirs, abs)
	}
	st, _, err := readDecoyState(w.statePath)
	if errors.Is(err, ErrDecoyStateUnreadable) {
		return nil, err
	}
	w.st = st
	if id != nil && w.st.DeviceID != "" && w.st.DeviceID != id.DeviceID {
		// Reports queued under another identity are not this device's to send.
		w.st.Queue, w.st.Incident = nil, nil
	}
	// A recorded directory that is given as shared is shared from now on,
	// whether or not it can be opened at this start.
	for i := range w.st.Dirs {
		if w.sharedDirs[w.st.Dirs[i].Path] {
			w.st.Dirs[i].Shared = true
		}
	}
	w.publish()
	return w, err
}

func (w *DecoyWatcher) logf(format string, args ...any) {
	if w.Logf != nil {
		w.Logf(format, args...)
	}
}

func (w *DecoyWatcher) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

func (w *DecoyWatcher) save() error {
	if w.Identity != nil {
		w.st.DeviceID = w.Identity.DeviceID
	}
	if w.st.Decoys == nil {
		w.st.Decoys = []DecoyRecord{}
	}
	data, err := json.Marshal(w.st)
	if err != nil {
		return err
	}
	return writeFileAtomic(w.statePath, data)
}

func (w *DecoyWatcher) saveOrLog() {
	if err := w.save(); err != nil {
		w.logf("decoys: could not save state: %v", err)
	}
}

func (w *DecoyWatcher) markerPresent() bool {
	_, err := os.Lstat(w.markerPath)
	return err == nil
}

// Records returns a copy of the decoy records.
func (w *DecoyWatcher) Records() []DecoyRecord {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]DecoyRecord(nil), w.st.Decoys...)
}

// Watched returns the paths of the decoys on record as in place, including
// those in a directory that is gone for now. A changed file that is watched
// again after a release is not a decoy in place and is not listed.
func (w *DecoyWatcher) Watched() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []string
	for _, r := range w.st.Decoys {
		if r.State == decoyPlanted {
			out = append(out, r.Path)
		}
	}
	return out
}

// PendingAlerts returns how many reports wait for the gateway.
func (w *DecoyWatcher) PendingAlerts() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.st.Queue)
}

// Status returns what the last start or look left: how many files are
// watched, and in how many directories staff can write to. It never waits for a look or a request in progress.
func (w *DecoyWatcher) Status() DecoyStatus {
	if s := w.status.Load(); s != nil {
		return *s
	}
	return DecoyStatus{State: "none"}
}

// Unsettled reports whether a decoy could not be read at the last look and
// has not been reported yet: a few more looks settle whether it is a touch.
func (w *DecoyWatcher) Unsettled() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.unreadable) > 0
}

// publish works out the status from the records. The caller holds mu, or
// nothing else can reach the watcher yet.
func (w *DecoyWatcher) publish() {
	s := DecoyStatus{State: "none"}
	armed := map[string]int{}
	for _, r := range w.st.Decoys {
		dir := filepath.Dir(r.Path)
		if d := w.dirRecord(dir, false); watchedState(r.State) && (d == nil || !d.Gone) {
			armed[dir]++
			s.Watched++
		}
	}
	for _, dir := range w.dirs {
		if armed[dir] == 0 {
			s.DirsUnusable++
		}
	}
	for dir := range armed {
		if dir != w.dirs[0] {
			s.StaffDirs++
		}
	}
	switch {
	case w.removed:
		s.State = "removed"
	case s.Watched > 0:
		s.State = "watching"
	}
	w.status.Store(&s)
}

// Start places the decoys, or completes a removal that was asked for while
// the agent was not running. Call it once, before the first Poll.
func (w *DecoyWatcher) Start() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.markerPresent() {
		w.finishRemoval()
		return
	}
	w.plant(nil)
}

func (w *DecoyWatcher) find(path string) int {
	for i := range w.st.Decoys {
		if w.st.Decoys[i].Path == path {
			return i
		}
	}
	return -1
}

func (w *DecoyWatcher) drop(path string) {
	if i := w.find(path); i >= 0 {
		w.st.Decoys = append(w.st.Decoys[:i], w.st.Decoys[i+1:]...)
	}
}

func (w *DecoyWatcher) dirRecord(dir string, create bool) *decoyDirRecord {
	for i := range w.st.Dirs {
		if w.st.Dirs[i].Path == dir {
			return &w.st.Dirs[i]
		}
	}
	if !create {
		return nil
	}
	w.st.Dirs = append(w.st.Dirs, decoyDirRecord{Path: dir})
	return &w.st.Dirs[len(w.st.Dirs)-1]
}

// dirName names a directory in the log without its path.
func (w *DecoyWatcher) dirName(dir string) string {
	for n, d := range w.dirs {
		if d == dir {
			return fmt.Sprintf("directory %d of %d", n+1, len(w.dirs))
		}
	}
	return "a directory from an earlier run"
}

func (w *DecoyWatcher) plantedIn(dir string) bool {
	for _, r := range w.st.Decoys {
		if r.State == decoyPlanted && filepath.Dir(r.Path) == dir {
			return true
		}
	}
	return false
}

func (w *DecoyWatcher) watchedIn(dir string) bool {
	for _, r := range w.st.Decoys {
		if watchedState(r.State) && filepath.Dir(r.Path) == dir {
			return true
		}
	}
	return false
}

// tiedAt reports whether the opened directory holds the marker on record
// or a decoy exactly as placed. The caller holds mu.
func (w *DecoyWatcher) tiedAt(root *os.Root, dir string, drec *decoyDirRecord) bool {
	return drec.Marker != "" && isDirNoLink(root.Lstat(drec.Marker)) || w.decoyIntactIn(dir)
}

// askNetworkFS asks again what filesystem a directory is on, when it has
// come back or is found under other numbers, and before its decoys are
// judged: a share that was not mounted when the agent started is known for
// one only now. It only ever raises "shared". The caller holds mu.
func (w *DecoyWatcher) askNetworkFS(dir string, d *decoyDirRecord) {
	fsName, onNet := networkFS(dir)
	if !onNet || d.Shared {
		return
	}
	d.Shared = true
	if !w.netSaid[dir] {
		w.netSaid[dir] = true
		w.logf("decoys: %s is on a network filesystem (%s) and was not given with -decoy-shared-dir; it is treated as shared all the same: a touch there is reported at medium and isolates nobody", w.dirName(dir), fsName)
	}
}

// remakeMarker makes the marker directory again in a directory a look found
// without it while a decoy there was intact. removed is false if the marker
// on record is there after all; made says whether there is one now. If none
// can be made the record forgets the marker, so that this is not tried and
// logged at every look; plant tries again. The caller holds mu.
func (w *DecoyWatcher) remakeMarker(dir string, drec *decoyDirRecord) (removed, made bool) {
	n := 1 // a directory from an earlier run is checked like a -decoy-dir
	for i, d := range w.dirs {
		if d == dir {
			n = i
		}
	}
	was := drec.Marker
	if root, li, _, err := w.openDecoyDir(n, dir); err == nil {
		w.ensureMarker(root, li, dir, drec)
		made = drec.Marker != "" && isDirNoLink(root.Lstat(drec.Marker))
		root.Close()
		if made {
			return drec.Marker != was, true
		}
	}
	drec.Marker = ""
	return true, false
}

var errDecoyDirMissing = errors.New("it does not exist")

// checkDecoyDir decides whether decoys may be placed in dir, and returns
// what Lstat says about it.
//
// The directory must be a directory and not a link. A directory named with
// -decoy-dir must also not be reached through a link: every element of its
// path is looked at, because whoever owns a link decides where the agent,
// which may be root, creates files. The default directory is next to the
// identity file, in a place that is the agent's alone, and how that place is
// reached is the installer's business. Ownership is checked where the
// platform has it; see decoyDirOwnersOK.
func checkDecoyDir(dir string, isDefault bool) (li fs.FileInfo, warning string, err error) {
	const link = fs.ModeSymlink | fs.ModeIrregular
	li, err = os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "", errDecoyDirMissing
	}
	if err != nil {
		return nil, "", errors.New("it cannot be looked at")
	}
	if li.Mode()&link != 0 || !li.IsDir() {
		return nil, "", errors.New("it is a symbolic link or not a directory; give the real path of a directory")
	}
	var above []fs.FileInfo
	for p := filepath.Dir(dir); !isDefault; p = filepath.Dir(p) {
		ai, err := os.Lstat(p)
		if err != nil {
			return nil, "", errors.New("a directory above it cannot be looked at")
		}
		if ai.Mode()&link != 0 || !ai.IsDir() {
			return nil, "", errors.New("it is reached through a symbolic link; give its real path")
		}
		above = append(above, ai)
		if filepath.Dir(p) == p {
			break
		}
	}
	warning, err = decoyDirOwnersOK(li, above, isDefault)
	return li, warning, err
}

// openDecoyDir checks a decoy directory and opens it. Decoys are then
// created through the handle, so they land in the directory that was
// checked even if the path is made to lead elsewhere in the meantime.
func (w *DecoyWatcher) openDecoyDir(n int, dir string) (*os.Root, fs.FileInfo, string, error) {
	if n == 0 {
		// The default directory is for the agent's account alone: nobody
		// chose it as a place where staff work, so nothing that runs with
		// less than the agent's rights should be able to trip what is in
		// it. (On Windows the mode means nothing and the directory takes
		// its access from the one above it.)
		if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
			if os.Mkdir(dir, 0o700) == nil {
				if !w.createdDir(dir) {
					w.st.CreatedDirs = append(w.st.CreatedDirs, dir)
				}
			}
		}
	}
	li, warning, err := checkDecoyDir(dir, n == 0)
	if err != nil {
		return nil, nil, "", err
	}
	if n == 0 && w.createdDir(dir) && idOf(li).ok && li.Mode().Perm()&0o077 != 0 {
		// Made by an earlier version, which left it open to be entered.
		// checkDecoyDir has just found it to be a real directory of the
		// agent's own account.
		if os.Chmod(dir, 0o700) == nil {
			if li, err = os.Lstat(dir); err != nil {
				return nil, nil, "", errors.New("it cannot be looked at")
			}
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, "", errors.New("it cannot be opened")
	}
	// What was opened must be what was checked. Where the platform gives no
	// file numbers through os.FileInfo (Windows) this comparison has never
	// been run, and a directory is not turned away on its word.
	ri, err := root.Stat(".")
	if err != nil || idOf(li).ok && !os.SameFile(li, ri) {
		root.Close()
		return nil, nil, "", errors.New("it changed while it was checked")
	}
	return root, li, warning, nil
}

func (w *DecoyWatcher) createdDir(dir string) bool {
	for _, d := range w.st.CreatedDirs {
		if d == dir {
			return true
		}
	}
	return false
}

// networkFS names the network filesystem a directory is on, where the
// platform can tell (Linux). A variable so that a test can stand in for one.
var networkFS = networkFSOf

// decoyIntactIn reports whether a decoy on record for dir is at its path
// with its recorded content. The caller holds mu.
func (w *DecoyWatcher) decoyIntactIn(dir string) bool {
	for _, r := range w.st.Decoys {
		if r.State != decoyPlanted || filepath.Dir(r.Path) != dir {
			continue
		}
		if _, sum, err := statAndHash(r.Path); err == nil && sum == r.SHA256 {
			return true
		}
	}
	return false
}

func isDirNoLink(fi fs.FileInfo, err error) bool {
	return err == nil && fi.IsDir() && fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) == 0
}

// ensureMarker makes the marker directory in an opened decoy directory that
// holds watched decoys, if it has none. plant calls it, and Poll in a look
// that found the marker missing (remakeMarker). A marker that is missing is made
// again only where a decoy is still as placed: that, and nothing else, says
// this is the directory the records are about. The caller holds mu.
func (w *DecoyWatcher) ensureMarker(root *os.Root, li fs.FileInfo, dir string, drec *decoyDirRecord) {
	if !w.plantedIn(dir) {
		return
	}
	if drec.Marker != "" && isDirNoLink(root.Lstat(drec.Marker)) {
		return
	}
	if !w.decoyIntactIn(dir) {
		return
	}
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return
	}
	old := drec.Marker
	drec.Marker = decoyMarkerPrefix + hex.EncodeToString(b)
	if err := w.save(); err != nil {
		drec.Marker = old
		return
	}
	err := root.Mkdir(drec.Marker, 0o755)
	if err == nil {
		err = giveMarkerToDirOwner(root, drec.Marker, li)
	}
	if err != nil {
		_ = root.Remove(drec.Marker) // made by this call, and empty
		drec.Marker = old
		w.logf("decoys: %s: the marker directory could not be made; if every decoy there goes missing at once that is reported as the directory being unavailable, at medium", w.dirName(dir))
	}
}

// plant puts every decoy that is not there in place, in every configured
// directory or only in those named. It never writes to a path that exists: a
// file with a decoy's name that this agent has no record of is somebody
// else's and stays as it is, unwatched. The one exception is the default
// directory, which is the agent's alone: a file there that is exactly what
// the agent writes (decoyTemplate.shape) is taken back and watched, which is
// what brings the decoys back after the state file was lost. A decoy that
// was reported as touched is placed again only if its path is free.
//
// A directory that cannot be used is remembered and tried again by Poll.
// A directory with watched decoys also gets its marker (ensureMarker), and
// every directory is recorded as local or shared.
// The caller holds mu.
func (w *DecoyWatcher) plant(only map[string]string) {
	placed, adopted, foreign, retired := 0, 0, 0, 0
	w.lastPlant = w.now()
	for n, dir := range w.dirs {
		if _, ok := only[dir]; only != nil && !ok {
			continue
		}
		root, li, warning, err := w.openDecoyDir(n, dir)
		if err != nil {
			if w.pending[dir] != err.Error() {
				w.pending[dir] = err.Error()
				w.logf("decoys: NO DECOYS in directory %d of %d: %v. It is tried again every %s", n+1, len(w.dirs), err, decoyDirRetry)
			}
			continue
		}
		if _, was := w.pending[dir]; was {
			delete(w.pending, dir)
			w.logf("decoys: directory %d of %d can be used now", n+1, len(w.dirs))
		}
		if warning != "" && only == nil {
			w.logf("decoys: directory %d of %d: %s", n+1, len(w.dirs), warning)
		}
		id, drec := idOf(li), w.dirRecord(dir, true)
		shared := w.sharedDirs[dir]
		if fsName, onNet := networkFS(dir); onNet && !shared {
			// Other computers can write here whatever the flag said, and
			// a change they make must not get this one isolated.
			shared = true
			if !w.netSaid[dir] {
				w.netSaid[dir] = true
				w.logf("decoys: directory %d of %d is on a network filesystem (%s) and was not given with -decoy-shared-dir; it is treated as shared all the same: a touch there is reported at medium and isolates nobody", n+1, len(w.dirs), fsName)
			}
		}
		notOurs := (drec.Gone || id.ok && drec.HasID && (drec.Dev != id.dev || drec.Ino != id.ino)) && w.plantedIn(dir)
		// "Shared" is raised on any answer. While a decoy here is still
		// watched it is lowered only on an answer about the directory the
		// records are about: not while it is gone, has other numbers, or
		// nothing in it (marker, intact decoy) says it is that directory.
		// Known limit: with no watched decoy on record (every one already
		// reported as changed) the answer is taken as it comes, also the
		// one for an empty mount point, and decoys are then placed there
		// (ADR 0009). The empty mount point of a share that is not
		// mounted yet is on a local disk, and its answer used to make the
		// share's decoys local ones: a touch from another computer then
		// isolated this one.
		if shared || !notOurs && (!w.watchedIn(dir) || w.tiedAt(root, dir, drec)) {
			drec.Shared = shared
		}
		if notOurs {
			// Another directory is at this path than the one the decoys on
			// record were placed in, such as the mount point of a drive
			// that is not there. Poll reports that; nothing is placed here.
			root.Close()
			continue
		}
		if id.ok && !w.plantedIn(dir) {
			drec.Dev, drec.Ino, drec.HasID, drec.Gone = id.dev, id.ino, true, false
		}
		for i := range decoyTemplates {
			tpl := &decoyTemplates[i]
			path := filepath.Join(dir, tpl.file)
			_, statErr := root.Lstat(tpl.file)
			exists := statErr == nil
			if statErr != nil && !errors.Is(statErr, fs.ErrNotExist) {
				continue
			}
			if i := w.find(path); i >= 0 {
				rec := &w.st.Decoys[i]
				switch {
				case watchedState(rec.State):
					continue // Poll decides whether it is still as recorded
				case exists && rec.State == decoyTouched:
					retired++
					continue
				case exists && rec.State == decoyPlanting:
					// A run stopped between recording and finishing this
					// decoy. It is the agent's own only if it is complete.
					if fi, sum, err := statAndHash(path); err == nil && sum == rec.SHA256 {
						rec.State = decoyPlanted
						setFileID(rec, fi)
						placed++
						continue
					}
					w.drop(path)
					foreign++
					continue
				}
				w.drop(path)
			} else if exists {
				if n == 0 {
					if rec, ok := adoptDecoy(tpl, path); ok {
						w.st.Decoys = append(w.st.Decoys, rec)
						adopted++
						continue
					}
				}
				foreign++
				continue
			}
			if w.create(root, li, tpl, path, n == 0) {
				placed++
			}
		}
		w.ensureMarker(root, li, dir, drec)
		root.Close()
	}
	w.saveOrLog()
	w.publish()
	if adopted > 0 {
		w.logf("decoys: %d decoy(s) found in the default directory without a record, exactly as this agent writes them; they are watched again", adopted)
	}
	if foreign > 0 {
		w.logf("decoys: %d file(s) with a decoy's name were not placed by this agent; left as they are and not watched", foreign)
	}
	if retired > 0 {
		w.logf("decoys: %d decoy(s) were reported as changed and are no longer watched; remove the changed file and restart the agent to place a new one", retired)
	}
	s := w.Status()
	if only != nil && placed == 0 {
		return
	}
	w.logf("decoys: %d placed now, %d watched in %d of %d director(ies)", placed, s.Watched, len(w.dirs)-s.DirsUnusable, len(w.dirs))
	if s.Watched == 0 {
		w.logf("decoys: *** NO DECOY IS WATCHED ON THIS DEVICE: a touch cannot be noticed. The check-in reports decoys.watched 0 ***")
	} else if s.StaffDirs == 0 && only == nil {
		w.logf("decoys: *** NO DECOY WHERE STAFF CAN WRITE: the only decoys watched are in the default directory, which is for the agent's own account alone. Ransomware running as a member of staff cannot touch them and IS NOT NOTICED. Name the folders staff work in with -decoy-dir. The check-in reports decoys.staff_dirs 0 ***")
	}
}

// Rearm is called when the device has carried out, or simulated, a
// device.release: a person has looked and lifted the isolation. Without it
// the agent would stay silent about an attack that goes on: the incident has
// used up its reports, and a changed decoy is not looked at again.
//
//   - The incident ends. The next change is reported under a new dedup key,
//     with the counters at zero, so the platform decides about it afresh.
//   - A decoy that was reported as deleted or renamed away is placed again.
//   - A decoy that was reported as changed and whose changed file is still
//     at the path is watched again, as that file: a further change of it is
//     a touch. What is there is never overwritten. One that cannot be read,
//     or is no longer a plain file, cannot be recorded and stays unwatched.
//
// Reports already waiting keep the old key and are still sent.
func (w *DecoyWatcher) Rearm() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.st.Incident = nil
	if w.removed || w.markerPresent() {
		w.saveOrLog()
		return
	}
	again, stuck := 0, 0
	for i := range w.st.Decoys {
		rec := &w.st.Decoys[i]
		if rec.State != decoyTouched {
			continue
		}
		fi, body, sum, err := readDecoy(rec.Path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			// The path is free: plant places a new decoy there.
		case err != nil:
			stuck++
		default:
			rec.SHA256, rec.Size, rec.State = sum, fi.Size(), decoyRearmed
			if tpl := templateFor(*rec); tpl != nil && tpl.shape.Match(body) {
				// Put back from a backup before the release: a decoy again.
				rec.State = decoyPlanted
			}
			rec.Ino, rec.UID, rec.HasID = 0, 0, false
			setFileID(rec, fi)
			delete(w.unreadable, rec.Path)
			again++
		}
	}
	w.logf("decoys: the device was released: changes from now on are a new incident and are reported afresh; %d changed file(s) are watched again as they are now, %d could not be read and stay unwatched; missing decoys are placed again", again, stuck)
	w.plant(nil)
}

// setFileID records what tells this file from another at the same path.
func setFileID(rec *DecoyRecord, fi fs.FileInfo) {
	rec.ModTime = fi.ModTime().UnixNano()
	if id := idOf(fi); id.ok {
		rec.Ino, rec.UID, rec.HasID = id.ino, id.uid, true
	}
}

// adoptDecoy makes a record for a file that is exactly what this agent
// writes for the template and belongs to the agent's account.
func adoptDecoy(tpl *decoyTemplate, path string) (DecoyRecord, bool) {
	fi, body, sum, err := readDecoy(path)
	if err != nil || !tpl.shape.Match(body) || !ownedByAgent(fi) {
		return DecoyRecord{}, false
	}
	rec := DecoyRecord{Decoy: tpl.id, Path: path, SHA256: sum, Size: fi.Size(), State: decoyPlanted}
	setFileID(&rec, fi)
	return rec, true
}

// create writes one new decoy into the opened directory. The record is saved
// before the file exists, so a file is never left behind that the agent does
// not know is its own, and the file is opened so that nothing that exists at
// the path, a link included, is written to or followed.
func (w *DecoyWatcher) create(root *os.Root, dir fs.FileInfo, tpl *decoyTemplate, path string, isDefault bool) bool {
	var randErr error
	body := []byte(tpl.body(func() string {
		b := make([]byte, 6)
		if _, err := rand.Read(b); err != nil {
			randErr = err
		}
		return hex.EncodeToString(b)
	}))
	if randErr != nil {
		return false
	}
	sum := sha256.Sum256(body)
	w.st.Decoys = append(w.st.Decoys, DecoyRecord{
		Decoy: tpl.id, Path: path, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(body)), State: decoyPlanting,
	})
	if err := w.save(); err != nil {
		w.drop(path)
		w.logf("decoys: %s not placed: could not record it: %v", tpl.id, err)
		return false
	}
	f, err := root.OpenFile(tpl.file, os.O_WRONLY|os.O_CREATE|os.O_EXCL|openNoFollow, 0o600)
	if err != nil {
		w.drop(path)
		w.logf("decoys: %s not placed: the file could not be created", tpl.id)
		return false
	}
	_, err = f.Write(body)
	if err == nil {
		err = giveToDirOwner(f, dir)
	}
	if err == nil {
		if !isDefault {
			// Writable by everyone on purpose: in a directory staff work
			// in, a tripwire has to be easy to trip. On the handle, so
			// the mode cannot land on another file. (On Windows this does
			// nothing of the kind: access there comes from the
			// directory's ACL.) In the default directory a decoy stays
			// the agent's own, like the directory.
			_ = f.Chmod(0o666)
		}
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	var fi fs.FileInfo
	if err == nil {
		fi, err = root.Lstat(tpl.file)
	}
	if err != nil {
		// Created by this call a moment ago, so it is the agent's to remove.
		_ = root.Remove(tpl.file)
		w.drop(path)
		w.logf("decoys: %s not placed: the file could not be written", tpl.id)
		return false
	}
	rec := &w.st.Decoys[w.find(path)]
	rec.State = decoyPlanted
	setFileID(rec, fi)
	return true
}

var errNotTheSameFile = errors.New("the path changed while it was read")

// openDecoy opens a decoy's path for reading. It is a variable so that a
// test can stand in for a file the agent's account may not open.
var openDecoy = func(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|openNoWait|openNoFollow, 0)
}

// readDecoy reads what is at path, if it is a regular file, and returns its
// content (at most maxDecoyBytes of it) and SHA-256. It does not follow a
// symbolic link in the last element and does not wait on a pipe.
func readDecoy(path string) (fs.FileInfo, []byte, string, error) {
	li, err := os.Lstat(path)
	if err != nil {
		return nil, nil, "", err
	}
	if !li.Mode().IsRegular() {
		return li, nil, "", errNotTheSameFile
	}
	f, err := openDecoy(path)
	if err != nil {
		return li, nil, "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return li, nil, "", err
	}
	if !fi.Mode().IsRegular() || !os.SameFile(li, fi) {
		return li, nil, "", errNotTheSameFile
	}
	body, err := io.ReadAll(io.LimitReader(f, maxDecoyBytes+1))
	if err != nil {
		return li, nil, "", err
	}
	h := sha256.New()
	h.Write(body)
	if len(body) > maxDecoyBytes {
		// Larger than any decoy: mark the sum so it matches none.
		h.Write([]byte("truncated"))
	}
	return fi, body, hex.EncodeToString(h.Sum(nil)), nil
}

// statAndHash is readDecoy without the content.
func statAndHash(path string) (fs.FileInfo, string, error) {
	fi, _, sum, err := readDecoy(path)
	return fi, sum, err
}

// sameModTime reports whether two modification times, in nanoseconds, are
// the same as far as a filesystem that rounds or shifts them can tell.
func sameModTime(a, b int64) bool {
	d := time.Duration(a - b)
	if d < 0 {
		d = -d
	}
	if d < modTimeSlack {
		return true
	}
	if d > modTimeShiftMax+modTimeSlack {
		return false
	}
	off := d % time.Hour
	return off < modTimeSlack || time.Hour-off < modTimeSlack
}

// decoyLook is what one look at one decoy found.
type decoyLook struct {
	// op is the operation seen, "" for none.
	op string
	// unreadable: the file is there and seems to be the agent's, and it
	// could not be read. One such look proves nothing; several are a touch.
	unreadable bool
	// fi is the file as read, when its content is intact. refresh means the
	// record should take its time, inode and owner from it without a report.
	fi      fs.FileInfo
	refresh bool
	// restored: the content is not the recorded one and is exactly what
	// this agent writes for this decoy (op is "write"; fi and sum are the
	// file as read). See lookAt.
	restored bool
	sum      string
}

// intact: the file with the recorded content is at the path. A restored
// decoy is not: another agent's decoy on another drive looks the same.
func (l decoyLook) intact() bool {
	return !l.unreadable && (l.op == "" || l.op == protocol.AlertOpMetadata)
}

// lookAt compares one watched decoy with its record. It changes nothing.
//
// The decoy's size, and where the platform has them its inode and owner, are
// compared before it is opened, so that a file put in its place is reported
// whether or not the agent's account can read it.
func lookAt(rec DecoyRecord) decoyLook {
	gone := func() decoyLook {
		if renamedInPlace(&rec) {
			return decoyLook{op: protocol.AlertOpRename}
		}
		return decoyLook{op: protocol.AlertOpDelete}
	}
	// written is the answer for other content at the path. If that content
	// has the decoy's own shape it is a decoy of this agent that came back:
	// only the agent writes that shape, so it is an earlier decoy restored
	// from a backup of the folder (the usual step after an incident), and
	// never what ransomware leaves. Reporting it at high isolated a healthy
	// computer for being restored.
	written := func() decoyLook {
		if tpl := templateFor(rec); tpl != nil {
			if fi, body, sum, err := readDecoy(rec.Path); err == nil && tpl.shape.Match(body) {
				return decoyLook{op: protocol.AlertOpWrite, restored: true, fi: fi, sum: sum}
			}
		}
		return decoyLook{op: protocol.AlertOpWrite}
	}
	li, err := os.Lstat(rec.Path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return gone()
	case err != nil:
		return decoyLook{unreadable: true}
	case !li.Mode().IsRegular():
		// A directory, a link or a device where the decoy was.
		return decoyLook{op: protocol.AlertOpOther}
	case li.Size() != rec.Size:
		return written()
	}
	id := idOf(li)
	replaced := rec.HasID && id.ok && (id.ino != rec.Ino || id.uid != rec.UID)
	fi, sum, err := statAndHash(rec.Path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return gone()
	case errors.Is(err, errNotTheSameFile) && fi != nil && !fi.Mode().IsRegular():
		return decoyLook{op: protocol.AlertOpOther}
	case err != nil && replaced:
		// Another file is at the path and it cannot be read.
		return decoyLook{op: protocol.AlertOpWrite}
	case err != nil:
		return decoyLook{unreadable: true}
	case sum != rec.SHA256:
		return written()
	}
	look := decoyLook{fi: fi}
	if t := fi.ModTime().UnixNano(); t != rec.ModTime {
		if !sameModTime(t, rec.ModTime) {
			look.op = protocol.AlertOpMetadata
			return look
		}
		look.refresh = true
	}
	// The same content under another inode or owner: an identical copy, or
	// a filesystem that numbers its files anew at every mount. Not told
	// apart, and not reported.
	if id = idOf(fi); id.ok && (!rec.HasID || id.ino != rec.Ino || id.uid != rec.UID) {
		look.refresh = true
	}
	return look
}

// renamedInPlace reports whether a file with the decoy's exact content is
// in the decoy's directory under another name.
func renamedInPlace(rec *DecoyRecord) bool {
	d, err := os.Open(filepath.Dir(rec.Path))
	if err != nil {
		return false
	}
	defer d.Close()
	entries, _ := d.ReadDir(maxRenameScanEntries)
	hashed := 0
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil || info.Size() != rec.Size {
			continue
		}
		if hashed++; hashed > maxRenameScanHashes {
			return false
		}
		if _, sum, err := statAndHash(filepath.Join(filepath.Dir(rec.Path), e.Name())); err == nil && sum == rec.SHA256 {
			return true
		}
	}
	return false
}

// dirLook is what one look at a decoy directory found.
type dirLook struct {
	// gone: the directory is missing, cannot be looked into, or nothing
	// says that what is at its path is the directory the decoys were
	// placed in and none of them is there.
	gone bool
	// foreign: as gone, except that files with the decoys' names are there
	// and none is a decoy. Reported once, apart from gone.
	foreign bool
	// id is the directory as found, to be recorded when it is there.
	id fileID
	// noMarker: the directory is there, the marker on record is not in it,
	// and a decoy is intact. Poll makes the marker again and reports it.
	noMarker bool
}

func (d dirLook) there() bool { return !d.gone && !d.foreign }

// canList reports whether the directory can be opened and read.
func canList(dir string) bool {
	d, err := os.Open(dir)
	if err != nil {
		return false
	}
	defer d.Close()
	_, err = d.Readdirnames(1)
	return err == nil || errors.Is(err, io.EOF)
}

// lookAtDir looks at one decoy directory and the watched decoys in it
// (recs), and tells three things apart. It changes nothing.
//
// The directory is not available (gone): it is missing, or not a directory;
// or it cannot be opened and listed while a decoy in it cannot be read; or
// every one of two or more watched decoys in it fails with an error in this
// one look (an administrator took the agent's access away, a share answers
// with errors). That is the directory, not the decoys, and it is one report
// at medium. One decoy that cannot be read in a directory that can be
// listed is left to the three-look rule in Poll.
//
// The directory is there and is the one the decoys were placed in. Then
// each decoy is judged on its own, and a missing one is a deletion. A
// deletion is believed only if something ties what is at the path to the
// directory the agent planted in:
//
//   - the marker, an empty directory with a random name that the agent made
//     there. It is a directory because ransomware encrypts and renames
//     files, and "delete every file" leaves it;
//   - a decoy still at its path with its recorded content;
//   - a file with a decoy's exact content under another name (a rename).
//
// Filesystem and inode numbers are not such a tie. An empty filesystem
// mounted where the watched one was can carry the same numbers (anonymous
// device numbers are reused, root inodes are fixed), and that used to be
// three deleted decoys at critical.
//
// Nothing ties it. If every watched decoy is missing, that is "gone": an
// empty mount point, another drive. If files with the decoys' names are
// there and none is a decoy, then in a directory that was there at the last
// look, under the same numbers, they are the decoys changed (the changes
// are reported, the missing ones are not); in one that was gone, or has
// other numbers, the directory is "foreign": it came back holding something
// else, said once at medium.
func lookAtDir(dir string, rec *decoyDirRecord, recs []DecoyRecord) (dirLook, []decoyLook) {
	li, err := os.Lstat(dir)
	if err != nil || !li.IsDir() {
		return dirLook{gone: true}, nil
	}
	id := idOf(li)
	looks := make([]decoyLook, len(recs))
	for i := range recs {
		looks[i] = lookAt(recs[i])
	}
	tied := rec != nil && rec.Marker != "" && isDirNoLink(os.Lstat(filepath.Join(dir, rec.Marker)))
	if tied {
		// A directory can go and come back while its decoys are looked at;
		// they then seem deleted. With the marker seen, look once more at
		// those that did, and then at the directory.
		for i := range looks {
			if looks[i].op == protocol.AlertOpDelete || looks[i].unreadable {
				looks[i] = lookAt(recs[i])
			}
		}
		tied = isDirNoLink(os.Lstat(filepath.Join(dir, rec.Marker)))
	} else {
		// The tie is looked for after the decoys, so that a directory that
		// went away while they were looked at is not tied by a decoy seen
		// before it went.
		for i := range looks {
			if !looks[i].intact() && looks[i].op != protocol.AlertOpRename {
				continue
			}
			looks[i] = lookAt(recs[i])
			if looks[i].intact() || looks[i].op == protocol.AlertOpRename {
				tied = true
				break
			}
		}
	}
	if again, err := os.Lstat(dir); err != nil || !again.IsDir() || id.ok && idOf(again) != id {
		return dirLook{gone: true}, nil
	}
	unreadable, missing := 0, 0
	for _, l := range looks {
		switch {
		case l.unreadable:
			unreadable++
		case l.op == protocol.AlertOpDelete:
			missing++
		}
	}
	if unreadable > 0 && (unreadable == len(looks) && len(looks) >= 2 || !canList(dir)) {
		return dirLook{gone: true}, nil
	}
	if tied {
		noMarker := false
		if rec != nil && rec.Marker != "" && !isDirNoLink(os.Lstat(filepath.Join(dir, rec.Marker))) {
			for _, l := range looks {
				noMarker = noMarker || l.intact()
			}
		}
		return dirLook{id: id, noMarker: noMarker}, looks
	}
	if missing == len(looks) {
		return dirLook{gone: true}, nil
	}
	sameNumbers := !id.ok || rec == nil || !rec.HasID || id.dev == rec.Dev && id.ino == rec.Ino
	if !sameNumbers || rec != nil && rec.Gone {
		return dirLook{foreign: true}, nil
	}
	for i := range looks {
		if looks[i].op == protocol.AlertOpDelete {
			looks[i] = decoyLook{}
		}
	}
	return dirLook{id: id}, looks
}

func decoyDetail(decoy, op, path string) map[string]string {
	detail := map[string]string{protocol.AlertDetailDecoy: decoy, protocol.AlertDetailOperation: op}
	if protocol.ValidAlertText(path, protocol.MaxAlertPathBytes) {
		detail[protocol.AlertDetailPath] = path
	}
	return detail
}

// Poll looks at every watched decoy once and queues at most one report for
// what it finds. It returns the number of changes found.
//
//   - A change of content, a deletion, a rename, a replacement, or a decoy
//     that cannot be read for decoyUnreadableLooks looks in a row, in a
//     directory of this device's own: severity high, or critical when two or
//     more such decoys changed in this look. The decoy is then no longer
//     watched (until Rearm).
//   - The same in a shared directory: medium, with the decoy's name behind
//     "shared:". It never counts towards critical.
//   - A whole decoy directory gone, out of reach or holding something else
//     (lookAtDir): one report at medium, whatever the number of decoys in
//     it. They stay on record and are looked at again when it is back.
//   - A changed file that has been watched again since a release, deleted
//     or renamed in its directory: medium. It was no decoy any more, and
//     clearing up after an incident is the likely reason. A new decoy is
//     placed at the freed path. A further change of its content is high.
//   - Other content that is exactly what the agent writes for that decoy (a
//     restore from a backup): low, and the file is the decoy from then on.
//   - The marker directory removed while a decoy is intact: low, and it is
//     made again in this look.
//   - A modification time that moved while the content stayed: low. The
//     decoy stays watched.
//
// The one report goes to the first of these that was found; the rest is
// counted on it, except a directory gone or holding something else, which
// is then left for the next look to report.
//
// Medium and low do not make the platform act, and they are not allowed to
// use up the gateway's allowance for reports: see enqueue.
//
// The decoys are read without mu held, so a slow disk or share delays
// neither a check-in nor the sending of a report.
func (w *DecoyWatcher) Poll(ctx context.Context) int {
	w.mu.Lock()
	if w.markerPresent() {
		if !w.removed {
			w.finishRemoval()
		}
		w.mu.Unlock()
		return 0
	}
	if w.removed {
		// "decoys plant" took the marker away.
		w.removed = false
		w.plant(nil)
	} else if len(w.pending) > 0 && w.now().Sub(w.lastPlant) >= decoyDirRetry {
		w.plant(w.pending)
	}
	var order []string
	byDir := map[string][]DecoyRecord{}
	dirRecs := map[string]*decoyDirRecord{}
	for _, r := range w.st.Decoys {
		if !watchedState(r.State) {
			continue
		}
		dir := filepath.Dir(r.Path)
		if _, seen := byDir[dir]; !seen {
			order = append(order, dir)
			if d := w.dirRecord(dir, false); d != nil {
				copied := *d
				dirRecs[dir] = &copied
			}
		}
		byDir[dir] = append(byDir[dir], r)
	}
	w.mu.Unlock()

	dirs := map[string]dirLook{}
	looks := map[string]decoyLook{}
	for _, dir := range order {
		if ctx.Err() != nil {
			return 0
		}
		dl, found := lookAtDir(dir, dirRecs[dir], byDir[dir])
		dirs[dir] = dl
		for i, l := range found {
			looks[byDir[dir][i].Path] = l
		}
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	found := false
	for _, dir := range order {
		d, dl := dirRecs[dir], dirs[dir]
		found = found || dl.gone && (d == nil || !d.Gone) || dl.foreign && (d == nil || !d.Foreign) || dl.noMarker
	}
	for _, l := range looks {
		found = found || l.op != "" || l.unreadable
	}
	// "decoys remove" writes its marker before it deletes anything, so a
	// deletion of its making is always seen with the marker in place.
	if found && w.markerPresent() {
		w.finishRemoval()
		return 0
	}

	dirty := false
	// goneNow and foreignNow are recorded as said (Gone, Foreign) further
	// down, and only if this look's one report is theirs.
	var goneNow, foreignNow, unmarked []string
	for _, dir := range order {
		d, dl := w.dirRecord(dir, true), dirs[dir]
		switch {
		case dl.there():
			back := d.Gone
			if back {
				w.logf("decoys: %s is back; its decoys are watched again", w.dirName(dir))
				d.Gone, d.Foreign, dirty = false, false, true
			}
			if dl.id.ok && (!d.HasID || d.Dev != dl.id.dev || d.Ino != dl.id.ino) {
				d.Dev, d.Ino, d.HasID, dirty = dl.id.dev, dl.id.ino, true, true
				back = true
			}
			if back {
				w.askNetworkFS(dir, d)
			}
			if dl.noMarker {
				// Made again at once: without it, every decoy here
				// encrypted and renamed would be "the directory is not
				// available" at medium.
				removed, made := w.remakeMarker(dir, d)
				if removed {
					unmarked = append(unmarked, dir)
				}
				if removed && !made {
					w.logf("decoys: the marker directory of %s was removed and could not be made again; until it can (at the next start or release), every decoy there going missing at once is reported as the directory being unavailable, at medium", w.dirName(dir))
				}
				dirty = true
			}
		case dl.foreign && !d.Foreign:
			// Said apart from "gone", whether or not that was said before.
			foreignNow = append(foreignNow, dir)
		case dl.gone && !d.Gone:
			goneNow = append(goneNow, dir)
		case dl.gone && d.Foreign:
			// What was in its place is gone too; should something come in
			// its place again, that is said again.
			d.Foreign, dirty = false, true
		}
	}

	var changed, shared, tidied, moved, restored []DecoyRecord
	var changedOp, sharedOp, tidiedOp string
	// freed holds the directories in which a changed file that was watched
	// again since a release is gone from its path: a person cleared it
	// away, and a new decoy is placed there.
	freed := map[string]string{}
	for _, dir := range order {
		for _, was := range byDir[dir] {
			n := w.find(was.Path)
			if !dirs[dir].there() {
				// Whether a decoy can be read is not known while its
				// directory cannot be reached.
				delete(w.unreadable, was.Path)
				continue
			}
			if n < 0 || !watchedState(w.st.Decoys[n].State) {
				continue
			}
			rec, look := &w.st.Decoys[n], looks[was.Path]
			if look.unreadable {
				w.unreadable[rec.Path]++
				if w.unreadable[rec.Path] < decoyUnreadableLooks {
					if w.unreadable[rec.Path] == 1 {
						w.logf("decoys: %s cannot be read; if that is still so after %d looks it is reported as touched", rec.Decoy, decoyUnreadableLooks)
					}
					continue
				}
				look.op = protocol.AlertOpOther
			}
			delete(w.unreadable, rec.Path)
			if look.restored {
				// A decoy of this agent's making is at the path again: it
				// is the decoy from now on, and that is said at low.
				rec.SHA256, rec.Size, rec.State = look.sum, look.fi.Size(), decoyPlanted
				rec.Ino, rec.UID, rec.HasID = 0, 0, false
				setFileID(rec, look.fi)
				restored = append(restored, *rec)
				continue
			}
			switch look.op {
			case "":
				if look.refresh {
					setFileID(rec, look.fi)
					dirty = true
				}
			case protocol.AlertOpMetadata:
				setFileID(rec, look.fi)
				moved = append(moved, *rec)
			default:
				// A changed file that was watched again, deleted or renamed:
				// it is being cleared away or kept as evidence.
				cleared := rec.State == decoyRearmed && (look.op == protocol.AlertOpDelete || look.op == protocol.AlertOpRename)
				rec.State = decoyTouched
				if cleared {
					freed[dir] = ""
				}
				switch d := w.dirRecord(dir, false); {
				case d != nil && d.Shared:
					if shared = append(shared, *rec); len(shared) == 1 {
						sharedOp = look.op
					}
				case cleared:
					if tidied = append(tidied, *rec); len(tidied) == 1 {
						tidiedOp = look.op
					}
				default:
					if changed = append(changed, *rec); len(changed) == 1 {
						changedOp = look.op
					}
				}
			}
		}
	}
	// One look makes one report. A directory that is gone or holds other
	// files, found in a look whose report goes to something more urgent, is
	// not recorded as said: the next look finds it again and reports it.
	// It used to be marked here and was then never reported.
	switch {
	case len(changed)+len(shared) > 0:
		goneNow, foreignNow = nil, nil
	case len(foreignNow) > 0:
		goneNow = nil
	}
	for _, dir := range goneNow {
		w.dirRecord(dir, true).Gone = true
		w.logf("decoys: %s is gone or cannot be reached (its drive or share is not there, the agent may not look into it, or what is at its path is not the directory the decoys were placed in); reported once as \"other\" at medium, not as deleted decoys. Its decoys stay on record and are watched again when it is back", w.dirName(dir))
	}
	for _, dir := range foreignNow {
		d := w.dirRecord(dir, true)
		d.Gone, d.Foreign = true, true
		w.logf("decoys: %s holds other files under the decoys' names and nothing says it is the directory the decoys were placed in (another drive or share at its path, or the decoys and the agent's marker both changed while it was away); reported once as a directory \"write\" at medium, not as touched decoys", w.dirName(dir))
	}
	if len(restored) > 0 {
		w.logf("decoys: %d decoy(s) hold other content that is exactly what this agent writes for them (%s first): a decoy restored from a backup. Taken as the decoy again and reported at low, not as a touch", len(restored), restored[0].Decoy)
	}

	total := len(changed) + len(shared) + len(tidied) + len(moved) + len(restored) + len(goneNow) + len(foreignNow) + len(unmarked)
	if total == 0 {
		if dirty {
			w.saveOrLog()
			w.publish()
		}
		return 0
	}
	sharedName := func(dir, name string) string {
		if d := w.dirRecord(dir, false); d != nil && d.Shared {
			return sharedDecoyPrefix + name
		}
		return name
	}
	dirDecoy := func(dir string) string { return sharedName(dir, decoyDirName) }
	var severity, what, class string
	var detail map[string]string
	switch {
	case len(changed) > 0:
		severity = protocol.SeverityHigh
		if len(changed) >= 2 {
			severity = protocol.SeverityCritical
		}
		what = changed[0].Decoy + " first: " + changedOp
		detail = decoyDetail(changed[0].Decoy, changedOp, changed[0].Path)
	case len(shared) > 0:
		severity, class = protocol.SeverityMedium, classShared
		what = shared[0].Decoy + " in a shared directory first: " + sharedOp
		detail = decoyDetail(sharedDecoyPrefix+shared[0].Decoy, sharedOp, shared[0].Path)
	case len(foreignNow) > 0:
		severity, class, what = protocol.SeverityMedium, classDirForeign, "a decoy directory holds other files"
		detail = decoyDetail(dirDecoy(foreignNow[0]), protocol.AlertOpWrite, foreignNow[0])
	case len(goneNow) > 0:
		severity, class, what = protocol.SeverityMedium, classDirGone, "a decoy directory is gone"
		detail = decoyDetail(dirDecoy(goneNow[0]), protocol.AlertOpOther, goneNow[0])
	case len(tidied) > 0:
		severity, class = protocol.SeverityMedium, classTidied
		what = tidied[0].Decoy + ", already reported as changed, first: " + tidiedOp
		detail = decoyDetail(tidied[0].Decoy, tidiedOp, tidied[0].Path)
	case len(restored) > 0:
		severity, class = protocol.SeverityLow, classRestored
		what = restored[0].Decoy + " restored first: " + protocol.AlertOpWrite
		detail = decoyDetail(sharedName(filepath.Dir(restored[0].Path), restored[0].Decoy), protocol.AlertOpWrite, restored[0].Path)
	case len(unmarked) > 0:
		severity, class, what = protocol.SeverityLow, classMarker, "a marker directory was removed"
		detail = decoyDetail(sharedName(unmarked[0], decoyMarkerName), protocol.AlertOpDelete, unmarked[0])
	default:
		severity, class = protocol.SeverityLow, classMetadata
		what = moved[0].Decoy + " first: " + protocol.AlertOpMetadata
		detail = decoyDetail(moved[0].Decoy, protocol.AlertOpMetadata, moved[0].Path)
	}
	if w.enqueue(severity, class, detail, total) {
		w.logf("decoys: %d change(s) seen (%s); reporting an alert at severity %s", total, what, severity)
	} else if n := w.st.Incident.Local; n == total || n/100 != (n-total)/100 {
		// Said at the first and then at every hundredth: this is the case
		// of something touching a decoy over and over.
		w.logf("decoys: %d change(s) seen (%s) at severity %s; counted here and not sent, because this incident has already reported that or something more severe (%d so counted; said again at every hundredth)",
			total, what, severity, n)
	}
	for _, dir := range unmarked {
		if d := w.dirRecord(dir, false); d != nil && d.Marker != "" {
			// After enqueue, so that the incident is the one this removal
			// belongs to. Said at the first of an incident and then at
			// every hundredth: a clean-up that drops empty directories
			// takes the marker away again before every look.
			key := ""
			if w.st.Incident != nil {
				key = w.st.Incident.Key
			}
			if key != w.markerSaidKey {
				w.markerSaidKey, w.markerSaid = key, 0
			}
			if w.markerSaid++; w.markerSaid == 1 || w.markerSaid%100 == 0 {
				w.logf("decoys: the marker directory of %s was removed while a decoy there was intact; it was made again at once. The removal is reported at low, once per incident (made again %d time(s) in this incident; said again at every hundredth)", w.dirName(dir), w.markerSaid)
			}
		}
	}
	// If this fails the report is still sent from memory. After a restart
	// the touch is found again and reported under a new key.
	w.saveOrLog()
	w.publish()
	if len(freed) > 0 {
		w.plant(freed)
	}
	return total
}

func severityRank(s string) int {
	switch s {
	case protocol.SeverityCritical:
		return 4
	case protocol.SeverityHigh:
		return 3
	case protocol.SeverityMedium:
		return 2
	case protocol.SeverityLow:
		return 1
	}
	return 0
}

func urgent(severity string) bool {
	return severityRank(severity) >= severityRank(protocol.SeverityHigh)
}

// enqueue puts what a look found on a report under the current incident's
// dedup key, and reports whether anything will be sent for it. class names
// the kind of thing a report below high says ("" at high and critical).
//
// The gateway allows a device a fixed number of reports an hour, repeats
// included, and the platform learns only two things from a repeat: that the
// count rose and, perhaps, the severity. So:
//
//   - a waiting report with the same key takes the change in (its severity
//     rises if need be); nothing more is sent for it. The exception is a
//     report below high of a class this incident has not said: it is queued
//     on its own, so that it reaches the platform as a report;
//   - otherwise a report is queued if it is the incident's first, or if it
//     raises the incident's severity, or, while the incident has queued
//     fewer than maxIncidentReports, if it is at high or critical or of a
//     class not said yet;
//   - otherwise the change is counted in the state file and nothing is sent.
//     Thirty modification-time changes are one report, not thirty.
//
// A report that is, or becomes, high or critical is tried at once: the pause
// a refused low or medium report left behind does not hold it back.
//
// The caller holds mu.
func (w *DecoyWatcher) enqueue(severity, class string, detail map[string]string, touches int) bool {
	defer w.settle()
	now := w.now()
	if inc := w.st.Incident; inc == nil || now.Before(inc.Started) || now.Sub(inc.Started) > decoyIncidentWindow {
		b := make([]byte, 8)
		if _, err := rand.Read(b); err != nil {
			w.logf("decoys: no random bytes for a dedup key; the touch is not reported")
			return false
		}
		w.st.Incident = &decoyIncident{Key: "decoy:" + hex.EncodeToString(b), Started: now}
	}
	inc := w.st.Incident
	raised := severityRank(severity) > severityRank(inc.Severity)
	if raised {
		inc.Severity = severity
	}
	room := inc.Reports < maxIncidentReports
	unsaid := !urgent(severity) && class != "" && !inc.said(class) && room
	if n := len(w.st.Queue); n > 0 {
		last := &w.st.Queue[n-1]
		full := n >= maxAlertQueue
		if !last.inFlight && (last.DedupKey == inc.Key && !unsaid || full) {
			if severityRank(severity) > severityRank(last.Severity) {
				last.Severity = severity
				if urgent(severity) {
					last.Attempts = 0
					last.retryAt = time.Time{}
				}
			}
			last.Touches += touches
			w.hurry()
			return true
		}
		if full {
			inc.Local += touches
			return false
		}
	}
	if !raised && inc.Reports > 0 && !(urgent(severity) && room) && !unsaid {
		inc.Local += touches
		return false
	}
	inc.Reports++
	if class != "" && !inc.said(class) {
		inc.Said = append(inc.Said, class)
	}
	w.st.Queue = append(w.st.Queue, QueuedAlert{
		Kind: protocol.AlertDecoyTouched, Severity: severity, DedupKey: inc.Key, Detail: detail, Touches: touches,
	})
	w.hurry()
	return true
}

// hurry ends the request of a report below high that is with the gateway
// when a report at high or critical waits: a gateway that does not answer
// the low one would otherwise hold the urgent one back for as long as the
// client waits for an answer. The low report stays queued and is sent again
// afterwards. The caller holds mu.
func (w *DecoyWatcher) hurry() {
	if w.cancelLower == nil {
		return
	}
	for i := range w.st.Queue {
		if q := &w.st.Queue[i]; !q.inFlight && urgent(q.Severity) {
			w.cancelLower()
			return
		}
	}
}

// nextToSend picks the report to send: the oldest at high or critical, or
// else the oldest. The queue is not empty and the caller holds mu.
func (w *DecoyWatcher) nextToSend() *QueuedAlert {
	q := &w.st.Queue[0]
	for i := range w.st.Queue {
		if urgent(w.st.Queue[i].Severity) {
			q = &w.st.Queue[i]
			break
		}
	}
	return q
}

// settle works out when the queue is next tried: when the report that is
// sent next may be. So the pause comes from the most urgent report waiting,
// and a report at high or critical that has not been refused is tried at
// once whatever pause a lower one was given. The caller holds mu.
func (w *DecoyWatcher) settle() {
	w.notBefore = time.Time{}
	if len(w.st.Queue) > 0 {
		w.notBefore = w.nextToSend().retryAt
	}
}

// RetryIn returns how long until the queue is next worth trying, and false
// if nothing waits.
func (w *DecoyWatcher) RetryIn() (time.Duration, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.st.Queue) == 0 {
		return 0, false
	}
	return max(w.notBefore.Sub(w.now()), 0), true
}

// Flush sends the waiting reports, those at high or critical first and then
// oldest first, and stops at the first the gateway does not take. That one
// is tried again after a pause that doubles from 2 seconds to 5 minutes, or
// the gateway's Retry-After if that is longer (at most 15 minutes); for a
// report at high or critical no pause is longer than 30 seconds, and the
// pause after a failure is that of the most urgent report waiting, not of
// the one that failed. It reports whether the gateway accepted at least one.
//
// A report is removed from the file only after the gateway has answered. If
// the answer is lost the report is sent again, and the gateway counts it on
// the alert its dedup key names.
func (w *DecoyWatcher) Flush(ctx context.Context) (accepted bool) {
	w.sendMu.Lock()
	defer w.sendMu.Unlock()
	for ctx.Err() == nil {
		w.mu.Lock()
		if len(w.st.Queue) == 0 || w.now().Before(w.notBefore) {
			w.mu.Unlock()
			return accepted
		}
		q := w.nextToSend()
		if q.seq == 0 {
			w.seq++
			q.seq = w.seq
		}
		q.inFlight = true
		sending := *q
		reqCtx, cancel := context.WithCancel(ctx)
		if !urgent(sending.Severity) {
			w.cancelLower = cancel
		}
		w.mu.Unlock()

		resp, err := w.Client.ReportAlert(reqCtx, w.Identity, sending.Kind, sending.Severity, sending.DedupKey, sending.Detail)

		w.mu.Lock()
		w.cancelLower = nil
		setAside := err != nil && reqCtx.Err() != nil && ctx.Err() == nil
		cancel()
		at := -1
		for i := range w.st.Queue {
			if w.st.Queue[i].seq == sending.seq {
				at = i
				break
			}
		}
		if at < 0 {
			// Not possible: only Flush removes a report.
			w.mu.Unlock()
			return accepted
		}
		q = &w.st.Queue[at]
		q.inFlight = false
		var status *StatusError
		refused := errors.Is(err, ErrAlertNotAcceptable) ||
			errors.As(err, &status) && (status.Code == 400 || status.Code == 413)
		switch {
		case err == nil:
			accepted = true
			if resp.Repeat {
				w.logf("decoys: alert reported; counted on alert %s", resp.AlertID)
			} else {
				w.logf("decoys: alert reported as %s", resp.AlertID)
			}
		case refused:
			w.logf("decoys: the gateway does not take this alert and it is dropped: %v", err)
		case setAside:
			// hurry ended this request. It is not a failed try and gets
			// no pause; the urgent report is the one sent next.
			w.logf("decoys: a report at severity %s that the gateway had not answered yet was set aside for one at high or critical; it is sent again afterwards", q.Severity)
			w.settle()
			w.mu.Unlock()
			continue
		default:
			q.Attempts++
			longest, followed := alertRetryMax, alertRetryAfterMax
			if urgent(q.Severity) {
				longest, followed = alertUrgentRetryMax, alertUrgentRetryMax
			}
			wait := longest
			if q.Attempts < 9 {
				wait = min(alertRetryBase<<(q.Attempts-1), longest)
			}
			if status != nil && status.RetryAfter > wait {
				wait = min(status.RetryAfter, followed)
			}
			q.retryAt = w.now().Add(wait)
			w.logf("decoys: alert not reported (attempt %d), trying again in %s: %v", q.Attempts, wait, err)
			w.settle()
			w.saveOrLog()
			// The pause belongs to the report that failed. A report at
			// high or critical that was found while this one was with the
			// gateway is the one sent next, and it is sent now: the
			// gateway keeps a separate allowance for it.
			due := !w.now().Before(w.notBefore)
			w.mu.Unlock()
			if due {
				continue
			}
			return accepted
		}
		w.st.Queue = append(w.st.Queue[:at], w.st.Queue[at+1:]...)
		w.settle()
		w.saveOrLog()
		w.mu.Unlock()
	}
	return accepted
}

// removeDecoyFiles deletes the recorded decoys that are still exactly as
// placed, the marker directories, and then the default directory if the agent made it and it is
// empty. The state file is not trusted to say what a decoy is: a record is
// acted on only if it names one of the fixed decoy files, with that decoy's
// id, in one of the directories given; and the file is deleted only if its
// content is what the record says and has the shape the agent writes. A
// decoy whose content has changed is no longer the agent's file and stays.
// Whatever else the state file names is counted as ignored and not touched.
func removeDecoyFiles(st *decoyState, defaultDir string, dirs []string) (removed, left, ignored int) {
	allowed := map[string]bool{defaultDir: true}
	for _, d := range dirs {
		allowed[d] = true
	}
	for _, rec := range st.Decoys {
		tpl := templateFor(rec)
		if tpl == nil || !allowed[filepath.Dir(rec.Path)] {
			ignored++
			continue
		}
		_, body, sum, err := readDecoy(rec.Path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err == nil && sum == rec.SHA256 && tpl.shape.Match(body) && os.Remove(rec.Path) == nil:
			removed++
		default:
			left++
		}
	}
	// The marker directories, before the directory that holds one. Only a
	// name of the marker's shape, in an allowed directory, and only if it
	// is an empty directory.
	for _, d := range st.Dirs {
		if d.Marker == "" {
			continue
		}
		if !allowed[d.Path] || !decoyMarkerShape.MatchString(d.Marker) {
			ignored++
			continue
		}
		_ = removeEmptyDir(filepath.Join(d.Path, d.Marker))
	}
	for _, dir := range st.CreatedDirs {
		if dir != defaultDir {
			ignored++
			continue
		}
		_ = removeEmptyDir(dir) // fails, as it should, if anything is left in it
	}
	return removed, left, ignored
}

// finishRemoval carries out a "decoys remove" inside the running agent: the
// files are deleted if the command has not done so already, and the records
// are forgotten. Reports already queued are still sent. The caller holds mu.
func (w *DecoyWatcher) finishRemoval() {
	removed, left, ignored := removeDecoyFiles(&w.st, w.dirs[0], w.dirs)
	w.st.Decoys, w.st.CreatedDirs, w.st.Dirs = nil, nil, nil
	w.unreadable, w.pending = map[string]int{}, map[string]string{}
	w.removed = true
	w.saveOrLog()
	w.publish()
	w.logf("decoys: removal was asked for; %d file(s) deleted here, %d changed file(s) left in place; none are watched until \"decoys plant\"", removed, left)
	if ignored > 0 {
		w.logf("decoys: %d record(s) in the state file named something that is not a decoy of this agent; nothing was done with them", ignored)
	}
}

// RemoveDecoys is "cyreva-agent decoys remove". It first writes the marker
// that tells a running agent the decoys are being removed, so the deletions
// are not reported as an attack, then deletes every decoy that is still
// exactly as the agent placed it (see removeDecoyFiles for what it refuses
// to delete; ignored counts those records). The directories it looks in are
// the default one and those the agent recorded as holding decoys. It does
// not write the state file; the agent forgets its records when it sees the
// marker. The marker stays until PlantDecoys, and while it is there no
// decoys are placed or watched.
func RemoveDecoys(identityPath string) (removed, left, ignored int, err error) {
	def, err := filepath.Abs(DefaultDecoyDir(identityPath))
	if err != nil {
		return 0, 0, 0, err
	}
	marker := DecoyMarkerPath(identityPath)
	if err := writeFileAtomic(marker, []byte("decoys removed "+time.Now().UTC().Format(time.RFC3339)+"\n")); err != nil {
		return 0, 0, 0, fmt.Errorf("could not write the removal marker; nothing was deleted: %w", err)
	}
	st, _, err := readDecoyState(DecoyStatePath(identityPath))
	if err != nil {
		return 0, 0, 0, fmt.Errorf("%w; no file was deleted", err)
	}
	var dirs []string
	for _, d := range st.Dirs {
		dirs = append(dirs, d.Path)
	}
	removed, left, ignored = removeDecoyFiles(&st, def, dirs)
	return removed, left, ignored, nil
}

// PlantDecoys is "cyreva-agent decoys plant": it takes the removal marker
// away. A running agent places the decoys at its next look; otherwise the
// agent does so when it next starts.
func PlantDecoys(identityPath string) error {
	err := os.Remove(DecoyMarkerPath(identityPath))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
