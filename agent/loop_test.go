package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alagbefranc/cyreva-desk/internal/protocol"
)

// resultGateway is a gateway that records acknowledgements and results and
// hands every command over until one of the two has arrived for it.
type resultGateway struct {
	t        *testing.T
	queued   []protocol.Command
	acked    map[string]bool
	results  map[string]protocol.CommandResult
	requests []protocol.CheckinRequest
	fail     bool // answer 500
	resend   bool // hand every command over at every check-in
}

func (g *resultGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req protocol.CheckinRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		g.t.Errorf("bad request body: %v", err)
	}
	g.requests = append(g.requests, req)
	if g.fail {
		http.Error(w, "down", http.StatusInternalServerError)
		return
	}
	if len(req.Results) > protocol.MaxResultsPerCheckin {
		g.t.Errorf("%d results in one check-in", len(req.Results))
	}
	for _, a := range req.Acks {
		g.acked[a] = true
	}
	for _, res := range req.Results {
		if len(res.Detail) > protocol.MaxResultDetailBytes {
			g.t.Errorf("detail of %d bytes", len(res.Detail))
		}
		if _, dup := g.results[res.ID]; dup {
			g.t.Errorf("result for %s reported twice after being accepted", res.ID)
		}
		g.results[res.ID] = res
	}
	resp := protocol.CheckinResponse{Commands: []protocol.Command{}}
	for _, c := range g.queued {
		_, done := g.results[c.ID]
		if g.resend || (!done && !g.acked[c.ID]) {
			resp.Commands = append(resp.Commands, c)
		}
	}
	json.NewEncoder(w).Encode(resp)
}

func (g *resultGateway) last() protocol.CheckinRequest { return g.requests[len(g.requests)-1] }

type loopFixture struct {
	gw   *resultGateway
	run  *fakeRunner
	loop *Loop
	path string
	url  string
	logs []string
}

// newLoop starts a fake gateway and an enforcing Linux agent around it.
func newLoop(t *testing.T, queued ...protocol.Command) *loopFixture {
	t.Helper()
	f := &loopFixture{gw: &resultGateway{t: t, queued: queued, acked: map[string]bool{}, results: map[string]protocol.CommandResult{}}}
	srv := httptest.NewServer(f.gw)
	t.Cleanup(srv.Close)
	f.url = srv.URL
	f.path = filepath.Join(t.TempDir(), "id.inbox.json")
	f.restart(t)
	return f
}

// restart builds a new agent from what is on disk, as a new process would.
func (f *loopFixture) restart(t *testing.T) {
	t.Helper()
	id := enrolledIdentity(t)
	inbox, err := LoadInbox(f.path, id.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	ex, run, _ := testExecutor("linux", true)
	f.run = run
	f.loop = &Loop{
		Client: NewClient(f.url), Identity: id, Inbox: inbox, InboxPath: f.path, Executor: ex,
		Logf: func(format string, a ...any) { f.logs = append(f.logs, fmt.Sprintf(format, a...)) },
	}
	f.loop.Recover()
}

func (f *loopFixture) cycle(t *testing.T) {
	t.Helper()
	if err := f.loop.Cycle(context.Background()); err != nil {
		t.Fatalf("check-in: %v", err)
	}
}

func restart(id string) protocol.Command { return protocol.Command{ID: id, Action: ActionRestart} }

func TestResultIsReportedAndReplacesTheAcknowledgement(t *testing.T) {
	f := newLoop(t, restart("c1"), protocol.Command{ID: "c2", Action: "device.wipe"})
	f.cycle(t) // receives and runs both
	if len(f.run.calls) != 1 {
		t.Fatalf("ran %v", f.run.calls)
	}
	f.cycle(t) // reports
	sent := f.gw.last()
	if len(sent.Acks) != 0 {
		t.Fatalf("a command with a result was also acknowledged: %v", sent.Acks)
	}
	want := []protocol.CommandResult{
		{ID: "c1", Status: "succeeded", Detail: "restart scheduled in 60 seconds"},
		{ID: "c2", Status: "refused", Detail: "not supported by this agent version"},
	}
	if fmt.Sprint(sent.Results) != fmt.Sprint(want) {
		t.Fatalf("results sent: %+v", sent.Results)
	}
	f.cycle(t) // nothing left to say
	if last := f.gw.last(); len(last.Results)+len(last.Acks) != 0 || f.loop.Inbox.PendingResults() != 0 {
		t.Fatalf("accepted results were sent again: %+v", last)
	}
}

func TestResultsWaitOnDiskUntilTheGatewayAcceptsThem(t *testing.T) {
	f := newLoop(t, restart("c1"))
	f.cycle(t)
	f.gw.fail = true
	if err := f.loop.Cycle(context.Background()); err == nil {
		t.Fatal("failed check-in not reported")
	}
	if f.loop.Inbox.PendingResults() != 1 {
		t.Fatal("result dropped although the gateway did not accept it")
	}
	// The agent stops and starts again while the gateway is still down.
	f.restart(t)
	f.gw.fail = false
	f.cycle(t)
	if got := f.gw.results["c1"]; got.Status != "succeeded" {
		t.Fatalf("result lost across a restart: %+v", f.gw.results)
	}
	if len(f.run.calls) != 0 {
		t.Fatalf("command ran again after the restart: %v", f.run.calls)
	}
}

func TestAtMost64ResultsPerCheckin(t *testing.T) {
	var cmds []protocol.Command
	for i := 0; i < 150; i++ {
		cmds = append(cmds, restart(fmt.Sprintf("c%03d", i)))
	}
	f := newLoop(t, cmds...)
	var sizes []int
	for i := 0; i < 5; i++ {
		f.cycle(t)
		sizes = append(sizes, len(f.gw.last().Results))
	}
	if fmt.Sprint(sizes) != "[0 64 64 22 0]" {
		t.Fatalf("results per check-in: %v", sizes)
	}
	// Commands whose result had to wait were handed over again meanwhile;
	// the waiting result acknowledges them, a plain acknowledgement must not.
	for i, req := range f.gw.requests {
		if len(req.Acks) != 0 {
			t.Fatalf("check-in %d acknowledged %d command(s) that have a result waiting", i, len(req.Acks))
		}
	}
	if len(f.gw.results) != 150 || len(f.run.calls) != 150 {
		t.Fatalf("%d results, %d runs, want 150 of each", len(f.gw.results), len(f.run.calls))
	}
}

func TestCheckinRefusesOversizedResults(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer srv.Close()
	c, id := NewClient(srv.URL), enrolledIdentity(t)
	if _, err := c.CheckinWithResults(context.Background(), id, nil, nil, make([]protocol.CommandResult, 65)); err == nil {
		t.Error("65 results were sent")
	}
	long := []protocol.CommandResult{{ID: "c1", Status: "failed", Detail: strings.Repeat("x", 513)}}
	if _, err := c.CheckinWithResults(context.Background(), id, nil, nil, long); err == nil {
		t.Error("a 513-byte detail was sent")
	}
	if called {
		t.Error("an oversized report reached the gateway")
	}
	inbox := NewInbox()
	inbox.Receive(nil, []protocol.Command{restart("c1")})
	inbox.Start()
	inbox.Finish(long[0])
	if got := inbox.Results(); len(got) != 1 || len(got[0].Detail) != protocol.MaxResultDetailBytes {
		t.Errorf("inbox kept a detail of %d bytes", len(got[0].Detail))
	}
}

func TestACommandRunsAtMostOnceEvenIfSentAgain(t *testing.T) {
	f := newLoop(t, restart("c1"))
	f.gw.resend = true
	f.gw.t = nil // this gateway re-sends on purpose; duplicates are counted below
	for i := 0; i < 3; i++ {
		f.cycle(t)
	}
	f.restart(t)
	f.cycle(t)
	f.cycle(t)
	total := 0
	for _, l := range f.logs {
		if strings.Contains(l, "-> succeeded") {
			total++
		}
	}
	if total != 1 {
		t.Fatalf("command executed %d times:\n%s", total, strings.Join(f.logs, "\n"))
	}
	// After its result was accepted, a re-sent command is acknowledged plainly.
	if last := f.gw.last(); len(last.Results) != 0 || fmt.Sprint(last.Acks) != "[c1]" {
		t.Fatalf("re-sent, finished command: %+v", last)
	}
}

func TestStartIsOnDiskBeforeTheCommandRuns(t *testing.T) {
	f := newLoop(t, restart("c1"))
	var onDisk inboxFile
	f.run.hook = func([]string) {
		data, err := os.ReadFile(f.path)
		if err != nil {
			t.Errorf("no inbox file while the command runs: %v", err)
		}
		json.Unmarshal(data, &onDisk)
	}
	f.cycle(t)
	if len(onDisk.Started) != 1 || onDisk.Started[0].ID != "c1" || len(onDisk.Queue) != 0 || len(onDisk.Results) != 0 {
		t.Fatalf("inbox file while the command ran: %+v", onDisk)
	}
}

func TestInterruptedCommandIsReportedFailedAndNotRunAgain(t *testing.T) {
	f := newLoop(t, restart("c1"))
	// The process dies inside the command: only the "started" record exists.
	var crashed []byte
	f.run.hook = func([]string) { crashed, _ = os.ReadFile(f.path) }
	f.cycle(t)
	if err := os.WriteFile(f.path, crashed, 0o600); err != nil {
		t.Fatal(err)
	}
	f.restart(t)
	f.cycle(t) // reports; the gateway had no ack, so it also re-sent c1
	f.cycle(t)
	if len(f.run.calls) != 0 {
		t.Fatalf("an interrupted command ran again: %v", f.run.calls)
	}
	want := protocol.CommandResult{ID: "c1", Status: "failed", Detail: "interrupted before completion"}
	if f.gw.results["c1"] != want {
		t.Fatalf("reported %+v", f.gw.results)
	}
	// And once more after another restart: still not run, not reported twice.
	f.restart(t)
	f.cycle(t)
	if len(f.run.calls) != 0 {
		t.Fatalf("ran after second restart: %v", f.run.calls)
	}
}

func TestCommandIsNotRunIfItsStartCannotBeRecorded(t *testing.T) {
	f := newLoop(t, restart("c1"))
	good := f.path
	// A path below a regular file cannot be written.
	blocker := filepath.Join(t.TempDir(), "file")
	os.WriteFile(blocker, nil, 0o600)
	f.loop.InboxPath = filepath.Join(blocker, "id.inbox.json")
	f.cycle(t)
	f.cycle(t)
	if len(f.run.calls) != 0 || f.loop.Inbox.PendingResults() != 0 || f.loop.Inbox.Queued() != 0 {
		t.Fatalf("ran %v with %d result(s), %d queued", f.run.calls, f.loop.Inbox.PendingResults(), f.loop.Inbox.Queued())
	}
	// A command that is not on disk must not be acknowledged: the gateway
	// would mark it delivered and never send it again.
	if f.gw.acked["c1"] {
		t.Fatal("acknowledged a command that was never stored")
	}
	// Once the file can be written the gateway's re-send runs, once.
	f.loop.InboxPath = good
	f.cycle(t)
	f.cycle(t)
	if len(f.run.calls) != 1 || f.gw.results["c1"].Status != "succeeded" {
		t.Fatalf("ran %v, results %+v", f.run.calls, f.gw.results)
	}
}

func TestReceivedCommandSurvivesARestartBeforeItRan(t *testing.T) {
	f := newLoop(t)
	// Received and saved, then the process stops before running it.
	f.loop.Inbox.Receive(nil, []protocol.Command{{ID: "c1", Action: ActionIsolate, Params: map[string]string{"allow": "10.20.0.0/16"}}})
	if err := f.loop.Inbox.Save(f.path); err != nil {
		t.Fatal(err)
	}
	f.restart(t)
	f.cycle(t)
	if len(f.run.calls) != 1 || !strings.Contains(f.run.calls[0][1], "10.20.0.0/16") {
		t.Fatalf("queued command did not run with its parameters after a restart: %v", f.run.calls)
	}
}

func TestOversizedCommandIsRefusedNotStored(t *testing.T) {
	big := protocol.Command{ID: "c1", Action: ActionIsolate, Params: map[string]string{"allow": strings.Repeat("a", 8<<10)}}
	long := protocol.Command{ID: "c2", Action: strings.Repeat("x", 500)}
	f := newLoop(t, big, long)
	f.cycle(t)
	info, err := os.Stat(f.path)
	if err != nil || info.Size() > 2<<10 {
		t.Fatalf("inbox file holds the oversized command: %d bytes, %v", info.Size(), err)
	}
	f.cycle(t)
	for _, id := range []string{"c1", "c2"} {
		if got := f.gw.results[id]; got.Status != "refused" || got.Detail != "parameters too large" {
			t.Fatalf("%s: %+v", id, got)
		}
	}
	if len(f.run.calls) != 0 {
		t.Fatalf("ran %v", f.run.calls)
	}
}

func TestNoCommandStartsWhileTheResultBacklogIsFull(t *testing.T) {
	inbox := NewInbox()
	for i := 0; i < MaxPendingResults; i++ {
		id := fmt.Sprintf("r%d", i)
		inbox.Receive(nil, []protocol.Command{restart(id)})
		inbox.Start()
		inbox.Finish(protocol.CommandResult{ID: id, Status: protocol.ResultSimulated})
	}
	inbox.Receive(nil, []protocol.Command{restart("next")})
	if _, ok := inbox.Start(); ok {
		t.Fatal("a command started with the result backlog full")
	}
	inbox.ResultsAccepted(inbox.Results())
	if q, ok := inbox.Start(); !ok || q.ID != "next" {
		t.Fatal("the queue did not resume once results were accepted")
	}
}

func TestQueueIsBoundedAndSkippedCommandsStayNew(t *testing.T) {
	inbox := NewInbox()
	pad := strings.Repeat("a", 3<<10)
	taken := 0
	for i := 0; i < 1000; i++ {
		c := protocol.Command{ID: fmt.Sprintf("c%d", i), Action: ActionIsolate, Params: map[string]string{"allow": pad}}
		taken += len(inbox.Receive(nil, []protocol.Command{c}))
	}
	if taken == 0 || taken == 1000 || inbox.Queued() != taken || inbox.queueBytes > maxQueueBytes {
		t.Fatalf("took %d of 1000, %d queued, %d bytes", taken, inbox.Queued(), inbox.queueBytes)
	}
	// The first one that did not fit is neither remembered nor acknowledged,
	// so the gateway's re-send is taken as new once there is room.
	skipped := protocol.Command{ID: fmt.Sprintf("c%d", taken), Action: ActionRestart}
	if inbox.seen[skipped.ID] || inbox.PendingAcks() != taken {
		t.Fatal("a command that was not queued was recorded as seen or acknowledged")
	}
	inbox.Start()
	if fresh := inbox.Receive(nil, []protocol.Command{skipped}); len(fresh) != 1 {
		t.Fatal("skipped command not accepted later")
	}
	// Worst case of every part together still loads.
	worst := (MaxSeenCommands+MaxPendingAcks)*(maxCommandIDBytes+3) + maxQueueBytes +
		(MaxPendingResults+8)*(maxCommandIDBytes+protocol.MaxResultDetailBytes+64)
	if worst > maxInboxFileBytes {
		t.Fatalf("worst-case inbox %d bytes exceeds the load limit %d", worst, maxInboxFileBytes)
	}
}

func TestOpenCommandIsNeverNewEvenIfItsSeenEntryWasDropped(t *testing.T) {
	inbox := NewInbox()
	inbox.Receive(nil, []protocol.Command{restart("old")})
	for i := 0; i < MaxSeenCommands+10; i++ {
		id := fmt.Sprintf("c%d", i)
		inbox.Receive(nil, []protocol.Command{{ID: id}})
		q, _ := inbox.Start() // "old" first, then each in turn
		inbox.Finish(protocol.CommandResult{ID: q.ID, Status: protocol.ResultSimulated})
		if q.ID != "old" {
			inbox.ResultsAccepted([]protocol.CommandResult{{ID: q.ID}})
		}
	}
	if inbox.seen["old"] {
		t.Fatal("test setup: the seen entry should have been dropped")
	}
	if fresh := inbox.Receive(nil, []protocol.Command{restart("old")}); len(fresh) != 0 {
		t.Fatal("a command with a result still waiting was taken as new")
	}
}

func TestCommandIDsAreRestrictedToPlainCharacters(t *testing.T) {
	inbox := NewInbox()
	bad := []string{"", "a b", "a\nb", "a/b", `a"b`, "a;b", "é", strings.Repeat("a", 129)}
	var cmds []protocol.Command
	for _, id := range bad {
		cmds = append(cmds, restart(id))
	}
	cmds = append(cmds, restart("0b9f6f0e-7a55-4c7e-9d0b-2f0f3c1d9a11"), restart("cmd_1.a:b"))
	if fresh := inbox.Receive(nil, cmds); len(fresh) != 2 || inbox.PendingAcks() != 2 || inbox.Queued() != 2 {
		t.Fatalf("%d accepted, %d to acknowledge", len(fresh), inbox.PendingAcks())
	}
}

func TestInboxFileWithInvalidExecutionStateIsReplaced(t *testing.T) {
	cases := map[string]string{
		"unknown status":  `{"device_id":"dev-1","results":[{"id":"c1","status":"done"}]}`,
		"oversize detail": `{"device_id":"dev-1","results":[{"id":"c1","status":"failed","detail":"` + strings.Repeat("x", 513) + `"}]}`,
		"bad queued id":   `{"device_id":"dev-1","queue":[{"id":"a b","action":"device.restart"}]}`,
		"bad started id":  `{"device_id":"dev-1","started":[{"id":"","action":"device.restart"}]}`,
	}
	for name, content := range cases {
		path := filepath.Join(t.TempDir(), "id.inbox.json")
		os.WriteFile(path, []byte(content), 0o600)
		inbox, err := LoadInbox(path, "dev-1")
		if err == nil || inbox.PendingResults()+inbox.Queued()+len(inbox.started) != 0 {
			t.Errorf("%s: loaded (err %v)", name, err)
		}
	}
}

func TestObserveModeLoopReportsSimulated(t *testing.T) {
	f := newLoop(t, protocol.Command{ID: "c1", Action: ActionIsolate})
	f.loop.Executor.Enforce = false
	f.cycle(t)
	f.cycle(t)
	want := protocol.CommandResult{ID: "c1", Status: "simulated", Detail: "observe mode: nothing was changed"}
	if f.gw.results["c1"] != want || len(f.run.calls) != 0 {
		t.Fatalf("%+v, ran %v", f.gw.results, f.run.calls)
	}
}
