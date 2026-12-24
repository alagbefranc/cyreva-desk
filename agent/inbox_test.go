package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/alagbefranc/cyreva-desk/internal/protocol"
)

func enrolledIdentity(t *testing.T) *Identity {
	t.Helper()
	id, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	id.DeviceID = "dev-1"
	return id
}

func commands(n int, params map[string]string) []protocol.Command {
	cmds := make([]protocol.Command, n)
	for i := range cmds {
		cmds[i] = protocol.Command{ID: fmt.Sprintf("cmd-%04d", i), Action: "device.isolate", Params: params}
	}
	return cmds
}

// fakeGateway hands over every unacknowledged command at each check-in and,
// like the real gateway, rejects more than 256 acknowledgements.
type fakeGateway struct {
	t         *testing.T
	queued    []protocol.Command
	delivered map[string]bool
	maxAcks   int // largest ack list seen
	rejected  int
}

func (g *fakeGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req protocol.CheckinRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		g.t.Errorf("bad request body: %v", err)
	}
	if len(req.Acks) > g.maxAcks {
		g.maxAcks = len(req.Acks)
	}
	if len(req.Acks) > 256 {
		g.rejected++
		http.Error(w, "too many acknowledgements", http.StatusBadRequest)
		return
	}
	for _, a := range req.Acks {
		g.delivered[a] = true
	}
	resp := protocol.CheckinResponse{Commands: []protocol.Command{}}
	for _, c := range g.queued {
		if !g.delivered[c.ID] {
			resp.Commands = append(resp.Commands, c)
		}
	}
	json.NewEncoder(w).Encode(resp)
}

func TestAcksAreSentInBatchesTheGatewayAccepts(t *testing.T) {
	gw := &fakeGateway{t: t, queued: commands(300, nil), delivered: map[string]bool{}}
	srv := httptest.NewServer(gw)
	defer srv.Close()
	client, id, inbox := NewClient(srv.URL), enrolledIdentity(t), NewInbox()
	ctx := context.Background()

	fresh := 0
	for round := 0; round < 4; round++ {
		acks := inbox.Acks()
		cmds, err := client.Checkin(ctx, id, nil, acks)
		if err != nil {
			t.Fatalf("check-in %d: %v", round, err)
		}
		fresh += len(inbox.Receive(acks, cmds))
	}
	if gw.rejected != 0 || gw.maxAcks != MaxAcksPerCheckin {
		t.Fatalf("rejected %d check-ins; largest ack list %d, want %d", gw.rejected, gw.maxAcks, MaxAcksPerCheckin)
	}
	if len(gw.delivered) != 300 {
		t.Fatalf("%d of 300 commands acknowledged", len(gw.delivered))
	}
	if fresh != 300 {
		t.Fatalf("%d commands reported as new, want 300 exactly once", fresh)
	}
	if inbox.PendingAcks() != 0 {
		t.Fatalf("%d acknowledgements left over", inbox.PendingAcks())
	}
}

func TestAcksCarryOverInOrder(t *testing.T) {
	inbox := NewInbox()
	inbox.Receive(nil, commands(300, nil))
	first := inbox.Acks()
	if len(first) != 256 || first[0] != "cmd-0000" {
		t.Fatalf("first batch: %d starting %q", len(first), first[0])
	}
	// A failed check-in leaves the batch unchanged.
	if again := inbox.Acks(); len(again) != 256 || again[0] != "cmd-0000" {
		t.Fatal("batch changed without a successful check-in")
	}
	inbox.Receive(first, nil)
	rest := inbox.Acks()
	if len(rest) != 44 || rest[0] != "cmd-0256" {
		t.Fatalf("second batch: %d starting %q", len(rest), rest[0])
	}
}

func TestCheckinRefusesOversizedAckList(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer srv.Close()
	_, err := NewClient(srv.URL).Checkin(context.Background(), enrolledIdentity(t), nil, make([]string, 257))
	if err == nil || called {
		t.Fatalf("257 acks were sent (err=%v, request made=%v)", err, called)
	}
}

func TestCheckinSurvivesLargeResponse(t *testing.T) {
	// 140 commands with 8 KiB of params each: about 1.1 MiB.
	big := commands(140, map[string]string{"note": strings.Repeat("x", 8<<10)})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(protocol.CheckinResponse{Commands: big})
	}))
	defer srv.Close()
	client, id := NewClient(srv.URL), enrolledIdentity(t)
	cmds, err := client.Checkin(context.Background(), id, nil, nil)
	if err != nil || len(cmds) != 140 {
		t.Fatalf("large response: %d commands, err %v", len(cmds), err)
	}

	// Past the cap the error names the cause and nothing is returned.
	client.MaxResponseBytes = 64 << 10
	cmds, err = client.Checkin(context.Background(), id, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "exceeds") || len(cmds) != 0 {
		t.Fatalf("over the cap: %d commands, err %v", len(cmds), err)
	}
}

func TestInboxSurvivesRestart(t *testing.T) {
	path := InboxPath(filepath.Join(t.TempDir(), "cyreva-identity.json"))
	if filepath.Base(path) != "cyreva-identity.inbox.json" {
		t.Fatalf("inbox path: %s", path)
	}
	first, err := LoadInbox(path, "dev-1")
	if err != nil {
		t.Fatalf("missing file must not be an error: %v", err)
	}
	c1 := protocol.Command{ID: "c1", Action: "device.isolate"}
	if fresh := first.Receive(nil, []protocol.Command{c1}); len(fresh) != 1 {
		t.Fatal("first receipt not reported")
	}
	if err := first.Save(path); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("inbox file mode: %v %v", info.Mode().Perm(), err)
		}
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Fatalf("temporary files left behind: %v", entries)
	}

	// Next run: the acknowledgement is still owed and a re-sent command is not new.
	second, err := LoadInbox(path, "dev-1")
	if err != nil {
		t.Fatal(err)
	}
	if acks := second.Acks(); len(acks) != 1 || acks[0] != "c1" {
		t.Fatalf("acks after restart: %v", acks)
	}
	if fresh := second.Receive(nil, []protocol.Command{c1}); len(fresh) != 0 {
		t.Fatal("re-sent command reported as new after restart")
	}
	second.Receive([]string{"c1"}, nil)
	if err := second.Save(path); err != nil {
		t.Fatal(err)
	}

	// Run after that: nothing owed, still remembered.
	third, _ := LoadInbox(path, "dev-1")
	if len(third.Acks()) != 0 {
		t.Fatalf("acknowledged command still pending: %v", third.Acks())
	}
	if fresh := third.Receive(nil, []protocol.Command{c1}); len(fresh) != 0 {
		t.Fatal("acknowledged command reported as new")
	}
}

func TestUnusableInboxFileIsReplaced(t *testing.T) {
	cases := map[string]string{
		"truncated":     `{"device_id":"dev-1","pending":["c1"`,
		"not json":      "\x00\x01garbage",
		"wrong shape":   `{"device_id":"dev-1","pending":"c1"}`,
		"other device":  `{"device_id":"dev-2","pending":["c1"],"seen":["c1"]}`,
		"empty id":      `{"device_id":"dev-1","pending":[""],"seen":[]}`,
		"oversized id":  `{"device_id":"dev-1","pending":[],"seen":["` + strings.Repeat("a", 200) + `"]}`,
		"oversize file": `{"device_id":"dev-1","pad":"` + strings.Repeat("a", maxInboxFileBytes) + `"}`,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "id.inbox.json")
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			inbox, err := LoadInbox(path, "dev-1")
			if err == nil {
				t.Fatal("unusable file not reported")
			}
			if inbox == nil || len(inbox.Acks()) != 0 {
				t.Fatalf("want a usable empty inbox, got %+v", inbox)
			}
			inbox.Receive(nil, []protocol.Command{{ID: "c9"}})
			if err := inbox.Save(path); err != nil {
				t.Fatal(err)
			}
			again, err := LoadInbox(path, "dev-1")
			if err != nil || len(again.Acks()) != 1 {
				t.Fatalf("file not replaced: %v %v", again.Acks(), err)
			}
		})
	}
}

func TestInboxIsBounded(t *testing.T) {
	inbox := NewInbox()
	total := MaxSeenCommands + 500
	for start := 0; start < total; start += 250 {
		var batch []protocol.Command
		for i := start; i < start+250 && i < total; i++ {
			batch = append(batch, protocol.Command{ID: fmt.Sprintf("c%d", i)})
		}
		inbox.Receive(nil, batch)
	}
	if len(inbox.seen) != MaxSeenCommands || len(inbox.order) != MaxSeenCommands {
		t.Fatalf("seen set holds %d/%d, want %d", len(inbox.seen), len(inbox.order), MaxSeenCommands)
	}
	if inbox.PendingAcks() != MaxPendingAcks {
		t.Fatalf("pending holds %d, want %d", inbox.PendingAcks(), MaxPendingAcks)
	}
	// The newest are kept.
	last := fmt.Sprintf("c%d", total-1)
	if !inbox.seen[last] || inbox.pending[len(inbox.pending)-1] != last {
		t.Fatal("newest command was dropped")
	}
	path := filepath.Join(t.TempDir(), "id.inbox.json")
	if err := inbox.Save(path); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(path)
	if info.Size() > maxInboxFileBytes {
		t.Fatalf("a full inbox (%d bytes) would be refused on load", info.Size())
	}
	// Worst case: every ID at maximum length still loads.
	if worst := (MaxSeenCommands + MaxPendingAcks) * (maxCommandIDBytes + 3); worst > maxInboxFileBytes {
		t.Fatalf("worst-case inbox %d bytes exceeds the load limit", worst)
	}
	if _, err := LoadInbox(path, ""); err != nil {
		t.Fatal(err)
	}
}
