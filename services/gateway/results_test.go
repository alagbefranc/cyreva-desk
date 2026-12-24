package gateway_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"strings"
	"testing"

	"github.com/alagbefranc/cyreva-desk/internal/protocol"
	"github.com/alagbefranc/cyreva-desk/services/gateway"
)

func newUUID(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// resultHarness lets one set of rules run against both stores, calling
// Store.Checkin directly so the HTTP layer's validation is not in the way.
type resultHarness struct {
	store     gateway.Store
	newDevice func(t *testing.T) string
	// queue adds a command for the device and returns its ID.
	queue     func(t *testing.T, device, action string) string
	result    func(t *testing.T, device, cmd string) (protocol.CommandResult, bool)
	delivered func(t *testing.T, device, cmd string) bool
	isolated  func(t *testing.T, device string) bool
}

func (h *resultHarness) checkin(t *testing.T, device string, acks []string, results ...protocol.CommandResult) []protocol.Command {
	t.Helper()
	cmds, err := h.store.Checkin(context.Background(), device, newUUID(t), nil, acks, results)
	if err != nil {
		t.Fatalf("check-in: %v", err)
	}
	return cmds
}

// handOver queues one command and checks the device in so it is sent.
func (h *resultHarness) handOver(t *testing.T, device, action string) string {
	t.Helper()
	cmd := h.queue(t, device, action)
	cmds := h.checkin(t, device, nil)
	if len(cmds) != 1 || cmds[0].ID != cmd {
		t.Fatalf("hand-over of %s: %+v", cmd, cmds)
	}
	return cmd
}

func (h *resultHarness) wantResult(t *testing.T, device, cmd, status, detail string) {
	t.Helper()
	got, ok := h.result(t, device, cmd)
	if !ok || got.Status != status || got.Detail != detail {
		t.Fatalf("result of %s: %+v (recorded %v), want %s %q", cmd, got, ok, status, detail)
	}
}

func (h *resultHarness) wantNoResult(t *testing.T, device, cmd string) {
	t.Helper()
	if got, ok := h.result(t, device, cmd); ok {
		t.Fatalf("result recorded for %s: %+v", cmd, got)
	}
}

func res(id, status, detail string) protocol.CommandResult {
	return protocol.CommandResult{ID: id, Status: status, Detail: detail}
}

// testResultRules holds every rule both stores must follow in the same way.
func testResultRules(t *testing.T, h *resultHarness) {
	t.Run("a result for a sent command is stored and acknowledges it", func(t *testing.T) {
		dev := h.newDevice(t)
		cmd := h.handOver(t, dev, "device.restart")
		if h.delivered(t, dev, cmd) {
			t.Fatal("delivered before any acknowledgement")
		}
		h.checkin(t, dev, nil, res(cmd, protocol.ResultFailed, "reboot blocked"))
		h.wantResult(t, dev, cmd, protocol.ResultFailed, "reboot blocked")
		if !h.delivered(t, dev, cmd) {
			t.Fatal("a result did not count as an acknowledgement")
		}
	})

	t.Run("a result for an already acknowledged command is stored", func(t *testing.T) {
		dev := h.newDevice(t)
		cmd := h.handOver(t, dev, "device.restart")
		h.checkin(t, dev, []string{cmd})
		h.wantNoResult(t, dev, cmd)
		h.checkin(t, dev, nil, res(cmd, protocol.ResultSimulated, ""))
		h.wantResult(t, dev, cmd, protocol.ResultSimulated, "")
	})

	t.Run("an acknowledgement and a result in one check-in", func(t *testing.T) {
		dev := h.newDevice(t)
		cmd := h.handOver(t, dev, "device.restart")
		h.checkin(t, dev, []string{cmd}, res(cmd, protocol.ResultSucceeded, "ok"))
		h.wantResult(t, dev, cmd, protocol.ResultSucceeded, "ok")
		if !h.delivered(t, dev, cmd) {
			t.Fatal("not delivered")
		}
	})

	t.Run("results are accepted in the check-in that hands over new commands", func(t *testing.T) {
		dev := h.newDevice(t)
		first := h.handOver(t, dev, "device.restart")
		second := h.queue(t, dev, "device.lock")
		cmds := h.checkin(t, dev, nil, res(first, protocol.ResultSucceeded, "done"))
		if len(cmds) != 1 || cmds[0].ID != second {
			t.Fatalf("commands returned with a result: %+v", cmds)
		}
		h.wantResult(t, dev, first, protocol.ResultSucceeded, "done")
	})

	t.Run("another device cannot report a result for this device's command", func(t *testing.T) {
		dev, other := h.newDevice(t), h.newDevice(t)
		cmd := h.handOver(t, dev, "device.isolate")
		h.checkin(t, other, nil, res(cmd, protocol.ResultSucceeded, "forged"))
		h.wantNoResult(t, dev, cmd)
		if h.delivered(t, dev, cmd) {
			t.Fatal("another device's result acknowledged the command")
		}
		if h.isolated(t, dev) || h.isolated(t, other) {
			t.Fatal("another device's result changed an isolation flag")
		}
		// The real device's result is still accepted afterwards.
		h.checkin(t, dev, nil, res(cmd, protocol.ResultSucceeded, "real"))
		h.wantResult(t, dev, cmd, protocol.ResultSucceeded, "real")
	})

	t.Run("the first result wins, across and within check-ins", func(t *testing.T) {
		dev := h.newDevice(t)
		cmd := h.handOver(t, dev, "device.isolate")
		h.checkin(t, dev, nil, res(cmd, protocol.ResultFailed, "first"))
		h.checkin(t, dev, nil, res(cmd, protocol.ResultSucceeded, "second"))
		h.wantResult(t, dev, cmd, protocol.ResultFailed, "first")
		if h.isolated(t, dev) {
			t.Fatal("a later result changed the isolation flag")
		}
		twice := h.handOver(t, dev, "device.restart")
		h.checkin(t, dev, nil, res(twice, protocol.ResultRefused, "a"), res(twice, protocol.ResultSucceeded, "b"))
		h.wantResult(t, dev, twice, protocol.ResultRefused, "a")
	})

	t.Run("a result for a command never handed over is ignored", func(t *testing.T) {
		dev := h.newDevice(t)
		cmd := h.queue(t, dev, "device.isolate")
		// This very check-in hands the command over; the result came too early.
		cmds := h.checkin(t, dev, nil, res(cmd, protocol.ResultSucceeded, "guessed"))
		if len(cmds) != 1 || cmds[0].ID != cmd {
			t.Fatalf("a result for a queued command swallowed it: %+v", cmds)
		}
		h.wantNoResult(t, dev, cmd)
		if h.delivered(t, dev, cmd) || h.isolated(t, dev) {
			t.Fatal("a result for a queued command had an effect")
		}
	})

	t.Run("an unknown status is ignored", func(t *testing.T) {
		dev := h.newDevice(t)
		cmd := h.handOver(t, dev, "device.restart")
		h.checkin(t, dev, nil, res(cmd, "done", ""), res(cmd, "", ""), res(cmd, "SUCCEEDED", ""))
		h.wantNoResult(t, dev, cmd)
		if h.delivered(t, dev, cmd) {
			t.Fatal("an invalid result acknowledged the command")
		}
	})

	t.Run("an unknown or malformed command ID is ignored", func(t *testing.T) {
		dev := h.newDevice(t)
		cmd := h.handOver(t, dev, "device.restart")
		h.checkin(t, dev, nil, res(newUUID(t), protocol.ResultSucceeded, ""), res("not-a-uuid", protocol.ResultSucceeded, ""),
			res(cmd, protocol.ResultSucceeded, "after the bad ones"))
		h.wantResult(t, dev, cmd, protocol.ResultSucceeded, "after the bad ones")
	})

	t.Run("the detail is cut to 512 bytes without splitting a character", func(t *testing.T) {
		dev := h.newDevice(t)
		ascii := h.handOver(t, dev, "device.restart")
		h.checkin(t, dev, nil, res(ascii, protocol.ResultFailed, strings.Repeat("x", 600)))
		h.wantResult(t, dev, ascii, protocol.ResultFailed, strings.Repeat("x", 512))
		// 'é' is two bytes; after one 'a' the cut would land inside one.
		wide := h.handOver(t, dev, "device.lock")
		h.checkin(t, dev, nil, res(wide, protocol.ResultFailed, "a"+strings.Repeat("é", 400)))
		h.wantResult(t, dev, wide, protocol.ResultFailed, "a"+strings.Repeat("é", 255))
	})

	t.Run("only the first 64 results of a check-in are read", func(t *testing.T) {
		dev := h.newDevice(t)
		var ids []string
		for i := 0; i < 2; i++ {
			ids = append(ids, h.handOver(t, dev, "device.restart"))
		}
		results := make([]protocol.CommandResult, 0, protocol.MaxResultsPerCheckin+1)
		for i := 0; i < protocol.MaxResultsPerCheckin-1; i++ {
			results = append(results, res(newUUID(t), protocol.ResultSucceeded, ""))
		}
		results = append(results, res(ids[0], protocol.ResultSucceeded, "64th"), res(ids[1], protocol.ResultSucceeded, "65th"))
		h.checkin(t, dev, nil, results...)
		h.wantResult(t, dev, ids[0], protocol.ResultSucceeded, "64th")
		h.wantNoResult(t, dev, ids[1])
	})

	t.Run("isolation follows succeeded isolate and release results only", func(t *testing.T) {
		dev := h.newDevice(t)
		for _, status := range []string{protocol.ResultFailed, protocol.ResultRefused, protocol.ResultSimulated} {
			cmd := h.handOver(t, dev, "device.isolate")
			h.checkin(t, dev, nil, res(cmd, status, ""))
			if h.isolated(t, dev) {
				t.Fatalf("isolated after a %s isolate", status)
			}
		}
		// Another action that succeeds says nothing about isolation.
		h.checkin(t, dev, nil, res(h.handOver(t, dev, "device.restart"), protocol.ResultSucceeded, ""))
		if h.isolated(t, dev) {
			t.Fatal("isolated after a restart")
		}
		h.checkin(t, dev, nil, res(h.handOver(t, dev, "device.isolate"), protocol.ResultSucceeded, ""))
		if !h.isolated(t, dev) {
			t.Fatal("not isolated after a succeeded isolate")
		}
		for _, status := range []string{protocol.ResultFailed, protocol.ResultRefused, protocol.ResultSimulated} {
			cmd := h.handOver(t, dev, "device.release")
			h.checkin(t, dev, nil, res(cmd, status, ""))
			if !h.isolated(t, dev) {
				t.Fatalf("released after a %s release", status)
			}
		}
		h.checkin(t, dev, nil, res(h.handOver(t, dev, "device.release"), protocol.ResultSucceeded, ""))
		if h.isolated(t, dev) {
			t.Fatal("still isolated after a succeeded release")
		}
	})
}

func TestMemoryResultRules(t *testing.T) {
	f := setup(t)
	testResultRules(t, &resultHarness{
		store:     f.store,
		newDevice: func(t *testing.T) string { return f.enrol(t).DeviceID },
		queue: func(t *testing.T, device, action string) string {
			id := newUUID(t)
			f.store.QueueCommand(device, protocol.Command{ID: id, Action: action})
			return id
		},
		result: func(_ *testing.T, device, cmd string) (protocol.CommandResult, bool) {
			return f.store.Result(device, cmd)
		},
		delivered: func(_ *testing.T, device, cmd string) bool { return f.store.Delivered(device, cmd) },
		isolated:  func(_ *testing.T, device string) bool { return f.store.Isolated(device) },
	})
}

// The gateway answers 400 to a result it would not store, before the store
// sees the check-in, and accepts values exactly at the limits.
func TestCheckinValidatesResults(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	id := f.enrol(t)
	cmd := newUUID(t)
	f.store.QueueCommand(id.DeviceID, protocol.Command{ID: cmd, Action: "device.isolate"})
	if cmds, err := f.client.Checkin(ctx, id, nil, nil); err != nil || len(cmds) != 1 {
		t.Fatalf("hand-over: %v %+v", err, cmds)
	}
	many := func(n int) []protocol.CommandResult {
		out := make([]protocol.CommandResult, n)
		for i := range out {
			out[i] = res(newUUID(t), protocol.ResultSucceeded, "")
		}
		return out
	}
	for name, bad := range map[string][]protocol.CommandResult{
		"65 results":        many(protocol.MaxResultsPerCheckin + 1),
		"ID is not a UUID":  {res("c1", protocol.ResultSucceeded, "")},
		"empty ID":          {res("", protocol.ResultSucceeded, "")},
		"unknown status":    {res(cmd, "done", "")},
		"empty status":      {res(cmd, "", "")},
		"513-byte detail":   {res(cmd, protocol.ResultFailed, strings.Repeat("x", protocol.MaxResultDetailBytes+1))},
		"513 bytes, 257 ch": {res(cmd, protocol.ResultFailed, "a"+strings.Repeat("é", 256))},
		// One bad entry rejects the whole check-in, valid entries included.
		"valid then invalid": {res(cmd, protocol.ResultSucceeded, ""), res(cmd, "nope", "")},
	} {
		_, err := f.client.Report(ctx, id, nil, nil, bad)
		if err == nil || !strings.Contains(err.Error(), "400") {
			t.Errorf("%s: got %v, want HTTP 400", name, err)
		}
	}
	if _, ok := f.store.Result(id.DeviceID, cmd); ok || f.store.Isolated(id.DeviceID) {
		t.Fatal("a rejected check-in recorded a result")
	}

	// At the limits: 64 results, the last with a 512-byte detail.
	ok := many(protocol.MaxResultsPerCheckin - 1)
	detail := strings.Repeat("x", protocol.MaxResultDetailBytes)
	ok = append(ok, res(cmd, protocol.ResultSucceeded, detail))
	if _, err := f.client.Report(ctx, id, nil, nil, ok); err != nil {
		t.Fatalf("results at the limits rejected: %v", err)
	}
	if got, _ := f.store.Result(id.DeviceID, cmd); got.Status != protocol.ResultSucceeded || got.Detail != detail {
		t.Fatalf("stored %+v", got)
	}
	if !f.store.Isolated(id.DeviceID) {
		t.Fatal("device not marked isolated")
	}
}

func TestCheckinAcceptsResultsAndReturnsNewCommands(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	id := f.enrol(t)
	first, second := newUUID(t), newUUID(t)
	f.store.QueueCommand(id.DeviceID, protocol.Command{ID: first, Action: "device.restart"})
	if cmds, err := f.client.Checkin(ctx, id, nil, nil); err != nil || len(cmds) != 1 {
		t.Fatalf("hand-over: %v %+v", err, cmds)
	}
	f.store.QueueCommand(id.DeviceID, protocol.Command{ID: second, Action: "device.lock"})
	cmds, err := f.client.Report(ctx, id, nil, nil, []protocol.CommandResult{res(first, protocol.ResultSucceeded, "restarted")})
	if err != nil || len(cmds) != 1 || cmds[0].ID != second {
		t.Fatalf("check-in with a result: %v %+v", err, cmds)
	}
	if got, ok := f.store.Result(id.DeviceID, first); !ok || got.Detail != "restarted" {
		t.Fatalf("result not stored: %+v", got)
	}
	if f.store.PendingCommands(id.DeviceID) != 1 {
		t.Fatalf("%d pending, want only the new command", f.store.PendingCommands(id.DeviceID))
	}
}

// A NUL cannot be stored as JSON and control characters do not belong in
// text shown to a manager; they become spaces instead of failing the check-in.
// Only printable ASCII is kept: control, bidi and line-separator characters
// could mislead a person or a model reading the action list.
func TestCheckinReplacesControlCharactersInDetail(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	id := f.enrol(t)
	cmd := newUUID(t)
	f.store.QueueCommand(id.DeviceID, protocol.Command{ID: cmd, Action: "device.restart"})
	if _, err := f.client.Checkin(ctx, id, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.client.Report(ctx, id, nil, nil, []protocol.CommandResult{res(cmd, protocol.ResultFailed, "exit\x001\r\nline\ttab\x7f\u202e\u2028\u0085é")}); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.store.Result(id.DeviceID, cmd); got.Detail != "exit 1  line tab     " {
		t.Fatalf("detail %q", got.Detail)
	}
}
