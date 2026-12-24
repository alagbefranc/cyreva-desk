package main

import (
	"bytes"
	"context"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alagbefranc/cyreva-desk/agent"
	"github.com/alagbefranc/cyreva-desk/internal/protocol"
	"github.com/alagbefranc/cyreva-desk/services/gateway"
)

// ticketFixture is a gateway on an in-memory store and one enrolled identity file.
type ticketFixture struct {
	store    *gateway.MemoryStore
	url      string
	identity string
	deviceID string
}

func newTicketFixture(t *testing.T) *ticketFixture {
	t.Helper()
	store := gateway.NewMemoryStore()
	srv := httptest.NewServer(gateway.NewServer(store).Handler())
	t.Cleanup(srv.Close)
	id, err := agent.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	token := store.IssueToken("clinic-a", time.Hour, time.Now())
	if err := agent.NewClient(srv.URL).Enrol(context.Background(), id, token, "front-desk-1", "windows"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id.json")
	if err := id.Save(path); err != nil {
		t.Fatal(err)
	}
	return &ticketFixture{store: store, url: srv.URL, identity: path, deviceID: id.DeviceID}
}

// run starts the real binary as "cyreva-agent ticket ..." and returns its
// combined output and whether it exited with success.
func (f *ticketFixture) run(t *testing.T, stdin string, args ...string) (string, bool) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, append([]string{"ticket", "-gateway", f.url, "-identity", f.identity}, args...)...)
	cmd.Env = append(os.Environ(), "CYREVA_AGENT_RUN_MAIN=1")
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return string(out), err == nil
}

const typedSubject = "Cannot open chart for Jane Roe"
const typedDetails = "Patient Jane Roe, DOB 1970-01-01.\nThe chart window stays grey.\n"

func TestTicketSubcommandSendsSubjectAndDetailsAndPrintsNeither(t *testing.T) {
	f := newTicketFixture(t)
	out, ok := f.run(t, typedDetails, "-subject", typedSubject, "-details", "-")
	if !ok || !strings.Contains(out, "ticket #1 opened") {
		t.Fatalf("ticket not opened: %s", out)
	}
	if strings.Contains(out, "Jane") || strings.Contains(out, "grey") {
		t.Fatalf("output repeats ticket text: %s", out)
	}
	// It is a one-shot: no mode banner, no check-in, no enrolment.
	if strings.Contains(out, "MODE") {
		t.Fatalf("ticket subcommand started the agent loop: %s", out)
	}
	if d, _ := f.store.Device(context.Background(), f.deviceID); !d.LastSeen.IsZero() {
		t.Fatal("ticket subcommand checked in")
	}
	out, ok = f.run(t, "", "-subject", "Second", "-details", "typed on the command line")
	if !ok || !strings.Contains(out, "ticket #2 opened") {
		t.Fatalf("second ticket: %s", out)
	}
	got := f.store.Tickets(f.deviceID)
	if len(got) != 2 || got[0].Subject != typedSubject || got[0].Details != typedDetails ||
		got[1].Subject != "Second" || got[1].Details != "typed on the command line" {
		t.Fatalf("stored tickets: %+v", got)
	}
}

// Arguments show in the process list; standard input does not.
func TestTicketSubcommandReadsBothTextsFromStandardInput(t *testing.T) {
	f := newTicketFixture(t)
	if out, ok := f.run(t, typedSubject+"\r\n"+typedDetails, "-subject", "-", "-details", "-"); !ok {
		t.Fatalf("subject and details on stdin: %s", out)
	}
	if out, ok := f.run(t, "Only a subject", "-subject", "-"); !ok {
		t.Fatalf("subject on stdin: %s", out)
	}
	if out, ok := f.run(t, "\n"+typedDetails, "-subject", "-", "-details", "-"); ok || !strings.Contains(out, "needs a subject") {
		t.Fatalf("empty first line accepted: %s", out)
	}
	got := f.store.Tickets(f.deviceID)
	if len(got) != 2 || got[0].Subject != typedSubject || got[0].Details != typedDetails ||
		got[1].Subject != "Only a subject" || got[1].Details != "" {
		t.Fatalf("stored tickets: %+v", got)
	}
}

func TestTicketSubcommandRefusesWithoutSending(t *testing.T) {
	f := newTicketFixture(t)
	big := strings.Repeat("d", protocol.MaxTicketDetailsBytes+1)
	for name, c := range map[string]struct {
		stdin string
		args  []string
		want  string
	}{
		"no subject":            {"", []string{"-details", "x"}, "needs a subject"},
		"blank subject":         {"", []string{"-subject", "   "}, "needs a subject"},
		"long subject":          {"", []string{"-subject", strings.Repeat("é", protocol.MaxTicketSubjectChars+1)}, "subject longer than 200 characters"},
		"long details":          {"", []string{"-subject", "s", "-details", big}, "details longer than 8000 bytes"},
		"long details on stdin": {big + "Jane Roe", []string{"-subject", "s", "-details", "-"}, "details longer than 8000 bytes"},
		"subject left unquoted": {"", []string{"-subject", "printer", "is", "broken"}, "unexpected argument"},
		// The gateway would refuse these; the agent says so without sending them.
		"escape in subject":       {"", []string{"-subject", "Jane \x1b[31mRoe"}, "one line of visible text"},
		"override in subject":     {"", []string{"-subject", "Jane\u202eeoR"}, "one line of visible text"},
		"line separator on stdin": {"Jane\u2028Roe\nmore", []string{"-subject", "-", "-details", "-"}, "one line of visible text"},
		"zero-width subject":      {"", []string{"-subject", "\u200b\ufeff"}, "one line of visible text"},
		"lone carriage return":    {"Jane 10%\rJane 99%", []string{"-subject", "s", "-details", "-"}, "without control characters"},
		"escape in details":       {"", []string{"-subject", "s", "-details", "Jane \x1b]0;x\x07"}, "without control characters"},
		"override in details":     {"", []string{"-subject", "s", "-details", "Jane\u202egnp.exe"}, "without control characters"},
	} {
		out, ok := f.run(t, c.stdin, c.args...)
		if ok || !strings.Contains(out, c.want) {
			t.Errorf("%s: ok=%v output %q, want %q", name, ok, out, c.want)
		}
		if strings.Contains(out, "Jane") || strings.Contains(out, "ddddd") {
			t.Errorf("%s: output repeats ticket text", name)
		}
	}
	if n := len(f.store.Tickets(f.deviceID)); n != 0 {
		t.Fatalf("%d tickets opened by refused commands", n)
	}
	// Exactly at the limit, from standard input, is accepted.
	if out, ok := f.run(t, strings.Repeat("d", protocol.MaxTicketDetailsBytes), "-subject", "s", "-details", "-"); !ok {
		t.Fatalf("details of exactly the limit refused: %s", out)
	}
}

func TestTicketSubcommandNeedsAnEnrolledDevice(t *testing.T) {
	f := newTicketFixture(t)
	missing := filepath.Join(t.TempDir(), "none.json")
	self, _ := os.Executable()
	cmd := exec.Command(self, "ticket", "-gateway", f.url, "-identity", missing, "-subject", typedSubject)
	cmd.Env = append(os.Environ(), "CYREVA_AGENT_RUN_MAIN=1")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "not enrolled") || strings.Contains(string(out), "Jane") {
		t.Fatalf("%v\n%s", err, out)
	}
	// It must not create an identity: only the agent's first run does that.
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("ticket subcommand created an identity file")
	}
}

func TestTicketSubcommandReportsTheGatewaysRefusalWithoutTheText(t *testing.T) {
	f := newTicketFixture(t)
	f.store.TicketsPerHour = 0
	var stdout, stderr bytes.Buffer
	code := runTicket([]string{"-gateway", f.url, "-identity", f.identity, "-subject", typedSubject, "-details", "-"},
		strings.NewReader(typedDetails), &stdout, &stderr)
	if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "429") {
		t.Fatalf("code %d stdout %q stderr %q", code, stdout.String(), stderr.String())
	}
	if strings.Contains(stderr.String(), "Jane") || strings.Contains(stderr.String(), "grey") {
		t.Fatalf("error repeats ticket text: %s", stderr.String())
	}
}
