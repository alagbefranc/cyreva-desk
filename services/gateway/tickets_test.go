package gateway_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/alagbefranc/cyreva-desk/agent"
	"github.com/alagbefranc/cyreva-desk/internal/protocol"
	"github.com/alagbefranc/cyreva-desk/services/gateway"
)

// Text no log line, response or audit entry may ever contain.
const patientText = "Jane Roe DOB 1970-01-01 chart 4471"

type storedTicket struct {
	Number           int
	Subject, Details string
}

// ticketHarness runs the same ticket rules against either store.
type ticketHarness struct {
	url     string
	client  *testClient
	enrol   func(t *testing.T) *agent.Identity
	tickets func(t *testing.T, device string) []storedTicket
	// setLimit changes how many tickets a device may open per hour.
	setLimit func(t *testing.T, n int)
	// anHourLater makes every ticket so far more than an hour old.
	anHourLater func(t *testing.T)
	lastSeen    func(t *testing.T, device string) time.Time
	queue       func(t *testing.T, device string) string
}

func ticketBody(nonce, subject, details string) []byte {
	b, _ := json.Marshal(protocol.TicketRequest{Nonce: nonce, Subject: subject, Details: details})
	return b
}

// postTicket sends body to /v1/tickets signed by id and returns the status,
// the response body and the Retry-After header.
func postTicket(t *testing.T, url string, id *agent.Identity, body []byte) (int, string, string) {
	t.Helper()
	const path = "/v1/tickets"
	ts, sig := protocol.Sign(ed25519.PrivateKey(id.PrivateKey), id.DeviceID, http.MethodPost, path, body, time.Now())
	req, _ := http.NewRequest(http.MethodPost, url+path, bytes.NewReader(body))
	req.Header.Set(protocol.HeaderDeviceID, id.DeviceID)
	req.Header.Set(protocol.HeaderTimestamp, ts)
	req.Header.Set(protocol.HeaderSignature, sig)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(data), resp.Header.Get("Retry-After")
}

func testTicketRules(t *testing.T, h *ticketHarness) {
	ctx := context.Background()

	t.Run("a ticket is stored as given and numbered per clinic", func(t *testing.T) {
		id := h.enrol(t)
		subject := "  Can't print — " + patientText + " "
		details := "  First line\r\n\tsecond <b>line</b> 'quoted' \u200f " + patientText + "\n"
		resp, err := h.client.OpenTicket(ctx, id, subject, details)
		if err != nil || resp.TicketID == "" || resp.Number < 1 {
			t.Fatalf("open: %v %+v", err, resp)
		}
		second, err := h.client.OpenTicket(ctx, id, "No details", "")
		if err != nil || second.Number != resp.Number+1 || second.TicketID == resp.TicketID {
			t.Fatalf("second ticket: %v %+v after %+v", err, second, resp)
		}
		got := h.tickets(t, id.DeviceID)
		want := []storedTicket{{resp.Number, subject, details}, {second.Number, "No details", ""}}
		if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
			t.Fatalf("stored %+v, want %+v", got, want)
		}
	})

	t.Run("the response never repeats the text", func(t *testing.T) {
		id := h.enrol(t)
		for _, body := range [][]byte{
			ticketBody("n-echo-1", patientText, patientText),
			ticketBody("n-echo-2", patientText+strings.Repeat("x", 300), patientText),
			ticketBody("n-echo-3", patientText, patientText+strings.Repeat("x", 9000)),
			ticketBody("", patientText, patientText),
		} {
			if _, out, _ := postTicket(t, h.url, id, body); strings.Contains(out, "Jane") {
				t.Fatalf("response repeats ticket text: %s", out)
			}
		}
	})

	t.Run("it must be signed by the device, for this path, and recently", func(t *testing.T) {
		id := h.enrol(t)
		other := h.enrol(t)
		key := ed25519.PrivateKey(id.PrivateKey)
		stranger, _ := agent.NewIdentity()
		const path = "/v1/tickets"
		body := ticketBody("n-auth", "Subject", "Details")
		now := time.Now()
		for name, status := range map[string]int{
			"wrong key":        rawPost(t, h.url, path, id.DeviceID, id.DeviceID, ed25519.PrivateKey(stranger.PrivateKey), body, body, now),
			"another device":   rawPost(t, h.url, path, id.DeviceID, id.DeviceID, ed25519.PrivateKey(other.PrivateKey), body, body, now),
			"signed for other": rawPost(t, h.url, path, other.DeviceID, id.DeviceID, key, body, body, now),
			"changed body":     rawPost(t, h.url, path, id.DeviceID, id.DeviceID, key, ticketBody("n-auth", "Changed", "Details"), body, now),
			"stale":            rawPost(t, h.url, path, id.DeviceID, id.DeviceID, key, body, body, now.Add(-protocol.MaxClockSkew-time.Minute)),
			"from the future":  rawPost(t, h.url, path, id.DeviceID, id.DeviceID, key, body, body, now.Add(protocol.MaxClockSkew+time.Minute)),
			"no device header": rawPost(t, h.url, path, "", id.DeviceID, key, body, body, now),
			"unknown device":   rawPost(t, h.url, path, newUUID(t), id.DeviceID, key, body, body, now),
		} {
			if status != http.StatusUnauthorized {
				t.Errorf("%s: status %d, want 401", name, status)
			}
		}
		// A signature made for a check-in does not open a ticket.
		ts, sig := protocol.Sign(key, id.DeviceID, http.MethodPost, "/v1/checkin", body, now)
		req, _ := http.NewRequest(http.MethodPost, h.url+path, bytes.NewReader(body))
		req.Header.Set(protocol.HeaderDeviceID, id.DeviceID)
		req.Header.Set(protocol.HeaderTimestamp, ts)
		req.Header.Set(protocol.HeaderSignature, sig)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("check-in signature accepted: %d", resp.StatusCode)
		}
		if n := len(h.tickets(t, id.DeviceID)) + len(h.tickets(t, other.DeviceID)); n != 0 {
			t.Fatalf("%d tickets opened by refused requests", n)
		}
	})

	t.Run("a nonce works once, across tickets and check-ins", func(t *testing.T) {
		id := h.enrol(t)
		body := ticketBody("n-replay", "Subject", "")
		if status, out, _ := postTicket(t, h.url, id, body); status != http.StatusCreated {
			t.Fatalf("first: %d %s", status, out)
		}
		if status, _, _ := postTicket(t, h.url, id, body); status != http.StatusUnauthorized {
			t.Fatalf("replay: %d, want 401", status)
		}
		if status, _, _ := postTicket(t, h.url, id, ticketBody("n-replay", "Another subject", "")); status != http.StatusUnauthorized {
			t.Fatalf("nonce reused with another body: %d, want 401", status)
		}
		// One used by a check-in is spent for tickets too.
		const path = "/v1/checkin"
		if status := rawPost(t, h.url, path, id.DeviceID, id.DeviceID, ed25519.PrivateKey(id.PrivateKey), checkinBody("n-shared"), checkinBody("n-shared"), time.Now()); status != http.StatusOK {
			t.Fatalf("check-in: %d", status)
		}
		if status, _, _ := postTicket(t, h.url, id, ticketBody("n-shared", "Subject", "")); status != http.StatusUnauthorized {
			t.Fatalf("check-in nonce reused for a ticket: %d, want 401", status)
		}
		// Another device may use the same value.
		if status, _, _ := postTicket(t, h.url, h.enrol(t), body); status != http.StatusCreated {
			t.Fatalf("other device, same nonce: %d", status)
		}
		if n := len(h.tickets(t, id.DeviceID)); n != 1 {
			t.Fatalf("%d tickets, want 1", n)
		}
	})

	t.Run("sizes and characters are limited", func(t *testing.T) {
		id := h.enrol(t)
		h.setLimit(t, 1000)
		defer h.setLimit(t, gateway.DefaultTicketsPerHour)
		raw := func(nonce, subject, details string) []byte {
			return []byte(`{"nonce":"` + nonce + `","subject":"` + subject + `","details":"` + details + `"}`)
		}
		n := 0
		nonce := func() string { n++; return "n-size-" + string(rune('a'+n)) }
		for name, body := range map[string][]byte{
			"no subject":              ticketBody(nonce(), "", "d"),
			"blank subject":           ticketBody(nonce(), " \u00a0 ", "d"),
			"subject of 201 chars":    ticketBody(nonce(), strings.Repeat("é", 201), "d"),
			"line break in subject":   ticketBody(nonce(), "a\nb", "d"),
			"NUL in subject":          raw(nonce(), `a\u0000b`, "d"),
			"details of 8001 bytes":   ticketBody(nonce(), "s", strings.Repeat("d", 8001)),
			"details 8002 in 2-byte":  ticketBody(nonce(), "s", strings.Repeat("é", 4001)),
			"NUL in details":          raw(nonce(), "s", `a\u0000b`),
			"no nonce":                ticketBody("", "s", "d"),
			"nonce of 65 bytes":       ticketBody(strings.Repeat("n", 65), "s", "d"),
			"not JSON":                []byte("subject=help"),
			"subject is not a string": []byte(`{"nonce":"n-size-x","subject":["a"],"details":"d"}`),
		} {
			if status, out, _ := postTicket(t, h.url, id, body); status != http.StatusBadRequest {
				t.Errorf("%s: status %d %s, want 400", name, status, out)
			}
		}
		if status, _, _ := postTicket(t, h.url, id, bytes.Repeat([]byte("x"), 65<<10)); status != http.StatusRequestEntityTooLarge {
			t.Errorf("oversized body: status %d, want 413", status)
		}
		if got := h.tickets(t, id.DeviceID); len(got) != 0 {
			t.Fatalf("refused requests opened tickets: %d", len(got))
		}
		// Exactly at the limits is accepted, counted in characters and bytes.
		if status, out, _ := postTicket(t, h.url, id, ticketBody(nonce(), strings.Repeat("é", 200), strings.Repeat("é", 4000))); status != http.StatusCreated {
			t.Fatalf("at the limits: %d %s", status, out)
		}
		// A refused request did not use up its nonce.
		if status, out, _ := postTicket(t, h.url, id, ticketBody("n-size-b", "Now valid", "")); status != http.StatusCreated {
			t.Fatalf("nonce of a refused request: %d %s", status, out)
		}
	})

	t.Run("a device may open five tickets an hour by default", func(t *testing.T) {
		id := h.enrol(t)
		other := h.enrol(t)
		for i := 0; i < gateway.DefaultTicketsPerHour; i++ {
			if _, err := h.client.OpenTicket(ctx, id, "Ticket", ""); err != nil {
				t.Fatalf("ticket %d: %v", i+1, err)
			}
		}
		status, _, retry := postTicket(t, h.url, id, ticketBody("n-rate-1", "One too many", ""))
		if status != http.StatusTooManyRequests || retry == "" {
			t.Fatalf("sixth ticket: status %d, Retry-After %q", status, retry)
		}
		if _, err := h.client.OpenTicket(ctx, other, "Mine", ""); err != nil {
			t.Fatalf("the limit is per device: %v", err)
		}
		// The setting decides, not a number in the gateway.
		h.setLimit(t, gateway.DefaultTicketsPerHour+1)
		if status, _, _ := postTicket(t, h.url, id, ticketBody("n-rate-2", "Raised", "")); status != http.StatusCreated {
			t.Fatalf("after raising the limit: %d", status)
		}
		h.setLimit(t, gateway.DefaultTicketsPerHour)
		if status, _, _ := postTicket(t, h.url, id, ticketBody("n-rate-3", "Too many again", "")); status != http.StatusTooManyRequests {
			t.Fatalf("limit restored: %d", status)
		}
		h.anHourLater(t)
		if status, _, _ := postTicket(t, h.url, id, ticketBody("n-rate-4", "Next hour", "")); status != http.StatusCreated {
			t.Fatalf("an hour later: %d", status)
		}
		if n := len(h.tickets(t, id.DeviceID)); n != gateway.DefaultTicketsPerHour+2 {
			t.Fatalf("%d tickets stored", n)
		}
	})

	t.Run("opening a ticket is not a check-in", func(t *testing.T) {
		id := h.enrol(t)
		if _, err := h.client.Checkin(ctx, id, nil, nil); err != nil {
			t.Fatal(err)
		}
		seen := h.lastSeen(t, id.DeviceID)
		cmd := h.queue(t, id.DeviceID)
		if _, err := h.client.OpenTicket(ctx, id, "Subject", "Details"); err != nil {
			t.Fatal(err)
		}
		if got := h.lastSeen(t, id.DeviceID); !got.Equal(seen) {
			t.Fatalf("last seen moved from %v to %v", seen, got)
		}
		cmds, err := h.client.Checkin(ctx, id, nil, nil)
		if err != nil || len(cmds) != 1 || cmds[0].ID != cmd {
			t.Fatalf("the queued command was not left for the check-in: %v %+v", err, cmds)
		}
	})
}

func TestMemoryTicketRules(t *testing.T) {
	testTicketRules(t, memoryTicketHarness(t, setup(t)))
}

func memoryTicketHarness(t *testing.T, f *fixture) *ticketHarness {
	now := time.Now()
	f.store.Now = func() time.Time { return now }
	return &ticketHarness{
		url:    f.srv.URL,
		client: f.client,
		enrol: func(t *testing.T) *agent.Identity {
			// The token's life is measured on the store's clock, which this test moves.
			id, err := enrolWith(t, f.client, f.store.IssueToken("clinic-a", time.Hour, now), "front-desk-1", "windows")
			if err != nil {
				t.Fatalf("enrol: %v", err)
			}
			return id
		},
		tickets: func(_ *testing.T, device string) []storedTicket {
			var out []storedTicket
			for _, s := range f.store.Tickets(device) {
				out = append(out, storedTicket{s.Number, s.Subject, s.Details})
			}
			return out
		},
		setLimit:    func(_ *testing.T, n int) { f.store.TicketsPerHour = n },
		anHourLater: func(*testing.T) { now = now.Add(61 * time.Minute) },
		lastSeen: func(t *testing.T, device string) time.Time {
			d, err := f.store.Device(context.Background(), device)
			if err != nil {
				t.Fatal(err)
			}
			return d.LastSeen
		},
		queue: func(_ *testing.T, device string) string {
			f.store.QueueCommand(device, protocol.Command{ID: "c-ticket", Action: "device.restart"})
			return "c-ticket"
		},
	}
}

func TestPGTicketRules(t *testing.T) {
	f := setupPG(t)
	testTicketRules(t, pgTicketHarness(t, f))
	f.auditIntact(t)
}

func pgTicketHarness(t *testing.T, f *pgFixture) *ticketHarness {
	n := 0
	return &ticketHarness{
		url:    f.url,
		client: f.client,
		enrol: func(t *testing.T) *agent.Identity {
			n++
			return f.enrolNew(t, "enr_ticket_"+strings.Repeat("x", n))
		},
		tickets: func(t *testing.T, device string) []storedTicket {
			rows, err := f.admin.Query(context.Background(), `
				select t.number, t.subject, coalesce(m.body, '')
				from tickets t left join ticket_messages m on m.ticket_id = t.id
				where t.device_id = $1 order by t.number`, device)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			var out []storedTicket
			for rows.Next() {
				var s storedTicket
				if err := rows.Scan(&s.Number, &s.Subject, &s.Details); err != nil {
					t.Fatal(err)
				}
				out = append(out, s)
			}
			return out
		},
		setLimit: func(t *testing.T, n int) { f.exec(t, "update platform_settings set agent_tickets_per_hour = $1", n) },
		anHourLater: func(t *testing.T) {
			// created_at is pinned by a trigger; only the owner can step around it.
			f.exec(t, "alter table tickets disable trigger tickets_before_update")
			f.exec(t, "update tickets set created_at = created_at - interval '61 minutes'")
			f.exec(t, "alter table tickets enable trigger tickets_before_update")
		},
		lastSeen: func(t *testing.T, device string) time.Time {
			var at time.Time
			if err := f.admin.QueryRow(context.Background(), "select last_seen_at from devices where id = $1", device).Scan(&at); err != nil {
				t.Fatal(err)
			}
			return at
		},
		queue: func(t *testing.T, device string) string { return f.queue(t, device, "device.restart", "technician") },
	}
}

// What only the database can show: the ticket's links, and an audit entry
// that holds sizes and no text.
func TestPGTicketIsLinkedAndAuditedWithoutItsText(t *testing.T) {
	f := setupPG(t)
	ctx := context.Background()
	id := f.enrolNew(t, "enr_ticket_row")
	user := f.text(t, `insert into users (clinic_id, email, display_name, role)
		values ($1, 'front@clinic.test', 'Front Desk', 'staff') returning id::text`, f.clinic)
	f.exec(t, "update devices set assigned_user = $2 where id = $1", id.DeviceID, user)

	subject := "Screen frozen " + patientText
	details := "It froze while I had " + patientText + " open"
	resp, err := f.client.OpenTicket(ctx, id, subject, details)
	if err != nil {
		t.Fatal(err)
	}
	row := f.text(t, `select concat_ws('|', clinic_id, device_id, requester_user, opened_via, opened_by, status, category, priority, number)
		from tickets where id = $1`, resp.TicketID)
	want := strings.Join([]string{f.clinic, id.DeviceID, user, "agent", "device:" + id.DeviceID, "open", "it_support", "normal", "1"}, "|")
	if row != want {
		t.Fatalf("ticket row %s, want %s", row, want)
	}
	msg := f.text(t, "select concat_ws('|', author_kind, author_id, visibility, body) from ticket_messages where ticket_id = $1", resp.TicketID)
	if msg != "staff|device:"+id.DeviceID+"|public|"+details {
		t.Fatalf("message row %s", msg)
	}
	detail := f.text(t, "select detail::text from audit_log where event = 'ticket.opened' and detail->>'ticket_id' = $1 and actor = 'gateway'", resp.TicketID)
	var audit map[string]any
	if err := json.Unmarshal([]byte(detail), &audit); err != nil {
		t.Fatal(err)
	}
	if audit["device_id"] != id.DeviceID || audit["requester_user"] != user || audit["subject_chars"] != float64(len(subject)) || audit["body_bytes"] != float64(len(details)) {
		t.Fatalf("audit detail %s", detail)
	}
	if n := f.count(t, "select count(*) from audit_log where detail::text like '%Jane%' or detail::text like '%froze%'"); n != 0 {
		t.Fatalf("%d audit entries hold ticket text", n)
	}
	f.auditIntact(t)
}

// The restricted login the gateway should run as can open a ticket and can
// still read no ticket table.
func TestPGTicketThroughRestrictedLogin(t *testing.T) {
	f := setupPG(t)
	ctx := context.Background()
	login := "cyreva_gw_ticket_" + strings.ReplaceAll(newUUID(t), "-", "")[:12]
	f.exec(t, "create role "+login+" login noinherit password '"+testLoginPassword+"'")
	t.Cleanup(func() { f.admin.Exec(ctx, "drop role if exists "+login) })
	f.exec(t, "grant cyreva_gateway to "+login+" with inherit false, set true")
	store, err := gateway.NewPGStore(ctx, f.loginURL(t, login))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.RequireRestrictedLogin(ctx, false, t.Logf); err != nil {
		t.Fatal(err)
	}
	id := f.enrolNew(t, "enr_ticket_login")
	ticket, err := store.OpenTicket(ctx, id.DeviceID, "n-login", "Subject", "Details")
	if err != nil || ticket.Number != 1 {
		t.Fatalf("open through the restricted login: %v %+v", err, ticket)
	}
	for device, want := range map[string]error{newUUID(t): gateway.ErrDeviceUnknown, "not-a-uuid": gateway.ErrDeviceUnknown} {
		if _, err := store.OpenTicket(ctx, device, "n-x", "Subject", ""); err != want {
			t.Errorf("device %q: %v, want %v", device, err, want)
		}
	}
	if _, err := store.OpenTicket(ctx, id.DeviceID, "n-login", "Subject", ""); err != gateway.ErrReplay {
		t.Errorf("replay: %v", err)
	}
	if _, err := store.OpenTicket(ctx, id.DeviceID, "n-bad", "a\x00b", ""); err != gateway.ErrTicketInvalid {
		t.Errorf("NUL in subject: %v", err)
	}
	if _, err := store.OpenTicket(ctx, id.DeviceID, "n-bad2", "Subject", string([]byte{0xff, 0xfe})); err != gateway.ErrTicketInvalid {
		t.Errorf("details that are not UTF-8: %v", err)
	}
}

// textVectors is services/gateway/testdata/ticket_text_vectors.json: the one
// list of subjects, bodies and nonces that Go, the API and the database must
// all accept or refuse alike. The API and database tests read the same file.
type textVector struct{ Name, Text string }
type textVectors struct {
	Subject, Body, Nonce struct{ Accept, Reject []textVector }
}

func loadVectors(t *testing.T) textVectors {
	t.Helper()
	data, err := os.ReadFile("testdata/ticket_text_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v textVectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Subject.Reject) < 50 || len(v.Subject.Accept) < 40 || len(v.Body.Reject) < 25 || len(v.Nonce.Reject) < 10 {
		t.Fatalf("vector file looks incomplete")
	}
	return v
}

func TestTextAndNonceRulesMatchTheSharedVectors(t *testing.T) {
	v := loadVectors(t)
	for _, c := range v.Subject.Accept {
		if !protocol.ValidTicketSubject(c.Text) || !gateway.ValidTicketText(c.Text, "") {
			t.Errorf("subject refused: %s", c.Name)
		}
	}
	for _, c := range v.Subject.Reject {
		if protocol.ValidTicketSubject(c.Text) || gateway.ValidTicketText(c.Text, "d") {
			t.Errorf("subject accepted: %s", c.Name)
		}
	}
	for _, c := range v.Body.Accept {
		if !protocol.ValidTicketBody(c.Text) || !gateway.ValidTicketText("s", c.Text) {
			t.Errorf("body refused: %s", c.Name)
		}
	}
	for _, c := range v.Body.Reject {
		if protocol.ValidTicketBody(c.Text) {
			t.Errorf("body accepted: %s", c.Name)
		}
		// Empty details mean "no first message"; everything else is a body.
		if c.Text != "" && gateway.ValidTicketText("s", c.Text) {
			t.Errorf("details accepted: %s", c.Name)
		}
	}
	for _, c := range v.Nonce.Accept {
		if !protocol.ValidNonce(c.Text) {
			t.Errorf("nonce refused: %s", c.Name)
		}
	}
	for _, c := range v.Nonce.Reject {
		if protocol.ValidNonce(c.Text) {
			t.Errorf("nonce accepted: %s", c.Name)
		}
	}
	// Not expressible in the JSON file: bytes that are not UTF-8.
	bad := string([]byte{'a', 0xff, 0xfe})
	if protocol.ValidTicketSubject(bad) || protocol.ValidTicketBody(bad) || protocol.ValidNonce(bad) {
		t.Error("invalid UTF-8 accepted")
	}
}

// testSharedVectors sends every vector through the HTTP routes of one store.
func testSharedVectors(t *testing.T, h *ticketHarness) {
	v := loadVectors(t)
	h.setLimit(t, 100000)
	defer h.setLimit(t, gateway.DefaultTicketsPerHour)
	id := h.enrol(t)
	n := 0
	nonce := func() string { n++; return fmt.Sprintf("n-vec-%d", n) }
	post := func(body []byte) int {
		status, _, _ := postTicket(t, h.url, id, body)
		return status
	}
	for _, c := range v.Subject.Reject {
		if status := post(ticketBody(nonce(), c.Text, "d")); status != http.StatusBadRequest {
			t.Errorf("subject %q: status %d, want 400", c.Name, status)
		}
	}
	for _, c := range v.Body.Reject {
		if c.Text == "" {
			continue
		}
		if status := post(ticketBody(nonce(), "s", c.Text)); status != http.StatusBadRequest {
			t.Errorf("details %q: status %d, want 400", c.Name, status)
		}
	}
	key := ed25519.PrivateKey(id.PrivateKey)
	for _, c := range v.Nonce.Reject {
		if status := post(ticketBody(c.Text, "s", "d")); status != http.StatusBadRequest {
			t.Errorf("ticket with nonce %q: status %d, want 400", c.Name, status)
		}
		body := checkinBody(c.Text)
		if status := rawPost(t, h.url, "/v1/checkin", id.DeviceID, id.DeviceID, key, body, body, time.Now()); status != http.StatusBadRequest {
			t.Errorf("check-in with nonce %q: status %d, want 400", c.Name, status)
		}
	}
	if got := h.tickets(t, id.DeviceID); len(got) != 0 {
		t.Fatalf("refused requests opened %d tickets", len(got))
	}

	var want []storedTicket
	for _, c := range v.Subject.Accept {
		if status := post(ticketBody(nonce(), c.Text, "")); status != http.StatusCreated {
			t.Errorf("subject %q: status %d, want 201", c.Name, status)
			continue
		}
		want = append(want, storedTicket{Subject: c.Text})
	}
	for _, c := range v.Body.Accept {
		if status := post(ticketBody(nonce(), "s", c.Text)); status != http.StatusCreated {
			t.Errorf("details %q: status %d, want 201", c.Name, status)
			continue
		}
		want = append(want, storedTicket{Subject: "s", Details: c.Text})
	}
	other := h.enrol(t)
	for _, c := range v.Nonce.Accept {
		if status := post(ticketBody(c.Text, "s", "")); status != http.StatusCreated {
			t.Errorf("ticket with nonce %q: status %d, want 201", c.Name, status)
			continue
		}
		want = append(want, storedTicket{Subject: "s"})
		body := checkinBody(c.Text)
		if status := rawPost(t, h.url, "/v1/checkin", other.DeviceID, other.DeviceID, ed25519.PrivateKey(other.PrivateKey), body, body, time.Now()); status != http.StatusOK {
			t.Errorf("check-in with nonce %q: status %d, want 200", c.Name, status)
		}
	}
	// Stored exactly as sent.
	got := h.tickets(t, id.DeviceID)
	if len(got) != len(want) {
		t.Fatalf("%d tickets stored, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].Subject != want[i].Subject || got[i].Details != want[i].Details {
			t.Errorf("ticket %d stored as %q / %q", i+1, got[i].Subject, got[i].Details)
		}
	}
}

func TestMemorySharedVectors(t *testing.T) {
	f := setup(t)
	testSharedVectors(t, memoryTicketHarness(t, f))
}

func TestPGSharedVectors(t *testing.T) {
	f := setupPG(t)
	testSharedVectors(t, pgTicketHarness(t, f))
	f.auditIntact(t)
}

// The ticket route takes exactly the members it knows, each once. Anything
// else is refused, not dropped: a request that carries "action" or "approve"
// must not look as if it had been understood.
func TestTicketRouteRefusesUnknownDuplicateAndMisspelledMembers(t *testing.T) {
	f := setup(t)
	id := f.enrol(t)
	for name, body := range map[string]string{
		"unknown member":           `{"nonce":"n-strict-1","subject":"s","action":"device.wipe"}`,
		"several unknown members":  `{"nonce":"n-strict-2","subject":"s","approve":true,"targetId":"x","priority":"urgent","clinic_id":"y"}`,
		"duplicate subject":        `{"nonce":"n-strict-3","subject":"first","subject":"second"}`,
		"duplicate nonce":          `{"nonce":"n-strict-4","nonce":"n-strict-4b","subject":"s"}`,
		"duplicate details":        `{"nonce":"n-strict-5","subject":"s","details":"a","details":"b"}`,
		"upper-case member":        `{"nonce":"n-strict-6","SUBJECT":"s"}`,
		"case variant beside real": `{"nonce":"n-strict-7","subject":"real","Subject":"other"}`,
		"case variant of nonce":    `{"Nonce":"n-strict-8","subject":"s"}`,
		"details is null":          `{"nonce":"n-strict-9","subject":"s","details":null}`,
		"details is a number":      `{"nonce":"n-strict-10","subject":"s","details":5}`,
		"nested object":            `{"nonce":"n-strict-11","subject":"s","details":{"text":"d"}}`,
		"an array":                 `[{"nonce":"n-strict-12","subject":"s"}]`,
		"a string":                 `"subject"`,
		"text after the object":    `{"nonce":"n-strict-13","subject":"s"} {"subject":"again"}`,
		"second object":            `{"nonce":"n-strict-14","subject":"s"}{}`,
		"unterminated":             `{"nonce":"n-strict-15","subject":"s"`,
		"empty":                    ``,
	} {
		status, out, _ := postTicket(t, f.srv.URL, id, []byte(body))
		if status != http.StatusBadRequest {
			t.Errorf("%s: status %d %s, want 400", name, status, out)
		}
	}
	if got := f.store.Tickets(id.DeviceID); len(got) != 0 {
		t.Fatalf("refused requests opened tickets: %+v", got)
	}
	// What the agent sends, with and without details and with white space, is taken.
	for _, body := range []string{
		`{"nonce":"n-strict-ok-1","subject":"s"}`,
		`{"nonce":"n-strict-ok-2","subject":"s","details":"d"}`,
		" {\n \"details\" : \"d\", \"subject\" : \"s\", \"nonce\" : \"n-strict-ok-3\" }\n",
	} {
		if status, out, _ := postTicket(t, f.srv.URL, id, []byte(body)); status != http.StatusCreated {
			t.Errorf("%s: status %d %s, want 201", body, status, out)
		}
	}
}

// MemoryStore and PGStore must give the same answer to the same calls, in
// particular for input one of them could not even store.
func TestStoresAgree(t *testing.T) {
	mem := setup(t)
	pg := setupPG(t)
	ctx := context.Background()
	v := loadVectors(t)
	pg.exec(t, "update platform_settings set agent_tickets_per_hour = 100000")
	mem.store.TicketsPerHour = 100000

	memID, pgID := mem.enrol(t).DeviceID, pg.enrolNew(t, "enr_agree").DeviceID
	pgStore, err := gateway.NewPGStore(ctx, pg.dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer pgStore.Close()
	stores := []struct {
		name   string
		store  gateway.Store
		device string
		absent string // a well-formed ID of no device
	}{
		{"memory", mem.store, memID, "dev_00000000000000000000000000000000"},
		{"postgres", pgStore, pgID, newUUID(t)},
	}
	notUTF8 := string([]byte{'a', 0xff, 0xfe})
	type call struct {
		name                    string
		device                  string // "", "absent" or "malformed"
		nonce, subject, details string
	}
	calls := []call{
		{"plain", "", "n-agree-1", "Subject", "Details"},
		{"replay", "", "n-agree-1", "Subject", "Details"},
		{"replay with other text", "", "n-agree-1", "Other", ""},
		{"replay with text that is not acceptable", "", "n-agree-1", "a\nb", ""},
		{"replay with a NUL subject", "", "n-agree-1", "a\x00b", ""},
		{"NUL in nonce", "", "a\x00b", "Subject", ""},
		{"nonce that is not UTF-8", "", notUTF8, "Subject", ""},
		{"subject that is not UTF-8", "", "n-agree-2", notUTF8, ""},
		{"details that are not UTF-8", "", "n-agree-3", "Subject", notUTF8},
		{"NUL in details", "", "n-agree-4", "Subject", "a\x00b"},
		{"bad nonce and bad text", "", "", "a\nb", ""},
		{"unknown device", "absent", "n-agree-5", "Subject", ""},
		{"unknown device, bad nonce", "absent", "a b", "Subject", ""},
		{"unknown device, bad text", "absent", "n-agree-6", "", ""},
		{"malformed device", "malformed", "n-agree-7", "Subject", ""},
		{"malformed device, bad nonce", "malformed", "", "Subject", ""},
		{"malformed device, bad text", "malformed", "n-agree-8", "\u200b", ""},
		{"nonces of refused requests are still free", "", "n-agree-2", "Subject", ""},
	}
	for i, c := range v.Subject.Reject {
		calls = append(calls, call{"subject: " + c.Name, "", fmt.Sprintf("n-agree-sr-%d", i), c.Text, "d"})
	}
	for i, c := range v.Subject.Accept {
		calls = append(calls, call{"subject: " + c.Name, "", fmt.Sprintf("n-agree-sa-%d", i), c.Text, ""})
	}
	for i, c := range v.Body.Reject {
		calls = append(calls, call{"details: " + c.Name, "", fmt.Sprintf("n-agree-br-%d", i), "s", c.Text})
	}
	for i, c := range v.Body.Accept {
		calls = append(calls, call{"details: " + c.Name, "", fmt.Sprintf("n-agree-ba-%d", i), "s", c.Text})
	}
	for _, c := range v.Nonce.Reject {
		calls = append(calls, call{"nonce: " + c.Name, "", c.Text, "s", ""})
	}
	for _, c := range v.Nonce.Accept {
		calls = append(calls, call{"nonce: " + c.Name, "", c.Text, "s", ""}, call{"nonce again: " + c.Name, "", c.Text, "s", ""})
	}
	known := []error{nil, gateway.ErrNonceInvalid, gateway.ErrTicketInvalid, gateway.ErrDeviceUnknown, gateway.ErrReplay, gateway.ErrTicketRate}
	classify := func(err error) string {
		for _, k := range known {
			if err == k {
				return fmt.Sprint(k)
			}
		}
		return "UNEXPECTED: " + err.Error()
	}
	opened := 0
	for _, c := range calls {
		var got [2]string
		for i, s := range stores {
			device := s.device
			switch c.device {
			case "absent":
				device = s.absent
			case "malformed":
				device = "no such device"
			}
			_, err := s.store.OpenTicket(ctx, device, c.nonce, c.subject, c.details)
			got[i] = classify(err)
		}
		if got[0] != got[1] || strings.HasPrefix(got[0], "UNEXPECTED") {
			t.Errorf("%s: memory says %q, postgres says %q", c.name, got[0], got[1])
		}
		if got[0] == "<nil>" {
			opened++
		}
	}
	if n := len(mem.store.Tickets(memID)); n != opened {
		t.Errorf("memory stored %d tickets, %d calls succeeded", n, opened)
	}
	if n := pg.count(t, "select count(*) from tickets where device_id = $1", pgID); n != opened {
		t.Errorf("postgres stored %d tickets, %d calls succeeded", n, opened)
	}

	// Check-ins: the same nonce rule, before anything else, in both stores.
	type checkin struct{ name, device, nonce string }
	checkins := []checkin{
		{"NUL in nonce", "", "a\x00b"},
		{"nonce that is not UTF-8", "", notUTF8},
		{"unknown device, bad nonce", "absent", ""},
		{"malformed device, bad nonce", "malformed", "a b"},
		{"unknown device", "absent", "n-agree-c1"},
		{"malformed device", "malformed", "n-agree-c2"},
		{"plain", "", "n-agree-c3"},
		{"replay", "", "n-agree-c3"},
		{"a nonce a ticket used", "", "n-agree-1"},
	}
	for _, c := range v.Nonce.Reject {
		checkins = append(checkins, checkin{"nonce: " + c.Name, "", c.Text})
	}
	for _, c := range checkins {
		var got [2]string
		for i, s := range stores {
			device := s.device
			switch c.device {
			case "absent":
				device = s.absent
			case "malformed":
				device = "no such device"
			}
			_, err := s.store.Checkin(ctx, device, c.nonce, nil, nil, nil)
			got[i] = classify(err)
		}
		if got[0] != got[1] || strings.HasPrefix(got[0], "UNEXPECTED") {
			t.Errorf("check-in, %s: memory says %q, postgres says %q", c.name, got[0], got[1])
		}
	}
	pg.auditIntact(t)
}

// A NUL in the nonce used to reach Postgres and come back as a 500.
func TestBadNonceIsABadRequestOnBothRoutesAndStores(t *testing.T) {
	mem := setup(t)
	pg := setupPG(t)
	for name, c := range map[string]struct {
		url string
		id  *agent.Identity
	}{
		"memory":   {mem.srv.URL, mem.enrol(t)},
		"postgres": {pg.url, pg.enrolNew(t, "enr_nul_nonce")},
	} {
		key := ed25519.PrivateKey(c.id.PrivateKey)
		for _, nonce := range []string{`a\u0000b`, `\u0000`, `a b`, `a\nb`, `nonce.1`, strings.Repeat("n", 65)} {
			ticket := []byte(`{"nonce":"` + nonce + `","subject":"nul nonce"}`)
			if status, out, _ := postTicket(t, c.url, c.id, ticket); status != http.StatusBadRequest {
				t.Errorf("%s: ticket with nonce %s: %d %s, want 400", name, nonce, status, out)
			}
			checkin := []byte(`{"agent_version":"test","nonce":"` + nonce + `"}`)
			if status := rawPost(t, c.url, "/v1/checkin", c.id.DeviceID, c.id.DeviceID, key, checkin, checkin, time.Now()); status != http.StatusBadRequest {
				t.Errorf("%s: check-in with nonce %s: %d, want 400", name, nonce, status)
			}
		}
	}
	if n := pg.count(t, "select count(*) from tickets") + pg.count(t, "select count(*) from device_nonces") + pg.count(t, "select count(*) from devices where last_seen_at is not null"); n != 0 {
		t.Fatalf("refused requests left %d rows", n)
	}
}

// waitForAuditLockWaiter returns once some backend of the test database
// waits for an advisory lock, or fails if done fires first.
func (f *pgFixture) waitForAuditLockWaiter(t *testing.T, done <-chan error) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for f.count(t, `select count(*) from pg_locks l join pg_database d on d.oid = l.database
		where l.locktype = 'advisory' and not l.granted and d.datname = current_database()`) == 0 {
		select {
		case err := <-done:
			t.Fatalf("the call finished (%v) without waiting for the clinic's audit lock", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the call never waited for the clinic's audit lock")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// One lock order: the clinic's audit lock comes before the device row, for a
// ticket and for a check-in alike. While either waits for the audit lock it
// must hold no row another writer needs.
func TestPGTicketAndCheckinTakeTheAuditLockBeforeTheDeviceRow(t *testing.T) {
	f := setupPG(t)
	ctx := context.Background()
	id := f.enrolNew(t, "enr_order")
	if _, err := f.client.OpenTicket(ctx, id, "Counter row exists", ""); err != nil {
		t.Fatal(err)
	}
	for name, call := range map[string]func() error{
		"ticket": func() error { _, err := f.client.OpenTicket(ctx, id, "Subject", "Details"); return err },
		"check-in": func() error {
			_, err := f.client.Checkin(ctx, id, map[string]json.RawMessage{"os": json.RawMessage(`"x"`)}, nil)
			return err
		},
	} {
		holder, err := pgx.Connect(ctx, f.dbURL)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := holder.Exec(ctx, "select pg_advisory_lock(hashtextextended($1::text, 0))", f.clinic); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- call() }()
		f.waitForAuditLockWaiter(t, done)
		for _, row := range []string{
			"select 1 from devices where id = '" + id.DeviceID + "' for update nowait",
			"select 1 from clinics where id = '" + f.clinic + "' for update nowait",
			"select 1 from ticket_counters where clinic_id = '" + f.clinic + "' for update nowait",
		} {
			tx, err := f.admin.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, row); err != nil {
				t.Errorf("%s holds a row while it waits for the audit lock: %s: %v", name, row, err)
			}
			tx.Rollback(ctx)
		}
		if _, err := holder.Exec(ctx, "select pg_advisory_unlock(hashtextextended($1::text, 0))", f.clinic); err != nil {
			t.Fatal(err)
		}
		holder.Close(ctx)
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("%s after the lock was released: %v", name, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s did not finish after the audit lock was released", name)
		}
	}
	f.auditIntact(t)
}

// Re-enrolment with a fresh token locks the device row it adopts. It too
// takes the audit lock first.
func TestPGEnrolRetryTakesTheAuditLockBeforeTheDeviceRow(t *testing.T) {
	f := setupPG(t)
	ctx := context.Background()
	f.issueToken(t, "enr_first", "1 hour")
	id, err := enrolWith(t, f.client, "enr_first", "front-desk-1", "windows")
	if err != nil {
		t.Fatal(err)
	}
	f.issueToken(t, "enr_second", "1 hour")
	holder, err := pgx.Connect(ctx, f.dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close(ctx)
	if _, err := holder.Exec(ctx, "select pg_advisory_lock(hashtextextended($1::text, 0))", f.clinic); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- f.client.Enrol(ctx, id, "enr_second", "front-desk-1", "windows") }()
	f.waitForAuditLockWaiter(t, done)
	tx, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "select 1 from devices where id = $1 for update nowait", id.DeviceID); err != nil {
		t.Errorf("enrolment holds the device row while it waits for the audit lock: %v", err)
	}
	tx.Rollback(ctx)
	if _, err := holder.Exec(ctx, "select pg_advisory_unlock(hashtextextended($1::text, 0))", f.clinic); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("enrolment after the lock was released: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("enrolment did not finish after the audit lock was released")
	}
	f.auditIntact(t)
}

func (f *pgFixture) deadlocks(t *testing.T) int {
	t.Helper()
	f.exec(t, "select pg_stat_clear_snapshot()")
	return f.count(t, "select deadlocks::int from pg_stat_database where datname = current_database()")
}

// If Postgres does pick a gateway call as a deadlock victim, the call is
// made once more instead of answering 500. The deadlock is forced here by a
// session that breaks the lock order: it holds the device row and then asks
// for the audit lock.
func TestPGGatewayRunsADeadlockVictimOnceMore(t *testing.T) {
	f := setupPG(t)
	ctx := context.Background()
	id := f.enrolNew(t, "enr_victim")
	for name, call := range map[string]func() error{
		"ticket":   func() error { _, err := f.client.OpenTicket(ctx, id, "Subject", "Details"); return err },
		"check-in": func() error { _, err := f.client.Checkin(ctx, id, nil, nil); return err },
	} {
		before := f.deadlocks(t)
		breaker, err := pgx.Connect(ctx, f.dbURL)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := breaker.Exec(ctx, "begin; select 1 from devices where id = '"+id.DeviceID+"' for update"); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- call() }()
		// The call now holds the audit lock and waits for the device row.
		deadline := time.Now().Add(10 * time.Second)
		for f.count(t, `select count(*) from pg_stat_activity where datname = current_database()
			and wait_event_type = 'Lock' and wait_event in ('tuple', 'transactionid')`) == 0 {
			if time.Now().After(deadline) {
				t.Fatalf("%s never waited for the device row", name)
			}
			time.Sleep(20 * time.Millisecond)
		}
		// Closing the cycle: this waits until the call has been chosen as the
		// victim (it started waiting first) and has let go of the audit lock.
		if _, err := breaker.Exec(ctx, "select pg_advisory_xact_lock(hashtextextended($1::text, 0))", f.clinic); err != nil {
			t.Fatalf("%s: the order-breaking session was the victim, the test proves nothing: %v", name, err)
		}
		if _, err := breaker.Exec(ctx, "commit"); err != nil {
			t.Fatal(err)
		}
		breaker.Close(ctx)
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("%s was not run again after the deadlock: %v", name, err)
			}
		case <-time.After(15 * time.Second):
			t.Fatalf("%s did not finish", name)
		}
		deadline = time.Now().Add(10 * time.Second)
		for f.deadlocks(t) == before {
			if time.Now().After(deadline) {
				t.Fatalf("%s: no deadlock was recorded, so the retry was not exercised", name)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	if n := f.count(t, "select count(*) from tickets where device_id = $1", id.DeviceID); n != 1 {
		t.Fatalf("%d tickets after one retried request, want 1", n)
	}
	f.auditIntact(t)
}

// Check-ins and tickets of the same devices, enrolment retries and a writer
// that audits first, all at once: nothing may fail and Postgres may not
// have to break a single deadlock. (The longer run with the API in it is in
// services/api/test/tickets.test.ts.)
func TestPGCheckinsAndTicketsTogetherDoNotDeadlock(t *testing.T) {
	f := setupPG(t)
	ctx := context.Background()
	f.exec(t, "update platform_settings set agent_tickets_per_hour = 1000000")
	devices := []*agent.Identity{f.enrolNew(t, "enr_mix_1"), f.enrolNew(t, "enr_mix_2")}
	before := f.deadlocks(t)
	stop := time.Now().Add(4 * time.Second)
	var wg sync.WaitGroup
	var failures, tickets, checkins, audits atomic.Int64
	var first atomic.Value
	note := func(err error) {
		if err != nil {
			failures.Add(1)
			first.CompareAndSwap(nil, err.Error())
		}
	}
	for _, id := range devices {
		for w := 0; w < 2; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for time.Now().Before(stop) {
					_, err := f.client.OpenTicket(ctx, id, "Subject", "Details")
					note(err)
					tickets.Add(1)
				}
			}()
		}
		// One at a time per device, as a device does: two check-ins of one
		// device that overlap can be told "too often" by transaction time.
		wg.Add(1)
		go func() {
			defer wg.Done()
			for time.Now().Before(stop) {
				_, err := f.client.Checkin(ctx, id, map[string]json.RawMessage{"n": json.RawMessage(fmt.Sprint(time.Now().UnixNano()))}, nil)
				note(err)
				checkins.Add(1)
			}
		}()
	}
	// What the API does when a ticket names a device: audit lock, then an
	// insert whose foreign key locks the device row.
	wg.Add(1)
	go func() {
		defer wg.Done()
		conn, err := pgx.Connect(ctx, f.dbURL)
		if err != nil {
			note(err)
			return
		}
		defer conn.Close(ctx)
		for time.Now().Before(stop) {
			_, err := conn.Exec(ctx, `begin;
				select pg_advisory_xact_lock(hashtextextended('`+f.clinic+`', 0));
				insert into tickets (clinic_id, subject, device_id, opened_via, opened_by)
				  values ('`+f.clinic+`', 's', '`+devices[0].DeviceID+`', 'technician', 'technician:t');
				insert into audit_log (clinic_id, actor, event, detail) values ('`+f.clinic+`', 'test', 'test', '{}');
				commit`)
			if err != nil {
				conn.Exec(ctx, "rollback")
			}
			note(err)
			audits.Add(1)
		}
	}()
	wg.Wait()
	if failures.Load() != 0 {
		t.Fatalf("%d of %d calls failed, first: %v", failures.Load(), tickets.Load()+checkins.Load()+audits.Load(), first.Load())
	}
	if tickets.Load() < 20 || checkins.Load() < 20 || audits.Load() < 20 {
		t.Fatalf("too little happened to mean anything: %d tickets, %d check-ins, %d audited writes", tickets.Load(), checkins.Load(), audits.Load())
	}
	time.Sleep(1200 * time.Millisecond) // statistics are reported with a delay
	if after := f.deadlocks(t); after != before {
		t.Fatalf("Postgres broke %d deadlocks", after-before)
	}
	f.auditIntact(t)
}
