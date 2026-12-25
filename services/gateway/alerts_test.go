package gateway_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/alagbefranc/cyreva-desk/agent"
	"github.com/alagbefranc/cyreva-desk/internal/protocol"
	"github.com/alagbefranc/cyreva-desk/services/gateway"
)

// What a device might put in an alert's detail and that no log line,
// response or audit entry may ever contain.
const (
	alertPath = `C:\Users\jroe\Documents\Patients\Jane Roe chart 4471.xlsx`
	alertUser = `CLINIC\jroe`
	alertProc = `C:\Users\jroe\AppData\Local\Temp\zx81locker.exe`
)

type storedAlert struct {
	ID, Kind, Severity, DedupKey string
	Count                        int
	Detail                       map[string]string
	LastDetail                   map[string]string // of the latest repeat; nil before one
}

// alertHarness runs the same alert rules against either store.
type alertHarness struct {
	url    string
	client *testClient
	enrol  func(t *testing.T) *agent.Identity
	alerts func(t *testing.T, device string) []storedAlert
	// setLimit changes how many alert reports a device may make per hour.
	setLimit func(t *testing.T, n int)
	// anHourLater makes every alert so far more than an hour old.
	anHourLater func(t *testing.T)
	lastSeen    func(t *testing.T, device string) time.Time
	queue       func(t *testing.T, device string) string
}

var alertNonces int

func alertNonce() string {
	alertNonces++
	return fmt.Sprintf("n-alert-%d", alertNonces)
}

func alertBody(nonce, severity, key string, detail map[string]string) []byte {
	b, _ := json.Marshal(protocol.AlertRequest{Nonce: nonce, Kind: protocol.AlertDecoyTouched, Severity: severity, DedupKey: key, Detail: detail})
	return b
}

// postAlert sends body to /v1/alerts signed by id and returns the status, the
// decoded answer, the raw response body and the Retry-After header.
func postAlert(t *testing.T, url string, id *agent.Identity, body []byte) (int, protocol.AlertResponse, string, string) {
	t.Helper()
	const path = "/v1/alerts"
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
	var out protocol.AlertResponse
	_ = json.Unmarshal(data, &out)
	return resp.StatusCode, out, string(data), resp.Header.Get("Retry-After")
}

func fullDetail() map[string]string {
	return map[string]string{
		protocol.AlertDetailPath:      alertPath,
		protocol.AlertDetailOperation: protocol.AlertOpWrite,
		protocol.AlertDetailProcess:   alertProc,
		protocol.AlertDetailUser:      alertUser,
		protocol.AlertDetailDecoy:     "docs-canary-3",
	}
}

func sameDetail(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

func testAlertRules(t *testing.T, h *alertHarness) {
	ctx := context.Background()

	t.Run("an alert is stored as reported, for the device that signed it", func(t *testing.T) {
		id := h.enrol(t)
		status, resp, raw, _ := postAlert(t, h.url, id, alertBody(alertNonce(), "critical", "decoy:docs-canary-3", fullDetail()))
		if status != http.StatusCreated || resp.AlertID == "" || resp.Repeat {
			t.Fatalf("first report: %d %s", status, raw)
		}
		got := h.alerts(t, id.DeviceID)
		if len(got) != 1 || got[0].ID != resp.AlertID || got[0].Kind != "decoy.touched" || got[0].Severity != "critical" ||
			got[0].DedupKey != "decoy:docs-canary-3" || got[0].Count != 1 || !sameDetail(got[0].Detail, fullDetail()) {
			t.Fatalf("stored %+v", got)
		}
		// Without a detail, and with an empty one.
		for _, body := range []string{
			`{"nonce":"` + alertNonce() + `","kind":"decoy.touched","severity":"low","dedup_key":"k-none"}`,
			`{"nonce":"` + alertNonce() + `","kind":"decoy.touched","severity":"medium","dedup_key":"k-empty","detail":{}}`,
			" {\n \"detail\" : { \"operation\" : \"read\" }, \"dedup_key\" : \"k-space\", \"severity\" : \"high\", \"kind\" : \"decoy.touched\", \"nonce\" : \"" + alertNonce() + "\" }\n",
		} {
			if status, _, raw, _ := postAlert(t, h.url, id, []byte(body)); status != http.StatusCreated {
				t.Errorf("%s: %d %s, want 201", body, status, raw)
			}
		}
		if n := len(h.alerts(t, id.DeviceID)); n != 4 {
			t.Fatalf("%d alerts stored, want 4", n)
		}
	})

	t.Run("the same dedup key again counts on the first alert", func(t *testing.T) {
		id := h.enrol(t)
		other := h.enrol(t)
		first := map[string]string{protocol.AlertDetailPath: alertPath, protocol.AlertDetailOperation: protocol.AlertOpRead}
		_, a, _, _ := postAlert(t, h.url, id, alertBody(alertNonce(), "medium", "k-same", first))
		if got := h.alerts(t, id.DeviceID); len(got) != 1 || got[0].LastDetail != nil {
			t.Fatalf("an alert reported once has a latest repeat: %+v", got)
		}
		later := map[string]string{protocol.AlertDetailPath: `D:\other`, protocol.AlertDetailOperation: protocol.AlertOpWrite}
		status, b, raw, _ := postAlert(t, h.url, id, alertBody(alertNonce(), "critical", "k-same", later))
		if status != http.StatusOK || !b.Repeat || b.AlertID != a.AlertID {
			t.Fatalf("repeat: %d %s (first alert %s)", status, raw, a.AlertID)
		}
		// What the repeat said is kept beside what the first report said.
		// (Before, a repeat was only counted and its detail was gone.)
		if got := h.alerts(t, id.DeviceID); len(got) != 1 || !sameDetail(got[0].Detail, first) || got[0].LastDetail == nil || !sameDetail(got[0].LastDetail, later) {
			t.Fatalf("after one repeat: %+v; want the first detail kept and the repeat's beside it", got)
		}
		// A lower severity later does not lower it.
		if status, c, _, _ := postAlert(t, h.url, id, alertBody(alertNonce(), "low", "k-same", nil)); status != http.StatusOK || c.AlertID != a.AlertID {
			t.Fatalf("third report: %d %+v", status, c)
		}
		got := h.alerts(t, id.DeviceID)
		if len(got) != 1 || got[0].Count != 3 || got[0].Severity != "critical" || !sameDetail(got[0].Detail, first) {
			t.Fatalf("after two repeats: %+v", got)
		}
		// Only the latest repeat's detail is kept: here an empty one.
		if got[0].LastDetail == nil || len(got[0].LastDetail) != 0 {
			t.Fatalf("after a repeat with no detail: last detail %v; want it empty", got[0].LastDetail)
		}
		// Another key is another alert, and another device's alerts are its own.
		if status, d, _, _ := postAlert(t, h.url, id, alertBody(alertNonce(), "low", "k-other", nil)); status != http.StatusCreated || d.AlertID == a.AlertID {
			t.Fatalf("another key: %d %+v", status, d)
		}
		if status, e, _, _ := postAlert(t, h.url, other, alertBody(alertNonce(), "low", "k-same", nil)); status != http.StatusCreated || e.AlertID == a.AlertID || e.Repeat {
			t.Fatalf("another device, same key: %d %+v", status, e)
		}
		if n := len(h.alerts(t, other.DeviceID)); n != 1 {
			t.Fatalf("other device has %d alerts", n)
		}
		// After the window the same key is a new alert.
		h.anHourLater(t)
		if status, f, _, _ := postAlert(t, h.url, id, alertBody(alertNonce(), "low", "k-same", nil)); status != http.StatusCreated || f.AlertID == a.AlertID || f.Repeat {
			t.Fatalf("an hour later: %d %+v", status, f)
		}
	})

	t.Run("the response never repeats what was reported", func(t *testing.T) {
		id := h.enrol(t)
		long := fullDetail()
		long[protocol.AlertDetailPath] = alertPath + strings.Repeat("x", 2000)
		for _, body := range [][]byte{
			alertBody(alertNonce(), "high", "k-echo", fullDetail()),
			alertBody(alertNonce(), "high", "k-echo", fullDetail()),
			alertBody(alertNonce(), "high", "k-echo-2", long),
			alertBody("", "high", "k-echo-3", fullDetail()),
			alertBody(alertNonce(), "catastrophic", "k-echo-4", fullDetail()),
			alertBody(alertNonce(), "high", "jroe opened Jane Roe", fullDetail()),
		} {
			_, _, raw, _ := postAlert(t, h.url, id, body)
			for _, secret := range []string{"jroe", "Jane", "zx81", "canary", "k-echo"} {
				if strings.Contains(raw, secret) {
					t.Fatalf("response repeats %q: %s", secret, raw)
				}
			}
		}
	})

	t.Run("it must be signed by the device, for this path, and recently", func(t *testing.T) {
		id := h.enrol(t)
		other := h.enrol(t)
		key := ed25519.PrivateKey(id.PrivateKey)
		stranger, _ := agent.NewIdentity()
		const path = "/v1/alerts"
		body := alertBody("n-alert-auth", "critical", "k-auth", nil)
		now := time.Now()
		for name, status := range map[string]int{
			"wrong key":        rawPost(t, h.url, path, id.DeviceID, id.DeviceID, ed25519.PrivateKey(stranger.PrivateKey), body, body, now),
			"another device":   rawPost(t, h.url, path, id.DeviceID, id.DeviceID, ed25519.PrivateKey(other.PrivateKey), body, body, now),
			"signed for other": rawPost(t, h.url, path, other.DeviceID, id.DeviceID, key, body, body, now),
			"changed body":     rawPost(t, h.url, path, id.DeviceID, id.DeviceID, key, alertBody("n-alert-auth", "low", "k-auth", nil), body, now),
			"stale":            rawPost(t, h.url, path, id.DeviceID, id.DeviceID, key, body, body, now.Add(-protocol.MaxClockSkew-time.Minute)),
			"from the future":  rawPost(t, h.url, path, id.DeviceID, id.DeviceID, key, body, body, now.Add(protocol.MaxClockSkew+time.Minute)),
			"no device header": rawPost(t, h.url, path, "", id.DeviceID, key, body, body, now),
			"unknown device":   rawPost(t, h.url, path, newUUID(t), id.DeviceID, key, body, body, now),
		} {
			if status != http.StatusUnauthorized {
				t.Errorf("%s: status %d, want 401", name, status)
			}
		}
		// A signature made for a check-in or a ticket does not report an alert.
		for _, signedFor := range []string{"/v1/checkin", "/v1/tickets"} {
			ts, sig := protocol.Sign(key, id.DeviceID, http.MethodPost, signedFor, body, now)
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
				t.Errorf("signature for %s accepted: %d", signedFor, resp.StatusCode)
			}
		}
		if n := len(h.alerts(t, id.DeviceID)) + len(h.alerts(t, other.DeviceID)); n != 0 {
			t.Fatalf("%d alerts recorded by refused requests", n)
		}
	})

	t.Run("a device cannot report for another device", func(t *testing.T) {
		id := h.enrol(t)
		victim := h.enrol(t)
		// The body has no place for a device, and naming one anyway is refused.
		for _, body := range []string{
			`{"nonce":"n-alert-victim-1","kind":"decoy.touched","severity":"critical","dedup_key":"k","device_id":"` + victim.DeviceID + `"}`,
			`{"nonce":"n-alert-victim-2","kind":"decoy.touched","severity":"critical","dedup_key":"k","detail":{"device":"` + victim.DeviceID + `"}}`,
			`{"nonce":"n-alert-victim-3","kind":"decoy.touched","severity":"critical","dedup_key":"k","target":"` + victim.DeviceID + `"}`,
		} {
			if status, _, raw, _ := postAlert(t, h.url, id, []byte(body)); status != http.StatusBadRequest {
				t.Errorf("%s: %d %s, want 400", body, status, raw)
			}
		}
		// What it does report is recorded for itself.
		if status, _, raw, _ := postAlert(t, h.url, id, alertBody(alertNonce(), "critical", "k", nil)); status != http.StatusCreated {
			t.Fatalf("own alert: %d %s", status, raw)
		}
		if a, v := len(h.alerts(t, id.DeviceID)), len(h.alerts(t, victim.DeviceID)); a != 1 || v != 0 {
			t.Fatalf("alerts: %d for the reporter, %d for the other device", a, v)
		}
	})

	t.Run("a nonce works once, across alerts, tickets and check-ins", func(t *testing.T) {
		id := h.enrol(t)
		body := alertBody("n-alert-replay", "low", "k-replay", nil)
		if status, _, raw, _ := postAlert(t, h.url, id, body); status != http.StatusCreated {
			t.Fatalf("first: %d %s", status, raw)
		}
		if status, _, _, _ := postAlert(t, h.url, id, body); status != http.StatusUnauthorized {
			t.Fatalf("replay: %d, want 401", status)
		}
		if status, _, _ := postTicket(t, h.url, id, ticketBody("n-alert-replay", "Subject", "")); status != http.StatusUnauthorized {
			t.Fatalf("alert nonce reused for a ticket: %d, want 401", status)
		}
		if status := rawPost(t, h.url, "/v1/checkin", id.DeviceID, id.DeviceID, ed25519.PrivateKey(id.PrivateKey), checkinBody("n-alert-shared"), checkinBody("n-alert-shared"), time.Now()); status != http.StatusOK {
			t.Fatalf("check-in: %d", status)
		}
		if status, _, _, _ := postAlert(t, h.url, id, alertBody("n-alert-shared", "low", "k-replay-2", nil)); status != http.StatusUnauthorized {
			t.Fatalf("check-in nonce reused for an alert: %d, want 401", status)
		}
		if got := h.alerts(t, id.DeviceID); len(got) != 1 || got[0].Count != 1 {
			t.Fatalf("stored %+v", got)
		}
	})

	t.Run("kinds, severities, keys and details are a closed list with sizes", func(t *testing.T) {
		id := h.enrol(t)
		raw := func(kind, severity, key, detail string) []byte {
			return []byte(`{"nonce":"` + alertNonce() + `","kind":"` + kind + `","severity":"` + severity + `","dedup_key":"` + key + `","detail":` + detail + `}`)
		}
		const good = `{"path":"C:\\decoy.docx"}`
		firstNonce := alertNonces + 1
		for name, body := range map[string][]byte{
			"unknown kind":            raw("ransomware.detected", "critical", "k", "{}"),
			"kind that is a sentence": raw("isolate every device", "critical", "k", "{}"),
			"empty kind":              raw("", "critical", "k", "{}"),
			"unknown severity":        raw("decoy.touched", "catastrophic", "k", "{}"),
			"severity in capitals":    raw("decoy.touched", "CRITICAL", "k", "{}"),
			"empty severity":          raw("decoy.touched", "", "k", "{}"),
			"no dedup key":            raw("decoy.touched", "high", "", "{}"),
			"dedup key of 129 bytes":  raw("decoy.touched", "high", strings.Repeat("k", 129), "{}"),
			"dedup key with a space":  raw("decoy.touched", "high", "a b", "{}"),
			"dedup key with a slash":  raw("decoy.touched", "high", "a/b", "{}"),
			"unknown detail member":   raw("decoy.touched", "high", "k", `{"note":"x"}`),
			"detail member in caps":   raw("decoy.touched", "high", "k", `{"Path":"x"}`),
			"action in the detail":    raw("decoy.touched", "high", "k", `{"action":"device.wipe"}`),
			"empty path":              raw("decoy.touched", "high", "k", `{"path":""}`),
			"path of 1025 bytes":      raw("decoy.touched", "high", "k", `{"path":"`+strings.Repeat("p", 1025)+`"}`),
			"path 1026 in 2-byte":     raw("decoy.touched", "high", "k", `{"path":"`+strings.Repeat("é", 513)+`"}`),
			"line break in path":      raw("decoy.touched", "high", "k", `{"path":"a\nb"}`),
			"NUL in path":             raw("decoy.touched", "high", "k", `{"path":"a\u0000b"}`),
			"escape in process":       raw("decoy.touched", "high", "k", `{"process":"a\u001b[2Jb"}`),
			"bidi override in user":   raw("decoy.touched", "high", "k", `{"user":"a\u202eb"}`),
			// Direction marks and invisible characters, escaped or as raw UTF-8,
			// and bytes that are not UTF-8 at all (all were stored before the fix,
			// the last four rewritten to U+FFFD).
			"right-to-left mark":       raw("decoy.touched", "high", "k", `{"path":"a\u200fb"}`),
			"left-to-right mark, raw":  raw("decoy.touched", "high", "k", "{\"path\":\"a\u200eb\"}"),
			"Arabic letter mark":       raw("decoy.touched", "high", "k", `{"user":"a\u061cb"}`),
			"zero-width space":         raw("decoy.touched", "high", "k", `{"path":"a\u200bb"}`),
			"zero-width joiner, raw":   raw("decoy.touched", "high", "k", "{\"process\":\"a\u200db\"}"),
			"byte order mark":          raw("decoy.touched", "high", "k", `{"path":"\ufeffa"}`),
			"soft hyphen":              raw("decoy.touched", "high", "k", `{"path":"a\u00adb"}`),
			"word joiner":              raw("decoy.touched", "high", "k", `{"path":"a\u2060b"}`),
			"tag character":            raw("decoy.touched", "high", "k", `{"path":"a\udb40\udc41b"}`),
			"tag character, raw":       raw("decoy.touched", "high", "k", "{\"path\":\"a\U000e0041b\"}"),
			"replacement character":    raw("decoy.touched", "high", "k", `{"path":"a\ufffdb"}`),
			"byte 0xFF in path":        raw("decoy.touched", "high", "k", "{\"path\":\"a\xffb\"}"),
			"truncated UTF-8 sequence": raw("decoy.touched", "high", "k", "{\"path\":\"a\xe2\x82\"}"),
			"overlong slash":           raw("decoy.touched", "high", "k", "{\"path\":\"a\xc0\xafb\"}"),
			"lone surrogate escape":    raw("decoy.touched", "high", "k", `{"path":"a\ud800b"}`),
			"process of 257 bytes":     raw("decoy.touched", "high", "k", `{"process":"`+strings.Repeat("p", 257)+`"}`),
			"user of 257 bytes":        raw("decoy.touched", "high", "k", `{"user":"`+strings.Repeat("u", 257)+`"}`),
			"unknown operation":        raw("decoy.touched", "high", "k", `{"operation":"encrypt everything"}`),
			"decoy name with a space":  raw("decoy.touched", "high", "k", `{"decoy":"a b"}`),
			"decoy name of 65 bytes":   raw("decoy.touched", "high", "k", `{"decoy":"`+strings.Repeat("d", 65)+`"}`),
			"detail value is a number": raw("decoy.touched", "high", "k", `{"path":5}`),
			"detail value is null":     raw("decoy.touched", "high", "k", `{"path":null}`),
			"detail value is nested":   raw("decoy.touched", "high", "k", `{"path":{"x":"y"}}`),
			"detail is an array":       raw("decoy.touched", "high", "k", `["path"]`),
			"detail is a string":       raw("decoy.touched", "high", "k", `"path"`),
			"detail is null":           raw("decoy.touched", "high", "k", `null`),
			"detail member twice":      raw("decoy.touched", "high", "k", `{"path":"a","path":"b"}`),
			"no nonce":                 []byte(`{"nonce":"","kind":"decoy.touched","severity":"high","dedup_key":"k"}`),
			"nonce of 65 bytes":        []byte(`{"nonce":"` + strings.Repeat("n", 65) + `","kind":"decoy.touched","severity":"high","dedup_key":"k"}`),
			"unknown member":           []byte(`{"nonce":"n-alert-u1","kind":"decoy.touched","severity":"high","dedup_key":"k","approve":true}`),
			"member in capitals":       []byte(`{"nonce":"n-alert-u2","kind":"decoy.touched","Severity":"high","severity":"low","dedup_key":"k"}`),
			"severity twice":           []byte(`{"nonce":"n-alert-u3","kind":"decoy.touched","severity":"low","severity":"critical","dedup_key":"k"}`),
			"kind is a number":         []byte(`{"nonce":"n-alert-u4","kind":5,"severity":"high","dedup_key":"k"}`),
			"text after the object":    []byte(`{"nonce":"n-alert-u5","kind":"decoy.touched","severity":"high","dedup_key":"k"} {}`),
			"an array":                 []byte(`[{"nonce":"n-alert-u6","kind":"decoy.touched","severity":"high","dedup_key":"k"}]`),
			"not JSON":                 []byte("kind=decoy.touched"),
			"empty":                    nil,
		} {
			if status, _, out, _ := postAlert(t, h.url, id, body); status != http.StatusBadRequest {
				t.Errorf("%s: status %d %s, want 400", name, status, out)
			}
		}
		if status, _, _, _ := postAlert(t, h.url, id, bytes.Repeat([]byte("x"), 65<<10)); status != http.StatusRequestEntityTooLarge {
			t.Errorf("oversized body: status %d, want 413", status)
		}
		if got := h.alerts(t, id.DeviceID); len(got) != 0 {
			t.Fatalf("refused requests recorded alerts: %+v", got)
		}
		// Exactly at the limits is accepted, counted in bytes.
		atLimits := map[string]string{
			protocol.AlertDetailPath:    strings.Repeat("é", 512),
			protocol.AlertDetailProcess: strings.Repeat("p", 256),
			protocol.AlertDetailUser:    strings.Repeat("u", 256),
			protocol.AlertDetailDecoy:   strings.Repeat("d", 64),
		}
		if status, _, out, _ := postAlert(t, h.url, id, alertBody(alertNonce(), "high", strings.Repeat("k", 128), atLimits)); status != http.StatusCreated {
			t.Fatalf("at the limits: %d %s", status, out)
		}
		if got := h.alerts(t, id.DeviceID); len(got) != 1 || !sameDetail(got[0].Detail, atLimits) {
			t.Fatalf("stored at the limits: %+v", got)
		}
		// A refused request did not use up its nonce.
		if status, _, out, _ := postAlert(t, h.url, id, alertBody(fmt.Sprintf("n-alert-%d", firstNonce), "low", "k-again", nil)); status != http.StatusCreated {
			t.Fatalf("nonce of a refused request: %d %s", status, out)
		}
		_ = good
	})

	t.Run("a device may make thirty ordinary reports an hour by default, repeats included", func(t *testing.T) {
		id := h.enrol(t)
		other := h.enrol(t)
		for i := 0; i < gateway.DefaultAlertsPerHour; i++ {
			// Half new alerts, half repeats.
			key := fmt.Sprintf("k-rate-%d", i/2)
			if status, _, raw, _ := postAlert(t, h.url, id, alertBody(alertNonce(), "low", key, nil)); status/100 != 2 {
				t.Fatalf("report %d: %d %s", i+1, status, raw)
			}
		}
		status, _, _, retry := postAlert(t, h.url, id, alertBody(alertNonce(), "medium", "k-rate-new", nil))
		if status != http.StatusTooManyRequests || retry == "" {
			t.Fatalf("report 31: status %d, Retry-After %q", status, retry)
		}
		// A repeat is limited too, and the limit is per device.
		if status, _, _, _ := postAlert(t, h.url, id, alertBody(alertNonce(), "low", "k-rate-0", nil)); status != http.StatusTooManyRequests {
			t.Fatalf("repeat beyond the limit: %d", status)
		}
		if status, _, _, _ := postAlert(t, h.url, other, alertBody(alertNonce(), "low", "k-rate-0", nil)); status != http.StatusCreated {
			t.Fatalf("the limit is per device: %d", status)
		}
		before := h.alerts(t, id.DeviceID)
		if len(before) != gateway.DefaultAlertsPerHour/2 {
			t.Fatalf("%d alerts stored", len(before))
		}
		// The setting decides, not a number in the gateway.
		h.setLimit(t, gateway.DefaultAlertsPerHour+1)
		if status, _, _, _ := postAlert(t, h.url, id, alertBody(alertNonce(), "low", "k-rate-raised", nil)); status != http.StatusCreated {
			t.Fatalf("after raising the limit: %d", status)
		}
		h.setLimit(t, gateway.DefaultAlertsPerHour)
		if status, _, _, _ := postAlert(t, h.url, id, alertBody(alertNonce(), "low", "k-rate-again", nil)); status != http.StatusTooManyRequests {
			t.Fatalf("limit restored: %d", status)
		}
		h.anHourLater(t)
		if status, _, _, _ := postAlert(t, h.url, id, alertBody(alertNonce(), "low", "k-rate-later", nil)); status != http.StatusCreated {
			t.Fatalf("an hour later: %d", status)
		}
	})

	// The finding this guards: thirty reports that lead to nothing (a decoy's
	// modification time moved, at medium) used up the one allowance, and the
	// critical report that followed got 429 for an hour.
	t.Run("ordinary reports and repeats do not hold back a high or critical report", func(t *testing.T) {
		id := h.enrol(t)
		for i := 0; i < gateway.DefaultAlertsPerHour; i++ {
			if status, _, raw, _ := postAlert(t, h.url, id, alertBody(alertNonce(), "medium", "k-incident", nil)); status/100 != 2 {
				t.Fatalf("report %d: %d %s", i+1, status, raw)
			}
		}
		if status, _, _, _ := postAlert(t, h.url, id, alertBody(alertNonce(), "medium", "k-incident", nil)); status != http.StatusTooManyRequests {
			t.Fatalf("report 31 at medium: %d, want 429", status)
		}
		// The same incident, now at critical: counted on the same alert, whose severity rises.
		status, got, raw, _ := postAlert(t, h.url, id, alertBody(alertNonce(), "critical", "k-incident", nil))
		if status != http.StatusOK || !got.Repeat {
			t.Fatalf("critical after thirty medium reports: %d %s, want 200 repeat", status, raw)
		}
		stored := h.alerts(t, id.DeviceID)
		if len(stored) != 1 || stored[0].Severity != "critical" || stored[0].Count != gateway.DefaultAlertsPerHour+1 {
			t.Fatalf("stored %+v", stored)
		}
		// Saying it again raises nothing: an ordinary report, and those are used up.
		if status, _, _, _ := postAlert(t, h.url, id, alertBody(alertNonce(), "critical", "k-incident", nil)); status != http.StatusTooManyRequests {
			t.Fatalf("critical repeat that raises nothing: %d, want 429", status)
		}
		// New alerts at high are urgent too, and the device is still bounded:
		// DefaultUrgentAlertsPerHour in all, then nothing.
		for i := 1; i < gateway.DefaultUrgentAlertsPerHour; i++ {
			if status, _, raw, _ := postAlert(t, h.url, id, alertBody(alertNonce(), "high", fmt.Sprintf("k-urgent-%d", i), nil)); status != http.StatusCreated {
				t.Fatalf("urgent report %d: %d %s", i+1, status, raw)
			}
		}
		if status, _, _, retry := postAlert(t, h.url, id, alertBody(alertNonce(), "critical", "k-urgent-over", nil)); status != http.StatusTooManyRequests || retry == "" {
			t.Fatalf("urgent report beyond both allowances: %d, Retry-After %q", status, retry)
		}
		if n := len(h.alerts(t, id.DeviceID)); n != gateway.DefaultUrgentAlertsPerHour {
			t.Fatalf("%d alerts stored, want %d", n, gateway.DefaultUrgentAlertsPerHour)
		}
		// With room on the general allowance, an urgent report over its own takes a place there.
		h.setLimit(t, gateway.DefaultAlertsPerHour+1)
		if status, _, raw, _ := postAlert(t, h.url, id, alertBody(alertNonce(), "critical", "k-urgent-over", nil)); status != http.StatusCreated {
			t.Fatalf("urgent report on the general allowance: %d %s", status, raw)
		}
		h.setLimit(t, gateway.DefaultAlertsPerHour)
	})

	t.Run("reporting an alert is not a check-in", func(t *testing.T) {
		id := h.enrol(t)
		if _, err := h.client.Checkin(ctx, id, nil, nil); err != nil {
			t.Fatal(err)
		}
		seen := h.lastSeen(t, id.DeviceID)
		cmd := h.queue(t, id.DeviceID)
		if status, _, raw, _ := postAlert(t, h.url, id, alertBody(alertNonce(), "critical", "k-checkin", nil)); status != http.StatusCreated {
			t.Fatalf("alert: %d %s", status, raw)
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

func TestMemoryAlertRules(t *testing.T) {
	f := setup(t)
	now := time.Now()
	f.store.Now = func() time.Time { return now }
	testAlertRules(t, &alertHarness{
		url:    f.srv.URL,
		client: f.client,
		enrol: func(t *testing.T) *agent.Identity {
			id, err := enrolWith(t, f.client, f.store.IssueToken("clinic-a", time.Hour, now), "front-desk-1", "windows")
			if err != nil {
				t.Fatalf("enrol: %v", err)
			}
			return id
		},
		alerts: func(_ *testing.T, device string) []storedAlert {
			var out []storedAlert
			for _, a := range f.store.Alerts(device) {
				out = append(out, storedAlert{a.ID, a.Kind, a.Severity, a.DedupKey, a.Count, a.Detail, a.LastDetail})
			}
			return out
		},
		setLimit:    func(_ *testing.T, n int) { f.store.AlertsPerHour = n },
		anHourLater: func(*testing.T) { now = now.Add(61 * time.Minute) },
		lastSeen: func(t *testing.T, device string) time.Time {
			d, err := f.store.Device(context.Background(), device)
			if err != nil {
				t.Fatal(err)
			}
			return d.LastSeen
		},
		queue: func(_ *testing.T, device string) string {
			f.store.QueueCommand(device, protocol.Command{ID: "c-alert", Action: "device.restart"})
			return "c-alert"
		},
	})
}

func (f *pgFixture) storedAlerts(t *testing.T, device string) []storedAlert {
	t.Helper()
	rows, err := f.admin.Query(context.Background(), `
		select id::text, kind, severity, dedup_key, report_count, detail::text, coalesce(last_detail::text, 'null')
		from alerts where device_id = $1 order by created_at, id`, device)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []storedAlert
	for rows.Next() {
		var a storedAlert
		var detail, last string
		if err := rows.Scan(&a.ID, &a.Kind, &a.Severity, &a.DedupKey, &a.Count, &detail, &last); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(detail), &a.Detail); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(last), &a.LastDetail); err != nil {
			t.Fatal(err)
		}
		out = append(out, a)
	}
	return out
}

// agesAlerts makes every alert so far more than an hour old. created_at is
// pinned by a trigger; only the owner can step around it.
func (f *pgFixture) agesAlerts(t *testing.T) {
	t.Helper()
	f.exec(t, "alter table alerts disable trigger alerts_before_update")
	f.exec(t, "update alerts set created_at = created_at - interval '61 minutes', last_reported_at = last_reported_at - interval '61 minutes'")
	f.exec(t, "alter table alerts enable trigger alerts_before_update")
}

func TestPGAlertRules(t *testing.T) {
	f := setupPG(t)
	n := 0
	testAlertRules(t, &alertHarness{
		url:    f.url,
		client: f.client,
		enrol: func(t *testing.T) *agent.Identity {
			n++
			return f.enrolNew(t, fmt.Sprintf("enr_alert_%d", n))
		},
		alerts:      f.storedAlerts,
		setLimit:    func(t *testing.T, n int) { f.exec(t, "update platform_settings set agent_alerts_per_hour = $1", n) },
		anHourLater: f.agesAlerts,
		lastSeen: func(t *testing.T, device string) time.Time {
			var at time.Time
			if err := f.admin.QueryRow(context.Background(), "select last_seen_at from devices where id = $1", device).Scan(&at); err != nil {
				t.Fatal(err)
			}
			return at
		},
		queue: func(t *testing.T, device string) string { return f.queue(t, device, "device.restart", "technician") },
	})
	f.auditIntact(t)
}

// MemoryStore and PGStore must give the same answer to the same calls, in
// particular for input Postgres could not even receive, and in the same
// order of checks.
func TestAlertStoresAgree(t *testing.T) {
	f := setupPG(t)
	ctx := context.Background()
	mem := gateway.NewMemoryStore()
	pgStore, err := gateway.NewPGStore(ctx, f.dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer pgStore.Close()
	pgID := f.enrolNew(t, "enr_alert_agree")
	memDev, _ := agent.NewIdentity()
	memID, err := mem.Enrol(ctx, mem.IssueToken("clinic-a", time.Hour, time.Now()), gateway.Device{Hostname: "pc", Platform: "windows", PublicKey: pubOf(memDev)})
	if err != nil {
		t.Fatal(err)
	}
	ok := gateway.Alert{Kind: "decoy.touched", Severity: "high", DedupKey: "k", Detail: map[string]string{"path": "p"}}
	with := func(change func(*gateway.Alert)) gateway.Alert {
		a := ok
		a.Detail = map[string]string{"path": "p"}
		change(&a)
		return a
	}
	for i, c := range []struct {
		name          string
		device, nonce string
		alert         gateway.Alert
		want          error
	}{
		{"bad nonce wins over everything", "unknown", "bad nonce", with(func(a *gateway.Alert) { a.Kind = "x" }), gateway.ErrNonceInvalid},
		{"bad alert wins over an unknown device", "unknown", "n-1", with(func(a *gateway.Alert) { a.Severity = "x" }), gateway.ErrAlertInvalid},
		{"NUL in the path", "", "n-2", with(func(a *gateway.Alert) { a.Detail["path"] = "a\x00b" }), gateway.ErrAlertInvalid},
		{"invalid UTF-8 in the user", "", "n-3", with(func(a *gateway.Alert) { a.Detail["user"] = "a\xffb" }), gateway.ErrAlertInvalid},
		{"invalid UTF-8 in the key", "", "n-4", with(func(a *gateway.Alert) { a.DedupKey = "a\xffb" }), gateway.ErrAlertInvalid},
		{"unknown kind", "", "n-5", with(func(a *gateway.Alert) { a.Kind = "decoy.opened" }), gateway.ErrAlertInvalid},
		{"unknown detail member", "", "n-6", with(func(a *gateway.Alert) { a.Detail["target"] = "x" }), gateway.ErrAlertInvalid},
		{"unknown device", "unknown", "n-7", ok, gateway.ErrDeviceUnknown},
		{"accepted", "", "n-8", ok, nil},
		{"replay", "", "n-8", ok, gateway.ErrReplay},
		{"bad alert with a used nonce is still a bad alert", "", "n-8", with(func(a *gateway.Alert) { a.Kind = "" }), gateway.ErrAlertInvalid},
	} {
		device := func(own string) string {
			if c.device == "unknown" {
				if own == memID {
					return "dev_unknown"
				}
				return newUUID(t)
			}
			return own
		}
		_, memErr := mem.ReportAlert(ctx, device(memID), c.nonce, c.alert)
		_, pgErr := pgStore.ReportAlert(ctx, device(pgID.DeviceID), c.nonce, c.alert)
		if memErr != c.want || pgErr != c.want {
			t.Errorf("case %d, %s: memory %v, postgres %v, want %v", i, c.name, memErr, pgErr, c.want)
		}
	}
}

// What only the database can show: the row, and an audit entry that holds
// ids, the kind and counts and nothing the device wrote in the detail.
func TestPGAlertIsAuditedWithoutItsDetail(t *testing.T) {
	f := setupPG(t)
	id := f.enrolNew(t, "enr_alert_row")
	const key = "decoy-key-jroe-7731"
	status, resp, raw, _ := postAlert(t, f.url, id, alertBody(alertNonce(), "high", key, fullDetail()))
	if status != http.StatusCreated {
		t.Fatalf("report: %d %s", status, raw)
	}
	row := f.text(t, `select concat_ws('|', clinic_id, device_id, kind, severity, status, report_count, dedup_key,
		coalesce(action_request_id::text, 'no-request'), coalesce(response_outcome, 'no-response')) from alerts where id = $1`, resp.AlertID)
	want := strings.Join([]string{f.clinic, id.DeviceID, "decoy.touched", "high", "open", "1", key, "no-request", "no-response"}, "|")
	if row != want {
		t.Fatalf("alert row %s, want %s", row, want)
	}
	if status, _, _, _ := postAlert(t, f.url, id, alertBody(alertNonce(), "critical", key, nil)); status != http.StatusOK {
		t.Fatalf("repeat: %d", status)
	}
	rows, err := f.admin.Query(context.Background(), "select detail::text from audit_log where event = 'alert.reported' and actor = 'gateway' order by seq")
	if err != nil {
		t.Fatal(err)
	}
	var entries []map[string]any
	for rows.Next() {
		var text string
		var entry map[string]any
		if err := rows.Scan(&text); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(text), &entry); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, entry)
	}
	rows.Close()
	if len(entries) != 2 {
		t.Fatalf("%d audit entries, want 2", len(entries))
	}
	first, second := entries[0], entries[1]
	if first["alert_id"] != resp.AlertID || first["device_id"] != id.DeviceID || first["kind"] != "decoy.touched" ||
		first["severity"] != "high" || first["repeat"] != false || first["report_count"] != float64(1) ||
		first["detail_members"] != float64(5) || first["detail_bytes"].(float64) < 100 ||
		first["allowance"] != "urgent" || len(first) != 10 {
		t.Fatalf("first audit entry %v", first)
	}
	if second["alert_id"] != resp.AlertID || second["repeat"] != true || second["report_count"] != float64(2) ||
		second["severity"] != "critical" || second["reported_severity"] != "critical" || second["detail_members"] != float64(0) {
		t.Fatalf("second audit entry %v", second)
	}
	if n := f.count(t, `select count(*) from audit_log where detail::text ~* 'jroe|Jane|zx81|canary|xlsx|7731'`); n != 0 {
		t.Fatalf("%d audit entries hold what the device reported", n)
	}
	// The gateway decides nothing from an alert: no request, no command.
	if n := f.count(t, "select (select count(*) from action_requests) + (select count(*) from commands)"); n != 0 {
		t.Fatalf("reporting an alert created %d action requests or commands", n)
	}
	f.auditIntact(t)
}

// An alert that a person has ended is not reopened by its dedup key: the
// same key afterwards is a new alert.
func TestPGDedupLeavesEndedAlertsAlone(t *testing.T) {
	f := setupPG(t)
	id := f.enrolNew(t, "enr_alert_ended")
	_, first, _, _ := postAlert(t, f.url, id, alertBody(alertNonce(), "low", "k-ended", nil))
	f.exec(t, "update alerts set status = 'dismissed', resolution_reason = 'test', resolved_by = 'technician:t' where id = $1", first.AlertID)
	status, second, raw, _ := postAlert(t, f.url, id, alertBody(alertNonce(), "low", "k-ended", nil))
	if status != http.StatusCreated || second.Repeat || second.AlertID == first.AlertID {
		t.Fatalf("after a dismissal: %d %s", status, raw)
	}
	if got := f.text(t, "select status || '/' || report_count from alerts where id = $1", first.AlertID); got != "dismissed/1" {
		t.Fatalf("the dismissed alert is now %s", got)
	}
}

// The restricted login the gateway should run as can report an alert and can
// still read no alert.
func TestPGAlertThroughRestrictedLogin(t *testing.T) {
	f := setupPG(t)
	ctx := context.Background()
	login := "cyreva_gw_alert_" + strings.ReplaceAll(newUUID(t), "-", "")[:12]
	f.exec(t, "create role "+login+" login noinherit password '"+testLoginPassword+"'")
	t.Cleanup(func() { f.admin.Exec(ctx, "drop role if exists "+login) })
	f.exec(t, "grant cyreva_gateway to "+login+" with inherit false, set true")
	store, err := gateway.NewPGStore(ctx, f.loginURL(t, login))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.RequireRestrictedLogin(ctx, false, t.Logf); err != nil {
		t.Fatalf("restricted login refused: %v", err)
	}
	id := f.enrolNew(t, "enr_alert_login")
	got, err := store.ReportAlert(ctx, id.DeviceID, "n-alert-login", gateway.Alert{Kind: "decoy.touched", Severity: "critical", DedupKey: "k", Detail: fullDetail()})
	if err != nil || got.ID == "" || got.Repeat || got.Count != 1 {
		t.Fatalf("report through the restricted login: %v %+v", err, got)
	}
	conn, err := pgx.Connect(ctx, f.loginURL(t, login))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, "set role cyreva_gateway"); err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{
		"select count(*) from alerts",
		"select count(*) from clinic_isolation_allowlists",
		"update alerts set status = 'dismissed'",
		"insert into alerts (clinic_id, device_id, kind, severity, dedup_key) select clinic_id, id, 'decoy.touched', 'critical', 'k' from devices",
		"select * from alert_response_clinics(10)",
		"select alert_response_action('decoy.touched', 'critical')",
	} {
		if _, err := conn.Exec(ctx, sql); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("%s: %v, want permission denied", sql, err)
		}
	}
}

// respond does what the API's responder does once it has decided to run an
// isolation for an alert: a dispatched request by "detection" with its
// command, and the alert tied to it. The API's own tests cover the decision.
func (f *pgFixture) respond(t *testing.T, device, alert string) string {
	t.Helper()
	cmd := f.queue(t, device, "device.isolate", "detection")
	f.exec(t, `update alerts set status = 'responding', response_outcome = 'execute', response_reason = 'test',
		action_request_id = (select action_request_id from commands where id = $2) where id = $1`, alert, cmd)
	return cmd
}

func (f *pgFixture) alertState(t *testing.T, alert string) string {
	t.Helper()
	return f.text(t, "select status || '/' || coalesce(response_result, 'none') from alerts where id = $1", alert)
}

// The device's result for the isolation decides what becomes of the alert,
// and "simulated" is not "contained".
func TestPGIsolationResultDecidesTheAlert(t *testing.T) {
	for _, c := range []struct{ result, want string }{
		{protocol.ResultSucceeded, "contained/succeeded"},
		{protocol.ResultSimulated, "open/simulated"},
		{protocol.ResultFailed, "open/failed"},
		{protocol.ResultRefused, "open/refused"},
	} {
		t.Run(c.result, func(t *testing.T) {
			f := setupPG(t)
			ctx := context.Background()
			id := f.enrolNew(t, "enr_alert_result")
			other := f.enrolNew(t, "enr_alert_result_other")
			_, a, _, _ := postAlert(t, f.url, id, alertBody(alertNonce(), "critical", "k-result", fullDetail()))
			_, bystander, _, _ := postAlert(t, f.url, other, alertBody(alertNonce(), "critical", "k-result", nil))
			cmd := f.respond(t, id.DeviceID, a.AlertID)
			if cmds, err := f.client.Checkin(ctx, id, nil, nil); err != nil || len(cmds) != 1 || cmds[0].ID != cmd {
				t.Fatalf("hand-over: %v %+v", err, cmds)
			}
			if got := f.alertState(t, a.AlertID); got != "responding/none" {
				t.Fatalf("handed over, no result yet: %s", got)
			}
			// Another device cannot report the result for it.
			f.report(t, other, nil, protocol.CommandResult{ID: cmd, Status: protocol.ResultSucceeded})
			if got := f.alertState(t, a.AlertID); got != "responding/none" {
				t.Fatalf("after another device's report: %s", got)
			}
			f.report(t, id, nil, protocol.CommandResult{ID: cmd, Status: c.result, Detail: "detail"})
			if got := f.alertState(t, a.AlertID); got != c.want {
				t.Fatalf("alert is %s, want %s", got, c.want)
			}
			if got := f.alertState(t, bystander.AlertID); got != "open/none" {
				t.Fatalf("the other device's alert is %s", got)
			}
			isolated := f.text(t, "select isolated::text from devices where id = $1", id.DeviceID)
			if want := fmt.Sprint(c.result == protocol.ResultSucceeded); isolated != want {
				t.Fatalf("device isolated = %s, want %s", isolated, want)
			}
			to := strings.Split(c.want, "/")[0]
			if n := f.count(t, `select count(*) from audit_log where event = 'alert.response_result' and actor = 'system'
				and detail->>'alert_id' = $1 and detail->>'command_id' = $2 and detail->>'result' = $3
				and detail->>'from' = 'responding' and detail->>'to' = $4`, a.AlertID, cmd, c.result, to); n != 1 {
				t.Fatalf("result audited %d times", n)
			}
			// The first result is final for the alert as for the command.
			f.report(t, id, nil, protocol.CommandResult{ID: cmd, Status: protocol.ResultSucceeded})
			if got := f.alertState(t, a.AlertID); got != c.want {
				t.Fatalf("after a second result: %s, want %s", got, c.want)
			}
			if n := f.count(t, "select count(*) from audit_log where detail::text ~* 'jroe|Jane|zx81|canary'"); n != 0 {
				t.Fatalf("%d audit entries hold what the device reported", n)
			}
			f.auditIntact(t)
		})
	}
}

// The kill switch means "no automatic actions": a detection's isolation that
// has not been delivered is withdrawn at the check-in like an AI operator's,
// and its alert goes back to open.
func TestPGKillSwitchCancelsDetectionCommands(t *testing.T) {
	for _, sw := range []struct{ name, sql, reason string }{
		{"clinic", "update clinics set ai_kill_switch = %s", "clinic_switch_on"},
		{"global", "update platform_settings set ai_kill_switch = %s", "global_switch_on"},
	} {
		t.Run(sw.name, func(t *testing.T) {
			f := setupPG(t)
			ctx := context.Background()
			id := f.enrolNew(t, "enr_alert_ks")
			_, a, _, _ := postAlert(t, f.url, id, alertBody(alertNonce(), "critical", "k-ks", nil))
			cmd := f.respond(t, id.DeviceID, a.AlertID)
			tech := f.queue(t, id.DeviceID, "device.restart", "technician")

			f.exec(t, fmt.Sprintf(sw.sql, "true"))
			cmds, err := f.client.Checkin(ctx, id, nil, nil)
			if err != nil || len(cmds) != 1 || cmds[0].ID != tech {
				t.Fatalf("with the switch on: %v %+v", err, cmds)
			}
			if got := f.text(t, "select status from commands where id = $1", cmd); got != "cancelled" {
				t.Fatalf("detection command is %s, want cancelled", got)
			}
			if got := f.requestStatus(t, cmd); got != "cancelled" {
				t.Fatalf("detection request is %s, want cancelled", got)
			}
			if n := f.count(t, `select count(*) from audit_log where event = 'command.cancelled_by_kill_switch'
				and detail->>'command_id' = $1 and detail->>'was' = 'queued' and detail->>'reason' = $2`, cmd, sw.reason); n != 1 {
				t.Fatalf("cancellation audited %d times", n)
			}
			if got := f.alertState(t, a.AlertID); got != "open/cancelled" {
				t.Fatalf("alert is %s, want open/cancelled", got)
			}
			// Turning the switch off does not bring the command back.
			f.exec(t, fmt.Sprintf(sw.sql, "false"))
			if cmds, err := f.client.Checkin(ctx, id, nil, nil); err != nil || len(cmds) != 0 {
				t.Fatalf("after the switch was turned off: %v %+v", err, cmds)
			}
			f.auditIntact(t)
		})
	}
}

// A device that had already taken the command acts on it although it was
// withdrawn. It is isolated all the same, and the alert says so.
func TestPGSuccessAfterCancelContainsTheAlert(t *testing.T) {
	f := setupPG(t)
	ctx := context.Background()
	id := f.enrolNew(t, "enr_alert_late")
	_, a, _, _ := postAlert(t, f.url, id, alertBody(alertNonce(), "critical", "k-late", nil))
	cmd := f.respond(t, id.DeviceID, a.AlertID)
	if cmds, err := f.client.Checkin(ctx, id, nil, nil); err != nil || len(cmds) != 1 {
		t.Fatalf("hand-over: %v %+v", err, cmds)
	}
	f.exec(t, "update clinics set ai_kill_switch = true")
	if _, err := f.client.Checkin(ctx, id, nil, nil); err != nil {
		t.Fatal(err)
	}
	if got := f.alertState(t, a.AlertID); got != "open/cancelled" {
		t.Fatalf("after the switch: %s", got)
	}
	f.report(t, id, nil, protocol.CommandResult{ID: cmd, Status: protocol.ResultSucceeded})
	if got := f.alertState(t, a.AlertID); got != "contained/succeeded" {
		t.Fatalf("after the late success: %s", got)
	}
	f.auditIntact(t)
}

// Alerts wait at the same per-clinic gate as check-ins and tickets, and one
// device cannot fill it.
func TestAlertsWaitAtTheClinicGate(t *testing.T) {
	store := newFloodStore()
	defer store.open()
	srv := httptest.NewServer(gateway.NewServerWith(store, gateway.Limits{PerClinic: 1, WaitingPerClinic: 8, PerDevice: 2, EnrolPerAddress: -1}).Handler())
	defer srv.Close()
	loud := enrolInto(t, store.MemoryStore, "clinic-a")
	quiet := enrolInto(t, store.MemoryStore, "clinic-a")

	answers := make(chan answer, 8)
	var wg sync.WaitGroup
	send := func(id *agent.Identity, key string) {
		// Made here: alertNonce is not for concurrent use.
		body := alertBody(alertNonce(), "critical", key, nil)
		wg.Add(1)
		go func() {
			defer wg.Done()
			a, err := postSigned(srv.URL, "/v1/alerts", id, body)
			if err != nil {
				t.Error(err)
			}
			answers <- a
		}()
	}
	for _, key := range []string{"k-1", "k-2", "k-3", "k-4", "k-5"} {
		send(loud, key)
		time.Sleep(20 * time.Millisecond)
	}
	// Two of the loud device's five have a place (one in the store, one
	// waiting); the other three are turned away at once.
	for i := 0; i < 3; i++ {
		select {
		case a := <-answers:
			if a.status != http.StatusServiceUnavailable || a.retryAfter == "" {
				t.Fatalf("turned-away alert: %+v", a)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("alerts beyond the device's share were not turned away")
		}
	}
	if n := store.inside.Load(); n != 1 {
		t.Fatalf("%d calls in the store, want 1", n)
	}
	// The clinic's other device still gets a place.
	send(quiet, "k-quiet")
	time.Sleep(100 * time.Millisecond)
	store.open()
	wg.Wait()
	close(answers)
	for a := range answers {
		if a.status != http.StatusCreated {
			t.Fatalf("an admitted alert was answered %+v", a)
		}
	}
	if l, q := len(store.Alerts(loud.DeviceID)), len(store.Alerts(quiet.DeviceID)); l != 2 || q != 1 {
		t.Fatalf("%d and %d alerts recorded, want 2 and 1", l, q)
	}
}

// With the clinic's audit lock held, an alert waits for it holding no row,
// is answered 503 with Retry-After when the wait runs out, and has written
// nothing: sent again, it is accepted. Another clinic is served meanwhile.
func TestPGAlertTakesTheAuditLockFirstAndA503WroteNothing(t *testing.T) {
	f := setupPGWith(t, 0, gateway.PGOptions{LockTimeout: 1500 * time.Millisecond}, gateway.Limits{})
	ctx := context.Background()
	id := f.enrolNew(t, "enr_alert_lock")
	_, otherDevice := f.secondClinic(t)

	holder, err := pgx.Connect(ctx, f.dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close(ctx)
	if _, err := holder.Exec(ctx, "begin"); err != nil {
		t.Fatal(err)
	}
	if _, err := holder.Exec(ctx, "select pg_advisory_xact_lock(hashtextextended($1, 0))", f.clinic); err != nil {
		t.Fatal(err)
	}
	body := alertBody("n-alert-held", "critical", "k-held", fullDetail())
	done := make(chan error, 1)
	var got answer
	go func() {
		a, err := postSigned(f.url, "/v1/alerts", id, body)
		got = a
		done <- err
	}()
	f.waitForAuditLockWaiter(t, done)
	// While it waits it holds no lock on the device row: another writer gets it at once.
	if _, err := holder.Exec(ctx, "set local lock_timeout = '500ms'; select 1 from devices where id = '"+id.DeviceID+"' for update"); err != nil {
		t.Fatalf("the waiting alert holds the device row: %v", err)
	}
	// Another clinic's device is not held up.
	start := time.Now()
	if a, err := postSigned(f.url, "/v1/alerts", otherDevice, alertBody("n-alert-free", "critical", "k-free", nil)); err != nil || a.status != http.StatusCreated || time.Since(start) > time.Second {
		t.Fatalf("another clinic's alert: %v %+v after %v", err, a, time.Since(start))
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got.status != http.StatusServiceUnavailable || got.retryAfter == "" {
		t.Fatalf("held alert was answered %+v, want 503 with Retry-After", got)
	}
	if _, err := holder.Exec(ctx, "rollback"); err != nil {
		t.Fatal(err)
	}
	if n := f.count(t, "select (select count(*) from alerts where device_id = $1) + (select count(*) from device_nonces where device_id = $1)", id.DeviceID); n != 0 {
		t.Fatalf("the 503 left %d rows behind", n)
	}
	if a, err := postSigned(f.url, "/v1/alerts", id, body); err != nil || a.status != http.StatusCreated {
		t.Fatalf("the same request again: %v %+v", err, a)
	}
}
