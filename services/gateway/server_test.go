package gateway_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alagbefranc/cyreva-desk/agent"
	"github.com/alagbefranc/cyreva-desk/internal/protocol"
	"github.com/alagbefranc/cyreva-desk/services/gateway"
)

type fixture struct {
	store  *gateway.MemoryStore
	srv    *httptest.Server
	client *agent.Client
}

func setup(t *testing.T) *fixture {
	t.Helper()
	store := gateway.NewMemoryStore()
	srv := httptest.NewServer(gateway.NewServer(store).Handler())
	t.Cleanup(srv.Close)
	return &fixture{store: store, srv: srv, client: agent.NewClient(srv.URL)}
}

func (f *fixture) enrol(t *testing.T) *agent.Identity {
	t.Helper()
	token := f.store.IssueToken("clinic-a", time.Hour, time.Now())
	id, err := f.client.Enrol(context.Background(), token, "front-desk-1", "windows")
	if err != nil {
		t.Fatalf("enrol: %v", err)
	}
	return id
}

// rawCheckin sends a check-in with full control over signing inputs.
func (f *fixture) rawCheckin(t *testing.T, deviceID string, key ed25519.PrivateKey, body []byte, at time.Time, signedBody []byte) int {
	t.Helper()
	ts, sig := protocol.Sign(key, http.MethodPost, "/v1/checkin", signedBody, at)
	req, _ := http.NewRequest(http.MethodPost, f.srv.URL+"/v1/checkin", bytes.NewReader(body))
	req.Header.Set(protocol.HeaderDeviceID, deviceID)
	req.Header.Set(protocol.HeaderTimestamp, ts)
	req.Header.Set(protocol.HeaderSignature, sig)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func checkinBody(nonce string) []byte {
	b, _ := json.Marshal(protocol.CheckinRequest{AgentVersion: "test", Nonce: nonce})
	return b
}

func TestEnrolAndCheckin(t *testing.T) {
	f := setup(t)
	id := f.enrol(t)

	dev, err := f.store.Device(context.Background(), id.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	if dev.ClinicID != "clinic-a" || dev.Hostname != "front-desk-1" {
		t.Fatalf("device recorded wrongly: %+v", dev)
	}

	f.store.QueueCommand(id.DeviceID, protocol.Command{ID: "c1", Action: "device.isolate"})
	cmds, err := f.client.Checkin(context.Background(), id, nil)
	if err != nil {
		t.Fatalf("checkin: %v", err)
	}
	if len(cmds) != 1 || cmds[0].Action != "device.isolate" {
		t.Fatalf("unexpected commands: %+v", cmds)
	}
	// Commands are delivered once.
	cmds, err = f.client.Checkin(context.Background(), id, nil)
	if err != nil || len(cmds) != 0 {
		t.Fatalf("second checkin: %v %+v", err, cmds)
	}
	if dev, _ = f.store.Device(context.Background(), id.DeviceID); dev.LastSeen.IsZero() {
		t.Fatal("last seen not recorded")
	}
}

func TestEnrolTokenIsSingleUse(t *testing.T) {
	f := setup(t)
	token := f.store.IssueToken("clinic-a", time.Hour, time.Now())
	if _, err := f.client.Enrol(context.Background(), token, "pc-1", "windows"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.client.Enrol(context.Background(), token, "pc-2", "windows"); err == nil {
		t.Fatal("token was accepted twice")
	}
}

func TestEnrolRejectsBadTokens(t *testing.T) {
	f := setup(t)
	expired := f.store.IssueToken("clinic-a", time.Hour, time.Now().Add(-2*time.Hour))
	for name, token := range map[string]string{"expired": expired, "unknown": "enr_nope", "empty": ""} {
		if _, err := f.client.Enrol(context.Background(), token, "pc", "windows"); err == nil {
			t.Errorf("%s token was accepted", name)
		}
	}
}

func TestEnrolBadRequestDoesNotBurnToken(t *testing.T) {
	f := setup(t)
	token := f.store.IssueToken("clinic-a", time.Hour, time.Now())
	if _, err := f.client.Enrol(context.Background(), token, "pc", "toaster"); err == nil {
		t.Fatal("unsupported platform accepted")
	}
	if _, err := f.client.Enrol(context.Background(), token, "pc", "windows"); err != nil {
		t.Fatalf("token was consumed by a rejected request: %v", err)
	}
}

func TestCheckinAuthentication(t *testing.T) {
	f := setup(t)
	id := f.enrol(t)
	other := f.enrol(t)
	key := ed25519.PrivateKey(id.PrivateKey)
	now := time.Now()

	cases := []struct {
		name string
		got  int
	}{
		{"valid", f.rawCheckin(t, id.DeviceID, key, checkinBody("n1"), now, checkinBody("n1"))},
		{"replayed nonce", f.rawCheckin(t, id.DeviceID, key, checkinBody("n1"), now, checkinBody("n1"))},
		{"body changed after signing", f.rawCheckin(t, id.DeviceID, key, checkinBody("n2"), now, checkinBody("n3"))},
		{"another device's key", f.rawCheckin(t, id.DeviceID, ed25519.PrivateKey(other.PrivateKey), checkinBody("n4"), now, checkinBody("n4"))},
		{"unknown device", f.rawCheckin(t, "dev_missing", key, checkinBody("n5"), now, checkinBody("n5"))},
		{"stale timestamp", f.rawCheckin(t, id.DeviceID, key, checkinBody("n6"), now.Add(-10*time.Minute), checkinBody("n6"))},
		{"future timestamp", f.rawCheckin(t, id.DeviceID, key, checkinBody("n7"), now.Add(10*time.Minute), checkinBody("n7"))},
	}
	for i, c := range cases {
		want := http.StatusUnauthorized
		if i == 0 {
			want = http.StatusOK
		}
		if c.got != want {
			t.Errorf("%s: got %d, want %d", c.name, c.got, want)
		}
	}
}

func TestCheckinWithoutHeadersIsRejected(t *testing.T) {
	f := setup(t)
	resp, err := http.Post(f.srv.URL+"/v1/checkin", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("got %d", resp.StatusCode)
	}
}

func TestOversizedBodyIsRejected(t *testing.T) {
	f := setup(t)
	resp, err := http.Post(f.srv.URL+"/v1/enrol", "application/json", bytes.NewReader(make([]byte, 100<<10)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("got %d", resp.StatusCode)
	}
}

func TestIdentityRoundTrip(t *testing.T) {
	f := setup(t)
	id := f.enrol(t)
	path := filepath.Join(t.TempDir(), "state", "identity.json")
	if err := id.Save(path); err != nil {
		t.Fatal(err)
	}
	loaded, err := agent.LoadIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.client.Checkin(context.Background(), loaded, nil); err != nil {
		t.Fatalf("checkin with reloaded identity: %v", err)
	}
}

func TestCheckinStoresFactsAndValidatesThem(t *testing.T) {
	f := setup(t)
	id := f.enrol(t)
	facts := map[string]json.RawMessage{"disk.encryption": json.RawMessage(`"on"`)}
	if _, err := f.client.Checkin(context.Background(), id, facts); err != nil {
		t.Fatal(err)
	}
	if got := string(f.store.Facts(id.DeviceID)["disk.encryption"]); got != `"on"` {
		t.Fatalf("fact not stored: %q", got)
	}
	bad := map[string]json.RawMessage{"Bad Key; drop table": json.RawMessage(`1`)}
	if _, err := f.client.Checkin(context.Background(), id, bad); err == nil {
		t.Fatal("invalid fact name accepted")
	}
}
