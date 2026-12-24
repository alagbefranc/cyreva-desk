package gateway_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/alagbefranc/cyreva-desk/agent"
	"github.com/alagbefranc/cyreva-desk/internal/protocol"
)

// testClient enrols through the real agent client and sends check-ins
// itself, so these tests fix the wire format the gateway accepts whatever
// shape the agent's own Checkin method has.
type testClient struct {
	*agent.Client
	url string
}

func newTestClient(url string) *testClient {
	return &testClient{Client: agent.NewClient(url), url: url}
}

// Checkin sends a check-in without results.
func (c *testClient) Checkin(ctx context.Context, id *agent.Identity, facts map[string]json.RawMessage, acks []string) ([]protocol.Command, error) {
	return c.Report(ctx, id, facts, acks, nil)
}

// Report sends one signed check-in with acknowledgements and results. A
// non-2xx answer is an error naming the HTTP status, like the agent's.
func (c *testClient) Report(ctx context.Context, id *agent.Identity, facts map[string]json.RawMessage, acks []string, results []protocol.CommandResult) ([]protocol.Command, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	body, err := json.Marshal(protocol.CheckinRequest{
		AgentVersion: "test", Nonce: hex.EncodeToString(nonce), Facts: facts, Acks: acks, Results: results,
	})
	if err != nil {
		return nil, err
	}
	const path = "/v1/checkin"
	ts, sig := protocol.Sign(ed25519.PrivateKey(id.PrivateKey), id.DeviceID, http.MethodPost, path, body, time.Now())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set(protocol.HeaderDeviceID, id.DeviceID)
	req.Header.Set(protocol.HeaderTimestamp, ts)
	req.Header.Set(protocol.HeaderSignature, sig)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("gateway returned %s: %s", resp.Status, bytes.TrimSpace(data))
	}
	var out protocol.CheckinResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out.Commands, nil
}
