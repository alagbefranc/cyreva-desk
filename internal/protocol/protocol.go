// Package protocol defines the wire contract between the endpoint agent and
// the agent gateway, and the request-signing scheme both sides use.
package protocol

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"
)

const (
	HeaderDeviceID  = "X-Cyreva-Device"
	HeaderTimestamp = "X-Cyreva-Timestamp"
	HeaderSignature = "X-Cyreva-Signature"

	// MaxClockSkew bounds how old or how far ahead a signed request may be.
	MaxClockSkew = 5 * time.Minute
)

type EnrolRequest struct {
	Token     string `json:"token"`
	PublicKey string `json:"public_key"` // base64 ed25519 public key
	Hostname  string `json:"hostname"`
	Platform  string `json:"platform"`
}

type EnrolResponse struct {
	DeviceID string `json:"device_id"`
}

type CheckinRequest struct {
	AgentVersion string `json:"agent_version"`
	// Nonce makes each check-in unique so a captured one cannot be replayed.
	Nonce string `json:"nonce"`
	// Facts are inventory and posture observations, keyed by name.
	Facts map[string]json.RawMessage `json:"facts,omitempty"`
}

// Command is one allow-listed, typed action for the agent to perform.
// There is deliberately no free-form shell command.
type Command struct {
	ID     string            `json:"id"`
	Action string            `json:"action"`
	Params map[string]string `json:"params,omitempty"`
}

type CheckinResponse struct {
	Commands []Command `json:"commands"`
}

// signingInput binds the signature to the method, path, time and exact body.
func signingInput(method, path, timestamp string, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte(method + "\n" + path + "\n" + timestamp + "\n" + hex.EncodeToString(sum[:]))
}

// Sign returns the timestamp and signature headers for a request.
func Sign(key ed25519.PrivateKey, method, path string, body []byte, now time.Time) (timestamp, signature string) {
	timestamp = strconv.FormatInt(now.Unix(), 10)
	sig := ed25519.Sign(key, signingInput(method, path, timestamp, body))
	return timestamp, base64.StdEncoding.EncodeToString(sig)
}

var (
	ErrBadTimestamp = errors.New("timestamp missing or malformed")
	ErrClockSkew    = errors.New("timestamp outside allowed window")
	ErrBadSignature = errors.New("signature invalid")
)

// Verify checks a request signature and that its timestamp is recent.
func Verify(pub ed25519.PublicKey, method, path, timestamp, signature string, body []byte, now time.Time) error {
	secs, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return ErrBadTimestamp
	}
	skew := now.Sub(time.Unix(secs, 0))
	if skew > MaxClockSkew || skew < -MaxClockSkew {
		return ErrClockSkew
	}
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return ErrBadSignature
	}
	if !ed25519.Verify(pub, signingInput(method, path, timestamp, body), sig) {
		return ErrBadSignature
	}
	return nil
}
