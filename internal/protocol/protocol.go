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
	"unicode/utf8"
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
	// Acks lists command IDs received at an earlier check-in. A command is
	// only treated as delivered once it has been acknowledged; until then
	// the gateway hands it over again after a lease.
	Acks []string `json:"acks,omitempty"`
	// Results are final outcomes of commands the device has finished. The
	// gateway treats a result as an acknowledgement too.
	Results []CommandResult `json:"results,omitempty"`
}

// Command is one allow-listed, typed action for the agent to perform.
// There is deliberately no free-form shell command.
// Result statuses a device may report for a command.
const (
	ResultSucceeded = "succeeded" // the action was carried out
	ResultFailed    = "failed"    // it was attempted and did not work
	ResultRefused   = "refused"   // the agent would not attempt it
	ResultSimulated = "simulated" // observe mode: decided, logged, not done
)

// MaxResultsPerCheckin and MaxResultDetailBytes bound what a device may report.
const (
	MaxResultsPerCheckin = 64
	MaxResultDetailBytes = 512
)

// CommandResult is the outcome of one command, reported once it is final.
type CommandResult struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	// Detail is a short plain-text explanation. It must not contain secrets
	// or patient data.
	Detail string `json:"detail,omitempty"`
}

type Command struct {
	ID     string            `json:"id"`
	Action string            `json:"action"`
	Params map[string]string `json:"params,omitempty"`
}

type CheckinResponse struct {
	Commands []Command `json:"commands"`
}

// Limits on a ticket opened from a device. The subject is counted in
// characters, the details in bytes.
const (
	MaxTicketSubjectChars = 200
	MaxTicketDetailsBytes = 8000
)

// TicketRequest opens a support ticket from the device. It is signed like a
// check-in. Subject and Details are free text typed by whoever is at the
// computer: they may contain patient information, are stored as given, and
// are never to be logged.
type TicketRequest struct {
	// Nonce makes the request unique so a captured one cannot be replayed.
	Nonce   string `json:"nonce"`
	Subject string `json:"subject"`
	Details string `json:"details,omitempty"`
}

type TicketResponse struct {
	TicketID string `json:"ticket_id"`
	// Number is the ticket's number within the clinic, for people to quote.
	Number int `json:"number"`
}

// MaxNonceLen is the longest nonce the gateway takes.
const MaxNonceLen = 64

// ValidNonce reports whether s may be used as a request nonce: 1 to
// MaxNonceLen characters from A-Z, a-z, 0-9, "_" and "-". The agent sends 32
// hexadecimal digits. The gateway's handlers, both of its stores and the
// database functions apply this one rule, on check-ins and on tickets.
func ValidNonce(s string) bool {
	if len(s) < 1 || len(s) > MaxNonceLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

type runeRange struct{ lo, hi rune }

func inRanges(r rune, ranges []runeRange) bool {
	for _, x := range ranges {
		if r >= x.lo && r <= x.hi {
			return true
		}
	}
	return false
}

// Characters no ticket text may contain: the C0 and C1 control characters
// (Unicode category Cc), the line and paragraph separators (Zl, Zp) and the
// bidirectional embedding, override and isolate controls. They can move a
// reader's cursor, start a terminal control sequence, break a one-line field
// or reorder what is displayed. Details may still hold a tab, a line feed,
// and a carriage return directly before a line feed.
//
// The same ranges are written out in ticket_subject_ok and ticket_body_ok
// (migration 0008) and in services/api/src/tickets.ts; the vectors in
// services/gateway/testdata/ticket_text_vectors.json hold the three together.
var ticketForbidden = []runeRange{
	{0x0000, 0x001f}, {0x007f, 0x009f}, {0x2028, 0x2029}, {0x202a, 0x202e}, {0x2066, 0x2069},
}

// Characters that show nothing: spaces, controls, zero-width and formatting
// characters, fillers, variation selectors and tags. A subject needs at least
// one character outside this list. It is a fixed list, not a Unicode
// property, so that Go, JavaScript and Postgres agree whatever Unicode
// version each was built with.
var ticketInvisible = []runeRange{
	{0x0000, 0x0020}, {0x007f, 0x00a0}, {0x00ad, 0x00ad}, {0x034f, 0x034f}, {0x061c, 0x061c},
	{0x115f, 0x1160}, {0x1680, 0x1680}, {0x17b4, 0x17b5}, {0x180b, 0x180f}, {0x2000, 0x200f},
	{0x2028, 0x202f}, {0x205f, 0x206f}, {0x2800, 0x2800}, {0x3000, 0x3000}, {0x3164, 0x3164},
	{0xfe00, 0xfe0f}, {0xfeff, 0xfeff}, {0xffa0, 0xffa0}, {0xfff9, 0xfffb}, {0x1bca0, 0x1bca3},
	{0x1d173, 0x1d17a}, {0xe0000, 0xe0fff},
}

// ValidTicketSubject reports whether s may be a ticket's subject: valid
// UTF-8, 1 to MaxTicketSubjectChars characters, none of the forbidden
// characters (so it is one line), and at least one character that shows.
func ValidTicketSubject(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	n, visible := 0, false
	for _, r := range s {
		n++
		if inRanges(r, ticketForbidden) {
			return false
		}
		if !inRanges(r, ticketInvisible) {
			visible = true
		}
	}
	return visible && n <= MaxTicketSubjectChars
}

// ValidTicketBody reports whether s may be a message body: valid UTF-8, 1 to
// MaxTicketDetailsBytes bytes, and none of the forbidden characters except
// tab, line feed, and carriage return directly before a line feed.
func ValidTicketBody(s string) bool {
	if len(s) < 1 || len(s) > MaxTicketDetailsBytes || !utf8.ValidString(s) {
		return false
	}
	for i, r := range s {
		switch {
		case r == '\t' || r == '\n':
		case r == '\r':
			if i+1 >= len(s) || s[i+1] != '\n' {
				return false
			}
		case inRanges(r, ticketForbidden):
			return false
		}
	}
	return true
}

// ValidTicketDetails is ValidTicketBody for the optional details of a ticket
// request: empty means "no first message".
func ValidTicketDetails(s string) bool {
	return s == "" || ValidTicketBody(s)
}

// signingInput binds the signature to the device, method, path, time and
// exact body. deviceID is empty for enrolment, where the device has no ID
// yet and the signature only proves possession of the new key.
func signingInput(deviceID, method, path, timestamp string, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte("cyreva-v1\n" + deviceID + "\n" + method + "\n" + path + "\n" + timestamp + "\n" + hex.EncodeToString(sum[:]))
}

// Sign returns the timestamp and signature headers for a request.
func Sign(key ed25519.PrivateKey, deviceID, method, path string, body []byte, now time.Time) (timestamp, signature string) {
	timestamp = strconv.FormatInt(now.Unix(), 10)
	sig := ed25519.Sign(key, signingInput(deviceID, method, path, timestamp, body))
	return timestamp, base64.StdEncoding.EncodeToString(sig)
}

var (
	ErrBadTimestamp = errors.New("timestamp missing or malformed")
	ErrClockSkew    = errors.New("timestamp outside allowed window")
	ErrBadSignature = errors.New("signature invalid")
)

// Verify checks a request signature and that its timestamp is recent.
func Verify(pub ed25519.PublicKey, deviceID, method, path, timestamp, signature string, body []byte, now time.Time) error {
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
	if !ed25519.Verify(pub, signingInput(deviceID, method, path, timestamp, body), sig) {
		return ErrBadSignature
	}
	return nil
}
