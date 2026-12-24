package agent

import (
	"context"
	"encoding/json"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// Platform is the platform name the gateway expects.
func Platform() string {
	if runtime.GOOS == "darwin" {
		return "macos"
	}
	return runtime.GOOS
}

// Disk encryption states. "unknown" means the agent could not tell, which
// the platform must treat as not compliant rather than as fine.
const (
	EncryptionOn      = "on"
	EncryptionOff     = "off"
	EncryptionUnknown = "unknown"
)

// Collect gathers inventory and posture facts. A fact the agent cannot
// determine is reported as "unknown", never left out or guessed.
func Collect(ctx context.Context) map[string]json.RawMessage {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	host, _ := os.Hostname()
	facts := map[string]any{
		"agent.version":   Version,
		"os.platform":     Platform(),
		"os.arch":         runtime.GOARCH,
		"os.version":      orUnknown(osVersion(ctx)),
		"host.name":       host,
		"host.cpu_count":  runtime.NumCPU(),
		"disk.encryption": diskEncryption(ctx),
	}
	out := make(map[string]json.RawMessage, len(facts))
	for k, v := range facts {
		if b, err := json.Marshal(v); err == nil {
			out[k] = b
		}
	}
	return out
}

func orUnknown(s string) string {
	if s = strings.TrimSpace(s); s == "" {
		return "unknown"
	}
	return s
}

// parseFileVault reads the output of `fdesetup status` on macOS.
func parseFileVault(out string) string {
	switch {
	case strings.Contains(out, "FileVault is On"):
		return EncryptionOn
	case strings.Contains(out, "FileVault is Off"):
		return EncryptionOff
	}
	return EncryptionUnknown
}

// parseBitLocker reads the ProtectionStatus of the system volume as printed
// by PowerShell's Get-BitLockerVolume: "On", "Off", or their numeric forms.
func parseBitLocker(out string) string {
	switch strings.ToLower(strings.TrimSpace(out)) {
	case "on", "1":
		return EncryptionOn
	case "off", "0":
		return EncryptionOff
	}
	return EncryptionUnknown
}

var windowsVer = regexp.MustCompile(`\[Version ([0-9.]+)\]`)

// parseWindowsVer reads the output of `cmd /c ver`.
func parseWindowsVer(out string) string {
	if m := windowsVer.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return ""
}

// parseOSRelease reads PRETTY_NAME from /etc/os-release on Linux.
func parseOSRelease(content string) string {
	for _, line := range strings.Split(content, "\n") {
		if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
			return strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return ""
}
