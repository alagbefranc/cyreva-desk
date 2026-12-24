package agent

import (
	"context"
	"encoding/json"
	"testing"
)

func TestParseFileVault(t *testing.T) {
	cases := map[string]string{
		"FileVault is On.\n":  EncryptionOn,
		"FileVault is Off.\n": EncryptionOff,
		"FileVault is On.\nDecryption in progress: Percent completed = 20\n": EncryptionOn,
		"":                   EncryptionUnknown,
		"Error: unsupported": EncryptionUnknown,
	}
	for in, want := range cases {
		if got := parseFileVault(in); got != want {
			t.Errorf("parseFileVault(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseBitLocker(t *testing.T) {
	cases := map[string]string{
		"On\r\n": EncryptionOn, "Off\r\n": EncryptionOff, "1": EncryptionOn, "0": EncryptionOff,
		"": EncryptionUnknown, "Unknown": EncryptionUnknown, "On Off": EncryptionUnknown,
	}
	for in, want := range cases {
		if got := parseBitLocker(in); got != want {
			t.Errorf("parseBitLocker(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseVersions(t *testing.T) {
	if got := parseWindowsVer("\r\nMicrosoft Windows [Version 10.0.22631.3447]\r\n"); got != "10.0.22631.3447" {
		t.Errorf("windows version: %q", got)
	}
	if got := parseWindowsVer("garbage"); got != "" {
		t.Errorf("windows version from garbage: %q", got)
	}
	if got := parseOSRelease("NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n"); got != "Ubuntu 24.04.1 LTS" {
		t.Errorf("os-release: %q", got)
	}
}

func TestCollectReportsEveryFact(t *testing.T) {
	facts := Collect(context.Background())
	for _, key := range []string{"agent.version", "os.platform", "os.arch", "os.version", "host.name", "host.cpu_count", "disk.encryption"} {
		raw, ok := facts[key]
		if !ok {
			t.Errorf("missing fact %s", key)
			continue
		}
		var v any
		if err := json.Unmarshal(raw, &v); err != nil || v == nil || v == "" {
			t.Errorf("fact %s has no value: %s", key, raw)
		}
	}
	var enc string
	_ = json.Unmarshal(facts["disk.encryption"], &enc)
	if enc != EncryptionOn && enc != EncryptionOff && enc != EncryptionUnknown {
		t.Errorf("disk.encryption = %q", enc)
	}
}
