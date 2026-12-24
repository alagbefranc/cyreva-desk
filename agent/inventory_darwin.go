//go:build darwin

package agent

import (
	"context"
	"os/exec"
	"strings"
)

func osVersion(ctx context.Context) string {
	out, err := exec.CommandContext(ctx, "/usr/bin/sw_vers", "-productVersion").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func diskEncryption(ctx context.Context) string {
	out, err := exec.CommandContext(ctx, "/usr/bin/fdesetup", "status").Output()
	if err != nil {
		return EncryptionUnknown
	}
	return parseFileVault(string(out))
}
