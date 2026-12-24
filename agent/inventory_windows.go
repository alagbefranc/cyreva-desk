//go:build windows

package agent

import (
	"context"
	"os/exec"
)

func osVersion(ctx context.Context) string {
	out, err := exec.CommandContext(ctx, "cmd", "/c", "ver").Output()
	if err != nil {
		return ""
	}
	return parseWindowsVer(string(out))
}

func diskEncryption(ctx context.Context) string {
	out, err := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command",
		"(Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus").Output()
	if err != nil {
		return EncryptionUnknown
	}
	return parseBitLocker(string(out))
}
