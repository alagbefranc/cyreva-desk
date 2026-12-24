//go:build !windows && !darwin

package agent

import (
	"context"
	"os"
)

func osVersion(_ context.Context) string {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return ""
	}
	return parseOSRelease(string(data))
}

// Disk encryption detection is not implemented for Linux yet.
func diskEncryption(_ context.Context) string {
	return EncryptionUnknown
}
