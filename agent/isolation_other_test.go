//go:build !linux

package agent

// The real-nftables test only exists on Linux.
func nftNamespaceChild() int { return 0 }
