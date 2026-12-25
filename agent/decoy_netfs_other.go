//go:build !linux

package agent

// networkFSOf finds nothing here: on Windows and macOS this version does not
// ask what kind of filesystem a directory is on, so a network folder given
// with -decoy-dir is taken for local storage. Give it with -decoy-shared-dir.
func networkFSOf(string) (string, bool) { return "", false }
