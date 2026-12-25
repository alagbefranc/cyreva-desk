//go:build unix

package agent

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

const (
	// openNoWait keeps opening a decoy's path from waiting if it has been
	// replaced by a named pipe between the check and the open.
	openNoWait = syscall.O_NONBLOCK
	// openNoFollow makes an open fail if the last element of the path is a
	// symbolic link.
	openNoFollow = syscall.O_NOFOLLOW
)

// fileID is what tells one file from another that took its place: the
// filesystem and inode it is on and who owns it. ok is false where the
// platform does not give these (Windows).
type fileID struct {
	dev, ino uint64
	uid, gid uint32
	ok       bool
}

func idOf(fi fs.FileInfo) fileID {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileID{}
	}
	return fileID{dev: uint64(st.Dev), ino: uint64(st.Ino), uid: st.Uid, gid: st.Gid, ok: true}
}

// decoyDirOwnersOK applies the ownership rules to a decoy directory. dir is
// the directory, above the directories leading to it, nearest first (empty
// for the default directory). It returns a warning to log, or an error if
// the directory must not be used.
//
// The default directory holds the decoys only the agent's own account should
// reach: it must belong to that account and nobody else may write to it.
//
// A directory named with -decoy-dir is meant to be writable by staff. For an
// agent that is root, every directory leading to it must belong to root or
// to the owner of the directory itself: anyone else who owns one of them can
// put a different directory at the path the administrator named.
func decoyDirOwnersOK(dir fs.FileInfo, above []fs.FileInfo, isDefault bool) (warning string, err error) {
	d := idOf(dir)
	if !d.ok {
		return "", nil
	}
	euid := uint32(os.Geteuid())
	if isDefault {
		if d.uid != euid {
			return "", errors.New("it does not belong to the account the agent runs as")
		}
		if dir.Mode().Perm()&0o022 != 0 {
			return "", errors.New("other accounts can write to it")
		}
		return "", nil
	}
	if euid != 0 {
		return "", nil
	}
	for _, ai := range above {
		a := idOf(ai)
		if !a.ok {
			continue
		}
		if a.uid != 0 && a.uid != d.uid {
			return "", errors.New("a directory above it belongs to an account that is neither root nor the directory's owner")
		}
		if ai.Mode().Perm()&0o022 != 0 && ai.Mode()&fs.ModeSticky == 0 {
			warning = "a directory above it can be written to by other accounts, who can move it away; its decoys are then reported as a directory that is gone"
		}
	}
	return warning, nil
}

// giveToDirOwner hands a decoy that root has just created to the owner of
// the directory it is in, so that no root-owned file writable by everyone is
// left in a directory that belongs to somebody else.
func giveToDirOwner(f *os.File, dir fs.FileInfo) error {
	d := idOf(dir)
	if !d.ok || os.Geteuid() != 0 || d.uid == 0 {
		return nil
	}
	return f.Chown(int(d.uid), int(d.gid))
}

// giveMarkerToDirOwner does for the marker directory what giveToDirOwner
// does for a decoy. name was made by the caller a moment ago in root, and a
// link at it is not followed.
func giveMarkerToDirOwner(root *os.Root, name string, dir fs.FileInfo) error {
	d := idOf(dir)
	if !d.ok || os.Geteuid() != 0 || d.uid == 0 {
		return nil
	}
	return root.Lchown(name, int(d.uid), int(d.gid))
}

// ownedByAgent reports whether the file belongs to the account the agent
// runs as.
func ownedByAgent(fi fs.FileInfo) bool {
	id := idOf(fi)
	return id.ok && id.uid == uint32(os.Geteuid())
}

// removeEmptyDir removes path only if it is an empty directory.
func removeEmptyDir(path string) error { return syscall.Rmdir(path) }
