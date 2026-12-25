//go:build !unix

package agent

import (
	"errors"
	"io/fs"
	"os"
)

// Not needed on Windows: opening a path does not wait there, and a symbolic
// link at a decoy's path is refused by the checks around the open instead
// (see statAndHash and create).
const (
	openNoWait   = 0
	openNoFollow = 0
)

// fileID is never filled in here: Windows gives no inode or owner through
// os.FileInfo. A replaced decoy is then told by its size and content only.
type fileID struct {
	dev, ino uint64
	uid, gid uint32
	ok       bool
}

func idOf(fs.FileInfo) fileID { return fileID{} }

// decoyDirOwnersOK checks nothing here: who owns a directory and who may
// write to it is in its ACL, which this version does not read.
func decoyDirOwnersOK(fs.FileInfo, []fs.FileInfo, bool) (string, error) { return "", nil }

func giveToDirOwner(*os.File, fs.FileInfo) error { return nil }

func giveMarkerToDirOwner(*os.Root, string, fs.FileInfo) error { return nil }

func ownedByAgent(fs.FileInfo) bool { return true }

// removeEmptyDir removes path only if it is an empty directory.
func removeEmptyDir(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
		return errors.New("not a directory")
	}
	return os.Remove(path)
}
