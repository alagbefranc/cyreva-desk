//go:build linux

package agent

import "syscall"

// networkFilesystems lists the filesystem types (statfs f_type) that are a
// folder on another machine. FUSE is not in it: it carries local drives
// (NTFS, exFAT) as well as remote folders (sshfs), and the type does not say
// which; nor are folders a virtual machine shares with its host.
var networkFilesystems = map[uint32]string{
	0x6969:     "nfs",
	0x517b:     "smb",
	0xff534d42: "cifs",
	0xfe534d42: "smb2",
	0x00c36400: "ceph",
	0x5346414f: "afs",
	0x01021997: "9p",
	0x73757245: "coda",
	0x564c:     "ncpfs",
	0x7461636f: "ocfs2",
	0x01161970: "gfs2",
	0x0bd00bd0: "lustre",
}

// networkFSOf names the network filesystem dir is on. It is false for a
// local filesystem and when the filesystem cannot be asked.
func networkFSOf(dir string) (string, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return "", false
	}
	name, ok := networkFilesystems[uint32(st.Type)]
	return name, ok
}
