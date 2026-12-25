package agent

import (
	"path/filepath"
	"syscall"
	"testing"

	"github.com/alagbefranc/cyreva-desk/internal/protocol"
)

// The case as it was found: a filesystem mounted on a watched directory is
// unmounted, which leaves the empty mount point on another filesystem. It
// used to be three deleted decoys at critical.
func TestUnmountingAWatchedDirectoryIsNotACriticalDeletion(t *testing.T) {
	drive := filepath.Join(realTempDir(t), "drive")
	mustMkdir(t, drive)
	if err := syscall.Mount("tmpfs", drive, "tmpfs", 0, "size=1m"); err != nil {
		t.Skipf("cannot mount a filesystem here: %v", err)
	}
	mounted := true
	t.Cleanup(func() {
		if mounted {
			_ = syscall.Unmount(drive, syscall.MNT_DETACH)
		}
	})
	f := newDecoyFixture(t)
	w := f.watcher(drive)
	w.Start()
	if n := w.Poll(bg); n != 0 || len(w.Watched()) != 6 {
		t.Fatalf("%d changes, %d watched: %v", n, len(w.Watched()), f.logs)
	}
	if err := syscall.Unmount(drive, 0); err != nil {
		t.Fatal(err)
	}
	mounted = false
	if n := w.Poll(bg); n != 1 || !w.Flush(bg) {
		t.Fatalf("look found %d changes, want the one directory: %v", n, f.logs)
	}
	got := f.alerts()
	if len(got) != 1 || got[0].Severity != protocol.SeverityMedium || got[0].Detail["operation"] != protocol.AlertOpOther || got[0].Detail["decoy"] != "directory" {
		t.Fatalf("alerts %+v, want one at medium for the directory", got)
	}
	if len(w.Watched()) != 6 || w.Status().Watched != 3 {
		t.Fatalf("on record %d, status %+v", len(w.Watched()), w.Status())
	}
}

// What the second review found: the drive is unmounted (reported, at
// medium) and another, empty filesystem is mounted at the same place. On
// tmpfs it gets the same device and inode numbers, and that used to be "the
// directory is back" and three deleted decoys at critical.
func TestAnotherFilesystemMountedAtAWatchedDirectoryIsNotThreeDeletions(t *testing.T) {
	drive := filepath.Join(realTempDir(t), "drive")
	mustMkdir(t, drive)
	mount := func() error { return syscall.Mount("tmpfs", drive, "tmpfs", 0, "size=1m") }
	if err := mount(); err != nil {
		t.Skipf("cannot mount a filesystem here: %v", err)
	}
	t.Cleanup(func() { _ = syscall.Unmount(drive, syscall.MNT_DETACH) })
	f := newDecoyFixture(t)
	w := f.watcher(drive)
	w.Start()
	if n := w.Poll(bg); n != 0 || len(w.Watched()) != 6 {
		t.Fatalf("%d changes, %d watched: %v", n, len(w.Watched()), f.logs)
	}
	before := idOf(mustLstat(t, drive))
	if err := syscall.Unmount(drive, 0); err != nil {
		t.Fatal(err)
	}
	if n := w.Poll(bg); n != 1 || !w.Flush(bg) {
		t.Fatalf("look found %d changes, want the one directory: %v", n, f.logs)
	}
	if err := mount(); err != nil {
		t.Fatal(err)
	}
	if after := idOf(mustLstat(t, drive)); after.dev != before.dev || after.ino != before.ino {
		t.Logf("the new filesystem has other numbers here (%d:%d, was %d:%d); the case found in review had the same", after.dev, after.ino, before.dev, before.ino)
	}
	for i := 0; i < 2; i++ {
		if n := w.Poll(bg); n != 0 || w.Flush(bg) {
			t.Fatalf("look %d at the other filesystem found %d changes: %v", i+1, n, f.logs)
		}
	}
	got := f.alerts()
	if len(got) != 1 || got[0].Severity != protocol.SeverityMedium || got[0].Count != 1 || got[0].Detail["decoy"] != "directory" {
		t.Fatalf("alerts %+v, want the one at medium for the directory and nothing more", got)
	}
	if f.logged("is back; its decoys") {
		t.Fatalf("the other filesystem was taken for the directory coming back: %v", f.logs)
	}
	// The same swap with no look in between: unmounted and replaced inside
	// one decoy interval.
	f2 := newDecoyFixture(t)
	w2 := f2.watcher(drive)
	w2.Start()
	if n := w2.Poll(bg); n != 0 || len(w2.Watched()) != 6 {
		t.Fatalf("%d changes, %d watched: %v", n, len(w2.Watched()), f2.logs)
	}
	if err := syscall.Unmount(drive, 0); err != nil {
		t.Fatal(err)
	}
	if err := mount(); err != nil {
		t.Fatal(err)
	}
	if n := w2.Poll(bg); n != 1 || !w2.Flush(bg) {
		t.Fatalf("look found %d changes, want the one directory: %v", n, f2.logs)
	}
	if got := f2.alerts(); len(got) != 1 || got[0].Severity != protocol.SeverityMedium || got[0].Detail["decoy"] != "directory" {
		t.Fatalf("alerts %+v, want one at medium for the directory", got)
	}
}

func TestNetworkFilesystemsAreToldByTheirType(t *testing.T) {
	for magic, name := range map[uint32]string{0x6969: "nfs", 0xff534d42: "cifs", 0xfe534d42: "smb2", 0x517b: "smb"} {
		if networkFilesystems[magic] != name {
			t.Errorf("type %#x is %q, want %q", magic, networkFilesystems[magic], name)
		}
	}
	// ext4, tmpfs, btrfs, xfs, vfat, exfat, and FUSE, which carries local
	// drives too.
	for _, magic := range []uint32{0xef53, 0x01021994, 0x9123683e, 0x58465342, 0x4d44, 0x2011bab0, 0x65735546} {
		if name, ok := networkFilesystems[magic]; ok {
			t.Errorf("type %#x is taken for the network filesystem %s", magic, name)
		}
	}
	if name, onNet := networkFSOf(t.TempDir()); onNet {
		t.Skipf("the temporary directory is on %s", name)
	}
}
