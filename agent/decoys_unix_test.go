//go:build unix

package agent

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The default directory is trusted to be the agent's alone (decoys found in
// it without a record are taken back). One that other accounts can write to
// is not that, and is not used.
func TestADefaultDecoyDirOthersCanWriteToIsNotUsed(t *testing.T) {
	f := newDecoyFixture(t)
	dir := DefaultDecoyDir(f.idPath)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	w := f.watcher()
	w.Start()
	if entries, _ := os.ReadDir(dir); len(entries) != 0 || len(w.Watched()) != 0 {
		t.Fatalf("decoys were placed in a default directory everyone can write to: %v", entries)
	}
	if s := w.Status(); s.State != "none" || s.Watched != 0 || s.DirsUnusable != 1 {
		t.Fatalf("status %+v", s)
	}
	if !f.logged("other accounts can write to it") || !f.logged("NO DECOY IS WATCHED ON THIS DEVICE") {
		t.Fatalf("the log does not say so: %v", f.logs)
	}
}

// An agent that is root used to leave root-owned files, writable by
// everyone, in whatever directory it was pointed at.
func TestRootGivesDecoysToTheOwnerOfTheDirectoryAndChecksTheWayThere(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: the rules are for an agent that runs as root")
	}
	const staff, stranger = 1000, 2000
	base := realTempDir(t)
	home := filepath.Join(base, "frontdesk")
	documents := filepath.Join(home, "Documents")
	foreign := filepath.Join(base, "stranger")
	planted := filepath.Join(foreign, "Documents")
	for dir, uid := range map[string]int{home: staff, documents: staff, foreign: stranger, planted: staff} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(dir, uid, uid); err != nil {
			t.Fatal(err)
		}
	}
	f := newDecoyFixture(t)
	w := f.watcher(documents, planted)
	w.Start()
	for _, tpl := range decoyTemplates {
		fi, err := os.Lstat(filepath.Join(documents, tpl.file))
		if err != nil {
			t.Fatal(err)
		}
		st := fi.Sys().(*syscall.Stat_t)
		if st.Uid != staff || st.Gid != staff || fi.Mode().Perm() != 0o666 {
			t.Errorf("%s: owner %d:%d mode %o, want the directory's owner and 0666", tpl.file, st.Uid, st.Gid, fi.Mode().Perm())
		}
	}
	// In a directory of the agent's own account they stay the agent's.
	fi, _ := os.Lstat(decoyPath(f, "Passwords.txt"))
	if st := fi.Sys().(*syscall.Stat_t); st.Uid != 0 {
		t.Errorf("a decoy in the default directory belongs to %d", st.Uid)
	}
	// A directory under one that belongs to a third account is refused:
	// that account decides what is at the path.
	if entries, _ := os.ReadDir(planted); len(entries) != 0 {
		t.Fatalf("decoys were placed under a directory of another account: %v", entries)
	}
	if !f.logged("NO DECOYS in directory 3 of 3: a directory above it belongs to an account that is neither root nor the directory's owner") {
		t.Fatalf("log: %v", f.logs)
	}
	// Nothing about the owner is taken for a touch, and a touch by the
	// owner is found.
	if n := w.Poll(bg); n != 0 || len(w.Watched()) != 6 {
		t.Fatalf("%d changes, %d watched", n, len(w.Watched()))
	}
	mustWrite(t, filepath.Join(documents, "Passwords.txt"), "ciphertext")
	if n := w.Poll(bg); n != 1 {
		t.Fatalf("%d changes after a write", n)
	}
}

// The default directory is one nobody chose as a place where staff work, so
// only the agent's own account may reach what is in it. It used to be made
// 0755 with decoys 0666, which every local account could write to, while
// the documents called it private.
func TestTheDefaultDecoyDirIsTheAgentsAloneAndADecoyDirIsOpenToStaff(t *testing.T) {
	f := newDecoyFixture(t)
	docs := filepath.Join(realTempDir(t), "Documents")
	mustMkdir(t, docs)
	// A default directory left 0755 by the version before.
	dir := DefaultDecoyDir(f.idPath)
	w := f.watcher(docs)
	w.Start()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := mustLstat(t, dir).Mode().Perm(); got != 0o755 {
		t.Fatalf("mode %o", got)
	}
	w = f.watcher(docs)
	w.Start()
	if got := mustLstat(t, dir).Mode().Perm(); got != 0o700 {
		t.Errorf("default decoy directory has mode %o, want 0700", got)
	}
	for _, tpl := range decoyTemplates {
		if got := mustLstat(t, filepath.Join(dir, tpl.file)).Mode().Perm(); got != 0o600 {
			t.Errorf("%s in the default directory has mode %o, want 0600", tpl.file, got)
		}
		if got := mustLstat(t, filepath.Join(docs, tpl.file)).Mode().Perm(); got != 0o666 {
			t.Errorf("%s in a -decoy-dir has mode %o, want 0666: it is there to be tripped", tpl.file, got)
		}
	}
	if n := w.Poll(bg); n != 0 {
		t.Fatalf("%d changes", n)
	}
}
