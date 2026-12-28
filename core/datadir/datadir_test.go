package datadir

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"dsf.local/dsf/core/security"
)

func openTemp(t *testing.T) (*Dir, string) {
	t.Helper()
	name := filepath.Join(t.TempDir(), "data")
	d, err := Open(name)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return d, name
}

func write(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skip("creating symbolic links needs a privilege on Windows")
		}
		t.Fatal(err)
	}
}

func TestOpenCreatesMarkedPrivateDirectory(t *testing.T) {
	_, name := openTemp(t)
	if _, err := os.Stat(filepath.Join(name, MarkerName)); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(name)
		if err != nil || info.Mode().Perm() != 0o700 {
			t.Errorf("mode %v, %v", info.Mode(), err)
		}
	}
	again, err := Open(name)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if err := again.Close(); err != nil {
		t.Error(err)
	}
}

func TestOpenRefusesUnsafeDirectories(t *testing.T) {
	base := t.TempDir()
	occupied := filepath.Join(base, "app")
	if err := os.Mkdir(occupied, 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(occupied, "index.php"), "<?php")
	file := filepath.Join(base, "file")
	write(t, file, "x")
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}

	for name, want := range map[string]error{
		"relative/path":                    ErrUnsafeDirectory,
		base + "/a/../b":                   ErrUnsafeDirectory,
		string(filepath.Separator):         ErrUnsafeDirectory,
		home:                               ErrUnsafeDirectory,
		file:                               ErrUnsafeDirectory,
		occupied:                           ErrNotDedicated,
		filepath.Join(base, "no", "child"): fs.ErrNotExist,
	} {
		if _, err := Open(name); !errors.Is(err, want) {
			t.Errorf("Open(%q) = %v, want %v", name, err, want)
		}
	}
	entries, err := os.ReadDir(occupied)
	if err != nil || len(entries) != 1 {
		t.Errorf("refused directory was modified: %v %v", entries, err)
	}
}

func TestOpenRefusesSymlinkAndSharedDirectory(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	symlink(t, target, link)
	if _, err := Open(link); !errors.Is(err, ErrUnsafeDirectory) {
		t.Errorf("symlinked directory = %v", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	shared := filepath.Join(base, "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(shared); !errors.Is(err, ErrUnsafeDirectory) {
		t.Errorf("world-writable directory = %v", err)
	}
}

func TestCreateNeverOverwrites(t *testing.T) {
	d, name := openTemp(t)
	if err := d.Create("decoys/a/fake.env", []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := d.Create("decoys/a/fake.env", []byte("second")); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("second create = %v", err)
	}
	// A file somebody else put there is just as safe.
	write(t, filepath.Join(name, "decoys", "a", "theirs"), "keep me")
	if err := d.Create("decoys/a/theirs", nil); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("create over foreign file = %v", err)
	}
	for file, want := range map[string]string{"decoys/a/fake.env": "first", "decoys/a/theirs": "keep me"} {
		got, err := d.Read(file, 100)
		if err != nil || string(got) != want {
			t.Errorf("%s = %q, %v", file, got, err)
		}
	}
}

func TestTraversalIsRefused(t *testing.T) {
	d, name := openTemp(t)
	outside := filepath.Join(filepath.Dir(name), "outside")
	write(t, outside, "secret")
	for _, bad := range []string{"../outside", "decoys/../../outside", outside, "", "."} {
		if err := d.Create(bad, nil); !errors.Is(err, security.ErrUnsafePath) {
			t.Errorf("Create(%q) = %v", bad, err)
		}
		if _, err := d.Read(bad, 100); !errors.Is(err, security.ErrUnsafePath) {
			t.Errorf("Read(%q) = %v", bad, err)
		}
	}
	if err := d.Remove("decoys/../../outside"); err == nil {
		t.Error("Remove escaped")
	}
}

func TestSymlinksCannotRedirect(t *testing.T) {
	d, name := openTemp(t)
	outside := t.TempDir()
	write(t, filepath.Join(outside, "victim"), "original")
	for _, dir := range []string{DecoyDir, ManifestDir} {
		if err := os.Mkdir(filepath.Join(name, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	symlink(t, outside, filepath.Join(name, "decoys", "escape"))
	symlink(t, filepath.Join(outside, "victim"), filepath.Join(name, "decoys", "file-link"))
	symlink(t, filepath.Join(outside, "new"), filepath.Join(name, "decoys", "dangling"))
	symlink(t, "../manifests", filepath.Join(name, "decoys", "inside")) // stays in the root
	symlink(t, filepath.Join(outside, "victim"), filepath.Join(name, "manifests", "m.json"))

	for _, target := range []string{"decoys/escape/victim", "decoys/escape/new", "decoys/file-link", "decoys/dangling", "decoys/inside/x"} {
		if err := d.Create(target, []byte("overwritten")); err == nil {
			t.Errorf("Create(%s) followed a link", target)
		}
		if _, err := d.Read(target, 100); err == nil {
			t.Errorf("Read(%s) followed a link", target)
		}
		if err := d.Remove(target); err == nil {
			t.Errorf("Remove(%s) followed a link", target)
		}
	}
	// Replace swaps the link itself for a file and leaves the target alone.
	if err := d.Replace("manifests/m.json", []byte("{}")); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(outside, "victim"))
	if err != nil || string(got) != "original" {
		t.Errorf("file outside was changed: %q %v", got, err)
	}
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 1 {
		t.Errorf("files appeared outside: %v %v", entries, err)
	}
	used, err := d.Usage()
	if err != nil || used > 200 {
		t.Errorf("Usage followed a link: %d %v", used, err)
	}
}

func TestReplaceAndRemoveScope(t *testing.T) {
	d, _ := openTemp(t)
	for _, name := range []string{"decoys/x", MarkerName, "x"} {
		if err := d.Replace(name, nil); !errors.Is(err, ErrForbidden) {
			t.Errorf("Replace(%s) = %v", name, err)
		}
	}
	if err := d.Remove(MarkerName); !errors.Is(err, ErrForbidden) {
		t.Errorf("Remove(marker) = %v", err)
	}
	for _, content := range []string{"one", "two"} {
		if err := d.Replace("manifests/m.json", []byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	names, err := d.Names(ManifestDir, 10)
	if err != nil || !slices.Equal(names, []string{"m.json"}) {
		t.Errorf("Names = %v, %v (temporary files left behind?)", names, err)
	}
	if _, err := d.Names(ManifestDir, 0); err == nil {
		t.Error("limit ignored")
	}
	if got, err := d.Names("absent", 1); err != nil || got != nil {
		t.Errorf("absent directory: %v %v", got, err)
	}
}

func TestReadLimitAndUsage(t *testing.T) {
	d, _ := openTemp(t)
	before, err := d.Usage()
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Create("decoys/big", make([]byte, 1000)); err != nil {
		t.Fatal(err)
	}
	if after, err := d.Usage(); err != nil || after-before != 1000 {
		t.Errorf("usage grew by %d, %v", after-before, err)
	}
	if _, err := d.Read("decoys/big", 999); !errors.Is(err, ErrTooLarge) {
		t.Errorf("Read over limit = %v", err)
	}
	if _, err := d.OpenFile("decoys"); !errors.Is(err, ErrNotRegular) {
		t.Errorf("OpenFile(directory) = %v", err)
	}
}

func TestRemoveEmptyDirs(t *testing.T) {
	d, name := openTemp(t)
	for _, file := range []string{"decoys/s/a/b/f", "decoys/s/keep"} {
		if err := d.Create(file, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.Remove("decoys/s/a/b/f"); err != nil {
		t.Fatal(err)
	}
	d.RemoveEmptyDirs("decoys/s/a/b")
	if _, err := os.Stat(filepath.Join(name, "decoys", "s", "a")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("empty directories remain: %v", err)
	}
	if _, err := os.Stat(filepath.Join(name, "decoys", "s", "keep")); err != nil {
		t.Errorf("non-empty directory removed: %v", err)
	}
}

func TestPrivateDirectories(t *testing.T) {
	d, name := openTemp(t)
	state, err := d.Private(StateDir)
	if err != nil || state != filepath.Join(name, StateDir) {
		t.Fatalf("Private = %q, %v", state, err)
	}
	if err := os.WriteFile(filepath.Join(state, "dsf.db"), make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := d.Usage()
	if err != nil || before >= 4096 {
		t.Errorf("state counts towards the quota: %d, %v", before, err)
	}
	if _, err := d.Private("decoys"); !errors.Is(err, ErrForbidden) {
		t.Errorf("Private(decoys) = %v", err)
	}
	symlink(t, filepath.Join(t.TempDir(), "victim"), filepath.Join(state, "dsf.db-wal"))
	if _, err := d.Private(StateDir); !errors.Is(err, ErrSymlink) {
		t.Errorf("link inside state: %v", err)
	}
	symlink(t, t.TempDir(), filepath.Join(name, RunDir))
	if _, err := d.Private(RunDir); !errors.Is(err, ErrSymlink) {
		t.Errorf("linked run directory: %v", err)
	}
}
