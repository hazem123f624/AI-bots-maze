package filesystem

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"dsf.local/dsf/core/interaction"
)

func TestInotifyReportsAccess(t *testing.T) {
	dir, name, targets := setup(t)
	w, err := NewInotify(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Add(targets); err != nil {
		t.Fatal(err)
	}
	if err := w.Add(targets); err != nil { // adding again changes nothing
		t.Fatal(err)
	}
	if w.size != 2 {
		t.Errorf("%d targets", w.size)
	}
	c := &collected{}
	lost := make(chan string, 4)
	w.Lost = func(reason string) { lost <- reason }
	defer run(t, w, c)()

	// Somebody reads a decoy.
	file, err := os.Open(filepath.Join(name, "decoys/set/ssh/config.copy"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(file); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	c.wait(t, "res_ssh", interaction.ActionOpened)
	c.wait(t, "res_ssh", interaction.ActionAccessed)

	env := filepath.Join(name, "decoys/set/fake.env")
	if err := os.Chmod(env, 0o400); err != nil {
		t.Fatal(err)
	}
	c.wait(t, "res_env", interaction.ActionModified)
	if err := os.Rename(env, env+".moved"); err != nil {
		t.Fatal(err)
	}
	c.wait(t, "res_env", interaction.ActionDeleted)

	// Removing the whole folder is noticed for the decoys still in it.
	if err := os.RemoveAll(filepath.Join(name, "decoys/set/ssh")); err != nil {
		t.Fatal(err)
	}
	c.wait(t, "res_ssh", interaction.ActionDeleted)
	if reason := <-lost; reason == "" {
		t.Error("coverage loss not reported")
	}
}

func TestInotifyRefusesLinks(t *testing.T) {
	dir, name, _ := setup(t)
	w, err := NewInotify(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := os.Symlink(t.TempDir(), filepath.Join(name, "decoys/elsewhere")); err != nil {
		t.Fatal(err)
	}
	if err := w.Add([]interaction.Target{{ResourceID: "r", Path: "decoys/elsewhere/file"}}); err == nil {
		t.Error("watching through a link")
	}
}

func FuzzInotifyBuffer(f *testing.F) {
	f.Add([]byte{1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 'a', 0, 0, 0})
	f.Add([]byte{255, 255, 255, 255, 0, 64, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255})
	f.Fuzz(func(t *testing.T, data []byte) {
		w := &Inotify{dirs: map[int32]*directory{1: {name: "d", files: map[string]*file{"a": {resourceID: "r"}}}},
			byID: map[string]int32{"d": 1}, size: 1}
		w.handle(data, func(o interaction.Observation) {
			if o.ResourceID != "r" {
				t.Errorf("observation of %q", o.ResourceID)
			}
		})
	})
}
