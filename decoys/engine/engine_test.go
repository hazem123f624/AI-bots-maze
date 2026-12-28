package engine

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"dsf.local/dsf/core/credentials"
	"dsf.local/dsf/core/datadir"
	"dsf.local/dsf/core/decoys"
	"dsf.local/dsf/core/interaction"
	"dsf.local/dsf/decoys/manifests"
)

type fixture struct {
	engine    *Engine
	resources *decoys.Registry
	canaries  *credentials.Registry
	root      string
}

type settings struct {
	maxSets, resources, canaries int
	maxBytes                     int64
}

var generous = settings{maxSets: 10, resources: 100, canaries: 100, maxBytes: 4 << 20}

// open starts an engine over root, as a process restart would.
func open(t *testing.T, root string, s settings) fixture {
	t.Helper()
	dir, err := datadir.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := dir.Close(); err != nil {
			t.Error(err)
		}
	})
	resources, err := decoys.NewRegistry(s.resources)
	if err != nil {
		t.Fatal(err)
	}
	canaries, err := credentials.NewRegistry(s.canaries)
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(Options{ProjectID: "p1", Dir: dir, Resources: resources, Canaries: canaries,
		MaxSets: s.maxSets, MaxBytes: s.maxBytes})
	if err != nil {
		t.Fatal(err)
	}
	return fixture{e, resources, canaries, root}
}

func setup(t *testing.T) fixture {
	t.Helper()
	return open(t, filepath.Join(t.TempDir(), "data"), generous)
}

func (f fixture) create(t *testing.T) manifests.Manifest {
	t.Helper()
	m, err := f.engine.Create(DefaultBlueprint())
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func (f fixture) disk(name string) string { return filepath.Join(f.root, filepath.FromSlash(name)) }

func (f fixture) content(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(f.disk(name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// files lists every regular file under the data directory's decoy folder.
func (f fixture) files(t *testing.T) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(f.disk(datadir.DecoyDir), func(name string, entry fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err == nil && !entry.IsDir() {
			out = append(out, name)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

var canaryValue = regexp.MustCompile(`DSF_SYNTHETIC_[A-Z]+_[0-9a-f]{32}`)

func TestCreateDefaultMaze(t *testing.T) {
	f := setup(t)
	m := f.create(t)
	if len(m.Files) != 7 || len(f.files(t)) != 7 {
		t.Fatalf("%d files in manifest, %d on disk", len(m.Files), len(f.files(t)))
	}

	byName := map[string]manifests.File{}
	for _, file := range m.Files {
		byName[strings.TrimPrefix(file.Resource.Name, manifests.SetDir(m.SetID)+"/")] = file
		info, err := os.Stat(f.disk(file.Resource.Name))
		if err != nil || info.Size() != file.Size || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
			t.Errorf("%s: %v %v", file.Resource.Name, info, err)
		}
		if _, ok := f.resources.Lookup("p1", file.Resource.ID); !ok {
			t.Errorf("%s not registered", file.Resource.Name)
		}
	}
	// The maze of the specification, in the registry and in the files.
	for from, targets := range map[string][]string{
		"fake.env":             {"database-backup.copy", "cloud-access.copy", "admin-config.copy"},
		"database-backup.copy": {"fake-db-credentials.json"},
		"cloud-access.copy":    {"fake-cloud-config.json"},
		"admin-config.copy":    {"synthetic-users.json"},
	} {
		var want []string
		for _, target := range targets {
			want = append(want, byName[target].Resource.ID)
			if !strings.Contains(f.content(t, byName[from].Resource.Name), target) {
				t.Errorf("%s does not mention %s", from, target)
			}
		}
		if got := f.resources.Related("p1", byName[from].Resource.ID); !slices.Equal(got, want) {
			t.Errorf("%s links %v, want %v", from, got, want)
		}
	}

	// Every value in a file is a registered canary of that file.
	found := 0
	for _, file := range m.Files {
		for _, value := range canaryValue.FindAllString(f.content(t, file.Resource.Name), -1) {
			match, ok := f.canaries.Match("p1", value)
			if !ok || match.Canary.ResourceID != file.Resource.ID {
				t.Errorf("%s holds an unregistered value", file.Resource.Name)
			}
			found++
		}
	}
	if found != len(m.Canaries) || found == 0 {
		t.Errorf("%d values in files, %d canaries", found, len(m.Canaries))
	}
	// The manifest and everything else DSF keeps hold no values.
	if canaryValue.MatchString(f.content(t, manifests.Path(m.SetID))) {
		t.Error("manifest contains a canary value")
	}
}

func TestSetsNeverShareFiles(t *testing.T) {
	f := setup(t)
	first := f.create(t)
	before := f.content(t, first.Files[0].Resource.Name)
	second := f.create(t)
	if first.SetID == second.SetID || len(f.files(t)) != 14 {
		t.Fatal("second set reused the first")
	}
	if f.content(t, first.Files[0].Resource.Name) != before {
		t.Error("first set was modified")
	}
	if got := f.engine.Sets(); len(got) != 2 || got[0].SetID != first.SetID {
		t.Errorf("Sets = %v", got)
	}
}

func TestReloadRestoresState(t *testing.T) {
	f := setup(t)
	m := f.create(t)
	value := canaryValue.FindString(f.content(t, m.Files[0].Resource.Name))
	planted, plantedValue, err := f.engine.IssueCanary(credentials.TypeAdminAccess)
	if err != nil {
		t.Fatal(err)
	}
	// A temporary file left by a crash is ignored.
	if err := os.WriteFile(f.disk("manifests/set_x.json.tmp-1"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}

	again := open(t, f.root, generous)
	for i, want := range []int{2, 0} {
		if n, err := again.engine.Load(); err != nil || n != want {
			t.Fatalf("Load %d = %d, %v", i, n, err)
		}
	}
	if _, ok := again.canaries.Match("p1", value); !ok {
		t.Error("decoy canary not recognised after restart")
	}
	if match, ok := again.canaries.Match("p1", plantedValue); !ok || match.Canary.ID != planted.ID {
		t.Error("planted canary not recognised after restart")
	}
	root := m.Files[0].Resource.ID
	if got := again.resources.Related("p1", root); !slices.Equal(got, m.Files[0].Links) {
		t.Errorf("links after restart %v", got)
	}
}

func TestLoadSkipsDamagedManifests(t *testing.T) {
	f := setup(t)
	good := f.create(t)
	bad := f.create(t)
	tampered := strings.Replace(f.content(t, manifests.Path(bad.SetID)),
		manifests.SetDir(bad.SetID)+"/fake.env", "decoys/../../../../etc/passwd", 1)
	if err := os.WriteFile(f.disk(manifests.Path(bad.SetID)), []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "m.json")
	if err := os.WriteFile(outside, []byte(f.content(t, manifests.Path(good.SetID))), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, f.disk("manifests/set_link.json")); err != nil {
		t.Fatal(err)
	}

	again := open(t, f.root, generous)
	n, err := again.engine.Load()
	if n != 1 || !errors.Is(err, manifests.ErrInvalid) || !errors.Is(err, datadir.ErrSymlink) {
		t.Fatalf("Load = %d, %v", n, err)
	}
	if got := again.resources.List("p1"); len(got) != 7 {
		t.Errorf("%d resources restored", len(got))
	}
}

func TestPartialRestoreIsUndone(t *testing.T) {
	f := setup(t)
	f.create(t)
	small := generous
	small.resources = 3
	again := open(t, f.root, small)
	n, err := again.engine.Load()
	if n != 0 || !errors.Is(err, decoys.ErrRegistryFull) {
		t.Fatalf("Load = %d, %v", n, err)
	}
	if len(again.resources.List("p1")) != 0 || len(again.canaries.List("p1")) != 0 {
		t.Error("half a set remains registered")
	}
}

func TestFailedCreateLeavesNothing(t *testing.T) {
	for name, change := range map[string]func(*settings){
		"registry full":        func(s *settings) { s.resources = 3 },
		"canary registry full": func(s *settings) { s.canaries = 3 },
		"quota":                func(s *settings) { s.maxBytes = manifestAllowance + 2000 },
	} {
		t.Run(name, func(t *testing.T) {
			s := generous
			change(&s)
			f := open(t, filepath.Join(t.TempDir(), "data"), s)
			if _, err := f.engine.Create(DefaultBlueprint()); err == nil {
				t.Fatal("created")
			}
			f.assertEmpty(t)
		})
	}
}

func TestFailedWriteRemovesEarlierFiles(t *testing.T) {
	f := setup(t)
	// Make the manifest impossible to write: its directory is a file.
	if err := os.WriteFile(f.disk(datadir.ManifestDir), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var undo rollback
	p, err := DefaultBlueprint().resolve()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.engine.build(p, &undo); err == nil {
		t.Fatal("built without a manifest")
	}
	if len(undo.files) != 7 {
		t.Fatalf("%d files written before the failure", len(undo.files))
	}
	if err := f.engine.undo(undo); err != nil {
		t.Fatal(err)
	}
	f.assertEmpty(t)
}

func (f fixture) assertEmpty(t *testing.T) {
	t.Helper()
	if files := f.files(t); len(files) != 0 {
		t.Errorf("files left: %v", files)
	}
	if entries, err := os.ReadDir(f.disk(datadir.DecoyDir)); err == nil && len(entries) != 0 {
		t.Errorf("directories left: %v", entries)
	}
	if len(f.resources.List("p1")) != 0 || len(f.canaries.List("p1")) != 0 {
		t.Error("registrations left")
	}
}

func TestSetLimit(t *testing.T) {
	s := generous
	s.maxSets = 1
	f := open(t, filepath.Join(t.TempDir(), "data"), s)
	f.create(t)
	if _, err := f.engine.Create(DefaultBlueprint()); !errors.Is(err, ErrSetLimit) {
		t.Errorf("Create = %v", err)
	}
	if _, _, err := f.engine.IssueCanary(credentials.TypeAPIToken); !errors.Is(err, ErrSetLimit) {
		t.Errorf("IssueCanary = %v", err)
	}
	// The limit holds for an engine that has not loaded anything.
	if _, err := open(t, f.root, s).engine.Create(DefaultBlueprint()); !errors.Is(err, ErrSetLimit) {
		t.Errorf("after restart = %v", err)
	}
}

func TestRetire(t *testing.T) {
	f := setup(t)
	m := f.create(t)
	for range 2 {
		if err := f.engine.Retire(m.SetID); err != nil {
			t.Fatal(err)
		}
	}
	for _, resource := range f.resources.List("p1") {
		if resource.Status != decoys.StatusRetired {
			t.Errorf("%s still active", resource.Name)
		}
	}
	for _, canary := range f.canaries.List("p1") {
		if canary.Status != credentials.StatusRevoked {
			t.Errorf("%s still active", canary.ID)
		}
	}
	if len(f.files(t)) != 7 {
		t.Error("retiring removed files")
	}
	again := open(t, f.root, generous)
	if _, err := again.engine.Load(); err != nil {
		t.Fatal(err)
	}
	if got := again.engine.Sets(); got[0].Status != decoys.StatusRetired {
		t.Errorf("status after restart %s", got[0].Status)
	}
	if err := f.engine.Retire("set_absent"); !errors.Is(err, ErrUnknownSet) {
		t.Errorf("unknown set = %v", err)
	}
}

func TestCanaryLifecycleIsPersisted(t *testing.T) {
	f := setup(t)
	canary, first, err := f.engine.IssueCanary(credentials.TypeDatabasePassword)
	if err != nil {
		t.Fatal(err)
	}
	second, err := f.engine.RotateCanary(canary.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.engine.RevokeCanary(canary.ID); err != nil {
		t.Fatal(err)
	}
	again := open(t, f.root, generous)
	if _, err := again.engine.Load(); err != nil {
		t.Fatal(err)
	}
	old, ok := again.canaries.Match("p1", first)
	if !ok || !old.Superseded || old.Canary.Status != credentials.StatusRevoked {
		t.Errorf("rotated value after restart: %+v %v", old, ok)
	}
	if current, ok := again.canaries.Match("p1", second); !ok || current.Superseded {
		t.Errorf("new value after restart: %v", ok)
	}
	if _, err := f.engine.RotateCanary("can_absent"); !errors.Is(err, credentials.ErrNotFound) {
		t.Errorf("unknown canary = %v", err)
	}
	if err := f.engine.RevokeCanary("can_absent"); !errors.Is(err, credentials.ErrNotFound) {
		t.Errorf("unknown canary = %v", err)
	}
}

func TestOpenServesOnlyManagedDecoys(t *testing.T) {
	f := setup(t)
	m := f.create(t)
	content, err := f.engine.Open(m.Files[0].Resource.ID)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(content)
	if err != nil || string(data) != f.content(t, m.Files[0].Resource.Name) {
		t.Errorf("content differs: %v", err)
	}
	if err := content.Close(); err != nil {
		t.Fatal(err)
	}
	foreign, err := f.resources.Register(decoys.Registration{ProjectID: "p1", Kind: decoys.KindCloud, Name: manifests.Path(m.SetID)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.engine.Open(foreign.ID); !errors.Is(err, ErrUnknownFile) {
		t.Errorf("Open(foreign) = %v", err)
	}
	if _, err := f.engine.Open("res_absent"); !errors.Is(err, decoys.ErrNotFound) {
		t.Errorf("Open(absent) = %v", err)
	}
}

func TestVerify(t *testing.T) {
	f := setup(t)
	m := f.create(t)
	if findings, err := f.engine.Verify(m.SetID); err != nil || len(findings) != 0 {
		t.Fatalf("fresh set: %v %v", findings, err)
	}
	edit := f.disk(m.Files[0].Resource.Name)
	same := bytes.ToUpper([]byte(f.content(t, m.Files[0].Resource.Name))) // same size
	grow := f.disk(m.Files[1].Resource.Name)
	remove := f.disk(m.Files[2].Resource.Name)
	replace := f.disk(m.Files[3].Resource.Name)
	for _, step := range []error{
		os.WriteFile(edit, same, 0o600),
		os.WriteFile(grow, make([]byte, m.Files[1].Size+1), 0o600),
		os.Remove(remove),
		os.Remove(replace),
		os.Symlink(edit, replace),
	} {
		if step != nil {
			t.Fatal(step)
		}
	}
	findings, err := f.engine.Verify(m.SetID)
	if err != nil {
		t.Fatal(err)
	}
	var got []interaction.Action
	for _, finding := range findings {
		got = append(got, finding.Action)
	}
	want := []interaction.Action{interaction.ActionModified, interaction.ActionModified,
		interaction.ActionDeleted, interaction.ActionModified}
	if !slices.Equal(got, want) {
		t.Errorf("findings %v, want %v", got, want)
	}
	// An unreadable file does not hide the changes after it.
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		if err := os.Chmod(edit, 0); err != nil {
			t.Fatal(err)
		}
		findings, err = f.engine.Verify(m.SetID)
		if !errors.Is(err, fs.ErrPermission) || len(findings) != 3 {
			t.Errorf("unreadable file: %d findings, %v", len(findings), err)
		}
	}
	if _, err := f.engine.Verify("set_absent"); !errors.Is(err, ErrUnknownSet) {
		t.Errorf("unknown set = %v", err)
	}
}

func TestEveryTemplateTogether(t *testing.T) {
	f := setup(t)
	raw, err := os.ReadFile(filepath.Join("..", "..", "configs", "blueprint.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	blueprint, err := ParseBlueprint(raw)
	if err != nil {
		t.Fatal(err)
	}
	m, err := f.engine.Create(blueprint)
	if err != nil {
		t.Fatal(err)
	}
	used := map[string]bool{}
	for _, file := range m.Files {
		used[file.Template] = true
	}
	if len(used) != 17 {
		t.Errorf("example blueprint uses %d templates", len(used))
	}
	var users struct{ Users []any }
	for _, file := range m.Files {
		if file.Template == "database/users" {
			if err := json.Unmarshal([]byte(f.content(t, file.Resource.Name)), &users); err != nil {
				t.Fatal(err)
			}
		}
	}
	if len(users.Users) != blueprint.UserRecords {
		t.Errorf("%d users", len(users.Users))
	}
}

func TestBlueprintRejects(t *testing.T) {
	file := func(path string, links ...string) FileSpec {
		return FileSpec{Template: "database/users", Path: path, Links: links}
	}
	many := make([]FileSpec, manifests.MaxFiles+1)
	for i := range many {
		many[i] = file(strings.Repeat("a", i+1))
	}
	f := setup(t)
	for name, blueprint := range map[string]Blueprint{
		"empty":            {},
		"too many":         {Files: many},
		"unknown template": {Files: []FileSpec{{Template: "../secret"}}},
		"traversal":        {Files: []FileSpec{file("../x")}},
		"absolute":         {Files: []FileSpec{file("/etc/passwd")}},
		"duplicate":        {Files: []FileSpec{file("a"), file("A")}},
		"file and folder":  {Files: []FileSpec{file("a/b"), file("A")}},
		"folder and file":  {Files: []FileSpec{file("a"), file("a/b")}},
		"dangling link":    {Files: []FileSpec{file("a", "b")}},
		"self link":        {Files: []FileSpec{file("a", "a")}},
		"repeated link":    {Files: []FileSpec{file("a", "b", "b"), file("b")}},
		"records":          {Files: []FileSpec{file("a")}, UserRecords: maxUserRecords + 1},
	} {
		if _, err := f.engine.Create(blueprint); !errors.Is(err, ErrInvalidBlueprint) {
			t.Errorf("%s: %v", name, err)
		}
	}
	f.assertEmpty(t)
	for name, raw := range map[string]string{
		"unknown field": `{"files":[{"template":"database/users","command":"x"}]}`,
		"duplicate key": `{"files":[],"files":[{"template":"database/users"}]}`,
		"not json":      `files:`,
	} {
		if _, err := ParseBlueprint([]byte(raw)); !errors.Is(err, ErrInvalidBlueprint) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestOptionsValidation(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Error("empty options accepted")
	}
	if _, err := New(Options{ProjectID: "p1"}); err == nil {
		t.Error("missing directory accepted")
	}
}

func FuzzParseBlueprint(f *testing.F) {
	raw, err := json.Marshal(DefaultBlueprint())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(raw)
	f.Fuzz(func(t *testing.T, data []byte) {
		blueprint, err := ParseBlueprint(data)
		if err != nil {
			return
		}
		p, err := blueprint.resolve()
		if err != nil {
			t.Fatalf("accepted blueprint does not resolve: %v", err)
		}
		for _, file := range p.files {
			if !filepath.IsLocal(file.path) {
				t.Fatalf("path leaves the set: %q", file.path)
			}
		}
	})
}
