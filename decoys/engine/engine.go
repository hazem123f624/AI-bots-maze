// Package engine creates and looks after decoy sets. Every file it writes is
// inside the data directory, in a new folder per set.
package engine

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"dsf.local/dsf/core/credentials"
	"dsf.local/dsf/core/datadir"
	"dsf.local/dsf/core/decoys"
	"dsf.local/dsf/core/interaction"
	"dsf.local/dsf/core/security"
	"dsf.local/dsf/decoys/generators"
	"dsf.local/dsf/decoys/manifests"
)

// Errors returned by the engine.
var (
	ErrSetLimit    = errors.New("engine: maximum number of decoy sets reached")
	ErrQuota       = errors.New("engine: data directory quota reached")
	ErrUnknownSet  = errors.New("engine: unknown decoy set")
	ErrUnknownFile = errors.New("engine: resource is not a decoy of this engine")
	ErrRetired     = errors.New("engine: decoy set is retired")
)

// Room kept for the manifest when checking the quota.
const manifestAllowance = 64 * 1024

// Options configures an Engine. All fields but Now are required.
type Options struct {
	ProjectID string
	Dir       *datadir.Dir
	Resources *decoys.Registry
	Canaries  *credentials.Registry
	MaxSets   int   // sets ever created, retired ones included
	MaxBytes  int64 // quota of the data directory
	Now       func() time.Time
}

// Engine is safe for concurrent use. Only one Engine may use a data directory.
type Engine struct {
	options Options
	now     func() time.Time

	mu   sync.Mutex
	sets map[string]manifests.Manifest
}

// New returns an engine. Call Load to restore sets created earlier.
func New(options Options) (*Engine, error) {
	switch {
	case !security.ValidIdentifier(options.ProjectID):
		return nil, errors.New("engine: invalid project id")
	case options.Dir == nil || options.Resources == nil || options.Canaries == nil:
		return nil, errors.New("engine: directory and registries are required")
	case options.MaxSets < 1 || options.MaxBytes < 1:
		return nil, errors.New("engine: limits must be positive")
	}
	now := options.Now
	if now == nil {
		now = time.Now
	}
	return &Engine{options: options, now: now, sets: make(map[string]manifests.Manifest)}, nil
}

// manifestNames lists the manifest files on disk.
func (e *Engine) manifestNames() ([]string, error) {
	// Retired and damaged manifests count too, so leave ample room.
	names, err := e.options.Dir.Names(datadir.ManifestDir, 100_000)
	if err != nil {
		return nil, err
	}
	// Temporary files left by an interrupted write do not end in .json.
	return slices.DeleteFunc(names, func(n string) bool { return path.Ext(n) != ".json" }), nil
}

// Load restores the registries from the manifests and returns how many sets
// were restored. A damaged manifest does not stop the others: the errors are
// joined.
func (e *Engine) Load() (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	names, err := e.manifestNames()
	if err != nil {
		return 0, err
	}
	var loaded int
	var failures []error
	for _, name := range names {
		setID := strings.TrimSuffix(name, ".json")
		if _, ok := e.sets[setID]; ok {
			continue
		}
		if err := e.load(setID); err != nil {
			failures = append(failures, fmt.Errorf("engine: manifest %s: %w", name, err))
			continue
		}
		loaded++
	}
	return loaded, errors.Join(failures...)
}

func (e *Engine) load(setID string) error {
	data, err := e.options.Dir.Read(manifests.Path(setID), manifests.MaxBytes)
	if err != nil {
		return err
	}
	m, err := manifests.Parse(data)
	if err != nil {
		return err
	}
	if m.SetID != setID || m.ProjectID != e.options.ProjectID {
		return fmt.Errorf("%w: it belongs to another set or project", manifests.ErrInvalid)
	}
	var undo rollback
	for _, f := range m.Files {
		if err := e.options.Resources.Restore(f.Resource); err != nil {
			e.undo(undo)
			return err
		}
		undo.resources = append(undo.resources, f.Resource.ID)
	}
	for _, c := range m.Canaries {
		if err := e.options.Canaries.Restore(c); err != nil {
			e.undo(undo)
			return err
		}
		undo.canaries = append(undo.canaries, c.ID)
	}
	if err := e.link(m); err != nil {
		e.undo(undo)
		return err
	}
	e.sets[setID] = m
	return nil
}

func (e *Engine) link(m manifests.Manifest) error {
	for _, f := range m.Files {
		for _, target := range f.Links {
			if err := e.options.Resources.Link(m.ProjectID, f.Resource.ID, target); err != nil {
				return err
			}
		}
	}
	return nil
}

// rollback lists what a failed operation has to take back.
type rollback struct {
	setID     string
	files     []string
	resources []string
	canaries  []string
}

func (e *Engine) undo(r rollback) error {
	var failures []error
	for _, name := range r.files {
		if err := e.options.Dir.Remove(name); err != nil {
			failures = append(failures, fmt.Errorf("engine: undo %s: %w", name, err))
			continue
		}
		e.options.Dir.RemoveEmptyDirs(path.Dir(name))
	}
	for _, id := range r.resources {
		e.options.Resources.Remove(e.options.ProjectID, id)
	}
	for _, id := range r.canaries {
		e.options.Canaries.Remove(e.options.ProjectID, id)
	}
	return errors.Join(failures...)
}

// Create builds a new decoy set. It either completes or leaves nothing behind.
func (e *Engine) Create(blueprint Blueprint) (manifests.Manifest, error) {
	p, err := blueprint.resolve()
	if err != nil {
		return manifests.Manifest{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.checkSetLimit(); err != nil {
		return manifests.Manifest{}, err
	}
	var undo rollback
	m, err := e.build(p, &undo)
	if err != nil {
		return manifests.Manifest{}, errors.Join(err, e.undo(undo))
	}
	e.sets[m.SetID] = m
	return m.Clone(), nil
}

func (e *Engine) checkSetLimit() error {
	names, err := e.manifestNames()
	if err != nil {
		return err
	}
	if len(names) >= e.options.MaxSets {
		return ErrSetLimit
	}
	return nil
}

func (e *Engine) checkQuota(planned int64) error {
	used, err := e.options.Dir.Usage()
	if err != nil {
		return err
	}
	if used+planned+manifestAllowance > e.options.MaxBytes {
		return ErrQuota
	}
	return nil
}

// build does the work of Create, noting in undo everything it changes.
func (e *Engine) build(p plan, undo *rollback) (manifests.Manifest, error) {
	now := e.now().UTC()
	setID := security.NewID("set_")
	m := manifests.Manifest{
		Version: manifests.Version, SetID: setID, ProjectID: e.options.ProjectID,
		Status: decoys.StatusActive, CreatedAt: now, UpdatedAt: now,
	}

	ids := make([]string, len(p.files))
	for i := range ids {
		ids[i] = security.NewID("res_")
	}
	company := generators.NewCompany()
	users := generators.NewUsers(company, p.userRecords)

	// Render everything before touching the disk.
	contents := make([][]byte, len(p.files))
	var total int64
	for i, f := range p.files {
		values := make(map[credentials.Type]string, len(f.template.Canaries))
		for _, t := range f.template.Canaries {
			canary, value, err := e.options.Canaries.Issue(m.ProjectID, ids[i], t)
			if err != nil {
				return m, err
			}
			undo.canaries = append(undo.canaries, canary.ID)
			m.Canaries = append(m.Canaries, canary)
			values[t] = value
		}
		data := generators.Data{Company: company, Users: users}
		for _, target := range f.links {
			data.Links = append(data.Links, generators.Link{Path: p.files[target].path})
		}
		content, err := generators.Render(f.template, data, values, now)
		if err != nil {
			return m, err
		}
		if len(content) > manifests.MaxFileBytes {
			return m, ErrQuota
		}
		contents[i] = content
		total += int64(len(content))
	}
	if len(m.Canaries) > manifests.MaxCanaries {
		return m, fmt.Errorf("%w: more than %d canaries", ErrInvalidBlueprint, manifests.MaxCanaries)
	}
	if err := e.checkQuota(total); err != nil {
		return m, err
	}

	for i, f := range p.files {
		resource, err := e.options.Resources.Register(decoys.Registration{
			ID: ids[i], ProjectID: m.ProjectID, Kind: f.template.Kind,
			Name: manifests.SetDir(setID) + "/" + f.path,
		})
		if err != nil {
			return m, err
		}
		undo.resources = append(undo.resources, resource.ID)
		sum := sha256.Sum256(contents[i])
		file := manifests.File{
			Resource: resource, Template: f.template.ID,
			SHA256: hex.EncodeToString(sum[:]), Size: int64(len(contents[i])),
		}
		for _, target := range f.links {
			file.Links = append(file.Links, ids[target])
		}
		m.Files = append(m.Files, file)
	}
	if err := e.link(m); err != nil {
		return m, err
	}
	for i, f := range m.Files {
		if err := e.options.Dir.Create(f.Resource.Name, contents[i]); err != nil {
			return m, err
		}
		undo.files = append(undo.files, f.Resource.Name)
	}
	return m, e.save(m)
}

func (e *Engine) save(m manifests.Manifest) error {
	data, err := manifests.Marshal(m)
	if err != nil {
		return err
	}
	return e.options.Dir.Replace(manifests.Path(m.SetID), data)
}

// Sets returns the loaded sets, oldest first.
func (e *Engine) Sets() []manifests.Manifest {
	e.mu.Lock()
	out := make([]manifests.Manifest, 0, len(e.sets))
	for _, m := range e.sets {
		out = append(out, m.Clone())
	}
	e.mu.Unlock()
	slices.SortFunc(out, func(a, b manifests.Manifest) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.SetID, b.SetID))
	})
	return out
}

// Retire ends a set: its resources are retired and its canaries revoked. The
// files stay where they are, as evidence and because a decoy that is still
// referenced elsewhere is still worth watching.
func (e *Engine) Retire(setID string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	current, ok := e.sets[setID]
	if !ok {
		return ErrUnknownSet
	}
	if current.Status == decoys.StatusRetired {
		return nil
	}
	now := e.now().UTC()
	m := current.Clone()
	m.Status, m.UpdatedAt = decoys.StatusRetired, now
	for i := range m.Files {
		m.Files[i].Resource.Status, m.Files[i].Resource.UpdatedAt = decoys.StatusRetired, now
	}
	for i := range m.Canaries {
		if m.Canaries[i].Status == credentials.StatusActive {
			m.Canaries[i].Status, m.Canaries[i].UpdatedAt = credentials.StatusRevoked, now
		}
	}
	// Recorded first: if this fails, nothing has changed.
	if err := e.save(m); err != nil {
		return err
	}
	e.sets[setID] = m
	var failures []error
	for _, f := range m.Files {
		failures = append(failures, e.options.Resources.Retire(m.ProjectID, f.Resource.ID))
	}
	for _, c := range m.Canaries {
		failures = append(failures, e.options.Canaries.Revoke(m.ProjectID, c.ID))
	}
	return errors.Join(failures...)
}

// IssueCanary creates a canary for the operator to plant somewhere DSF does not
// manage, such as a database row. The value is returned once.
func (e *Engine) IssueCanary(t credentials.Type) (credentials.Canary, string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.checkSetLimit(); err != nil {
		return credentials.Canary{}, "", err
	}
	if err := e.checkQuota(0); err != nil {
		return credentials.Canary{}, "", err
	}
	canary, value, err := e.options.Canaries.Issue(e.options.ProjectID, "", t)
	if err != nil {
		return credentials.Canary{}, "", err
	}
	now := e.now().UTC()
	m := manifests.Manifest{
		Version: manifests.Version, SetID: security.NewID("set_"), ProjectID: e.options.ProjectID,
		Status: decoys.StatusActive, CreatedAt: now, UpdatedAt: now, Canaries: []credentials.Canary{canary},
	}
	if err := e.save(m); err != nil {
		e.options.Canaries.Remove(e.options.ProjectID, canary.ID)
		return credentials.Canary{}, "", err
	}
	e.sets[m.SetID] = m
	return canary, value, nil
}

// findCanary locates the manifest recording a canary.
func (e *Engine) findCanary(id string) (manifests.Manifest, int, error) {
	for _, m := range e.sets {
		for i, c := range m.Canaries {
			if c.ID == id {
				return m.Clone(), i, nil
			}
		}
	}
	return manifests.Manifest{}, 0, credentials.ErrNotFound
}

// record writes the registry's current view of one canary to its manifest.
func (e *Engine) record(m manifests.Manifest, i int) error {
	canary, err := e.options.Canaries.Get(e.options.ProjectID, m.Canaries[i].ID)
	if err != nil {
		return err
	}
	m.Canaries[i] = canary
	m.UpdatedAt = e.now().UTC()
	if err := e.save(m); err != nil {
		return err
	}
	e.sets[m.SetID] = m
	return nil
}

// RotateCanary gives a canary a new value. Files are never rewritten, so this
// is for canaries the operator plants; replace a decoy set by creating another.
// On error the new value must not be used: it may not survive a restart.
func (e *Engine) RotateCanary(id string) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	m, i, err := e.findCanary(id)
	if err != nil {
		return "", err
	}
	value, err := e.options.Canaries.Rotate(e.options.ProjectID, id)
	if err != nil {
		return "", err
	}
	if err := e.record(m, i); err != nil {
		return "", err
	}
	return value, nil
}

// RevokeCanary ends a canary's intended life.
func (e *Engine) RevokeCanary(id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	m, i, err := e.findCanary(id)
	if err != nil {
		return err
	}
	if err := e.options.Canaries.Revoke(e.options.ProjectID, id); err != nil {
		return err
	}
	return e.record(m, i)
}

// Open returns the content of one of the engine's decoys. Wrap it with
// interaction.Recorder.Instrument to record that it was opened and read.
func (e *Engine) Open(resourceID string) (io.ReadCloser, error) {
	resource, err := e.options.Resources.Get(e.options.ProjectID, resourceID)
	if err != nil {
		return nil, err
	}
	// Only files a manifest lists: a resource registered by other code must
	// not be able to name, say, a manifest.
	e.mu.Lock()
	managed := false
	for _, m := range e.sets {
		for _, f := range m.Files {
			managed = managed || f.Resource.ID == resourceID
		}
	}
	e.mu.Unlock()
	if !managed {
		return nil, ErrUnknownFile
	}
	return e.options.Dir.OpenFile(resource.Name)
}

// Finding is a decoy that no longer matches its manifest.
type Finding struct {
	ResourceID string
	Path       string
	Action     interaction.Action // modified or deleted
}

// Verify compares a set's files with what was written. It is how changes are
// noticed where no watcher runs; it cannot tell who made them or when. Note
// that it reads the files, which a watcher must not count as access. A file
// that cannot be read is reported in the error and does not stop the check.
func (e *Engine) Verify(setID string) ([]Finding, error) {
	e.mu.Lock()
	m, ok := e.sets[setID]
	m = m.Clone()
	e.mu.Unlock()
	if !ok {
		return nil, ErrUnknownSet
	}
	var findings []Finding
	var failures []error
	for _, f := range m.Files {
		finding := Finding{ResourceID: f.Resource.ID, Path: f.Resource.Name, Action: interaction.ActionModified}
		data, err := e.options.Dir.Read(f.Resource.Name, f.Size)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			finding.Action = interaction.ActionDeleted
		case errors.Is(err, datadir.ErrTooLarge), errors.Is(err, datadir.ErrSymlink), errors.Is(err, datadir.ErrNotRegular):
			// grown, or replaced by something else
		case err != nil:
			failures = append(failures, fmt.Errorf("engine: verify %s: %w", f.Resource.Name, err))
			continue
		default:
			if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) == f.SHA256 {
				continue
			}
		}
		findings = append(findings, finding)
	}
	return findings, errors.Join(failures...)
}
