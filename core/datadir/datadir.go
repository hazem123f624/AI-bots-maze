// Package datadir is the only place DSF touches the file system. It confines
// every operation to one dedicated directory and never overwrites a decoy.
package datadir

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"dsf.local/dsf/core/security"
)

// Names with a meaning inside the data directory.
const (
	// MarkerName is the file that identifies a directory as belonging to DSF.
	MarkerName = ".dsf-data"
	// DecoyDir holds generated decoys.
	DecoyDir = "decoys"
	// ManifestDir holds DSF's own records, the only files it ever replaces.
	ManifestDir = "manifests"
	// StateDir holds the agent's database and RunDir its sockets. Neither
	// counts towards the decoy quota.
	StateDir = "state"
	RunDir   = "run"

	maxEntries = 100_000
	dirMode    = 0o700
	fileMode   = 0o600
)

// Errors returned by this package.
var (
	ErrUnsafeDirectory = errors.New("datadir: directory is not safe to use")
	ErrNotDedicated    = errors.New("datadir: directory holds files that DSF did not create")
	ErrSymlink         = errors.New("datadir: symbolic links are not allowed")
	ErrNotRegular      = errors.New("datadir: not a regular file")
	ErrTooLarge        = errors.New("datadir: file exceeds size limit")
	ErrForbidden       = errors.New("datadir: operation not allowed on this path")
)

// Dir is an open data directory. It is safe for concurrent use.
type Dir struct {
	root *os.Root
	name string
}

// Open prepares the data directory at name, creating it if its parent exists.
//
// An existing directory is accepted only when it is empty or already marked as
// DSF's own, so that a configuration mistake cannot turn an application or home
// directory into a place where DSF writes.
func Open(name string) (*Dir, error) {
	if !filepath.IsAbs(name) || filepath.Clean(name) != name || filepath.Dir(name) == name {
		return nil, fmt.Errorf("%w: an absolute, clean, non-root path is required", ErrUnsafeDirectory)
	}
	if home, err := os.UserHomeDir(); err == nil && name == filepath.Clean(home) {
		return nil, fmt.Errorf("%w: it is the home directory", ErrUnsafeDirectory)
	}
	if err := os.Mkdir(name, dirMode); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("datadir: create: %w", err)
	}
	info, err := os.Lstat(name)
	if err != nil {
		return nil, fmt.Errorf("datadir: inspect: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%w: not a directory (symbolic links are refused)", ErrUnsafeDirectory)
	}
	// Windows reports synthetic permission bits, so they say nothing there.
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%w: it is writable by other users", ErrUnsafeDirectory)
	}
	root, err := os.OpenRoot(name)
	if err != nil {
		return nil, fmt.Errorf("datadir: open: %w", err)
	}
	d := &Dir{root: root, name: name}
	if err := d.claim(info); err != nil {
		return nil, errors.Join(err, root.Close())
	}
	return d, nil
}

// claim verifies that the opened directory is the inspected one and that it is
// DSF's to use.
func (d *Dir) claim(inspected fs.FileInfo) error {
	opened, err := d.root.Stat(".")
	if err != nil {
		return fmt.Errorf("datadir: inspect: %w", err)
	}
	if !os.SameFile(inspected, opened) {
		return fmt.Errorf("%w: it changed while being opened", ErrUnsafeDirectory)
	}
	marker, err := d.root.Lstat(MarkerName)
	switch {
	case err == nil && marker.Mode().IsRegular():
		return nil
	case err == nil:
		return fmt.Errorf("%w: marker is not a regular file", ErrNotDedicated)
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("datadir: inspect marker: %w", err)
	}
	entries, err := fs.ReadDir(d.root.FS(), ".")
	if err != nil {
		return fmt.Errorf("datadir: list: %w", err)
	}
	if len(entries) != 0 {
		return ErrNotDedicated
	}
	return d.Create(MarkerName, []byte("This directory belongs to the Deception Security Framework.\n"))
}

// Close releases the directory.
func (d *Dir) Close() error {
	return d.root.Close()
}

// Private creates StateDir or RunDir and returns its absolute path, for the
// database and sockets, which cannot be opened through a Dir. Both libraries
// follow paths themselves, so the directory is made accessible to the owner
// only, and it and everything already in it must not be a symbolic link.
func (d *Dir) Private(name string) (string, error) {
	if name != StateDir && name != RunDir {
		return "", ErrForbidden
	}
	if err := d.root.Mkdir(name, dirMode); err != nil && !errors.Is(err, fs.ErrExist) {
		return "", fmt.Errorf("datadir: create: %w", err)
	}
	info, err := d.walk(name, false)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("datadir: %w: not a directory", ErrNotRegular)
	}
	if err := d.root.Chmod(name, dirMode); err != nil {
		return "", fmt.Errorf("datadir: protect: %w", err)
	}
	entries, err := fs.ReadDir(d.root.FS(), name)
	if err != nil {
		return "", fmt.Errorf("datadir: list: %w", err)
	}
	for _, entry := range entries {
		if entry.Type()&fs.ModeSymlink != 0 {
			return "", ErrSymlink
		}
	}
	return filepath.Join(d.name, name), nil
}

// Stat describes a file without opening it.
func (d *Dir) Stat(name string) (fs.FileInfo, error) {
	return d.walk(name, false)
}

// Path returns the absolute path of a validated relative name, for facilities
// such as file watchers that only take paths.
func (d *Dir) Path(name string) (string, error) {
	if err := security.ValidateRelativePath(name); err != nil {
		return "", err
	}
	return filepath.Join(d.name, filepath.FromSlash(name)), nil
}

// walk checks every existing component of name and reports whether the whole
// path exists. No component may be a symbolic link, and all but the last must be
// directories. With create set, missing parents are made.
func (d *Dir) walk(name string, create bool) (fs.FileInfo, error) {
	if err := security.ValidateRelativePath(name); err != nil {
		return nil, err
	}
	segments := strings.Split(name, "/")
	var current string
	for i, segment := range segments {
		current = path.Join(current, segment)
		last := i == len(segments)-1
		info, err := d.root.Lstat(current)
		if errors.Is(err, fs.ErrNotExist) && create && !last {
			if err = d.root.Mkdir(current, dirMode); err == nil || errors.Is(err, fs.ErrExist) {
				info, err = d.root.Lstat(current)
			}
		}
		if err != nil {
			if create && last && errors.Is(err, fs.ErrNotExist) {
				return nil, nil
			}
			return nil, fmt.Errorf("datadir: %w", err)
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return nil, ErrSymlink
		}
		if !last && !info.IsDir() {
			return nil, fmt.Errorf("datadir: %w: parent is not a directory", ErrNotRegular)
		}
		if last {
			return info, nil
		}
	}
	return nil, security.ErrUnsafePath // unreachable for a validated path
}

// Create writes a new file. It fails with fs.ErrExist if anything is already
// there, and leaves nothing behind if writing fails.
func (d *Dir) Create(name string, data []byte) error {
	if _, err := d.walk(name, true); err != nil {
		return err
	}
	// O_EXCL makes the existence check and the creation one step, and refuses a
	// symbolic link as the final component.
	file, err := d.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fileMode)
	if err != nil {
		return fmt.Errorf("datadir: create: %w", err)
	}
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if err = errors.Join(err, file.Close()); err != nil {
		return errors.Join(fmt.Errorf("datadir: write: %w", err), d.root.Remove(name))
	}
	return nil
}

// Replace atomically writes one of DSF's own records. It is refused outside
// ManifestDir.
func (d *Dir) Replace(name string, data []byte) error {
	if !strings.HasPrefix(name, ManifestDir+"/") {
		return ErrForbidden
	}
	temporary := name + security.NewID(".tmp-")
	if err := d.Create(temporary, data); err != nil {
		return err
	}
	if err := d.root.Rename(temporary, name); err != nil {
		return errors.Join(fmt.Errorf("datadir: replace: %w", err), d.root.Remove(temporary))
	}
	return nil
}

// OpenFile opens a regular file for reading.
func (d *Dir) OpenFile(name string) (*os.File, error) {
	before, err := d.walk(name, false)
	if err != nil {
		return nil, err
	}
	// Checked before opening: opening a named pipe would block.
	if !before.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	file, err := d.root.Open(name)
	if err != nil {
		return nil, fmt.Errorf("datadir: open: %w", err)
	}
	after, err := file.Stat()
	if err == nil && !os.SameFile(before, after) {
		err = errors.New("file changed while being opened")
	}
	if err != nil {
		return nil, errors.Join(fmt.Errorf("datadir: open: %w", err), file.Close())
	}
	return file, nil
}

// Read returns the content of a file of at most limit bytes.
func (d *Dir) Read(name string, limit int64) ([]byte, error) {
	file, err := d.OpenFile(name)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err = errors.Join(err, file.Close()); err != nil {
		return nil, fmt.Errorf("datadir: read: %w", err)
	}
	if int64(len(data)) > limit {
		return nil, ErrTooLarge
	}
	return data, nil
}

// Remove deletes one generated decoy or manifest. It exists to undo a failed
// creation; DSF never removes anything outside its two directories.
func (d *Dir) Remove(name string) error {
	if !strings.HasPrefix(name, DecoyDir+"/") && !strings.HasPrefix(name, ManifestDir+"/") {
		return ErrForbidden
	}
	info, err := d.walk(name, false)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return ErrNotRegular
	}
	if err := d.root.Remove(name); err != nil {
		return fmt.Errorf("datadir: remove: %w", err)
	}
	return nil
}

// RemoveEmptyDirs removes name and its parents below DecoyDir while they are
// empty. A directory that holds anything is left alone.
func (d *Dir) RemoveEmptyDirs(name string) {
	for strings.HasPrefix(name, DecoyDir+"/") {
		info, err := d.walk(name, false)
		if err != nil || !info.IsDir() || d.root.Remove(name) != nil {
			return
		}
		name = path.Dir(name)
	}
}

// Names lists up to limit entry names of a directory, sorted. A missing
// directory is empty.
func (d *Dir) Names(name string, limit int) ([]string, error) {
	info, err := d.walk(name, false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("datadir: %w: not a directory", ErrNotRegular)
	}
	entries, err := fs.ReadDir(d.root.FS(), name)
	if err != nil {
		return nil, fmt.Errorf("datadir: list: %w", err)
	}
	if len(entries) > limit {
		return nil, fmt.Errorf("datadir: more than %d entries", limit)
	}
	names := make([]string, len(entries))
	for i, entry := range entries {
		names[i] = entry.Name()
	}
	slices.Sort(names)
	return names, nil
}

// Usage returns the total size of the regular files in the directory, apart
// from StateDir and RunDir. Symbolic links are counted as nothing and never
// followed.
func (d *Dir) Usage() (int64, error) {
	var total int64
	var count int
	err := fs.WalkDir(d.root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() && (name == StateDir || name == RunDir) {
			return fs.SkipDir
		}
		if count++; count > maxEntries {
			return errors.New("too many entries")
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		total += info.Size()
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("datadir: measure: %w", err)
	}
	return total, nil
}
