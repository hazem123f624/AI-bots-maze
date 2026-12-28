package filesystem

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path"
	"sync"
	"syscall"
	"time"

	"dsf.local/dsf/core/interaction"
)

// Directories are watched, not files, so that a deleted or replaced decoy stays
// covered.
const watchMask = syscall.IN_OPEN | syscall.IN_ACCESS | syscall.IN_MODIFY | syscall.IN_ATTRIB |
	syscall.IN_CLOSE_WRITE | syscall.IN_CREATE | syscall.IN_DELETE | syscall.IN_MOVED_FROM |
	syscall.IN_MOVED_TO | syscall.IN_DELETE_SELF | syscall.IN_MOVE_SELF | syscall.IN_ONLYDIR |
	syscall.IN_DONT_FOLLOW

// Inotify watches decoys through the Linux inotify facility, which needs no
// privileges and does not say which process acted.
type Inotify struct {
	root Root
	file *os.File // the inotify descriptor, registered with the poller
	// Lost is called, if set, when observations are known to be missing. Set it
	// before Run.
	Lost func(reason string)

	mu   sync.Mutex
	dirs map[int32]*directory
	byID map[string]int32 // directory name to watch descriptor
	size int
}

type directory struct {
	name  string           // relative to the data directory
	files map[string]*file // by file name
}

type file struct {
	resourceID string
	gone       bool // deleted or moved away, and not yet back
}

// New returns the best watcher for this platform.
func New(root Root, _ time.Duration, lost func(reason string)) (interaction.Watcher, error) {
	w, err := NewInotify(root)
	if err != nil {
		return nil, err
	}
	w.Lost = lost
	return w, nil
}

// NewInotify returns a watcher over files below root.
func NewInotify(root Root) (*Inotify, error) {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		return nil, fmt.Errorf("filesystem: inotify: %w", err)
	}
	return &Inotify{
		root: root, file: os.NewFile(uintptr(fd), "inotify"),
		dirs: make(map[int32]*directory), byID: make(map[string]int32),
	}, nil
}

// Capabilities implements interaction.Watcher. An access notification does not
// prove that content reached anyone, so it is not reported as a read.
func (w *Inotify) Capabilities() interaction.Capabilities {
	return interaction.Capabilities{
		Mechanism: "inotify",
		Actions: []interaction.Action{
			interaction.ActionOpened, interaction.ActionAccessed,
			interaction.ActionModified, interaction.ActionDeleted,
		},
	}
}

// Add implements interaction.Watcher.
func (w *Inotify) Add(targets []interaction.Target) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	var failures []error
	for _, t := range targets {
		dirName, base := path.Split(t.Path)
		dirName = path.Clean(dirName)
		wd, ok := w.byID[dirName]
		if !ok {
			var err error
			if wd, err = w.watch(dirName); err != nil {
				failures = append(failures, err)
				continue
			}
		}
		if _, ok := w.dirs[wd].files[base]; ok {
			continue
		}
		if w.size >= maxTargets {
			return ErrTooManyTargets
		}
		w.dirs[wd].files[base] = &file{resourceID: t.ResourceID}
		w.size++
	}
	return errors.Join(failures...)
}

func (w *Inotify) watch(dirName string) (int32, error) {
	// Stat refuses a path that runs through a symbolic link.
	info, err := w.root.Stat(dirName)
	if err != nil {
		return 0, fmt.Errorf("filesystem: watch %s: %w", dirName, err)
	}
	if !info.IsDir() {
		return 0, fmt.Errorf("filesystem: watch %s: not a directory", dirName)
	}
	full, err := w.root.Path(dirName)
	if err != nil {
		return 0, err
	}
	raw, err := w.file.SyscallConn()
	if err != nil {
		return 0, fmt.Errorf("filesystem: inotify: %w", err)
	}
	var wd int
	var addErr error
	if err := raw.Control(func(fd uintptr) {
		wd, addErr = syscall.InotifyAddWatch(int(fd), full, watchMask)
	}); err != nil {
		return 0, fmt.Errorf("filesystem: inotify: %w", err)
	}
	if addErr != nil {
		// ENOSPC here means fs.inotify.max_user_watches is exhausted.
		return 0, fmt.Errorf("filesystem: watch %s: %w", dirName, addErr)
	}
	w.dirs[int32(wd)] = &directory{name: dirName, files: make(map[string]*file)}
	w.byID[dirName] = int32(wd)
	return int32(wd), nil
}

// Run implements interaction.Watcher.
func (w *Inotify) Run(ctx context.Context, report func(interaction.Observation)) error {
	// A deadline in the past wakes the blocked Read.
	stop := context.AfterFunc(ctx, func() { _ = w.file.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()
	buffer := make([]byte, 64*1024)
	for {
		n, err := w.file.Read(buffer)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return fmt.Errorf("filesystem: inotify read: %w", err)
		}
		w.handle(buffer[:n], report)
	}
}

// handle decodes a buffer of inotify events.
func (w *Inotify) handle(buffer []byte, report func(interaction.Observation)) {
	for len(buffer) >= syscall.SizeofInotifyEvent {
		wd := int32(binary.NativeEndian.Uint32(buffer))
		mask := binary.NativeEndian.Uint32(buffer[4:])
		length := binary.NativeEndian.Uint32(buffer[12:])
		buffer = buffer[syscall.SizeofInotifyEvent:]
		if uint64(length) > uint64(len(buffer)) {
			return
		}
		name := buffer[:length]
		buffer = buffer[length:]
		for i, b := range name { // padded with NULs
			if b == 0 {
				name = name[:i]
				break
			}
		}
		w.dispatch(wd, mask, string(name), report)
	}
}

func (w *Inotify) dispatch(wd int32, mask uint32, name string, report func(interaction.Observation)) {
	if mask&syscall.IN_Q_OVERFLOW != 0 {
		w.lost("inotify queue overflow")
		return
	}
	w.mu.Lock()
	dir, ok := w.dirs[wd]
	if !ok {
		w.mu.Unlock()
		return
	}
	var seen []interaction.Observation
	note := func(resourceID string, action interaction.Action) {
		seen = append(seen, interaction.Observation{Origin: origin("inotify"), ResourceID: resourceID, Action: action})
	}
	var gone bool
	switch {
	case mask&(syscall.IN_DELETE_SELF|syscall.IN_MOVE_SELF|syscall.IN_UNMOUNT) != 0:
		// The whole folder went: so did every decoy in it.
		for _, f := range dir.files {
			if !f.gone {
				note(f.resourceID, interaction.ActionDeleted)
			}
		}
		gone = true
		w.size -= len(dir.files)
		delete(w.dirs, wd)
		delete(w.byID, dir.name)
	case mask&syscall.IN_ISDIR != 0:
		// Listing the folder says nothing about one decoy.
	default:
		f, ok := dir.files[name]
		if !ok {
			break
		}
		switch {
		case mask&(syscall.IN_DELETE|syscall.IN_MOVED_FROM) != 0:
			f.gone = true
			note(f.resourceID, interaction.ActionDeleted)
		case mask&(syscall.IN_MODIFY|syscall.IN_ATTRIB|syscall.IN_CLOSE_WRITE|syscall.IN_CREATE|syscall.IN_MOVED_TO) != 0:
			f.gone = false
			note(f.resourceID, interaction.ActionModified)
		case mask&syscall.IN_ACCESS != 0:
			note(f.resourceID, interaction.ActionAccessed)
		case mask&syscall.IN_OPEN != 0:
			note(f.resourceID, interaction.ActionOpened)
		}
	}
	w.mu.Unlock()
	if gone {
		w.lost("watched directory removed")
	}
	for _, o := range seen {
		report(o)
	}
}

func (w *Inotify) lost(reason string) {
	if w.Lost != nil {
		w.Lost(reason)
	}
}

// Close implements interaction.Watcher.
func (w *Inotify) Close() error {
	return w.file.Close()
}
