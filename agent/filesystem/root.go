package filesystem

import "io/fs"

// Stater describes files below the data directory without opening them;
// *datadir.Dir is one.
type Stater interface {
	Stat(name string) (fs.FileInfo, error)
}

// Root is what a platform watcher needs of the data directory.
type Root interface {
	Stater
	// Path returns the absolute path of a name below the directory.
	Path(name string) (string, error)
}
