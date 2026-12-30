// Package durable writes files that survive a crash or power cut.
package durable

import (
	"os"
	"path/filepath"
	"runtime"
)

// WriteFile replaces path with data so that, after a crash at any moment,
// the file holds either its old contents or all of data, never a partial
// or empty file:
//  1. write data to path.tmp and flush it to disk,
//  2. rename path.tmp over path (atomic: readers see old or new),
//  3. flush the directory, so the rename itself is on disk.
func WriteFile(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	os.Remove(tmp) // a leftover from a crash could carry other permissions
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return SyncDir(filepath.Dir(path))
}

// SyncDir flushes a directory, making the names created or renamed in it
// durable. Windows has no way to do this, so there it does nothing.
func SyncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
