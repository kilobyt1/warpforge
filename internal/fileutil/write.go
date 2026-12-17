// Package fileutil handles publication of local configuration files.
package fileutil

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// CheckTarget rejects special files, links and missing parent directories before an
// operation with external side effects. WriteFile and CreateFile check again.
func CheckTarget(path string, overwrite bool) error {
	if strings.TrimSpace(path) == "" || strings.ContainsAny(path, "\x00\r\n") || os.IsPathSeparator(path[len(path)-1]) {
		return fmt.Errorf("invalid file name")
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s: expected a regular file, not a link or directory", path)
		}
		if !overwrite {
			return &os.PathError{Op: "create", Path: path, Err: fs.ErrExist}
		}
		if info.Mode().Perm()&0222 == 0 {
			return &os.PathError{Op: "replace", Path: path, Err: fs.ErrPermission}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(path)
	if d, err := os.Stat(dir); err != nil {
		return err
	} else if !d.IsDir() {
		return fmt.Errorf("%s: not a directory", dir)
	}
	return nil
}

// WriteFile stages the complete contents in the destination directory. Never
// truncate the previous account or configuration if writing to disk fails.
func WriteFile(path string, data []byte, mode os.FileMode) error {
	return publish(path, data, mode, true)
}

// CreateFile publishes without replacing a file that appeared after preflight.
func CreateFile(path string, data []byte, mode os.FileMode) error {
	return publish(path, data, mode, false)
}

func publish(path string, data []byte, mode os.FileMode, overwrite bool) (err error) {
	if err = CheckTarget(path, overwrite); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".warpforge-*.tmp")
	if err != nil {
		return err
	}
	staged := f.Name()
	defer func() {
		if staged != "" {
			if cleanup := os.Remove(staged); cleanup != nil && !errors.Is(cleanup, fs.ErrNotExist) {
				err = errors.Join(err, cleanup)
			}
		}
	}()
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(mode.Perm())
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if overwrite {
		err = os.Rename(staged, path)
	} else {
		var moved bool
		moved, err = publishNew(staged, path)
		if !moved {
			return err
		}
	}
	if err == nil {
		staged = ""
	}
	return err
}
