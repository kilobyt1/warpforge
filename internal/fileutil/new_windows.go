package fileutil

import (
	"os"

	"golang.org/x/sys/windows"
)

// MoveFile refuses to replace an existing target and works on exFAT too.
func publishNew(staged, path string) (moved bool, err error) {
	from, err := windows.UTF16PtrFromString(staged)
	if err != nil {
		return false, err
	}
	to, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, err
	}
	if err := windows.MoveFile(from, to); err != nil {
		return false, &os.LinkError{Op: "move", Old: staged, New: path, Err: err}
	}
	return true, nil
}
