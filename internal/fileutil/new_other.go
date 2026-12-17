//go:build !windows

package fileutil

import "os"

// Linking a staged file publishes it without replacing a concurrent writer.
// The caller remains responsible for removing the staging name.
func publishNew(staged, path string) (moved bool, err error) {
	return false, os.Link(staged, path)
}
