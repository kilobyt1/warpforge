//go:build !windows

package fileutil

import "os"

func publishNew(src, dst string) error {
	return os.Link(src, dst)
}
