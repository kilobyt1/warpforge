// Package fileutil handles safe config saving and automatic non-conflicting naming.
package fileutil

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// ValidatePath rejects empty names, NUL/newlines, and trailing path separators.
func ValidatePath(path string) (string, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" || strings.ContainsAny(trimmed, "\x00\r\n") || os.IsPathSeparator(trimmed[len(trimmed)-1]) {
		return "", errors.New("invalid file path")
	}
	dir := filepath.Dir(trimmed)
	info, err := os.Stat(dir)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%s: not a directory", dir)
	}
	return trimmed, nil
}

// ResolveSavePath returns path unchanged when overwrite is true or path does not exist.
// Otherwise it tries <name>-1<ext>, <name>-2<ext>, ... so AmneziaWG tunnel names stay valid.
func ResolveSavePath(path string, overwrite bool) (string, error) {
	clean, err := ValidatePath(path)
	if err != nil {
		return "", err
	}
	info, err := os.Lstat(clean)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return clean, nil
		}
		return "", err
	}
	if overwrite {
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("%s: expected a regular file", clean)
		}
		return clean, nil
	}

	dir := filepath.Dir(clean)
	base := filepath.Base(clean)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	if stem == "" {
		stem = "awg-warp"
	}

	for n := 1; n <= 9999; n++ {
		candidate := filepath.Join(dir, fmt.Sprintf("%s-%d%s", stem, n, ext))
		if _, cerr := os.Lstat(candidate); errors.Is(cerr, fs.ErrNotExist) {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("too many existing numbered files for %s", clean)
}

// WriteFileAtomic writes data via a temporary file in the same directory before renaming.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) (err error) {
	return publish(path, data, mode, true)
}

func CreatePrivate(path string, data []byte) error {
	return publish(path, data, 0600, false)
}

func CheckOutput(path, account string) error {
	dst, err := ValidatePath(path)
	if err != nil || strings.TrimSpace(account) == "" {
		return err
	}
	abs, err := filepath.Abs(dst)
	if err != nil {
		return err
	}
	src, err := filepath.Abs(strings.TrimSpace(account))
	if err != nil {
		return err
	}
	a, _ := os.Stat(abs)
	for _, protected := range []string{src, src + ".pending"} {
		b, _ := os.Stat(protected)
		if abs == protected || (runtime.GOOS == "windows" && strings.EqualFold(abs, protected)) ||
			(a != nil && b != nil && os.SameFile(a, b)) {
			return errors.New("output conflicts with account or recovery file")
		}
	}
	return nil
}

func SaveConfig(path, account string, overwrite bool, data []byte) (string, error) {
	if err := CheckOutput(path, account); err != nil {
		return "", err
	}
	for {
		dest, err := ResolveSavePath(path, overwrite)
		if err != nil {
			return "", err
		}
		if err := CheckOutput(dest, account); err != nil {
			return "", err
		}
		err = publish(dest, data, 0600, overwrite)
		if !overwrite && errors.Is(err, fs.ErrExist) {
			continue
		}
		return dest, err
	}
}

func publish(path string, data []byte, mode os.FileMode, replace bool) (err error) {
	clean, err := ValidatePath(path)
	if err != nil {
		return err
	}
	if info, serr := os.Lstat(clean); serr == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("%s: expected a regular file", clean)
	}

	f, err := os.CreateTemp(filepath.Dir(clean), ".warpforge-*.tmp")
	if err != nil {
		return err
	}
	staged := f.Name()
	defer func() {
		if staged != "" {
			if cerr := os.Remove(staged); cerr != nil && !errors.Is(cerr, fs.ErrNotExist) {
				err = errors.Join(err, cerr)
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
	if !replace {
		// Publish only if the destination is still free, even across processes.
		return publishNew(staged, clean)
	}
	if err = os.Rename(staged, clean); err != nil {
		return err
	}
	staged = ""
	return nil
}
