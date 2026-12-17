package fileutil

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

func TestPublish(t *testing.T) {
	d := t.TempDir()
	dest := filepath.Join(d, "local.conf")
	if err := CreateFile(dest, []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := CreateFile(dest, []byte("second"), 0600); !errors.Is(err, os.ErrExist) {
		t.Fatalf("unexpected replacement: %v", err)
	}
	check := func(want string) {
		t.Helper()
		b, err := os.ReadFile(dest)
		if err != nil || string(b) != want {
			t.Fatal("bad file contents")
		}
		if info, err := os.Stat(dest); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
			t.Fatal("bad private file mode")
		}
		if list, _ := os.ReadDir(d); len(list) != 1 {
			t.Fatal("temporary file left behind")
		}
	}
	check("first")
	if err := WriteFile(dest, []byte("updated"), 0600); err != nil {
		t.Fatal(err)
	}
	check("updated")
	for _, path := range []string{"", " ", d, filepath.Join(d, "missing", "test")} {
		if err := WriteFile(path, nil, 0600); err == nil {
			t.Errorf("unexpected write to %q", path)
		}
	}
	link := filepath.Join(d, "link")
	if err := os.Symlink(dest, link); err == nil && WriteFile(link, nil, 0600) == nil {
		t.Error("followed symlink")
	}
}

func TestConcurrentPublish(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "result")
	const writers = 12
	results := make(chan error, writers)
	var wg sync.WaitGroup
	for i := range writers {
		wg.Go(func() {
			results <- CreateFile(dest, []byte{byte(i)}, 0600)
		})
	}
	wg.Wait()
	close(results)
	success := 0
	for err := range results {
		if err == nil {
			success++
		} else if !errors.Is(err, os.ErrExist) {
			t.Error(err)
		}
	}
	if success != 1 {
		t.Fatalf("expected one successful writer, got %d", success)
	}
	if files, err := os.ReadDir(filepath.Dir(dest)); err != nil || len(files) != 1 {
		t.Fatal("failed to clean up staging files")
	}
}
