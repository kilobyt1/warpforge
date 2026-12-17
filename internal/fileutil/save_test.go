package fileutil

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestConcurrentExport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profile.conf")
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := SaveConfig(path, "", false, []byte(fmt.Sprint(i)))
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	files, _ := filepath.Glob(filepath.Join(filepath.Dir(path), "*.conf"))
	seen := map[string]bool{}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		seen[string(data)] = true
	}
	if len(seen) != 12 {
		t.Fatalf("only %d distinct profiles", len(seen))
	}
}

func TestProtectAccountAlias(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cache.json")
	if err := os.WriteFile(path, []byte("account"), 0600); err != nil {
		t.Fatal(err)
	}
	alias := dir + "/./cache.json"
	if runtime.GOOS == "windows" {
		alias = strings.ToUpper(alias)
	}
	if _, err := SaveConfig(alias, path, true, []byte("config")); err == nil {
		t.Fatal("allowed account overwrite")
	}
}
