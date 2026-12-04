//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
)

// checkDirWritableReadOnly verifies that dir (or its deepest existing ancestor)
// is a directory without mutating the filesystem when dir does not yet exist.
func checkDirWritableReadOnly(dir string) error {
	cleaned := filepath.Clean(dir)
	if cleaned == "" || cleaned == "." {
		wd, err := os.Getwd()
		if err != nil {
			return err
		}
		cleaned = wd
	}

	cur := cleaned
	for {
		info, err := os.Stat(cur)
		if err == nil {
			if !info.IsDir() {
				return fmt.Errorf("%q is not a directory", cur)
			}
			// Check read-only attribute on Windows
			if info.Mode().Perm()&0200 == 0 {
				return fmt.Errorf("%q lacks write permission", cur)
			}
			return nil
		}
		if !os.IsNotExist(err) {
			return err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return err
		}
		cur = parent
	}
}
