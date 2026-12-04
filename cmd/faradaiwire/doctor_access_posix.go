//go:build !windows

package main

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// checkDirWritableReadOnly verifies that dir (or its deepest existing ancestor)
// is a writable, searchable directory without creating directories or probe files.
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
			if accErr := unix.Access(cur, unix.W_OK|unix.X_OK); accErr != nil {
				return fmt.Errorf("%q is not writable: %w", cur, accErr)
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
