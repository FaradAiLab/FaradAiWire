//go:build windows

package auth

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// acquireKeystoreFileLock acquires an exclusive inter-process advisory lock on
// <filePath>.lock so concurrent CLI rotations and daemon flushes serialize safely.
func acquireKeystoreFileLock(filePath string) (func(), error) {
	lockPath := filePath + ".lock"
	if err := os.MkdirAll(filepath.Dir(lockPath), 0700); err != nil {
		return nil, fmt.Errorf("create keystore lock dir: %w", err)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("open keystore lock file %s: %w", lockPath, err)
	}
	var ol windows.Overlapped
	if err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ol); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("acquire keystore file lock %s: %w", lockPath, err)
	}
	return func() {
		var unlockOl windows.Overlapped
		_ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &unlockOl)
		_ = f.Close()
	}, nil
}
