//go:build !windows

package auth

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// acquireKeystoreFileLock acquires an exclusive inter-process advisory lock on
// <filePath>.lock so concurrent CLI rotations and daemon flushes serialize safely.
func acquireKeystoreFileLock(filePath string) (func(), error) {
	lockPath := filePath + ".lock"
	if err := os.MkdirAll(filepath.Dir(lockPath), 0700); err != nil {
		return nil, fmt.Errorf("create keystore lock dir: %w", err)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, fmt.Errorf("open keystore lock file %s: %w", lockPath, err)
	}
	if info, statErr := f.Stat(); statErr != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		if statErr != nil {
			return nil, fmt.Errorf("stat keystore lock file %s: %w", lockPath, statErr)
		}
		return nil, fmt.Errorf("keystore lock file %s is not a regular file", lockPath)
	}
	for {
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			_ = f.Close()
			return nil, fmt.Errorf("acquire keystore flock %s: %w", lockPath, err)
		}
		break
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
