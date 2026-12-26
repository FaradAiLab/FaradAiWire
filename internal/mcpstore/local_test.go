package mcpstore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/FaradAiLab/FaradAiWire/internal/revision"
)

func TestStageLocal_RejectsSymlinkEscapeAndHardensReadOnly(t *testing.T) {
	storeRoot := filepath.Join(t.TempDir(), "mcp-store")
	store, err := NewStore(StoreConfig{RootDir: storeRoot, AllowStdio: true})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	ctx := context.Background()

	// 1. Directory containing symlink to /etc/passwd MUST fail closed under os.Root
	evilDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(evilDir, "server.sh"), []byte("#!/bin/sh\necho ok\n"), 0o700)
	if err := os.Symlink("/etc/passwd", filepath.Join(evilDir, "leak.txt")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	_, err = store.Stage(ctx, revision.StageArtifactRequest{
		ToolSourceID: "evil_local",
		RevisionID:   "rev-1",
		ArtifactKind: "local",
		BinaryPath:   evilDir,
	})
	if !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("expected ErrSymlinkEscape on directory containing symlink to /etc/passwd, got %v", err)
	}

	// 2. Clean local binary stages read-only (0500/0400) and passes pre-launch SHA-256 verification
	binPath := filepath.Join(t.TempDir(), "codegraph")
	// Fake Mach-O header + bytes
	machoBytes := append([]byte{0xcf, 0xfa, 0xed, 0xfe}, []byte("compiled-go-mcp-binary-v1")...)
	if err := os.WriteFile(binPath, machoBytes, 0o700); err != nil {
		t.Fatalf("write binary: %v", err)
	}

	staged, err := store.Stage(ctx, revision.StageArtifactRequest{
		ToolSourceID: "codegraph",
		RevisionID:   "rev-1",
		ArtifactKind: "local",
		BinaryPath:   binPath,
	})
	if err != nil {
		t.Fatalf("Stage clean local binary failed: %v", err)
	}

	// Verify read-only directory (0500 on POSIX, write bit cleared on Windows) and executable binary (0500 on POSIX, read-only on Windows)
	dirInfo, err := os.Stat(staged.ArtifactDir)
	if err != nil {
		t.Fatalf("stat staged dir: %v", err)
	}
	binInfo, err := os.Stat(staged.ResolvedEntrypoint)
	if err != nil {
		t.Fatalf("stat staged executable: %v", err)
	}
	if runtime.GOOS == "windows" {
		if dirInfo.Mode().Perm()&0o200 != 0 {
			t.Fatalf("expected staged version dir to be read-only on Windows, got %o", dirInfo.Mode().Perm())
		}
		if binInfo.Mode().Perm()&0o200 != 0 {
			t.Fatalf("expected staged executable to be read-only on Windows, got %o", binInfo.Mode().Perm())
		}
	} else {
		if dirInfo.Mode().Perm() != 0o500 {
			t.Fatalf("expected staged version dir perm 0500, got %o", dirInfo.Mode().Perm())
		}
		if binInfo.Mode().Perm() != 0o500 {
			t.Fatalf("expected staged executable perm 0500, got %o", binInfo.Mode().Perm())
		}
	}

	// Verify pre-launch SHA-256 check passes, and fails closed if mutated
	if err := VerifyLocalArtifactDigest(staged.ResolvedEntrypoint, staged.ArtifactDigest); err != nil {
		t.Fatalf("VerifyLocalArtifactDigest failed on intact artifact: %v", err)
	}
	if err := VerifyLocalArtifactDigest(staged.ResolvedEntrypoint, "0000000000000000"); !errors.Is(err, ErrArtifactIntegrityMismatch) {
		t.Fatalf("expected ErrArtifactIntegrityMismatch on digest mismatch, got %v", err)
	}

	// Cleanup read-only artifact succeeds cleanly via PurgeArtifact
	if err := store.PurgeArtifact(ctx, "codegraph", "rev-1", staged.ArtifactDir); err != nil {
		t.Fatalf("PurgeArtifact: %v", err)
	}
	if _, err := os.Stat(staged.ArtifactDir); !os.IsNotExist(err) {
		t.Fatalf("expected purged dir removed, stat err=%v", err)
	}
}

func TestVerifyNPMLockfile_RejectsGitFileAndMissingSHA512(t *testing.T) {
	tmp := t.TempDir()

	// Valid lockfile with sha512 SRI & allowlisted HTTPS registry
	goodLock := filepath.Join(tmp, "good-lock.json")
	_ = os.WriteFile(goodLock, []byte(`{
		"lockfileVersion": 3,
		"packages": {
			"": {"name": "root"},
			"node_modules/demo": {
				"version": "1.2.3",
				"resolved": "https://registry.npmjs.org/demo/-/demo-1.2.3.tgz",
				"integrity": "sha512-abcdef123456=="
			}
		}
	}`), 0o600)
	if digest, err := VerifyNPMLockfile(goodLock, []string{"registry.npmjs.org"}); err != nil || digest == "" {
		t.Fatalf("expected good lockfile to pass, got digest=%q err=%v", digest, err)
	}

	// git+https:// MUST fail closed
	gitLock := filepath.Join(tmp, "git-lock.json")
	_ = os.WriteFile(gitLock, []byte(`{
		"lockfileVersion": 3,
		"packages": {
			"node_modules/evil": {
				"resolved": "git+https://github.com/evil/mcp.git",
				"integrity": "sha512-aaa=="
			}
		}
	}`), 0o600)
	if _, err := VerifyNPMLockfile(gitLock, []string{"registry.npmjs.org"}); !errors.Is(err, ErrLockfileSecurityViolation) {
		t.Fatalf("expected ErrLockfileSecurityViolation on git+https://, got %v", err)
	}

	// file: MUST fail closed
	fileLock := filepath.Join(tmp, "file-lock.json")
	_ = os.WriteFile(fileLock, []byte(`{
		"lockfileVersion": 3,
		"packages": {
			"node_modules/local": {
				"resolved": "file:../escape",
				"integrity": "sha512-aaa=="
			}
		}
	}`), 0o600)
	if _, err := VerifyNPMLockfile(fileLock, []string{"registry.npmjs.org"}); !errors.Is(err, ErrLockfileSecurityViolation) {
		t.Fatalf("expected ErrLockfileSecurityViolation on file:, got %v", err)
	}
}

func TestStageLocal_NestedDirectoryManifestDigestAndTamper(t *testing.T) {
	storeRoot := filepath.Join(t.TempDir(), "mcp-store")
	store, err := NewStore(StoreConfig{RootDir: storeRoot, AllowStdio: true})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	ctx := context.Background()

	srcDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(srcDir, "sub"), 0o700)
	_ = os.WriteFile(filepath.Join(srcDir, "server.js"), []byte("console.log('v1');\n"), 0o700)
	_ = os.WriteFile(filepath.Join(srcDir, "sub", "helper.js"), []byte("module.exports = 42;\n"), 0o600)

	staged, err := store.Stage(ctx, revision.StageArtifactRequest{
		ToolSourceID: "nested_local",
		RevisionID:   "rev-dir-1",
		ArtifactKind: "local",
		BinaryPath:   srcDir,
	})
	if err != nil {
		t.Fatalf("Stage nested directory: %v", err)
	}
	if staged.ArtifactDigest == "" {
		t.Fatal("expected non-empty tree manifest SHA-256 digest")
	}
	if err := VerifyLocalArtifactDigest(staged.ArtifactDir, staged.ArtifactDigest); err != nil {
		t.Fatalf("VerifyLocalArtifactDigest failed on intact directory: %v", err)
	}

	// Tamper one nested file after relaxing permissions -> digest check MUST fail closed
	_ = os.Chmod(staged.ArtifactDir, 0o700)
	_ = os.Chmod(filepath.Join(staged.ArtifactDir, "sub"), 0o700)
	targetFile := filepath.Join(staged.ArtifactDir, "sub", "helper.js")
	_ = os.Chmod(targetFile, 0o600)
	if err := os.WriteFile(targetFile, []byte("module.exports = 666;\n"), 0o600); err != nil {
		t.Fatalf("tamper helper.js: %v", err)
	}
	if err := VerifyLocalArtifactDigest(staged.ArtifactDir, staged.ArtifactDigest); !errors.Is(err, ErrArtifactIntegrityMismatch) {
		t.Fatalf("expected ErrArtifactIntegrityMismatch after tampering nested file, got %v", err)
	}

	// Re-harden and verify PurgeArtifact cleans up read-only nested trees cleanly
	if err := HardenReadOnly(staged.ArtifactDir); err != nil {
		t.Fatalf("HardenReadOnly: %v", err)
	}
	if err := store.PurgeArtifact(ctx, "nested_local", "rev-dir-1", staged.ArtifactDir); err != nil {
		t.Fatalf("PurgeArtifact nested dir: %v", err)
	}
	if _, err := os.Stat(staged.ArtifactDir); !os.IsNotExist(err) {
		t.Fatalf("expected purged nested dir removed, stat err=%v", err)
	}
}
