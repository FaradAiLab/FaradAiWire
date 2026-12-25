package mcpstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/FaradAiLab/FaradAiWire/internal/revision"
)

// stageLocal copies a local binary or multi-file script directory into versionDir using Go 1.25
// os.Root containment (rejecting symlinks that escape the source directory and never hard-linking
// user paths). Computes a streaming SHA-256 or deterministic sorted tree-manifest SHA-256.
func (s *Store) stageLocal(_ context.Context, req revision.StageArtifactRequest, versionDir string) (*revision.StagedArtifact, error) {
	srcPath := strings.TrimSpace(req.BinaryPath)
	if srcPath == "" {
		return nil, fmt.Errorf("local binary_path is required")
	}
	absSrc, err := filepath.Abs(srcPath)
	if err != nil {
		return nil, fmt.Errorf("resolve local path: %w", err)
	}
	info, err := os.Lstat(absSrc)
	if err != nil {
		return nil, fmt.Errorf("stat local path %q: %w", absSrc, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: top-level local source %q is a symlink", ErrSymlinkEscape, absSrc)
	}

	if !info.IsDir() {
		dstName := filepath.Base(absSrc)
		dstPath := filepath.Join(versionDir, dstName)
		digest, err := copyFileAndHash(absSrc, dstPath, info.Mode().Perm())
		if err != nil {
			return nil, fmt.Errorf("copy local binary: %w", err)
		}
		// Write immutable manifest marker for VerifyLocalArtifactDigest
		_ = os.WriteFile(filepath.Join(versionDir, ".faradaiwire-artifact.sha256"), []byte(digest+"\n"), 0o400)
		return &revision.StagedArtifact{
			ArtifactKind:       "local",
			PackageName:        dstName,
			PinnedVersion:      "sha256:" + digest[:12],
			ArtifactDigest:     digest,
			ArtifactDir:        versionDir,
			ResolvedEntrypoint: dstPath,
			LaunchSpec: &revision.LaunchSpec{
				Type:               "stdio",
				Command:            dstPath,
				BaseArgs:           append([]string(nil), req.ExtraArgs...),
				ArtifactDir:        versionDir,
				ResolvedEntrypoint: dstPath,
			},
		}, nil
	}

	// Directory copy strictly contained under Go 1.25 os.Root (rejects symlink escapes like /etc/passwd)
	srcRoot, err := os.OpenRoot(absSrc)
	if err != nil {
		return nil, fmt.Errorf("open os.Root on local directory: %w", err)
	}
	defer srcRoot.Close()

	if err := copyDirectoryWithRoot(srcRoot, absSrc, versionDir, s.maxArtifactBytes); err != nil {
		return nil, err
	}

	digest, err := ComputeTreeManifestDigest(versionDir)
	if err != nil {
		return nil, fmt.Errorf("compute tree manifest digest: %w", err)
	}

	return &revision.StagedArtifact{
		ArtifactKind:       "local",
		PackageName:        filepath.Base(absSrc),
		PinnedVersion:      "sha256:" + digest[:12],
		ArtifactDigest:     digest,
		ArtifactDir:        versionDir,
		ResolvedEntrypoint: versionDir,
		LaunchSpec: &revision.LaunchSpec{
			Type:               "stdio",
			Command:            versionDir,
			BaseArgs:           append([]string(nil), req.ExtraArgs...),
			ArtifactDir:        versionDir,
			ResolvedEntrypoint: versionDir,
		},
	}, nil
}

func copyDirectoryWithRoot(srcRoot *os.Root, absSrc, dstDir string, maxBytes int64) error {
	var totalBytes int64
	return filepath.WalkDir(absSrc, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(absSrc, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		// Reject ALL symlinks inside staged local directories (prevents /etc/passwd exfil or escape)
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink %q inside local source directory is forbidden", ErrSymlinkEscape, rel)
		}
		dstPath := filepath.Join(dstDir, rel)
		if d.IsDir() {
			return os.MkdirAll(dstPath, 0o700)
		}

		// Open strictly through Go 1.25 os.Root to guarantee zero path/symlink escape
		inFile, err := srcRoot.Open(rel)
		if err != nil {
			return fmt.Errorf("%w: failed os.Root open for %q: %v", ErrSymlinkEscape, rel, err)
		}
		defer inFile.Close()

		info, err := inFile.Stat()
		if err != nil {
			return err
		}
		totalBytes += info.Size()
		if maxBytes > 0 && totalBytes > maxBytes {
			return fmt.Errorf("%w: exceeded %d bytes", ErrArtifactSizeExceeded, maxBytes)
		}

		if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
			return err
		}
		perm := os.FileMode(0o600)
		if info.Mode()&0o100 != 0 {
			perm = 0o700
		}
		outFile, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(outFile, inFile)
		closeErr := outFile.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	})
}

func copyFileAndHash(src, dst string, srcPerm fs.FileMode) (string, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()

	perm := os.FileMode(0o600)
	if srcPerm&0o100 != 0 {
		perm = 0o700
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(out, h), in)
	closeErr := out.Close()
	if copyErr != nil {
		return "", copyErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ComputeTreeManifestDigest computes a deterministic sorted SHA-256 manifest digest across every
// regular file inside rootDir (ignoring internal .faradaiwire-artifact.sha256 marker).
func ComputeTreeManifestDigest(rootDir string) (string, error) {
	type fileEntry struct {
		rel  string
		hash string
	}
	var entries []fileEntry

	err := filepath.WalkDir(rootDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		rel, err := filepath.Rel(rootDir, p)
		if err != nil {
			return err
		}
		if filepath.Base(rel) == ".faradaiwire-artifact.sha256" {
			return nil
		}
		h, err := HashFileSHA256(p)
		if err != nil {
			return err
		}
		entries = append(entries, fileEntry{rel: filepath.ToSlash(rel), hash: h})
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].rel < entries[j].rel })

	manifestHash := sha256.New()
	for _, e := range entries {
		_, _ = fmt.Fprintf(manifestHash, "%s %s\n", e.hash, e.rel)
	}
	return hex.EncodeToString(manifestHash.Sum(nil)), nil
}

// VerifyLocalArtifactDigest verifies either a single local binary or a multi-file directory against
// expectedDigest immediately before exec (fail-closed on any byte modification).
func VerifyLocalArtifactDigest(targetPath, expectedDigest string) error {
	expected := strings.TrimSpace(expectedDigest)
	if expected == "" {
		return nil
	}
	info, err := os.Stat(targetPath)
	if err != nil {
		return fmt.Errorf("%w: stat %q failed: %v", ErrArtifactIntegrityMismatch, targetPath, err)
	}
	var actual string
	if info.IsDir() {
		actual, err = ComputeTreeManifestDigest(targetPath)
	} else {
		actual, err = HashFileSHA256(targetPath)
	}
	if err != nil {
		return fmt.Errorf("%w: hash %q failed: %v", ErrArtifactIntegrityMismatch, targetPath, err)
	}
	if actual != expected {
		return fmt.Errorf("%w: expected %s, got %s", ErrArtifactIntegrityMismatch, expected, actual)
	}
	return nil
}
