package mcpstore

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/FaradAiLab/FaradAiWire/internal/mcpprobe"
	"github.com/FaradAiLab/FaradAiWire/internal/pathguard"
	"github.com/FaradAiLab/FaradAiWire/internal/revision"
	"github.com/FaradAiLab/FaradAiWire/internal/transport"
)

const (
	// DefaultMaxArtifactBytes caps total extracted size of a single staged stdio revision on disk.
	DefaultMaxArtifactBytes int64 = 512 << 20 // 512 MiB
)

var (
	// ErrInvalidVersionSpec indicates a floating or non-exact version range was supplied.
	ErrInvalidVersionSpec = errors.New("invalid or unpinned package version specification")
	// ErrLockfileSecurityViolation indicates a lockfile failed SRI SHA-512 or registry allowlist verification.
	ErrLockfileSecurityViolation = errors.New("npm lockfile security verification failed")
	// ErrSdistBuildBlocked indicates a Python source distribution build was rejected fail-closed.
	ErrSdistBuildBlocked = errors.New("SDIST_BUILD_BLOCKED: Python source distributions (sdist) are forbidden; wheel-only required")
	// ErrSymlinkEscape indicates a symlink or path traversal escaped the staged artifact root.
	ErrSymlinkEscape = errors.New("symlink or path escaped os.Root containment boundary")
	// ErrArtifactIntegrityMismatch indicates pre-launch SHA-256 verification failed.
	ErrArtifactIntegrityMismatch = errors.New("staged artifact SHA-256 integrity verification failed")
	// ErrArtifactSizeExceeded indicates the staged directory exceeded disk size ceilings.
	ErrArtifactSizeExceeded = errors.New("staged artifact exceeded maximum allowed disk size")
)

// StoreConfig configures the isolated $FARADAI_WIRE_HOME/mcp-store/ manager.
type StoreConfig struct {
	RootDir          string
	MaxArtifactBytes int64
	SSRFOptions      transport.SafeTransportOptions
	AllowedNPMHosts  []string
	AllowedPyPIHosts []string
	AllowStdio       bool
}

// Store implements revision.ArtifactStager for zero-exec npm, PyPI/uv, and local binary/script staging.
type Store struct {
	rootDir          string
	maxArtifactBytes int64
	ssrfOpts         transport.SafeTransportOptions
	allowedNPMHosts  []string
	allowedPyPIHosts []string
	allowStdio       bool
	sandbox          mcpprobe.ProbeSandbox
	probeFn          ProbeFunc
}

var _ revision.ArtifactStager = (*Store)(nil)

// NewStore creates a hardened mcp-store manager rooted at cfg.RootDir.
func NewStore(cfg StoreConfig) (*Store, error) {
	root := strings.TrimSpace(cfg.RootDir)
	if root == "" {
		return nil, errors.New("mcp-store root directory is required")
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve mcp-store root: %w", err)
	}
	if err := os.MkdirAll(absRoot, 0o700); err != nil {
		return nil, fmt.Errorf("create mcp-store root: %w", err)
	}
	maxBytes := cfg.MaxArtifactBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxArtifactBytes
	}
	npmHosts := cfg.AllowedNPMHosts
	if len(npmHosts) == 0 {
		npmHosts = []string{"registry.npmjs.org"}
	}
	pypiHosts := cfg.AllowedPyPIHosts
	if len(pypiHosts) == 0 {
		pypiHosts = []string{"pypi.org", "files.pythonhosted.org"}
	}
	return &Store{
		rootDir:          absRoot,
		maxArtifactBytes: maxBytes,
		ssrfOpts:         cfg.SSRFOptions,
		allowedNPMHosts:  npmHosts,
		allowedPyPIHosts: pypiHosts,
		allowStdio:       cfg.AllowStdio,
	}, nil
}

// RootDir returns the absolute mcp-store root directory.
func (s *Store) RootDir() string {
	return s.rootDir
}

// VersionDir resolves and validates $FARADAI_WIRE_HOME/mcp-store/<tool_source_id>/versions/<rev>/
// using pathguard.ValidateSafeIdentifier and ResolveSandboxedPath.
func (s *Store) VersionDir(toolSourceID, revisionID string) (string, error) {
	if err := pathguard.ValidateSafeIdentifier(toolSourceID); err != nil {
		return "", fmt.Errorf("invalid tool_source_id: %w", err)
	}
	if err := pathguard.ValidateSafeIdentifier(revisionID); err != nil {
		return "", fmt.Errorf("invalid revision_id: %w", err)
	}
	return pathguard.ResolveSandboxedPath(s.rootDir, filepath.Join(toolSourceID, "versions", revisionID))
}

// Stage executes zero-execution artifact staging for npm, pypi, or local Tool Sources.
func (s *Store) Stage(ctx context.Context, req revision.StageArtifactRequest) (*revision.StagedArtifact, error) {
	if !s.allowStdio {
		return nil, revision.ErrStdioDisabled
	}
	verDir, err := s.VersionDir(req.ToolSourceID, req.RevisionID)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(verDir, 0o700); err != nil {
		return nil, fmt.Errorf("create version dir: %w", err)
	}

	var staged *revision.StagedArtifact
	switch strings.ToLower(strings.TrimSpace(req.ArtifactKind)) {
	case "npm":
		staged, err = s.stageNPM(ctx, req, verDir)
	case "pypi":
		staged, err = s.stagePyPI(ctx, req, verDir)
	case "local":
		staged, err = s.stageLocal(ctx, req, verDir)
	default:
		err = fmt.Errorf("unsupported stdio artifact kind %q (expected npm, pypi, or local)", req.ArtifactKind)
	}
	if err != nil {
		_ = makeWritableAndRemoveAll(verDir)
		return nil, err
	}

	if err := s.checkDiskSizeCeiling(verDir); err != nil {
		_ = makeWritableAndRemoveAll(verDir)
		return nil, err
	}
	if err := HardenReadOnly(verDir); err != nil {
		_ = makeWritableAndRemoveAll(verDir)
		return nil, fmt.Errorf("harden staged artifact read-only: %w", err)
	}
	return staged, nil
}

// PurgeArtifact safely removes a staged/rejected/pruned revision directory inside mcp-store.
func (s *Store) PurgeArtifact(_ context.Context, toolSourceID, revisionID, artifactDir string) error {
	target := artifactDir
	if target == "" {
		var err error
		target, err = s.VersionDir(toolSourceID, revisionID)
		if err != nil {
			return err
		}
	}
	cleanRoot := filepath.Clean(s.rootDir)
	cleanTarget := filepath.Clean(target)
	if !strings.HasPrefix(cleanTarget, cleanRoot+string(filepath.Separator)) {
		return fmt.Errorf("%w: refusing to purge path outside mcp-store root", ErrSymlinkEscape)
	}
	return makeWritableAndRemoveAll(cleanTarget)
}

// HardenReadOnly locks down staged artifact directories to 0500 and files to 0400 (preserving
// owner-execute 0500 on executables so offline direct launchers run without write permissions).
func HardenReadOnly(dir string) error {
	var dirs []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			dirs = append(dirs, p)
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		mode := os.FileMode(0o400)
		if info.Mode()&0o100 != 0 {
			mode = 0o500
		}
		return os.Chmod(p, mode)
	})
	if err != nil {
		return err
	}
	// Chmod directories bottom-up so child files remain accessible during traversal.
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := os.Chmod(dirs[i], 0o500); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) checkDiskSizeCeiling(dir string) error {
	var total int64
	return filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		total += info.Size()
		if total > s.maxArtifactBytes {
			return fmt.Errorf("%w: %d bytes exceeds limit %d", ErrArtifactSizeExceeded, total, s.maxArtifactBytes)
		}
		return nil
	})
}

func makeWritableAndRemoveAll(dir string) error {
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d == nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			_ = os.Chmod(p, 0o700)
		} else {
			_ = os.Chmod(p, 0o600)
		}
		return nil
	})
	return os.RemoveAll(dir)
}
