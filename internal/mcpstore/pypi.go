package mcpstore

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/FaradAiLab/FaradAiWire/internal/revision"
	"github.com/FaradAiLab/FaradAiWire/internal/transport"
)

var (
	exactPEP440Re = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc)[0-9]+)?(?:\.post[0-9]+)?(?:\.dev[0-9]+)?$`)
	pypiPkgNameRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$`)
)

// ValidatePyPIPackageName enforces strict PEP 508 package naming (preventing path traversal and CLI flag injection).
func ValidatePyPIPackageName(name string) error {
	n := strings.TrimSpace(name)
	if n == "" || len(n) > 128 || strings.Contains(n, "..") || !pypiPkgNameRe.MatchString(n) {
		return fmt.Errorf("%w: invalid PyPI package name %q", ErrInvalidVersionSpec, name)
	}
	return nil
}

// ValidatePinnedPyPIVersion enforces exact PEP 440 version pinning (no ranges or git/file URLs).
func ValidatePinnedPyPIVersion(ver string) error {
	v := strings.TrimSpace(ver)
	if v == "" || !exactPEP440Re.MatchString(v) {
		return fmt.Errorf("%w: PyPI version %q must be an exact PEP 440 version (e.g. 1.2.3)", ErrInvalidVersionSpec, ver)
	}
	return nil
}

// VerifyVenvIsolation verifies pyvenv.cfg has include-system-site-packages = false so the venv
// cannot inherit host-global Python packages.
func VerifyVenvIsolation(venvDir string) error {
	cfgPath := filepath.Join(venvDir, "pyvenv.cfg")
	f, err := os.Open(cfgPath)
	if err != nil {
		return fmt.Errorf("open pyvenv.cfg: %w", err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(parts[0]), "include-system-site-packages") {
			if strings.EqualFold(strings.TrimSpace(parts[1]), "false") {
				return nil
			}
			return fmt.Errorf("pyvenv.cfg has include-system-site-packages=%s (must be false)", strings.TrimSpace(parts[1]))
		}
	}
	return fmt.Errorf("pyvenv.cfg missing include-system-site-packages = false")
}

// VerifyWheelRecord checks PEP 427 wheel RECORD SHA-256 digests against the installed files
// inside sitePackagesDir using os.Root containment.
func VerifyWheelRecord(sitePackagesDir, distInfoDir string) error {
	recordPath := filepath.Join(distInfoDir, "RECORD")
	f, err := os.Open(recordPath)
	if err != nil {
		return fmt.Errorf("open wheel RECORD: %w", err)
	}
	defer f.Close()

	root, err := os.OpenRoot(sitePackagesDir)
	if err != nil {
		return fmt.Errorf("open os.Root on site-packages: %w", err)
	}
	defer root.Close()

	reader := csv.NewReader(f)
	reader.FieldsPerRecord = -1
	for {
		rec, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("parse wheel RECORD: %w", err)
		}
		if len(rec) < 2 {
			continue
		}
		relPath := filepath.Clean(filepath.FromSlash(strings.TrimSpace(rec[0])))
		hashSpec := strings.TrimSpace(rec[1])
		if relPath == "" || strings.HasSuffix(relPath, string(filepath.Separator)+"RECORD") || filepath.Base(relPath) == "RECORD" {
			continue
		}
		if strings.HasPrefix(relPath, "..") || filepath.IsAbs(relPath) {
			return fmt.Errorf("%w: RECORD entry %q escapes site-packages", ErrSymlinkEscape, rec[0])
		}
		if hashSpec == "" {
			continue
		}
		if !strings.HasPrefix(hashSpec, "sha256=") {
			return fmt.Errorf("%w: RECORD entry %q uses unsupported hash %q", ErrArtifactIntegrityMismatch, relPath, hashSpec)
		}
		wantB64 := strings.TrimPrefix(hashSpec, "sha256=")
		data, err := root.ReadFile(relPath)
		if err != nil {
			return fmt.Errorf("%w: RECORD entry %q missing or escaped: %v", ErrArtifactIntegrityMismatch, relPath, err)
		}
		sum := sha256.Sum256(data)
		gotB64 := base64.RawURLEncoding.EncodeToString(sum[:])
		if gotB64 != wantB64 {
			return fmt.Errorf("%w: RECORD sha256 mismatch for %q", ErrArtifactIntegrityMismatch, relPath)
		}
	}
	return nil
}

func (s *Store) stagePyPI(ctx context.Context, req revision.StageArtifactRequest, versionDir string) (*revision.StagedArtifact, error) {
	pkgName := strings.TrimSpace(req.PackageName)
	if err := ValidatePyPIPackageName(pkgName); err != nil {
		return nil, err
	}
	if err := ValidatePinnedPyPIVersion(req.PinnedVersion); err != nil {
		return nil, err
	}

	allowedHosts := append([]string(nil), s.allowedPyPIHosts...)
	if reg := strings.TrimSpace(req.RegistryURL); reg != "" {
		if u, err := url.Parse(reg); err == nil && u.Hostname() != "" {
			allowedHosts = append(allowedHosts, u.Hostname())
		}
	}
	proxyOpts := transport.PinnedProxyOptions{SSRF: s.ssrfOpts}
	if len(proxyOpts.SSRF.AllowedDomains) == 0 {
		proxyOpts.SSRF.AllowedDomains = allowedHosts
	}
	proxyURL, closeProxy, err := transport.StartPinnedEgressProxy(ctx, proxyOpts)
	if err != nil {
		return nil, fmt.Errorf("start pinned pypi egress proxy: %w", err)
	}
	defer closeProxy()

	tmpDir, err := os.MkdirTemp("", "faradaiwire-pypi-stage-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	venvDir := filepath.Join(versionDir, ".venv")
	venvPython := filepath.Join(venvDir, "bin", "python")
	if runtime.GOOS == "windows" {
		venvPython = filepath.Join(venvDir, "Scripts", "python.exe")
	}

	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + tmpDir,
		"TMPDIR=" + tmpDir,
		"PYTHONNOUSERSITE=1",
		"PYTHONDONTWRITEBYTECODE=1",
		"PYTHONSAFEPATH=1",
		"UV_NO_CONFIG=1",
		"UV_NO_BUILD=1",
		"UV_PYTHON_DOWNLOADS=never",
		"HTTP_PROXY=" + proxyURL,
		"HTTPS_PROXY=" + proxyURL,
		"http_proxy=" + proxyURL,
		"https_proxy=" + proxyURL,
	}

	pkgSpec := fmt.Sprintf("%s==%s", pkgName, req.PinnedVersion)

	if uvBin, lookErr := exec.LookPath("uv"); lookErr == nil {
		// Create isolated venv via uv
		venvCmd := exec.CommandContext(ctx, uvBin, "venv", "--no-config", "--no-python-downloads", venvDir)
		venvCmd.Env = env
		if out, err := venvCmd.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("uv venv failed: %w: %s", err, strings.TrimSpace(string(out)))
		}
		// Install strictly wheel-only (zero sdist build / zero setup.py execution)
		installArgs := []string{
			"pip", "install",
			"--python", venvPython,
			"--no-config", "--no-build", "--only-binary", ":all:",
			"--cache-dir", filepath.Join(tmpDir, "uv-cache"),
		}
		if reg := strings.TrimSpace(req.RegistryURL); reg != "" {
			installArgs = append(installArgs, "--index-url", reg)
		}
		installArgs = append(installArgs, pkgSpec)

		instCmd := exec.CommandContext(ctx, uvBin, installArgs...)
		instCmd.Env = env
		if out, err := instCmd.CombinedOutput(); err != nil {
			msg := strings.TrimSpace(string(out))
			if strings.Contains(strings.ToLower(msg), "binary") || strings.Contains(strings.ToLower(msg), "wheel") || strings.Contains(strings.ToLower(msg), "build") {
				return nil, fmt.Errorf("%w: %s", ErrSdistBuildBlocked, msg)
			}
			return nil, fmt.Errorf("uv pip wheel-only install failed: %w: %s", err, msg)
		}
	} else {
		// Fallback: python3 -m venv + pip download --only-binary :all: + offline python -I -m pip install
		pyBin, pErr := exec.LookPath("python3")
		if pErr != nil {
			pyBin, pErr = exec.LookPath("python")
			if pErr != nil {
				return nil, fmt.Errorf("neither uv nor python3 found on host")
			}
		}
		venvCmd := exec.CommandContext(ctx, pyBin, "-m", "venv", venvDir)
		venvCmd.Env = env
		if out, err := venvCmd.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("python -m venv failed: %w: %s", err, strings.TrimSpace(string(out)))
		}
		wheelHouse := filepath.Join(tmpDir, "wheels")
		_ = os.MkdirAll(wheelHouse, 0o700)
		dlArgs := []string{"-I", "-m", "pip", "download", "--only-binary", ":all:", "--dest", wheelHouse}
		if reg := strings.TrimSpace(req.RegistryURL); reg != "" {
			dlArgs = append(dlArgs, "--index-url", reg)
		}
		dlArgs = append(dlArgs, pkgSpec)
		dlCmd := exec.CommandContext(ctx, venvPython, dlArgs...)
		dlCmd.Env = env
		if out, err := dlCmd.CombinedOutput(); err != nil {
			msg := strings.TrimSpace(string(out))
			if strings.Contains(strings.ToLower(msg), "no matching distribution") || strings.Contains(strings.ToLower(msg), "binary") {
				return nil, fmt.Errorf("%w: %s", ErrSdistBuildBlocked, msg)
			}
			return nil, fmt.Errorf("pip download --only-binary failed: %w: %s", err, msg)
		}
		// Validate every downloaded wheel against zip-slip, symlinks, and zip-bomb ceilings before installing.
		wheels, globErr := filepath.Glob(filepath.Join(wheelHouse, "*.whl"))
		if globErr != nil {
			return nil, fmt.Errorf("list downloaded wheels: %w", globErr)
		}
		for _, whl := range wheels {
			if err := ValidateZipArchiveSafety(whl, MaxArchiveUncompressedBytes); err != nil {
				return nil, fmt.Errorf("wheel archive safety check failed for %s: %w", filepath.Base(whl), err)
			}
		}
		instCmd := exec.CommandContext(ctx, venvPython, "-I", "-m", "pip", "install",
			"--no-index", "--find-links", wheelHouse, "--no-deps", "--no-compile", pkgSpec,
		)
		instCmd.Env = env
		if out, err := instCmd.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("offline pip install failed: %w: %s", err, strings.TrimSpace(string(out)))
		}
	}

	if err := VerifyVenvIsolation(venvDir); err != nil {
		return nil, err
	}

	// Compute deterministic digest over staged venv
	digest, err := ComputeTreeManifestDigest(venvDir)
	if err != nil {
		return nil, fmt.Errorf("hash staged venv: %w", err)
	}

	// Resolve entrypoint module or console script strictly inside venv os.Root containment
	entry := venvPython
	baseArgs := []string{"-I", "-m", strings.ReplaceAll(pkgName, "-", "_")}
	if venvRoot, rErr := os.OpenRoot(venvDir); rErr == nil {
		relScript := filepath.Join("bin", pkgName)
		if info, statErr := venvRoot.Stat(relScript); statErr == nil && !info.IsDir() {
			consoleScript := filepath.Join(venvDir, relScript)
			entry = consoleScript
			baseArgs = []string{"-I", consoleScript}
		}
		_ = venvRoot.Close()
	}

	return &revision.StagedArtifact{
		ArtifactKind:       "pypi",
		PackageName:        pkgName,
		PinnedVersion:      req.PinnedVersion,
		ArtifactDigest:     digest,
		ArtifactDir:        versionDir,
		ResolvedEntrypoint: entry,
		LaunchSpec: &revision.LaunchSpec{
			Type:               "stdio",
			Command:            venvPython,
			BaseArgs:           baseArgs,
			ArtifactDir:        versionDir,
			ResolvedEntrypoint: entry,
		},
	}, nil
}

// HashFileSHA256 computes a streaming SHA-256 hex digest of a single file.
func HashFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
