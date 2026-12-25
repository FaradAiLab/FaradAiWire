package mcpstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/FaradAiLab/FaradAiWire/internal/revision"
	"github.com/FaradAiLab/FaradAiWire/internal/transport"
)

var (
	exactSemverRe  = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
	npmPkgNameRe   = regexp.MustCompile(`^(?:@[a-z0-9][a-z0-9-._~]*/)?[a-z0-9][a-z0-9-._~]*$`)
)

// ValidateNPMPackageName enforces strict npm package naming (preventing path traversal and CLI flag injection).
func ValidateNPMPackageName(name string) error {
	n := strings.TrimSpace(name)
	if n == "" || len(n) > 214 || strings.Contains(n, "..") || !npmPkgNameRe.MatchString(n) {
		return fmt.Errorf("%w: invalid npm package name %q", ErrInvalidVersionSpec, name)
	}
	return nil
}

// ValidatePinnedNPMVersion enforces exact SemVer pinning (rejecting ^, ~, *, latest, git+, file:, ranges).
func ValidatePinnedNPMVersion(ver string) error {
	v := strings.TrimSpace(ver)
	if v == "" || !exactSemverRe.MatchString(v) {
		return fmt.Errorf("%w: npm version %q must be an exact semver (e.g. 1.2.3)", ErrInvalidVersionSpec, ver)
	}
	return nil
}

// VerifyNPMLockfile validates package-lock.json (lockfileVersion >= 2) ensuring every dependency
// carries an SRI sha512-... integrity hash and an HTTPS allowlisted registry URL (hard-rejecting
// git+, file:, link: true, and plaintext HTTP). Returns the SHA-256 hex digest of the verified lockfile.
func VerifyNPMLockfile(lockfilePath string, allowedHosts []string) (string, error) {
	data, err := os.ReadFile(lockfilePath)
	if err != nil {
		return "", fmt.Errorf("read package-lock.json: %w", err)
	}

	var lock struct {
		LockfileVersion int `json:"lockfileVersion"`
		Packages        map[string]struct {
			Version   string `json:"version"`
			Resolved  string `json:"resolved"`
			Integrity string `json:"integrity"`
			Link      bool   `json:"link"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return "", fmt.Errorf("%w: invalid package-lock.json: %v", ErrLockfileSecurityViolation, err)
	}
	if lock.LockfileVersion < 2 {
		return "", fmt.Errorf("%w: lockfileVersion %d < 2 is not supported", ErrLockfileSecurityViolation, lock.LockfileVersion)
	}
	if len(lock.Packages) == 0 {
		return "", fmt.Errorf("%w: package-lock.json has no packages entries", ErrLockfileSecurityViolation)
	}

	hostSet := make(map[string]bool, len(allowedHosts))
	for _, h := range allowedHosts {
		if trimmed := strings.ToLower(strings.TrimSpace(h)); trimmed != "" {
			hostSet[trimmed] = true
		}
	}

	for pkgPath, entry := range lock.Packages {
		if pkgPath == "" {
			continue // root synthetic package.json
		}
		if entry.Link {
			return "", fmt.Errorf("%w: symlinked package %q (link: true) is forbidden", ErrLockfileSecurityViolation, pkgPath)
		}
		res := strings.TrimSpace(entry.Resolved)
		lowerRes := strings.ToLower(res)
		if res == "" || strings.HasPrefix(lowerRes, "git+") || strings.HasPrefix(lowerRes, "git://") ||
			strings.HasPrefix(lowerRes, "file:") || strings.HasPrefix(lowerRes, "ssh://") ||
			!strings.HasPrefix(lowerRes, "https://") {
			return "", fmt.Errorf("%w: package %q has disallowed resolved URL %q (must be https:// registry)", ErrLockfileSecurityViolation, pkgPath, res)
		}
		u, err := url.Parse(res)
		if err != nil || u.Hostname() == "" {
			return "", fmt.Errorf("%w: package %q has unparseable resolved URL %q", ErrLockfileSecurityViolation, pkgPath, res)
		}
		if len(hostSet) > 0 && !hostSet[strings.ToLower(u.Hostname())] {
			return "", fmt.Errorf("%w: package %q resolved host %q is not in allowed npm registry list", ErrLockfileSecurityViolation, pkgPath, u.Hostname())
		}
		if !strings.HasPrefix(strings.TrimSpace(entry.Integrity), "sha512-") {
			return "", fmt.Errorf("%w: package %q missing required sha512-... SRI integrity hash", ErrLockfileSecurityViolation, pkgPath)
		}
	}

	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// ResolveNPMEntrypoint resolves the concrete JS entrypoint for pkgName inside versionDir using
// Go 1.25 os.Root containment so runtime launches directly via `node <entry.js>` without npx or NODE_PATH.
func ResolveNPMEntrypoint(versionDir, pkgName string) (string, error) {
	root, err := os.OpenRoot(versionDir)
	if err != nil {
		return "", fmt.Errorf("open os.Root on versionDir: %w", err)
	}
	defer root.Close()

	relPkgDir := filepath.Join("node_modules", filepath.FromSlash(pkgName))
	pkgJSONData, err := root.ReadFile(filepath.Join(relPkgDir, "package.json"))
	if err != nil {
		return "", fmt.Errorf("read installed package.json for %q: %w", pkgName, err)
	}

	var pkg struct {
		Main string          `json:"main"`
		Bin  json.RawMessage `json:"bin"`
	}
	if err := json.Unmarshal(pkgJSONData, &pkg); err != nil {
		return "", fmt.Errorf("parse installed package.json: %w", err)
	}

	var relBin string
	if len(pkg.Bin) > 0 {
		var single string
		if err := json.Unmarshal(pkg.Bin, &single); err == nil && strings.TrimSpace(single) != "" {
			relBin = strings.TrimSpace(single)
		} else {
			var binMap map[string]string
			if err := json.Unmarshal(pkg.Bin, &binMap); err == nil && len(binMap) > 0 {
				// Prefer bin matching short package name; otherwise deterministic first entry
				shortName := pkgName
				if idx := strings.LastIndex(shortName, "/"); idx >= 0 {
					shortName = shortName[idx+1:]
				}
				if target, ok := binMap[shortName]; ok && strings.TrimSpace(target) != "" {
					relBin = strings.TrimSpace(target)
				} else {
					keys := make([]string, 0, len(binMap))
					for k := range binMap {
						keys = append(keys, k)
					}
					sort.Strings(keys)
					for _, k := range keys {
						if v := strings.TrimSpace(binMap[k]); v != "" {
							relBin = v
							break
						}
					}
				}
			}
		}
	}
	if relBin == "" {
		relBin = strings.TrimSpace(pkg.Main)
	}
	if relBin == "" {
		return "", fmt.Errorf("package %q declares neither bin nor main entrypoint", pkgName)
	}

	joinedRel := filepath.Clean(filepath.Join(relPkgDir, filepath.FromSlash(relBin)))
	if strings.HasPrefix(joinedRel, "..") || filepath.IsAbs(joinedRel) {
		return "", fmt.Errorf("%w: package %q bin entrypoint %q escapes version root", ErrSymlinkEscape, pkgName, relBin)
	}

	// Verify existence strictly inside os.Root (rejects symlink escape outside versionDir)
	f, err := root.Open(joinedRel)
	if err != nil {
		return "", fmt.Errorf("%w: entrypoint %q failed os.Root containment check: %v", ErrSymlinkEscape, joinedRel, err)
	}
	_ = f.Close()

	return filepath.Join(versionDir, joinedRel), nil
}

func (s *Store) stageNPM(ctx context.Context, req revision.StageArtifactRequest, versionDir string) (*revision.StagedArtifact, error) {
	pkgName := strings.TrimSpace(req.PackageName)
	if err := ValidateNPMPackageName(pkgName); err != nil {
		return nil, err
	}
	if err := ValidatePinnedNPMVersion(req.PinnedVersion); err != nil {
		return nil, err
	}

	// Synthesize exact-version package.json with empty scripts
	synth := map[string]interface{}{
		"name":    "faradaiwire-staged-" + req.ToolSourceID,
		"version": "0.0.0",
		"private": true,
		"scripts": map[string]string{},
		"dependencies": map[string]string{
			pkgName: req.PinnedVersion,
		},
	}
	synthBytes, _ := json.MarshalIndent(synth, "", "  ")
	if err := os.WriteFile(filepath.Join(versionDir, "package.json"), synthBytes, 0o600); err != nil {
		return nil, fmt.Errorf("write synthetic package.json: %w", err)
	}

	allowedHosts := append([]string(nil), s.allowedNPMHosts...)
	if reg := strings.TrimSpace(req.RegistryURL); reg != "" {
		if u, err := url.Parse(reg); err == nil && u.Hostname() != "" {
			allowedHosts = append(allowedHosts, u.Hostname())
		}
	}

	proxyOpts := transport.PinnedProxyOptions{
		SSRF: s.ssrfOpts,
	}
	if len(proxyOpts.SSRF.AllowedDomains) == 0 {
		proxyOpts.SSRF.AllowedDomains = allowedHosts
	}
	proxyURL, closeProxy, err := transport.StartPinnedEgressProxy(ctx, proxyOpts)
	if err != nil {
		return nil, fmt.Errorf("start pinned npm egress proxy: %w", err)
	}
	defer closeProxy()

	tmpHome, err := os.MkdirTemp("", "faradaiwire-npm-stage-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpHome)
	cacheDir := filepath.Join(tmpHome, "cache")

	env := buildIsolatedNPMEnv(tmpHome, cacheDir, proxyURL, req.RegistryURL)

	// Step 1: Lockfile resolution only (zero script execution)
	lockCmd := exec.CommandContext(ctx, "npm", "install",
		"--package-lock-only", "--ignore-scripts", "--omit=dev", "--no-audit", "--no-fund",
	)
	lockCmd.Dir = versionDir
	lockCmd.Env = env
	if out, err := lockCmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("npm lockfile resolution failed: %w: %s", err, strings.TrimSpace(string(out)))
	}

	// Step 2: Verify package-lock.json SRI SHA-512 & HTTPS allowlisted registry URLs
	lockDigest, err := VerifyNPMLockfile(filepath.Join(versionDir, "package-lock.json"), allowedHosts)
	if err != nil {
		return nil, err
	}

	// Step 3: Materialize node_modules via npm ci --ignore-scripts (zero script execution)
	ciCmd := exec.CommandContext(ctx, "npm", "ci",
		"--ignore-scripts", "--omit=dev", "--no-audit", "--no-fund",
	)
	ciCmd.Dir = versionDir
	ciCmd.Env = env
	if out, err := ciCmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("npm ci --ignore-scripts failed: %w: %s", err, strings.TrimSpace(string(out)))
	}

	// Step 4: Resolve concrete JS entrypoint strictly inside os.Root
	entry, err := ResolveNPMEntrypoint(versionDir, pkgName)
	if err != nil {
		return nil, err
	}
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		nodeBin = "node"
	}

	return &revision.StagedArtifact{
		ArtifactKind:       "npm",
		PackageName:        pkgName,
		PinnedVersion:      req.PinnedVersion,
		ArtifactDigest:     lockDigest,
		ArtifactDir:        versionDir,
		ResolvedEntrypoint: entry,
		LaunchSpec: &revision.LaunchSpec{
			Type:               "stdio",
			Command:            nodeBin,
			BaseArgs:           []string{entry},
			ArtifactDir:        versionDir,
			ResolvedEntrypoint: entry,
		},
	}, nil
}

func buildIsolatedNPMEnv(tmpHome, cacheDir, proxyURL, registryURL string) []string {
	pathEnv := os.Getenv("PATH")
	env := []string{
		"PATH=" + pathEnv,
		"HOME=" + tmpHome,
		"TMPDIR=" + tmpHome,
		"npm_config_ignore_scripts=true",
		"npm_config_userconfig=/dev/null",
		"npm_config_globalconfig=/dev/null",
		"npm_config_cache=" + cacheDir,
		"npm_config_update_notifier=false",
		"npm_config_audit=false",
		"npm_config_fund=false",
		"HTTP_PROXY=" + proxyURL,
		"HTTPS_PROXY=" + proxyURL,
		"http_proxy=" + proxyURL,
		"https_proxy=" + proxyURL,
	}
	if reg := strings.TrimSpace(registryURL); reg != "" {
		env = append(env, "npm_config_registry="+reg)
	}
	return env
}
