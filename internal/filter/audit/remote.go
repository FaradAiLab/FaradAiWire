package audit

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultMaxDownloadBytes is the hard maximum download ceiling for remote skill repositories (25 MiB).
const DefaultMaxDownloadBytes int64 = 25 * 1024 * 1024

// DefaultRemoteTimeout is the default maximum duration permitted for cloning a remote repository.
const DefaultRemoteTimeout = 30 * time.Second

const (
	maxGitStderrBytes     = 64 * 1024
	maxLSRemoteOutputByte = 4 * 1024 * 1024
	hardenedSSHCommand    = "ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o ForwardAgent=no -o ClearAllForwardings=yes -o IdentitiesOnly=yes"
)

var (
	// ErrRemoteTooLarge is returned when a remote repository exceeds size limits.
	ErrRemoteTooLarge = errors.New("remote repository exceeds maximum allowed download size (25 MB); pass a narrower /tree/<ref>/<subdir> target")
	errWalkSizeLimit  = errors.New("directory size exceeds limit")
)

type remoteSandboxConfig struct {
	maxDownloadBytes            int64
	timeout                     time.Duration
	skipURLGuardForLocalTest    bool
	allowFileProtocolInTestRepo bool
}

// limitedBuffer is a mutex-protected bounded buffer preventing OOM from noisy subprocess pipes.
type limitedBuffer struct {
	mu  sync.Mutex
	max int
	buf bytes.Buffer
}

func newLimitedBuffer(maxBytes int) *limitedBuffer {
	return &limitedBuffer{max: maxBytes}
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.max <= 0 {
		return len(p), nil
	}
	remain := l.max - l.buf.Len()
	if remain > 0 {
		if len(p) > remain {
			l.buf.Write(p[:remain])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}

func (l *limitedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// AuditRemoteTarget securely clones a remote repository into an isolated, ephemeral
// scratchpad directory using default options and guarantees 100% deletion upon return.
func AuditRemoteTarget(ctx context.Context, rawURL string) (*AuditReport, error) {
	return AuditRemoteTargetWithOptions(ctx, rawURL, DefaultAuditOptions())
}

// IsGitAvailable reports whether the git CLI binary is installed in PATH.
func IsGitAvailable() bool {
	_, err := exec.LookPath("git")
	return err == nil
}

// AuditRemoteTargetWithOptions securely clones and audits a remote repository or GitHub
// subdirectory URL inside an isolated 0700 ephemeral sandbox with active size/timeout enforcement.
func AuditRemoteTargetWithOptions(ctx context.Context, rawURL string, opts AuditOptions) (*AuditReport, error) {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultRemoteTimeout
	}

	cfg := remoteSandboxConfig{
		maxDownloadBytes: DefaultMaxDownloadBytes,
		timeout:          timeout,
	}

	return auditRemoteWithConfig(ctx, rawURL, "", "", opts, cfg)
}

// AuditRemoteHTTPTargetWithOptions validates strict http/https scheme rules before cloning via
// the pinned SSRF-safe git proxy.
func AuditRemoteHTTPTargetWithOptions(ctx context.Context, rawURL string, opts AuditOptions) (*AuditReport, error) {
	if err := ValidateHTTPRemoteURL(rawURL); err != nil {
		return nil, err
	}
	return AuditRemoteTargetWithOptions(ctx, strings.TrimSpace(rawURL), opts)
}

func auditRemoteWithConfig(
	ctx context.Context,
	rawURL string,
	overrideRef string,
	overrideSubdir string,
	opts AuditOptions,
	cfg remoteSandboxConfig,
) (*AuditReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if cfg.maxDownloadBytes <= 0 {
		cfg.maxDownloadBytes = DefaultMaxDownloadBytes
	}
	if cfg.timeout <= 0 {
		cfg.timeout = DefaultRemoteTimeout
	}

	// Check git availability BEFORE DNS/SSRF validation so minimal containers fail fast with 501.
	gitBin, err := exec.LookPath("git")
	if err != nil {
		return nil, ErrRemoteAuditUnavailable
	}

	// Create deadline context BEFORE DNS validation so slow/tarpitted DNS honors --timeout.
	fetchCtx, cancel := context.WithTimeout(ctx, cfg.timeout)
	defer cancel()

	cleanURL := strings.TrimSpace(rawURL)
	redactedURL := RedactRemoteURL(cleanURL)

	if !cfg.skipURLGuardForLocalTest {
		if err := validateRemoteURL(fetchCtx, cleanURL, nil); err != nil {
			return nil, err
		}
	}
	if overrideRef != "" {
		if err := validateGitRefName(overrideRef); err != nil {
			return nil, err
		}
	}

	var proxy *pinnedGitProxy
	proxyURL := ""
	lowerCleanURL := strings.ToLower(cleanURL)
	if !cfg.skipURLGuardForLocalTest && (strings.HasPrefix(lowerCleanURL, "http://") || strings.HasPrefix(lowerCleanURL, "https://")) {
		p, proxyErr := startPinnedGitProxy(fetchCtx, nil)
		if proxyErr != nil {
			return nil, proxyErr
		}
		defer p.Close()
		proxy = p
		proxyURL = p.URL
	}
	var blockedFn func() bool
	if proxy != nil {
		blockedFn = proxy.BlockedSSRF
	}

	cloneURL := cleanURL
	targetRef := overrideRef
	targetSubdir := overrideSubdir
	allowSSH := !cfg.allowFileProtocolInTestRepo && (strings.HasPrefix(cleanURL, "git@") || strings.HasPrefix(lowerCleanURL, "ssh://"))

	env := buildHardenedGitEnv(cfg.allowFileProtocolInTestRepo)

	if targetRef == "" && targetSubdir == "" {
		repoURL, treeRest, isTree, parseErr := parseGitHubTreeURL(cleanURL)
		if parseErr != nil {
			return nil, parseErr
		}
		if isTree {
			resolvedRef, resolvedSubdir, refErr := resolveGitHubSubdirRef(fetchCtx, repoURL, treeRest, func(c context.Context, rURL string) ([]string, error) {
				return listRemoteRefsWithSSRF(c, gitBin, env, rURL, cfg.allowFileProtocolInTestRepo, allowSSH, proxyURL, blockedFn)
			})
			if refErr != nil {
				return nil, refErr
			}
			cloneURL = repoURL
			targetRef = resolvedRef
			targetSubdir = resolvedSubdir
		}
	}

	tmpDir, err := os.MkdirTemp("", "faradai-audit-*")
	if err != nil {
		return nil, fmt.Errorf("create ephemeral scratch directory: %w", err)
	}
	if err := os.Chmod(tmpDir, 0700); err != nil {
		_ = removeAllWithRetry(tmpDir)
		return nil, fmt.Errorf("secure scratch directory permissions: %w", err)
	}
	defer func() {
		_ = removeAllWithRetry(tmpDir)
	}()

	isSparse := targetSubdir != "" && targetSubdir != "."
	cloneArgs := buildCloneArgsWithProxy(cloneURL, tmpDir, targetRef, targetSubdir, cfg.allowFileProtocolInTestRepo, allowSSH, proxyURL)
	if err := runGitCommandWithSizeGuardAndSSRF(fetchCtx, gitBin, env, cloneArgs, tmpDir, cfg.maxDownloadBytes, blockedFn); err != nil {
		return nil, err
	}

	if isSparse {
		sparseArgs := buildHardenedConfigArgsForTarget(cfg.allowFileProtocolInTestRepo, allowSSH, proxyURL)
		sparseArgs = append(sparseArgs, "-C", tmpDir, "sparse-checkout", "set", "--no-cone", "--", "/"+targetSubdir)
		if err := runGitCommandWithSizeGuardAndSSRF(fetchCtx, gitBin, env, sparseArgs, tmpDir, cfg.maxDownloadBytes, blockedFn); err != nil {
			return nil, fmt.Errorf("configure sparse-checkout: %w", err)
		}

		// Clone already set HEAD to --branch=<ref>; use fixed "HEAD --" to avoid git ref option injection.
		checkoutArgs := buildHardenedConfigArgsForTarget(cfg.allowFileProtocolInTestRepo, allowSSH, proxyURL)
		checkoutArgs = append(checkoutArgs, "-C", tmpDir, "checkout", "HEAD", "--")
		if err := runGitCommandWithSizeGuardAndSSRF(fetchCtx, gitBin, env, checkoutArgs, tmpDir, cfg.maxDownloadBytes, blockedFn); err != nil {
			return nil, fmt.Errorf("sparse checkout target: %w", err)
		}
	}

	// Verify checkout size after clone/checkout
	exceededLimit, err := exceedsDirectorySizeLimit(fetchCtx, tmpDir, cfg.maxDownloadBytes)
	if err != nil {
		return nil, fmt.Errorf("calculate repository size: %w", err)
	}
	if exceededLimit {
		return nil, ErrRemoteTooLarge
	}

	auditRoot := tmpDir
	if isSparse {
		canonicalTmp, symRootErr := filepath.EvalSymlinks(tmpDir)
		if symRootErr != nil {
			return nil, fmt.Errorf("canonicalize scratch root: %w", symRootErr)
		}
		auditRoot = filepath.Join(canonicalTmp, filepath.FromSlash(targetSubdir))
		resolvedSub, symErr := containSymlink(canonicalTmp, auditRoot)
		if symErr != nil {
			return nil, fmt.Errorf("invalid sparse subdirectory %q: %w", targetSubdir, symErr)
		}
		auditRoot = resolvedSub
	}

	report, err := AuditDirectoryWithOptions(fetchCtx, auditRoot, opts)
	if err != nil {
		return nil, err
	}

	scrubTempDirFromReport(report, tmpDir, redactedURL)
	return report, nil
}

func buildHardenedGitEnv(allowFileProtocol bool) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ASKPASS=",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"XDG_CONFIG_HOME=/dev/null",
	}
	if allowFileProtocol {
		env = append(env, "GIT_ALLOW_PROTOCOL=file")
	}
	return env
}

func buildHardenedConfigArgs(allowFileProtocol bool) []string {
	return buildHardenedConfigArgsForTarget(allowFileProtocol, false, "")
}

func buildHardenedConfigArgsForTarget(allowFileProtocol, allowSSH bool, proxyURL string) []string {
	fileProto := "never"
	if allowFileProtocol {
		fileProto = "always"
	}
	args := []string{
		"-c", "core.hooksPath=/dev/null",
		"-c", "protocol.allow=never",
		"-c", "protocol.http.allow=always",
		"-c", "protocol.https.allow=always",
		"-c", "protocol.file.allow=" + fileProto,
		"-c", "protocol.ext.allow=never",
		"-c", "http.followRedirects=false",
		"-c", "core.symlinks=false",
		"-c", "core.fsmonitor=false",
		"-c", "core.protectNTFS=true",
		"-c", "core.protectHFS=true",
		"-c", "submodule.recurse=false",
		"-c", "credential.helper=",
		"-c", "fetch.fsckObjects=true",
		"-c", "transfer.fsckObjects=true",
		"-c", "filter.lfs.smudge=",
		"-c", "filter.lfs.process=",
		"-c", "core.sshCommand=" + hardenedSSHCommand,
	}
	if allowSSH {
		args = append(args, "-c", "protocol.ssh.allow=always")
	}
	if proxyURL != "" {
		args = append(args, "-c", "http.proxy="+proxyURL)
	}
	return args
}

func buildCloneArgs(cloneURL, tmpDir, ref, subdir string, allowFileProtocol bool) []string {
	return buildCloneArgsWithProxy(cloneURL, tmpDir, ref, subdir, allowFileProtocol, false, "")
}

func buildCloneArgsWithProxy(cloneURL, tmpDir, ref, subdir string, allowFileProtocol, allowSSH bool, proxyURL string) []string {
	args := buildHardenedConfigArgsForTarget(allowFileProtocol, allowSSH, proxyURL)
	args = append(args, "clone", "--depth", "1", "--single-branch", "--no-recurse-submodules")
	if subdir != "" && subdir != "." {
		args = append(args, "--filter=blob:none", "--sparse", "--no-checkout")
	} else {
		args = append(args, "--filter=blob:limit=2m")
	}
	if ref != "" {
		args = append(args, "--branch="+ref)
	}
	args = append(args, "--", cloneURL, tmpDir)
	return args
}

func listRemoteRefs(ctx context.Context, gitBin string, env []string, repoURL string, allowFileProtocol, allowSSH bool, proxyURL string) ([]string, error) {
	return listRemoteRefsWithSSRF(ctx, gitBin, env, repoURL, allowFileProtocol, allowSSH, proxyURL, nil)
}

func listRemoteRefsWithSSRF(ctx context.Context, gitBin string, env []string, repoURL string, allowFileProtocol, allowSSH bool, proxyURL string, blockedFn func() bool) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	args := buildHardenedConfigArgsForTarget(allowFileProtocol, allowSSH, proxyURL)
	args = append(args, "ls-remote", "--heads", "--tags", "--", repoURL)

	cmd := exec.CommandContext(ctx, gitBin, args...)
	cmd.Env = env
	iso := prepareIsolatedCommand(cmd)
	defer iso.cleanup()

	outBuf := newLimitedBuffer(maxLSRemoteOutputByte)
	errBuf := newLimitedBuffer(maxGitStderrBytes)
	cmd.Stdout = outBuf
	cmd.Stderr = errBuf

	var procMu sync.Mutex
	reaped := false
	cmd.Cancel = func() error {
		procMu.Lock()
		defer procMu.Unlock()
		if reaped {
			return os.ErrProcessDone
		}
		return iso.killGroup()
	}

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start git ls-remote: %w", err)
	}
	iso.attachAfterStart()

	waitErr := cmd.Wait()
	procMu.Lock()
	reaped = true
	procMu.Unlock()

	if blockedFn != nil && blockedFn() {
		return nil, ErrSSRFBlocked
	}
	if ctx.Err() != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("remote git ls-remote timed out: %w", ctx.Err())
		}
		return nil, fmt.Errorf("remote git ls-remote aborted: %w", ctx.Err())
	}
	if waitErr != nil {
		return nil, fmt.Errorf("git ls-remote failed (%w): %s", waitErr, redactCredentialsInText(strings.TrimSpace(errBuf.String())))
	}

	var refs []string
	scanner := bufio.NewScanner(strings.NewReader(outBuf.String()))
	for scanner.Scan() {
		line := scanner.Text()
		_, refName, ok := strings.Cut(line, "\t")
		if !ok {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			refName = fields[1]
		}
		refName = strings.TrimSpace(strings.TrimSuffix(refName, "^{}"))
		switch {
		case strings.HasPrefix(refName, "refs/heads/"):
			candidate := strings.TrimPrefix(refName, "refs/heads/")
			if validateGitRefName(candidate) == nil {
				refs = append(refs, candidate)
			}
		case strings.HasPrefix(refName, "refs/tags/"):
			candidate := strings.TrimPrefix(refName, "refs/tags/")
			if validateGitRefName(candidate) == nil {
				refs = append(refs, candidate)
			}
		}
	}
	return refs, nil
}

func runGitCommandWithSizeGuard(
	ctx context.Context,
	gitBin string,
	env []string,
	args []string,
	watchDir string,
	maxBytes int64,
) error {
	return runGitCommandWithSizeGuardAndSSRF(ctx, gitBin, env, args, watchDir, maxBytes, nil)
}

func runGitCommandWithSizeGuardAndSSRF(
	ctx context.Context,
	gitBin string,
	env []string,
	args []string,
	watchDir string,
	maxBytes int64,
	blockedFn func() bool,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	cmd := exec.CommandContext(runCtx, gitBin, args...)
	cmd.Env = env
	iso := prepareIsolatedCommand(cmd)
	defer iso.cleanup()

	outBuf := newLimitedBuffer(maxGitStderrBytes)
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf

	var procMu sync.Mutex
	reaped := false
	cmd.Cancel = func() error {
		procMu.Lock()
		defer procMu.Unlock()
		if reaped {
			return os.ErrProcessDone
		}
		return iso.killGroup()
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start git subprocess: %w", err)
	}
	iso.attachAfterStart()

	var exceeded atomic.Bool
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)

	go func() {
		defer wg.Done()
		ticker := time.NewTicker(150 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-runCtx.Done():
				return
			case <-ticker.C:
				over, _ := exceedsDirectorySizeLimit(runCtx, watchDir, maxBytes)
				if over {
					exceeded.Store(true)
					cancelRun()
					return
				}
			}
		}
	}()

	waitErr := cmd.Wait()
	procMu.Lock()
	reaped = true
	procMu.Unlock()

	close(done)
	wg.Wait()

	if exceeded.Load() {
		return ErrRemoteTooLarge
	}
	if blockedFn != nil && blockedFn() {
		return ErrSSRFBlocked
	}
	if ctx.Err() != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("remote git operation timed out (adjust with --timeout): %w", ctx.Err())
		}
		return fmt.Errorf("remote git operation aborted: %w", ctx.Err())
	}
	if waitErr != nil {
		return fmt.Errorf("failed to fetch remote repository (%w): %s", waitErr, redactCredentialsInText(strings.TrimSpace(outBuf.String())))
	}
	return nil
}

func exceedsDirectorySizeLimit(ctx context.Context, root string, maxBytes int64) (bool, error) {
	var totalSize int64
	err := filepath.WalkDir(root, func(_ string, d fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			if os.IsNotExist(walkErr) {
				return nil
			}
			// Ignore transient per-entry mutations while git is writing, continue summing.
			return nil
		}
		if d.IsDir() {
			return nil
		}
		info, infoErr := d.Info()
		if infoErr != nil {
			return nil
		}
		totalSize += info.Size()
		if maxBytes > 0 && totalSize > maxBytes {
			return errWalkSizeLimit
		}
		return nil
	})
	if errors.Is(err, errWalkSizeLimit) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return maxBytes > 0 && totalSize > maxBytes, nil
}

func removeAllWithRetry(dir string) error {
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		err = os.RemoveAll(dir)
		if err == nil {
			return nil
		}
		time.Sleep(time.Duration(attempt+1) * 15 * time.Millisecond)
	}
	return err
}
