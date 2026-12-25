//go:build darwin

package mcpprobe

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
)

const darwinSandboxExecPath = "/usr/bin/sandbox-exec"

type darwinProbeSandbox struct {
	mu           sync.Mutex
	tested       bool
	selfTestErr  error
}

func newPlatformProbeSandbox() ProbeSandbox {
	return &darwinProbeSandbox{}
}

func (s *darwinProbeSandbox) BackendName() string {
	return "darwin_sandbox_exec"
}

func escapeSBPLString(p string) string {
	p = strings.ReplaceAll(p, `\`, `\\`)
	p = strings.ReplaceAll(p, `"`, `\"`)
	return p
}

func resolveRealPath(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	if real, err := filepath.EvalSymlinks(p); err == nil {
		return real
	}
	return p
}

func isSharedTempDir(dir string) bool {
	cleaned := filepath.Clean(dir)
	switch cleaned {
	case "/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp":
		return true
	default:
		return false
	}
}

func buildDarwinSBPLProfile(versionDir, probeTmpDir, cmdPath string) string {
	vReal := resolveRealPath(versionDir)
	tReal := resolveRealPath(probeTmpDir)
	cReal := resolveRealPath(cmdPath)
	cDir := filepath.Dir(cReal)
	homeDir := resolveRealPath(os.Getenv("HOME"))
	wireHome := strings.TrimSpace(os.Getenv("FARADAI_WIRE_HOME"))
	if wireHome == "" && homeDir != "" {
		wireHome = filepath.Join(homeDir, ".faradaiwire")
	} else if wireHome != "" {
		wireHome = resolveRealPath(wireHome)
	}

	var b strings.Builder
	b.WriteString("(version 1)\n")
	b.WriteString("(deny default)\n")
	b.WriteString("(allow process*)\n")
	b.WriteString("(allow mach-lookup)\n")
	// Block high-risk Mach IPC services (DNS exfiltration, clipboard, Keychain, LaunchServices)
	// without replacing the default allow with a brittle runtime allowlist.
	b.WriteString("(deny mach-lookup\n")
	b.WriteString("  (global-name \"com.apple.mDNSResponder\")\n")
	b.WriteString("  (global-name \"com.apple.dnssd.service\")\n")
	b.WriteString("  (global-name \"com.apple.SecurityServer\")\n")
	b.WriteString("  (global-name \"com.apple.pboard\")\n")
	b.WriteString("  (global-name-prefix \"com.apple.pasteboard.\")\n")
	b.WriteString("  (global-name-prefix \"com.apple.securityd\")\n")
	b.WriteString("  (global-name-prefix \"com.apple.lsd.\")\n")
	b.WriteString(")\n")
	b.WriteString("(allow sysctl-read)\n")
	b.WriteString("(allow signal (target self))\n")
	b.WriteString("(deny network*)\n")

	// Allow minimal system libraries and runtime directories for node/python/go binaries.
	b.WriteString("(allow file-read-metadata)\n")
	b.WriteString("(allow file-read*\n")
	b.WriteString("  (literal \"/\")\n")
	for _, sysPath := range []string{"/usr", "/bin", "/sbin", "/System", "/Library", "/opt", "/private/var/db", "/dev", "/etc", "/private/etc"} {
		fmt.Fprintf(&b, "  (subpath \"%s\")\n", escapeSBPLString(sysPath))
	}
	fmt.Fprintf(&b, "  (subpath \"%s\")\n", escapeSBPLString(vReal))
	fmt.Fprintf(&b, "  (subpath \"%s\")\n", escapeSBPLString(tReal))
	if cDir != "" && cDir != "/" {
		if isSharedTempDir(cDir) {
			fmt.Fprintf(&b, "  (literal \"%s\")\n", escapeSBPLString(cReal))
		} else {
			fmt.Fprintf(&b, "  (subpath \"%s\")\n", escapeSBPLString(cDir))
		}
	}
	b.WriteString(")\n")

	// Explicitly deny $HOME and $FARADAI_WIRE_HOME data reads while preserving metadata traversal
	// into versionDir/probeTmpDir, then re-allow ONLY versionDir & probeTmpDir.
	if homeDir != "" && homeDir != "/" {
		fmt.Fprintf(&b, "(deny file-read-data (subpath \"%s\"))\n", escapeSBPLString(homeDir))
	}
	if wireHome != "" && wireHome != "/" {
		fmt.Fprintf(&b, "(deny file-read-data (subpath \"%s\"))\n", escapeSBPLString(wireHome))
	}
	fmt.Fprintf(&b, "(allow file-read* (subpath \"%s\") (subpath \"%s\"))\n", escapeSBPLString(vReal), escapeSBPLString(tReal))

	// Restrict writes strictly to probeTmpDir and /dev/null.
	b.WriteString("(deny file-write*)\n")
	fmt.Fprintf(&b, "(allow file-write* (subpath \"%s\") (literal \"/dev/null\"))\n", escapeSBPLString(tReal))

	return b.String()
}

func (s *darwinProbeSandbox) SelfTest(ctx context.Context) error {
	s.mu.Lock()
	if s.tested {
		err := s.selfTestErr
		s.mu.Unlock()
		return err
	}
	s.mu.Unlock()

	err := s.runSelfTest(ctx)

	// Do not permanently memoize transient context cancellation or timeout failures.
	if err == nil || ctx.Err() == nil {
		s.mu.Lock()
		s.tested = true
		s.selfTestErr = err
		s.mu.Unlock()
	}
	return err
}

func (s *darwinProbeSandbox) runSelfTest(ctx context.Context) error {
	if _, err := os.Stat(darwinSandboxExecPath); err != nil {
		return fmt.Errorf("%w: %s not found: %v", ErrSandboxUnavailable, darwinSandboxExecPath, err)
	}

	// Verify sandbox-exec actually executes and denies reads outside versionDir/probeTmpDir.
	secretDir, err := os.MkdirTemp("", "faradaiwire-sbtest-secret-*")
	if err != nil {
		return fmt.Errorf("%w: create selftest secret dir: %v", ErrSandboxUnavailable, err)
	}
	defer os.RemoveAll(secretDir)

	secretFile := filepath.Join(secretDir, "canary.key")
	if err := os.WriteFile(secretFile, []byte("CANARY_SECRET"), 0o600); err != nil {
		return fmt.Errorf("%w: write selftest canary: %v", ErrSandboxUnavailable, err)
	}

	versionDir, err := os.MkdirTemp("", "faradaiwire-sbtest-ver-*")
	if err != nil {
		return fmt.Errorf("%w: create selftest version dir: %v", ErrSandboxUnavailable, err)
	}
	defer os.RemoveAll(versionDir)

	allowedFile := filepath.Join(versionDir, "allowed.txt")
	if err := os.WriteFile(allowedFile, []byte("ALLOWED_OK"), 0o600); err != nil {
		return fmt.Errorf("%w: write selftest allowed file: %v", ErrSandboxUnavailable, err)
	}

	probeTmpDir, err := os.MkdirTemp("", "faradaiwire-sbtest-tmp-*")
	if err != nil {
		return fmt.Errorf("%w: create selftest tmp dir: %v", ErrSandboxUnavailable, err)
	}
	defer os.RemoveAll(probeTmpDir)

	profile := buildDarwinSBPLProfile(versionDir, probeTmpDir, "/bin/cat")
	profile += fmt.Sprintf("\n(deny file-read-data (subpath \"%s\"))\n", escapeSBPLString(resolveRealPath(secretDir)))

	pf, err := os.CreateTemp("", "faradaiwire-sbpl-*.sb")
	if err != nil {
		return fmt.Errorf("%w: create sbpl file: %v", ErrSandboxUnavailable, err)
	}
	pfPath := pf.Name()
	defer os.Remove(pfPath)
	if _, err := pf.WriteString(profile); err != nil {
		_ = pf.Close()
		return fmt.Errorf("%w: write sbpl file: %v", ErrSandboxUnavailable, err)
	}
	_ = pf.Close()

	// Positive self-test: verify sandbox-exec applies the profile and runs a benign read in versionDir.
	// Catches nested-sandbox `sandbox_apply: Operation not permitted` and SBPL SIGABRT crashes fail-closed.
	posCmd := exec.CommandContext(ctx, darwinSandboxExecPath, "-f", pfPath, "/bin/cat", allowedFile)
	if out, err := posCmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "ALLOWED_OK") {
		return fmt.Errorf("%w: darwin sandbox-exec failed positive execution test: %v (%s)", ErrSandboxUnavailable, err, strings.TrimSpace(string(out)))
	}

	// Negative canary self-test: attempt to read canary file outside versionDir — MUST fail under sandbox-exec.
	cmd := exec.CommandContext(ctx, darwinSandboxExecPath, "-f", pfPath, "/bin/cat", secretFile)
	if out, err := cmd.CombinedOutput(); err == nil || strings.Contains(string(out), "CANARY_SECRET") {
		return fmt.Errorf("%w: darwin sandbox-exec failed to block canary file read", ErrSandboxUnavailable)
	}
	return nil
}

func (s *darwinProbeSandbox) WrapCommand(ctx context.Context, command string, args []string, versionDir, probeTmpDir string) (*exec.Cmd, func(), error) {
	resolvedCmd := command
	if lp, err := exec.LookPath(command); err == nil {
		resolvedCmd = lp
	}
	profile := buildDarwinSBPLProfile(versionDir, probeTmpDir, resolvedCmd)

	pf, err := os.CreateTemp(probeTmpDir, "faradaiwire-probe-*.sb")
	if err != nil {
		return nil, nil, fmt.Errorf("create SBPL profile: %w", err)
	}
	pfPath := pf.Name()
	if _, err := pf.WriteString(profile); err != nil {
		_ = pf.Close()
		_ = os.Remove(pfPath)
		return nil, nil, fmt.Errorf("write SBPL profile: %w", err)
	}
	_ = pf.Close()

	wrappedArgs := make([]string, 0, len(args)+3)
	wrappedArgs = append(wrappedArgs, "-f", pfPath, resolvedCmd)
	wrappedArgs = append(wrappedArgs, args...)
	cmd := exec.CommandContext(ctx, darwinSandboxExecPath, wrappedArgs...)
	cleanup := func() {
		_ = os.Remove(pfPath)
	}
	return cmd, cleanup, nil
}
