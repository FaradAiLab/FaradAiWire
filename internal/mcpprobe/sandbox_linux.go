//go:build linux

package mcpprobe

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
)

type linuxProbeSandbox struct {
	mu          sync.Mutex
	tested      bool
	selfTestErr error
	bwrapPath   string
}

func newPlatformProbeSandbox() ProbeSandbox {
	return &linuxProbeSandbox{}
}

func (s *linuxProbeSandbox) BackendName() string {
	return "linux_bwrap"
}

func (s *linuxProbeSandbox) SelfTest(ctx context.Context) error {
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

func (s *linuxProbeSandbox) runSelfTest(ctx context.Context) error {
	bwrapPath, err := exec.LookPath("bwrap")
	if err != nil {
		// Graceful fallback to Tier 2 (awaiting_probe_auth) when bubblewrap is absent
		// or unprivileged user namespaces are restricted (e.g., Ubuntu 24.04 AppArmor).
		return fmt.Errorf("%w: bwrap not found (Tier 2 authorization required)", ErrSandboxUnavailable)
	}
	s.bwrapPath = bwrapPath

	probeTmp, err := os.MkdirTemp("", "faradaiwire-bwrap-selftest-*")
	if err != nil {
		return fmt.Errorf("%w: create selftest tmp: %v", ErrSandboxUnavailable, err)
	}
	defer os.RemoveAll(probeTmp)

	cmd := exec.CommandContext(ctx, bwrapPath,
		"--unshare-net", "--unshare-pid",
		"--ro-bind", "/usr", "/usr",
		"--ro-bind", "/bin", "/bin",
		"--ro-bind", "/lib", "/lib",
		"--bind", probeTmp, probeTmp,
		"--tmpfs", "/tmp",
		"--die-with-parent",
		"/bin/true",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: bwrap self-test failed (userns may be restricted): %v: %s", ErrSandboxUnavailable, err, string(out))
	}
	return nil
}

func (s *linuxProbeSandbox) WrapCommand(ctx context.Context, command string, args []string, versionDir, probeTmpDir string) (*exec.Cmd, func(), error) {
	bwrapPath := s.bwrapPath
	if bwrapPath == "" {
		var err error
		bwrapPath, err = exec.LookPath("bwrap")
		if err != nil {
			return nil, nil, fmt.Errorf("%w: bwrap not found", ErrSandboxUnavailable)
		}
	}
	resolvedCmd := command
	if lp, err := exec.LookPath(command); err == nil {
		resolvedCmd = lp
	}
	cmdDir := filepath.Dir(resolvedCmd)

	bwrapArgs := []string{
		"--unshare-net",
		"--unshare-pid",
		"--die-with-parent",
		"--tmpfs", "/tmp",
		"--ro-bind", "/usr", "/usr",
		"--ro-bind", "/bin", "/bin",
		"--ro-bind", "/lib", "/lib",
	}
	if _, err := os.Stat("/lib64"); err == nil {
		bwrapArgs = append(bwrapArgs, "--ro-bind", "/lib64", "/lib64")
	}
	if versionDir != "" {
		bwrapArgs = append(bwrapArgs, "--ro-bind", versionDir, versionDir)
	}
	if cmdDir != "" && cmdDir != "/usr/bin" && cmdDir != "/bin" && cmdDir != versionDir {
		bwrapArgs = append(bwrapArgs, "--ro-bind", cmdDir, cmdDir)
	}
	bwrapArgs = append(bwrapArgs, "--bind", probeTmpDir, probeTmpDir)
	bwrapArgs = append(bwrapArgs, "--", resolvedCmd)
	bwrapArgs = append(bwrapArgs, args...)

	return exec.CommandContext(ctx, bwrapPath, bwrapArgs...), func() {}, nil
}
