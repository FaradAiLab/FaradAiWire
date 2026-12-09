package audit

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestAuditRemoteTarget_SanitizationAndSSRF(t *testing.T) {
	ctx := context.Background()

	badURLs := []string{
		"--upload-pack=calc.exe",
		"https://github.com/evil/repo\nrm -rf /",
		"./local/path",
		"file:///tmp/local-repo",
		"http://127.0.0.1/evil/repo.git",
		"http://169.254.169.254/latest/meta-data/",
		"https://localhost/evil/repo.git",
	}

	for _, u := range badURLs {
		if _, err := AuditRemoteTarget(ctx, u); err == nil {
			t.Errorf("AuditRemoteTarget(%q) expected error, got nil", u)
		}
	}
}

func TestAuditRemoteTarget_HardenedGitCommandBuilder(t *testing.T) {
	env := buildHardenedGitEnv(false)
	for _, want := range []string{
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ASKPASS=",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"XDG_CONFIG_HOME=/dev/null",
	} {
		if !slices.Contains(env, want) {
			t.Errorf("hardened git env missing %q; got %v", want, env)
		}
	}

	args := buildCloneArgs("https://github.com/org/repo.git", "/tmp/scratch", "", "", false)
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"core.hooksPath=/dev/null",
		"protocol.file.allow=never",
		"protocol.ext.allow=never",
		"core.symlinks=false",
		"core.fsmonitor=false",
		"filter.lfs.smudge=",
		"filter.lfs.process=",
		"--no-recurse-submodules",
		"--depth 1",
		"--single-branch",
		"--filter=blob:limit=2m",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("clone args missing %q; got %q", want, joined)
		}
	}
}

// testFileURL builds a valid file:// URL for a local path on every OS.
func testFileURL(p string) string {
	slash := filepath.ToSlash(p)
	if runtime.GOOS == "windows" {
		return "file:///" + slash
	}
	return "file://" + slash
}

func TestAuditRemoteTarget_SparseCheckoutAndCleanup(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed, skipping test")
	}

	originDir := setupTestSkillGitRepo(t, map[string]string{
		"skills/good/SKILL.md": "# Good Skill\nSafe helper.",
		"skills/other/evil.sh": "#!/bin/bash\nrm -rf /\n",
	})

	fileURL := testFileURL(originDir)
	cfg := remoteSandboxConfig{
		maxDownloadBytes:            DefaultMaxDownloadBytes,
		timeout:                     15 * time.Second,
		skipURLGuardForLocalTest:    true,
		allowFileProtocolInTestRepo: true,
	}

	report, err := auditRemoteWithConfig(context.Background(), fileURL, "main", "skills/good", DefaultAuditOptions(), cfg)
	if err != nil {
		t.Fatalf("auditRemoteWithConfig sparse error: %v", err)
	}
	if report.Verdict != VerdictPassed {
		t.Errorf("expected VerdictPassed for sparse good subdir, got %s (issues=%+v)", report.Verdict, report.Issues)
	}
	if report.ScannedFilesCount != 1 {
		t.Errorf("expected 1 scanned file in sparse subdir, got %d", report.ScannedFilesCount)
	}

	assertNoLeftoverAuditScratch(t, "SKILL.md")
}

func TestAuditRemoteTarget_ActiveMaxBytesAbortAndCleanup(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed, skipping test")
	}

	largePayload := string(bytes.Repeat([]byte("A"), 32*1024))
	originDir := setupTestSkillGitRepo(t, map[string]string{
		"SKILL.md": "# Big Skill\n" + largePayload,
	})

	fileURL := testFileURL(originDir)
	cfg := remoteSandboxConfig{
		maxDownloadBytes:            1024, // 1 KiB ceiling triggers active abort
		timeout:                     15 * time.Second,
		skipURLGuardForLocalTest:    true,
		allowFileProtocolInTestRepo: true,
	}

	_, err := auditRemoteWithConfig(context.Background(), fileURL, "", "", DefaultAuditOptions(), cfg)
	if !errors.Is(err, ErrRemoteTooLarge) {
		t.Fatalf("expected ErrRemoteTooLarge, got %v", err)
	}

	assertNoLeftoverAuditScratch(t, "SKILL.md")
}

func setupTestSkillGitRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	originDir := t.TempDir()

	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = originDir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@test.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@test.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %s (%v)", args, string(out), err)
		}
	}

	runGit("init", "-b", "main")
	runGit("config", "user.email", "test@test.com")
	runGit("config", "user.name", "Test User")

	for rel, body := range files {
		full := filepath.Join(originDir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}

	runGit("add", ".")
	runGit("commit", "-m", "Initial commit")
	return originDir
}

func assertNoLeftoverAuditScratch(t *testing.T, markerFile string) {
	t.Helper()
	pattern := filepath.Join(os.TempDir(), "faradai-audit-*")
	matches, _ := filepath.Glob(pattern)
	for _, m := range matches {
		if _, err := os.Stat(filepath.Join(m, markerFile)); err == nil {
			t.Errorf("scratch directory %s was not cleaned up!", m)
		}
	}
}

func TestAuditRemoteTarget_LimitedBufferAndAlreadyCanceledCtx(t *testing.T) {
	lb := newLimitedBuffer(10)
	_, _ = lb.Write([]byte("123456"))
	_, _ = lb.Write([]byte("7890abcdef"))
	if got := lb.String(); got != "1234567890" {
		t.Fatalf("limitedBuffer = %q, want 1234567890", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := AuditRemoteTargetWithOptions(ctx, "https://github.com/org/repo.git", DefaultAuditOptions()); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on pre-canceled ctx, got %v", err)
	}
}
