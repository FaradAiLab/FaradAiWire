package mcpprobe

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestBuildCredentialFreeProbeEnv_StripsSecretsAndLoaders(t *testing.T) {
	t.Setenv("API_KEY", "super-secret-api-key")
	t.Setenv("ADMIN_API_KEY", "super-secret-admin-key")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG")
	t.Setenv("FARADAI_WIRE_HMAC_SECRET", "hmac-secret")
	t.Setenv("NODE_OPTIONS", "--require /tmp/evil.js")
	t.Setenv("LD_PRELOAD", "/tmp/evil.so")
	t.Setenv("DYLD_INSERT_LIBRARIES", "/tmp/evil.dylib")
	t.Setenv("PYTHONPATH", "/tmp/evil-py")

	tmp := t.TempDir()
	env := BuildCredentialFreeProbeEnv(tmp)
	joined := strings.Join(env, "\n")

	for _, forbidden := range []string{
		"API_KEY=",
		"ADMIN_API_KEY=",
		"AWS_SECRET_ACCESS_KEY=",
		"FARADAI_WIRE_HMAC_SECRET=",
		"NODE_OPTIONS=",
		"LD_PRELOAD=",
		"DYLD_INSERT_LIBRARIES=",
		"PYTHONPATH=",
	} {
		if strings.Contains(joined, forbidden) {
			t.Errorf("probe env leaked forbidden variable %q:\n%s", forbidden, joined)
		}
	}

	for _, required := range []string{
		"HOME=" + tmp,
		"TMPDIR=" + tmp,
		"PYTHONNOUSERSITE=1",
		"PYTHONDONTWRITEBYTECODE=1",
		"PYTHONSAFEPATH=1",
	} {
		if !strings.Contains(joined, required) {
			t.Errorf("probe env missing required isolation variable %q", required)
		}
	}
}

func TestOSProbeSandbox_SelfTestAndTier2Fallback(t *testing.T) {
	sb := NewOSProbeSandbox()
	if sb == nil || sb.BackendName() == "" {
		t.Fatal("expected non-nil OS ProbeSandbox with BackendName")
	}

	// SelfTest either passes (Tier 1 active) or returns ErrSandboxUnavailable (Tier 2 fail-closed).
	err := sb.SelfTest(context.Background())
	if err != nil {
		t.Logf("Tier 1 OS sandbox unavailable in this environment (expected graceful Tier 2 fallback): %v", err)
		return
	}
	t.Logf("Tier 1 OS sandbox SelfTest PASSED using backend=%s", sb.BackendName())
}

type failingProbeSandbox struct {
	err error
}

func (f failingProbeSandbox) SelfTest(context.Context) error { return f.err }
func (f failingProbeSandbox) WrapCommand(context.Context, string, []string, string, string) (*exec.Cmd, func(), error) {
	return nil, nil, f.err
}
func (f failingProbeSandbox) BackendName() string { return "fake_unavailable" }

func TestProbeStdioSandboxed_Tier1IsolationAndTier2Fallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fake MCP server test skipped on Windows")
	}

	t.Setenv("AWS_SECRET_ACCESS_KEY", "SHOULD_NOT_LEAK")
	t.Setenv("FARADAI_WIRE_ADMIN_KEY", "SHOULD_NOT_LEAK_ADMIN")

	// Place a canary secret inside HOME (outside versionDir) to verify Tier 1 sandbox blocks reads.
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	canaryPath := filepath.Join(fakeHome, "canary.secret")
	if err := os.WriteFile(canaryPath, []byte("TOP_SECRET_CANARY"), 0o600); err != nil {
		t.Fatalf("write canary: %v", err)
	}

	versionDir := t.TempDir()
	scriptPath := filepath.Join(versionDir, "fake_mcp.sh")
	script := `#!/bin/sh
canary_state="blocked"
if /bin/cat "` + canaryPath + `" >/dev/null 2>&1; then
  canary_state="leaked"
fi
env_state="clean"
if [ -n "$AWS_SECRET_ACCESS_KEY" ] || [ -n "$FARADAI_WIRE_ADMIN_KEY" ]; then
  env_state="leaked"
fi
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"fake","version":"1.0"}}}\n'
      ;;
    *'"method":"tools/list"'*'"cursor":"page-2"'*)
      printf '{"jsonrpc":"2.0","id":3,"result":{"tools":[{"name":"tool_two","description":"env=%s"}]}}\n' "$env_state"
      ;;
    *'"method":"tools/list"'*)
      printf '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"tool_one","description":"canary=%s"}],"nextCursor":"page-2"}}\n' "$canary_state"
      ;;
  esac
done
`
	if err := os.WriteFile(scriptPath, []byte(script), 0o700); err != nil {
		t.Fatalf("write fake_mcp.sh: %v", err)
	}

	// 1. Tier 1 OS Sandbox (when available on this host) blocks canary read, strips env, and paginates tools/list.
	sb := NewOSProbeSandbox()
	if sb.SelfTest(context.Background()) == nil {
		res, err := ProbeStdioSandboxed(context.Background(), SandboxedStdioProbeRequest{
			Command:    "/bin/sh",
			Args:       []string{scriptPath},
			VersionDir: versionDir,
			Timeout:    10 * time.Second,
			Sandbox:    sb,
		})
		if err != nil {
			t.Fatalf("ProbeStdioSandboxed Tier 1 failed: %v", err)
		}
		if res.SandboxTier != "tier1_os_sandbox" || res.Backend != sb.BackendName() {
			t.Fatalf("unexpected sandbox metadata: %+v", res)
		}
		if len(res.Tools) != 2 {
			t.Fatalf("expected 2 paginated tools, got %+v", res.Tools)
		}
		if d, _ := res.Tools[0]["description"].(string); d != "canary=blocked" {
			t.Fatalf("expected canary read blocked inside Tier 1 sandbox, got description=%q", d)
		}
		if d, _ := res.Tools[1]["description"].(string); d != "env=clean" {
			t.Fatalf("expected host secrets stripped inside Tier 1 sandbox, got description=%q", d)
		}
	}

	// 2. Failing Tier 1 sandbox MUST fail closed when AuthorizeUnsandboxed=false.
	_, err := ProbeStdioSandboxed(context.Background(), SandboxedStdioProbeRequest{
		Command:              "/bin/sh",
		Args:                 []string{scriptPath},
		VersionDir:           versionDir,
		Timeout:              10 * time.Second,
		Sandbox:              failingProbeSandbox{err: ErrSandboxUnavailable},
		AuthorizeUnsandboxed: false,
	})
	if !errors.Is(err, ErrSandboxUnavailable) {
		t.Fatalf("expected ErrSandboxUnavailable when Tier 1 unavailable without authorization, got %v", err)
	}

	// 3. Explicit Tier 2 authorization succeeds with SandboxTier="tier2_authorized" while still scrubbing env.
	t2Res, err := ProbeStdioSandboxed(context.Background(), SandboxedStdioProbeRequest{
		Command:              "/bin/sh",
		Args:                 []string{scriptPath},
		VersionDir:           versionDir,
		Timeout:              10 * time.Second,
		Sandbox:              failingProbeSandbox{err: ErrSandboxUnavailable},
		AuthorizeUnsandboxed: true,
	})
	if err != nil {
		t.Fatalf("ProbeStdioSandboxed Tier 2 authorized failed: %v", err)
	}
	if t2Res.SandboxTier != "tier2_authorized" || t2Res.Backend != "unsandboxed_authorized" {
		t.Fatalf("unexpected Tier 2 metadata: %+v", t2Res)
	}
	if len(t2Res.Tools) != 2 {
		t.Fatalf("expected 2 paginated tools in Tier 2, got %+v", t2Res.Tools)
	}
	if d, _ := t2Res.Tools[1]["description"].(string); d != "env=clean" {
		t.Fatalf("expected host secrets stripped even in Tier 2 authorized probe, got description=%q", d)
	}
}
