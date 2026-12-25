package mcpprobe

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// ErrSandboxUnavailable indicates that Tier 1 OS-level probe sandboxing is unavailable
// or failed its startup self-test on the current host, requiring Tier 2 explicit human
// authorization (awaiting_probe_auth) before probing untrusted stdio artifacts.
var ErrSandboxUnavailable = errors.New("tier 1 OS probe sandbox is unavailable")

// ProbeSandbox abstracts OS-kernel process isolation for Phase B untrusted stdio probing.
type ProbeSandbox interface {
	SelfTest(ctx context.Context) error
	WrapCommand(ctx context.Context, command string, args []string, versionDir, probeTmpDir string) (*exec.Cmd, func(), error)
	BackendName() string
}

// NewOSProbeSandbox returns the platform-native Tier 1 OS probe sandbox implementation.
func NewOSProbeSandbox() ProbeSandbox {
	return newPlatformProbeSandbox()
}

// SandboxedStdioProbeRequest configures a credential-free Phase B stdio MCP probe.
type SandboxedStdioProbeRequest struct {
	Command              string
	Args                 []string
	VersionDir           string
	AuthorizeUnsandboxed bool
	OnProgress           func(string)
	Timeout              time.Duration
	Sandbox              ProbeSandbox
}

// SandboxedStdioProbeResult holds the discovered tools and sandbox execution tier metadata.
type SandboxedStdioProbeResult struct {
	Tools       []map[string]interface{} `json:"tools"`
	SandboxTier string                   `json:"sandbox_tier"` // "tier1_os_sandbox" or "tier2_authorized"
	Backend     string                   `json:"backend"`
}

// BuildCredentialFreeProbeEnv constructs a completely scrubbed environment for Phase B
// untrusted stdio probing: zero production AuthToken, zero proto.Env secrets, zero
// blockedHostRefEnvVars, and zero dangerous loader injection variables.
func BuildCredentialFreeProbeEnv(probeTmpDir string) []string {
	pathVal := os.Getenv("PATH")
	if strings.TrimSpace(pathVal) == "" {
		if runtime.GOOS == "windows" {
			pathVal = `C:\Windows\System32;C:\Windows`
		} else {
			pathVal = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
		}
	}
	if probeTmpDir == "" {
		probeTmpDir = os.TempDir()
	}

	env := []string{
		"PATH=" + pathVal,
		"HOME=" + probeTmpDir,
		"TMPDIR=" + probeTmpDir,
		"TMP=" + probeTmpDir,
		"TEMP=" + probeTmpDir,
		"PYTHONNOUSERSITE=1",
		"PYTHONDONTWRITEBYTECODE=1",
		"PYTHONSAFEPATH=1",
		"UV_OFFLINE=1",
		"UV_NO_CONFIG=1",
		"UV_NO_BUILD=1",
		"UV_PYTHON_DOWNLOADS=never",
		"npm_config_ignore_scripts=true",
		"npm_config_offline=true",
		"npm_config_update_notifier=false",
	}
	if runtime.GOOS == "windows" {
		env = append(env, "USERPROFILE="+probeTmpDir)
		if sr := os.Getenv("SYSTEMROOT"); sr != "" {
			env = append(env, "SYSTEMROOT="+sr)
		}
	}
	return env
}

// ProbeStdioSandboxed executes an MCP initialize ("2025-06-18") + notifications/initialized +
// paginated tools/list probe inside the Tier 1 OS sandbox (or directly only when
// req.AuthorizeUnsandboxed is explicitly true for Tier 2).
func ProbeStdioSandboxed(ctx context.Context, req SandboxedStdioProbeRequest) (*SandboxedStdioProbeResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	trimmedCmd := strings.TrimSpace(req.Command)
	if trimmedCmd == "" {
		return nil, errors.New("command cannot be empty for sandboxed stdio probe")
	}

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	probeTmpDir, err := os.MkdirTemp("", "faradaiwire-probe-*")
	if err != nil {
		return nil, fmt.Errorf("create ephemeral probe tmpdir: %w", err)
	}
	defer os.RemoveAll(probeTmpDir)

	versionDir := strings.TrimSpace(req.VersionDir)
	if versionDir == "" {
		versionDir = filepath.Dir(trimmedCmd)
	}

	sb := req.Sandbox
	if sb == nil {
		sb = NewOSProbeSandbox()
	}

	var (
		cmd     *exec.Cmd
		cleanup func()
		tier    string
		backend string
	)

	if sb != nil && sb.SelfTest(probeCtx) == nil {
		wrappedCmd, wrapCleanup, wrapErr := sb.WrapCommand(probeCtx, trimmedCmd, req.Args, versionDir, probeTmpDir)
		if wrapErr == nil {
			cmd = wrappedCmd
			cleanup = wrapCleanup
			tier = "tier1_os_sandbox"
			backend = sb.BackendName()
		} else if !req.AuthorizeUnsandboxed {
			return nil, fmt.Errorf("%w: %v", ErrSandboxUnavailable, wrapErr)
		}
	} else if !req.AuthorizeUnsandboxed {
		return nil, ErrSandboxUnavailable
	}

	if cmd == nil {
		cmd = exec.CommandContext(probeCtx, trimmedCmd, req.Args...)
		tier = "tier2_authorized"
		backend = "unsandboxed_authorized"
	}
	if cleanup != nil {
		defer cleanup()
	}

	cmd.Env = BuildCredentialFreeProbeEnv(probeTmpDir)
	procGuard := configureProbeProcess(cmd)

	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("failed to open stdin pipe: %w", err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdinPipe.Close()
		return nil, fmt.Errorf("failed to open stdout pipe: %w", err)
	}

	stderrBuf := safeBuffer{onLine: req.OnProgress}
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		_ = stdinPipe.Close()
		_ = stdoutPipe.Close()
		return nil, fmt.Errorf("failed to start sandboxed stdio subprocess %q: %w", trimmedCmd, err)
	}
	procGuard.afterStart()

	stopAfter := context.AfterFunc(probeCtx, procGuard.killTree)
	defer func() {
		stopAfter()
		_ = stdinPipe.Close()
		procGuard.killTree()
		procGuard.markReaped()
		_ = cmd.Wait()
		stderrBuf.FlushPending()
	}()

	scanner := bufio.NewScanner(stdoutPipe)
	buf := make([]byte, 64*1024)
	scanner.Buffer(buf, maxProbeBodyBytes)

	initReq := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"FaradAiWireSandboxedProber","version":"1.0"}}}` + "\n"
	if _, err := io.WriteString(stdinPipe, initReq); err != nil {
		return nil, fmt.Errorf("failed to write initialize request: %w", err)
	}
	if err := awaitStdioInitialize(probeCtx, scanner, trimmedCmd, &stderrBuf); err != nil {
		return nil, err
	}

	notif := `{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n"
	if _, err := io.WriteString(stdinPipe, notif); err != nil {
		return nil, fmt.Errorf("failed to write initialized notification: %w", err)
	}

	var allTools []map[string]interface{}
	cursor := ""
	seenCursors := make(map[string]struct{})
	for page := 0; page < maxProbePages; page++ {
		toolsReqBytes, mErr := newToolsListBytes(2+page, cursor)
		if mErr != nil {
			return nil, fmt.Errorf("marshal tools/list request: %w", mErr)
		}
		if _, err := stdinPipe.Write(append(toolsReqBytes, '\n')); err != nil {
			return nil, fmt.Errorf("failed to write tools/list request: %w", err)
		}
		pageTools, nextCursor, err := awaitStdioToolsListPage(probeCtx, scanner, trimmedCmd, &stderrBuf)
		if err != nil {
			return nil, err
		}
		allTools = append(allTools, pageTools...)
		if nextCursor == "" {
			return &SandboxedStdioProbeResult{
				Tools:       allTools,
				SandboxTier: tier,
				Backend:     backend,
			}, nil
		}
		if _, dup := seenCursors[nextCursor]; dup {
			return nil, fmt.Errorf("duplicate tools/list pagination cursor %q from stdio subprocess %q", nextCursor, trimmedCmd)
		}
		seenCursors[nextCursor] = struct{}{}
		cursor = nextCursor
	}
	return nil, fmt.Errorf("tools/list pagination exceeded %d pages from stdio subprocess %q", maxProbePages, trimmedCmd)
}
