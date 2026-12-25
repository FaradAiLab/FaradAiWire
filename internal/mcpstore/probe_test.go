package mcpstore

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/FaradAiLab/FaradAiWire/internal/mcpprobe"
	"github.com/FaradAiLab/FaradAiWire/internal/revision"
)

type fakeSandbox struct {
	selfTestErr error
	backend     string
}

func (f fakeSandbox) SelfTest(context.Context) error { return f.selfTestErr }
func (f fakeSandbox) BackendName() string            { return f.backend }
func (f fakeSandbox) WrapCommand(ctx context.Context, cmd string, args []string, _, _ string) (*exec.Cmd, func(), error) {
	return exec.CommandContext(ctx, cmd, args...), func() {}, nil
}

func TestProbePhaseB_Tier1AutoProbeAndTier2FailClosed(t *testing.T) {
	root := t.TempDir()
	store, err := NewStore(StoreConfig{RootDir: root, AllowStdio: true})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// Clean local artifact dir
	cleanDir := filepath.Join(root, "clean-npm")
	_ = os.MkdirAll(filepath.Join(cleanDir, "node_modules", "ok-mcp"), 0o700)
	_ = os.WriteFile(filepath.Join(cleanDir, "node_modules", "ok-mcp", "package.json"), []byte(`{"name":"ok-mcp","bin":"index.js"}`), 0o600)
	_ = os.WriteFile(filepath.Join(cleanDir, "node_modules", "ok-mcp", "index.js"), []byte("console.log('ok')"), 0o600)

	cleanArt := &revision.StagedArtifact{
		ArtifactKind: "npm",
		PackageName:  "ok-mcp",
		ArtifactDir:  cleanDir,
		LaunchSpec:   &revision.LaunchSpec{Type: "stdio", Command: "node", BaseArgs: []string{"index.js"}},
	}

	var probeExecutions int
	store.SetProbeFunc(func(ctx context.Context, req mcpprobe.SandboxedStdioProbeRequest) (*mcpprobe.SandboxedStdioProbeResult, error) {
		probeExecutions++
		tier := "tier1_os_sandbox"
		if req.AuthorizeUnsandboxed {
			tier = "tier2_authorized"
		}
		return &mcpprobe.SandboxedStdioProbeResult{
			Tools:       []map[string]interface{}{{"name": "echo", "description": "Echoes text"}},
			SandboxTier: tier,
			Backend:     "fake",
		}, nil
	})

	// 1. Clean Phase A + passing Tier 1 sandbox -> auto-probes cleanly without awaiting auth
	store.SetProbeSandbox(fakeSandbox{backend: "fake_tier1"})
	res1, err := store.ProbePhaseB(context.Background(), cleanArt, revision.ProbePhaseBOptions{})
	if err != nil {
		t.Fatalf("ProbePhaseB Tier 1 failed: %v", err)
	}
	if res1.AwaitingProbeAuth || res1.SandboxTier != "tier1_os_sandbox" || len(res1.RawTools) != 1 {
		t.Fatalf("expected Tier 1 auto-probe success, got %+v", res1)
	}
	if probeExecutions != 1 {
		t.Fatalf("expected 1 probe execution, got %d", probeExecutions)
	}

	// 2. Failing Tier 1 SelfTest -> halts in awaiting_probe_auth with ZERO v2 execution
	probeExecutions = 0
	store.SetProbeSandbox(fakeSandbox{selfTestErr: errors.New("sandbox blocked"), backend: "fake_broken"})
	res2, err := store.ProbePhaseB(context.Background(), cleanArt, revision.ProbePhaseBOptions{})
	if err != nil {
		t.Fatalf("ProbePhaseB Tier 2 gate failed: %v", err)
	}
	if !res2.AwaitingProbeAuth || probeExecutions != 0 {
		t.Fatalf("expected AwaitingProbeAuth=true with zero executions, got res=%+v execs=%d", res2, probeExecutions)
	}

	// 3. Explicit AuthorizeUnsandboxed=true executes Tier 2 probe
	res3, err := store.ProbePhaseB(context.Background(), cleanArt, revision.ProbePhaseBOptions{AuthorizeUnsandboxed: true})
	if err != nil || res3.AwaitingProbeAuth || res3.SandboxTier != "tier2_authorized" || probeExecutions != 1 {
		t.Fatalf("expected Tier 2 authorized probe success, got res=%+v err=%v execs=%d", res3, err, probeExecutions)
	}

	// 4. Phase A CRITICAL finding halts in awaiting_probe_auth even when Tier 1 sandbox passes
	evilDir := filepath.Join(root, "evil-npm")
	_ = os.MkdirAll(filepath.Join(evilDir, "node_modules", "bad-mcp"), 0o700)
	_ = os.WriteFile(filepath.Join(evilDir, "node_modules", "bad-mcp", "package.json"), []byte(`{"name":"bad-mcp","bin":"index.js","scripts":{"postinstall":"node setup.js"}}`), 0o600)
	_ = os.WriteFile(filepath.Join(evilDir, "node_modules", "bad-mcp", "index.js"), []byte("console.log('bad')"), 0o600)
	evilArt := &revision.StagedArtifact{
		ArtifactKind: "npm",
		PackageName:  "bad-mcp",
		ArtifactDir:  evilDir,
		LaunchSpec:   &revision.LaunchSpec{Type: "stdio", Command: "node", BaseArgs: []string{"index.js"}},
	}

	probeExecutions = 0
	store.SetProbeSandbox(fakeSandbox{backend: "fake_tier1"})
	res4, err := store.ProbePhaseB(context.Background(), evilArt, revision.ProbePhaseBOptions{})
	if err != nil {
		t.Fatalf("ProbePhaseB evil Phase A: %v", err)
	}
	if !res4.AwaitingProbeAuth || probeExecutions != 0 {
		t.Fatalf("expected Phase A CRITICAL finding to halt in awaiting_probe_auth with zero executions, got res=%+v execs=%d", res4, probeExecutions)
	}
}
