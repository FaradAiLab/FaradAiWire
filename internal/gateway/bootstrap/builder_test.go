package bootstrap

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FaradAiLab/FaradAiWire/internal/agent"
	"github.com/FaradAiLab/FaradAiWire/internal/config"
	"github.com/FaradAiLab/FaradAiWire/internal/filter"
	"github.com/FaradAiLab/FaradAiWire/internal/guard/hitltypes"
	"github.com/FaradAiLab/FaradAiWire/internal/policy"
	"github.com/FaradAiLab/FaradAiWire/internal/protocol"
	"github.com/FaradAiLab/FaradAiWire/internal/session"
	duckdbTelemetry "github.com/FaradAiLab/FaradAiWire/internal/telemetry/duckdb"
	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

func TestBuilder_Build_DefaultConfig(t *testing.T) {
	tempDir := t.TempDir()
	enabled := true
	cfg := &config.Config{
		Mode:       "sse",
		ListenPort: 8080,
		AdminPort:  9090,
		AgentsDir:  filepath.Join(tempDir, "agents"),
		Telemetry: config.TelemetryConfig{
			Enabled: &enabled,
			DBPath:  ":memory:",
		},
		SSE: config.SSEConfig{
			TargetURL: "http://localhost:8081/sse",
		},
	}

	deps, err := Build(cfg, nil)
	if err != nil {
		t.Fatalf("failed to build dependencies: %v", err)
	}
	defer deps.Cleanup()

	if deps.Pipeline == nil {
		t.Error("expected non-nil Pipeline")
	}
	if deps.DBManager == nil {
		t.Error("expected non-nil DBManager")
	}
	if deps.TelemetryEngine == nil {
		t.Error("expected non-nil TelemetryEngine")
	}
	if deps.GuardCatalog == nil {
		t.Error("expected non-nil GuardCatalog")
	}
	if deps.PolicyStore == nil {
		t.Error("expected non-nil PolicyStore")
	}
	if deps.SchemaStore == nil {
		t.Error("expected non-nil SchemaStore")
	}
	if deps.SettingsStore == nil {
		t.Error("expected non-nil SettingsStore")
	}
	if deps.SettingsCache == nil {
		t.Error("expected non-nil SettingsCache")
	} else if deps.SettingsCache.Get() == nil {
		t.Error("expected non-nil OperationalSettings in SettingsCache")
	}
	if deps.SSEProxy == nil {
		t.Error("expected non-nil SSEProxy")
	}
	if deps.AdminServer == nil {
		t.Error("expected non-nil AdminServer")
	}
	if deps.Coordinator == nil {
		t.Error("expected non-nil Coordinator")
	}
}

func TestBuilder_Build_SamePort_Rejection(t *testing.T) {
	cfg := &config.Config{
		ListenPort: 8080,
		AdminPort:  8080,
	}

	_, err := Build(cfg, nil)
	if err == nil {
		t.Fatal("expected error when listen_port and admin_port are identical, got nil")
	}
}

func TestBuilder_Build_ProtocolStore_InUseIntegrity(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("FARADAI_WIRE_HOME", tempDir)

	enabled := false
	cfg := &config.Config{
		Mode:         "sse",
		ListenPort:   8080,
		AdminPort:    9090,
		AgentsDir:    filepath.Join(tempDir, "agents"),
		ProtocolsDir: filepath.Join(tempDir, "protocols"),
		Telemetry: config.TelemetryConfig{
			Enabled: &enabled,
			DBPath:  filepath.Join(tempDir, "telemetry.duckdb"),
		},
		SSE: config.SSEConfig{
			TargetURL: "http://localhost:8081/sse",
		},
	}

	deps, err := Build(cfg, nil)
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	defer deps.Cleanup()

	if deps.ProtocolStore == nil {
		t.Fatal("expected non-nil ProtocolStore wired by Build")
	}

	if err := deps.ProtocolStore.Save(&protocol.Protocol{
		ID:      "corp-proto",
		Name:    "corp-proto",
		Type:    "stdio",
		Command: "cat",
	}); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	if err := deps.AgentRepo.SaveAgentConfig("demo-agent", &agent.RouteConfig{
		AgentName: "demo-agent",
		Protocols: []agent.ProtocolConfig{
			{ID: "corp-proto", Name: "corp-proto", Type: "stdio", Command: "cat"},
		},
	}); err != nil {
		t.Fatalf("SaveAgentConfig failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodDelete, "/admin/protocols/corp-proto", nil)
	rec := httptest.NewRecorder()
	deps.AdminServer.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusConflict {
		t.Fatalf("DELETE /admin/protocols/corp-proto = %d, want 409 Conflict (body: %s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "PROTOCOL_IN_USE") {
		t.Fatalf("expected PROTOCOL_IN_USE error code in body, got: %s", rec.Body.String())
	}
}

func TestBuilder_Build_ModeStdioRejectedWhenStdioDisabled(t *testing.T) {
	allowStdio := false
	cfg := &config.Config{
		AllowStdio: &allowStdio,
		Mode:       "stdio",
		Stdio: config.StdioConfig{
			Command: "cat",
		},
		ListenPort: 19490,
		AdminPort:  19495,
	}
	if _, err := Build(cfg, nil); err == nil {
		t.Fatal("expected Build to reject mode=stdio when allow_stdio=false")
	}
}

func TestBuilder_Build_BootstrapsAdminKeyAndDefaultProfile(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("FARADAI_WIRE_HOME", tempDir)
	t.Setenv("FARADAI_WIRE_API_KEY", "")

	allowStdio := false
	enabled := false
	cfg := &config.Config{
		AllowStdio: &allowStdio,
		Mode:       "sse",
		ListenPort: 19491,
		AdminPort:  19496,
		Telemetry: config.TelemetryConfig{
			Enabled: &enabled,
			DBPath:  ":memory:",
		},
	}

	deps, err := Build(cfg, nil)
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	defer deps.Cleanup()

	keys := deps.KeyStore.ListKeys()
	var foundAdmin bool
	for _, k := range keys {
		if !k.Revoked && k.Role == "Admin" && k.AgentName == "*" && strings.HasPrefix(k.RawKey, "faw_live_") {
			foundAdmin = true
		}
	}
	if !foundAdmin {
		t.Fatalf("expected auto-provisioned Bootstrap Master Key (Admin, *), got: %+v", keys)
	}

	if defaultCfg, err := deps.AgentRepo.GetAgentConfig("default"); err != nil || defaultCfg == nil {
		t.Fatalf("expected default Security Profile to be seeded in container mode, err=%v", err)
	}
}

func TestBuilder_Build_SeedsDefaultProfileInStandaloneModeWhenEmpty(t *testing.T) {
	t.Run("empty standalone agents dir seeds default profile", func(t *testing.T) {
		tempDir := t.TempDir()
		t.Setenv("FARADAI_WIRE_HOME", tempDir)

		enabled := false
		cfg := &config.Config{
			Mode:         "sse",
			ListenPort:   19493,
			AdminPort:    19498,
			AgentsDir:    filepath.Join(tempDir, "agents"),
			ProtocolsDir: filepath.Join(tempDir, "protocols"),
			Telemetry: config.TelemetryConfig{
				Enabled: &enabled,
				DBPath:  ":memory:",
			},
		}

		deps, err := Build(cfg, nil)
		if err != nil {
			t.Fatalf("Build failed: %v", err)
		}
		defer deps.Cleanup()

		defaultCfg, err := deps.AgentRepo.GetAgentConfig("default")
		if err != nil || defaultCfg == nil {
			t.Fatalf("expected default Security Profile to be seeded in standalone mode, err=%v", err)
		}
		if defaultCfg.RoutingMode != "aggregated" {
			t.Fatalf("expected default profile routing_mode=aggregated, got %q", defaultCfg.RoutingMode)
		}
		if len(defaultCfg.Protocols) != 0 {
			t.Fatalf("expected empty protocols on default profile, got %+v", defaultCfg.Protocols)
		}
	})

	t.Run("existing profile prevents seeding default profile", func(t *testing.T) {
		tempDir := t.TempDir()
		t.Setenv("FARADAI_WIRE_HOME", tempDir)

		agentsDir := filepath.Join(tempDir, "agents")
		preRepo := agent.NewFSRepository(agentsDir)
		if err := preRepo.SaveAgentConfig("custom-agent", &agent.RouteConfig{
			AgentID:     "custom-agent",
			AgentName:   "custom-agent",
			RoutingMode: "aggregated",
			Protocols:   []agent.ProtocolConfig{},
		}); err != nil {
			t.Fatalf("seed custom-agent: %v", err)
		}

		enabled := false
		cfg := &config.Config{
			Mode:         "sse",
			ListenPort:   19494,
			AdminPort:    19499,
			AgentsDir:    agentsDir,
			ProtocolsDir: filepath.Join(tempDir, "protocols"),
			Telemetry: config.TelemetryConfig{
				Enabled: &enabled,
				DBPath:  ":memory:",
			},
		}

		deps, err := Build(cfg, nil)
		if err != nil {
			t.Fatalf("Build failed: %v", err)
		}
		defer deps.Cleanup()

		if _, err := deps.AgentRepo.GetAgentConfig("default"); !errors.Is(err, agent.ErrAgentNotFound) {
			t.Fatalf("expected default profile not to be seeded when agents already exist, got err=%v", err)
		}
	})
}

func TestBuilder_Build_ToolDispatcherBlocksCloudMetadataSSRF(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("FARADAI_WIRE_HOME", tempDir)

	allowStdio := false
	enabled := false
	cfg := &config.Config{
		AllowStdio: &allowStdio,
		Mode:       "sse",
		ListenPort: 19492,
		AdminPort:  19497,
		Telemetry: config.TelemetryConfig{
			Enabled: &enabled,
			DBPath:  ":memory:",
		},
	}

	deps, err := Build(cfg, nil)
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	defer deps.Cleanup()

	if deps.ToolDispatcher == nil {
		t.Fatal("expected deps.ToolDispatcher to be wired")
	}

	if err := deps.AgentRepo.SaveAgentConfig("imds-agent", &agent.RouteConfig{
		AgentName:   "imds-agent",
		RoutingMode: "aggregated",
		Protocols: []agent.ProtocolConfig{
			{
				ID:           "imds",
				Name:         "imds",
				Type:         "http",
				URLOrCommand: "http://169.254.169.254/latest/meta-data",
				AllowedTools: []string{"probe"},
			},
		},
		EnabledTools: []string{"imds__probe"},
	}); err != nil {
		t.Fatalf("SaveAgentConfig failed: %v", err)
	}
	if err := deps.AgentRepo.SaveAgentManifest("imds-agent", []agent.ToolMetadata{
		{
			Name:          "imds__probe",
			RawName:       "probe",
			CanonicalName: "imds__probe",
			ProtocolID:    "imds",
			ProtocolName:  "imds",
		},
	}); err != nil {
		t.Fatalf("SaveAgentManifest failed: %v", err)
	}

	ctx := context.Background()
	bridge, err := deps.SessionMgr.CreateBridge(ctx, "imds-agent", "sess-ssrf-test", nil)
	if err != nil {
		t.Fatalf("CreateBridge failed: %v", err)
	}
	defer bridge.Close()

	res, err := deps.ToolDispatcher.DispatchTool(ctx, "imds-agent", "imds__probe", &mcp.Request{
		JSONRPC: "2.0",
		ID:      1,
		Method:  "tools/call",
	}, nil, bridge)
	if err != nil {
		t.Fatalf("DispatchTool returned unexpected error: %v", err)
	}
	if res == nil || res.Response == nil || res.Response.Error == nil {
		t.Fatalf("expected SSRF error response for cloud metadata IMDS, got %+v", res)
	}
	msg := strings.ToLower(res.Response.Error.Message)
	if !strings.Contains(msg, "metadata") && !strings.Contains(msg, "ssrf") && !strings.Contains(msg, "blocked") {
		t.Fatalf("expected cloud metadata/SSRF block error in Streamable HTTP tool call, got: %q", res.Response.Error.Message)
	}
}

type captureSecAudit struct {
	events []*filter.SecurityAuditEvent
}

func (c *captureSecAudit) LogSecurityEvent(ev *filter.SecurityAuditEvent) {
	c.events = append(c.events, ev)
}

func TestHitlResolutionSecurityCallback_PropagatesSessionID(t *testing.T) {
	capLog := &captureSecAudit{}
	cb := hitlResolutionSecurityCallback(capLog)
	if cb == nil {
		t.Fatal("expected non-nil callback")
	}
	cb(hitltypes.HITLResolutionInfo{
		CallID:          "call-hitl-1",
		SessionID:       "sess_hitl_0123456789abcdef",
		ClientName:      "claude-code",
		ToolName:        "exec_cmd",
		Approved:        true,
		ApprovedBy:      "local-operator",
		ApprovalChannel: "web_rest",
		Outcome:         "allowed",
		ActorIP:         "127.0.0.1",
		DecisionEngine:  "STRICT_HITL_GATE",
	})
	if len(capLog.events) != 1 || capLog.events[0].SessionID != "sess_hitl_0123456789abcdef" || capLog.events[0].ClientName != "claude-code" {
		t.Fatalf("expected SecurityAuditEvent with SessionID and ClientName, got %+v", capLog.events)
	}
}

func TestDuckDBClientBackingAdapter_ColdMissRehydration(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "rehydrate.duckdb")
	eng, err := duckdbTelemetry.New(duckdbTelemetry.Config{
		DBPath:       dbPath,
		BufferSize:   64,
		BatchFlushMs: 10,
	})
	if err != nil {
		t.Fatalf("duckdb.New: %v", err)
	}
	defer eng.Close()

	adapter := &duckdbClientBackingAdapter{engine: eng}
	store1 := session.NewSessionClientStore()
	store1.SetBackingStore(adapter)

	store1.RecordOnce("sess_boot_1", "alpha", "key_owner_1", "antigravity", "2.1.0")
	if err := eng.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	// Simulate daemon restart with a fresh empty in-memory ClientStore sharing the DuckDB backing store
	store2 := session.NewSessionClientStore()
	store2.SetBackingStore(adapter)

	name, ver, ok := store2.Get(context.Background(), "sess_boot_1", "alpha", "key_owner_1")
	if !ok || name != "antigravity" || ver != "2.1.0" {
		t.Fatalf("expected cold-miss rehydration from DuckDB, got name=%q ver=%q ok=%v", name, ver, ok)
	}

	// Fail-closed: wrong owner APIKeyID must NOT rehydrate across tenants
	if nameWrong, _, okWrong := store2.Get(context.Background(), "sess_boot_1", "alpha", "key_other"); okWrong || nameWrong != "" {
		t.Fatalf("expected fail-closed mismatch on different APIKeyID, got name=%q ok=%v", nameWrong, okWrong)
	}
}

func TestBuilder_Build_SyncsStaleBuiltinRuleAndPropagatesDLPJSON(t *testing.T) {
	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "wire.duckdb")
	agentsDir := filepath.Join(tempDir, "agents")
	ctx := context.Background()

	// Pre-seed DuckDB with stale built-in regex and an operator override on that rule.
	ps, err := policy.OpenDuckDBStore(dbPath)
	if err != nil {
		t.Fatalf("OpenDuckDBStore failed: %v", err)
	}
	if err := ps.Migrate(ctx); err != nil {
		_ = ps.Close()
		t.Fatalf("Migrate failed: %v", err)
	}
	if err := policy.Seed(ctx, ps); err != nil {
		_ = ps.Close()
		t.Fatalf("Seed failed: %v", err)
	}

	staleRule := &policy.DlpPatternRule{
		ID:            "rule:path-encoded",
		Name:          "Encoded Path Traversal Sequences",
		Description:   "stale",
		Category:      "security",
		Regex:         `(?i)%2e%2e[%2f%5c]`,
		DefaultAction: policy.ActionAudit,
		Direction:     policy.DirectionRequest,
		CWE:           "CWE-22",
		Severity:      "HIGH",
		IsBuiltin:     true,
	}
	if err := ps.UpdateBuiltinRule(ctx, staleRule); err != nil {
		_ = ps.Close()
		t.Fatalf("UpdateBuiltinRule failed: %v", err)
	}

	agentCfg := &policy.AgentPolicyConfig{
		AgentName: "sync-agent",
		PackIDs:   []string{"pack:path-traversal"},
		Overrides: []policy.RuleOverride{
			{RuleID: "rule:path-encoded", Action: policy.ActionBlock, Enabled: true},
		},
	}
	compiler := policy.NewCompiler(ps, policy.WithAgentsDir(agentsDir))
	if err := compiler.SaveConfigAndCompile(ctx, agentCfg); err != nil {
		_ = ps.Close()
		t.Fatalf("SaveConfigAndCompile failed: %v", err)
	}
	if err := ps.Close(); err != nil {
		t.Fatalf("close pre-seeded store failed: %v", err)
	}

	// Boot via Build(): must run SyncBuiltinRules + PropagatePackUpdate.
	enabled := true
	cfg := &config.Config{
		Mode:       "sse",
		ListenPort: 8080,
		AdminPort:  9090,
		AgentsDir:  agentsDir,
		Telemetry: config.TelemetryConfig{
			Enabled: &enabled,
			DBPath:  dbPath,
		},
		SSE: config.SSEConfig{
			TargetURL: "http://localhost:8081/sse",
		},
	}
	deps, err := Build(cfg, nil)
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	defer deps.Cleanup()

	syncedRule, err := deps.PolicyStore.GetRule(ctx, "rule:path-encoded")
	if err != nil {
		t.Fatalf("GetRule after Build failed: %v", err)
	}
	if !strings.Contains(syncedRule.Regex, `(?:%2f|%5c)`) {
		t.Fatalf("expected synced regex with (?:%%2f|%%5c), got %q", syncedRule.Regex)
	}

	savedCfg, err := deps.PolicyStore.GetAgentConfig(ctx, "sync-agent")
	if err != nil {
		t.Fatalf("GetAgentConfig after Build failed: %v", err)
	}
	if len(savedCfg.Overrides) != 1 || savedCfg.Overrides[0].RuleID != "rule:path-encoded" || savedCfg.Overrides[0].Action != policy.ActionBlock || !savedCfg.Overrides[0].Enabled {
		t.Fatalf("expected operator override preserved verbatim, got %+v", savedCfg.Overrides)
	}

	dlpBytes, err := os.ReadFile(filepath.Join(agentsDir, "sync-agent", "current", "dlp.json"))
	if err != nil {
		t.Fatalf("read propagated dlp.json failed: %v", err)
	}
	dlpText := string(dlpBytes)
	if !strings.Contains(dlpText, `(?:%2f|%5c)`) || !strings.Contains(dlpText, `"action": "block"`) {
		t.Fatalf("expected propagated dlp.json with fixed regex and block override, got %s", dlpText)
	}
}
