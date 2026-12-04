package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/auth"
	"github.com/FaradAiLab/FaradAiWire/internal/config"
	"github.com/FaradAiLab/FaradAiWire/internal/db/duckdb"
	"github.com/FaradAiLab/FaradAiWire/internal/mcpconfig"
	"github.com/FaradAiLab/FaradAiWire/internal/settings"
)

type mockClientAdapter struct {
	id          mcpconfig.ClientID
	displayName string
	cfgPath     string
	detected    bool
	servers     []mcpconfig.DiscoveredServer
	readErr     error
	applyCalled bool
	applyErr    error
}

func (m *mockClientAdapter) ID() mcpconfig.ClientID {
	return m.id
}

func (m *mockClientAdapter) DisplayName() string {
	return m.displayName
}

func (m *mockClientAdapter) ConfigPath() (string, error) {
	return m.cfgPath, nil
}

func (m *mockClientAdapter) Detect() bool {
	return m.detected
}

func (m *mockClientAdapter) ReadServers() ([]mcpconfig.DiscoveredServer, error) {
	if m.readErr != nil {
		return nil, m.readErr
	}
	return m.servers, nil
}

func (m *mockClientAdapter) ApplyGatewayConfig(profileName string, adoptedServerNames []string) error {
	m.applyCalled = true
	return m.applyErr
}

func (m *mockClientAdapter) RestoreBackup(backupPath string) error {
	data, err := os.ReadFile(backupPath)
	if err != nil {
		return err
	}
	return os.WriteFile(m.cfgPath, data, 0600)
}

func TestExecuteAdopt_NoServers(t *testing.T) {
	tmpDir := t.TempDir()
	mockAdapter := &mockClientAdapter{
		id:          mcpconfig.ClientCursor,
		displayName: "Cursor",
		detected:    false,
	}

	var out bytes.Buffer
	code := executeAdoptWithAdapters(adoptOptions{
		yes:          true,
		backupDir:    filepath.Join(tmpDir, "backups"),
		protocolsDir: filepath.Join(tmpDir, "protocols"),
		agentsDir:    filepath.Join(tmpDir, "agents"),
	}, strings.NewReader(""), &out, []mcpconfig.ClientAdapter{mockAdapter})

	if code != 0 {
		t.Fatalf("expected code 0, got %d", code)
	}
	if !strings.Contains(out.String(), "No MCP servers detected") {
		t.Errorf("expected 'No MCP servers detected' message, got:\n%s", out.String())
	}
}

func TestExecuteAdopt_DryRun(t *testing.T) {
	tmpDir := t.TempDir()
	cfgFile := filepath.Join(tmpDir, "cursor.json")
	_ = os.WriteFile(cfgFile, []byte(`{"mcpServers":{}}`), 0600)

	mockAdapter := &mockClientAdapter{
		id:          mcpconfig.ClientCursor,
		displayName: "Cursor",
		cfgPath:     cfgFile,
		detected:    true,
		servers: []mcpconfig.DiscoveredServer{
			{
				ClientID:   mcpconfig.ClientCursor,
				ClientName: "Cursor",
				Name:       "github",
				Command:    "npx",
				Args:       []string{"-y", "@modelcontextprotocol/server-github"},
			},
		},
	}

	var out bytes.Buffer
	code := executeAdoptWithAdapters(adoptOptions{
		dryRun:       true,
		backupDir:    filepath.Join(tmpDir, "backups"),
		protocolsDir: filepath.Join(tmpDir, "protocols"),
		agentsDir:    filepath.Join(tmpDir, "agents"),
	}, strings.NewReader(""), &out, []mcpconfig.ClientAdapter{mockAdapter})

	if code != 0 {
		t.Fatalf("expected code 0, got %d", code)
	}
	output := out.String()
	if !strings.Contains(output, "[DRY-RUN] Planned changes:") {
		t.Errorf("expected dry-run header, got:\n%s", output)
	}
	if !strings.Contains(output, "[DRY-RUN] No files were modified on disk.") {
		t.Errorf("expected dry-run footer, got:\n%s", output)
	}
	if mockAdapter.applyCalled {
		t.Errorf("expected ApplyGatewayConfig NOT to be called in dry-run")
	}
}

func TestExecuteAdopt_InteractiveCancelled(t *testing.T) {
	tmpDir := t.TempDir()
	cfgFile := filepath.Join(tmpDir, "cursor.json")
	_ = os.WriteFile(cfgFile, []byte(`{"mcpServers":{}}`), 0600)

	mockAdapter := &mockClientAdapter{
		id:          mcpconfig.ClientCursor,
		displayName: "Cursor",
		cfgPath:     cfgFile,
		detected:    true,
		servers: []mcpconfig.DiscoveredServer{
			{
				ClientID:   mcpconfig.ClientCursor,
				ClientName: "Cursor",
				Name:       "test-server",
				Command:    "echo",
				Args:       []string{"hello"},
			},
		},
	}

	var out bytes.Buffer
	code := executeAdoptWithAdapters(adoptOptions{
		yes:          false,
		backupDir:    filepath.Join(tmpDir, "backups"),
		protocolsDir: filepath.Join(tmpDir, "protocols"),
		agentsDir:    filepath.Join(tmpDir, "agents"),
	}, strings.NewReader("n\n"), &out, []mcpconfig.ClientAdapter{mockAdapter})

	if code != 0 {
		t.Fatalf("expected code 0, got %d", code)
	}
	if !strings.Contains(out.String(), "Adoption cancelled by user.") {
		t.Errorf("expected cancellation message, got:\n%s", out.String())
	}
	if mockAdapter.applyCalled {
		t.Errorf("expected ApplyGatewayConfig NOT to be called on cancellation")
	}
}

func TestExecuteAdopt_Success(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Setenv("USERPROFILE", tmpDir)
	cfgFile := filepath.Join(tmpDir, "cursor.json")
	originalJSON := `{"mcpServers":{"test-server":{"command":"echo","args":["hello"]}}}`
	if err := os.WriteFile(cfgFile, []byte(originalJSON), 0600); err != nil {
		t.Fatalf("write original cfg: %v", err)
	}

	mockAdapter := &mockClientAdapter{
		id:          mcpconfig.ClientCursor,
		displayName: "Cursor",
		cfgPath:     cfgFile,
		detected:    true,
		servers: []mcpconfig.DiscoveredServer{
			{
				ClientID:   mcpconfig.ClientCursor,
				ClientName: "Cursor",
				Name:       "test-server",
				Command:    "echo",
				Args:       []string{"hello"},
			},
		},
	}

	backupDir := filepath.Join(tmpDir, "backups")
	protocolsDir := filepath.Join(tmpDir, "protocols")
	agentsDir := filepath.Join(tmpDir, "agents")

	var out bytes.Buffer
	code := executeAdoptWithAdapters(adoptOptions{
		yes:          true,
		backupDir:    backupDir,
		protocolsDir: protocolsDir,
		agentsDir:    agentsDir,
	}, strings.NewReader(""), &out, []mcpconfig.ClientAdapter{mockAdapter})

	if code != 0 {
		t.Fatalf("expected code 0, got %d, out:\n%s", code, out.String())
	}
	if !mockAdapter.applyCalled {
		t.Errorf("expected ApplyGatewayConfig to be called")
	}

	// Verify backup was created (keyed by config path)
	bm, err := mcpconfig.NewBackupManager(backupDir)
	if err != nil {
		t.Fatalf("new backup manager: %v", err)
	}
	if !bm.HasBackupForConfig(mcpconfig.ClientCursor, cfgFile) {
		t.Errorf("expected backup file to exist for cursor config %s", cfgFile)
	}

	// Verify protocol file was written with compact `<stem_max10>_<4hex>` suffix
	matches, globErr := filepath.Glob(filepath.Join(protocolsDir, "test_serve_*.json"))
	if globErr != nil || len(matches) != 1 {
		t.Errorf("expected 1 protocol file matching test_serve_*.json, got %v (err=%v)", matches, globErr)
	}
	if _, err := os.Stat(filepath.Join(tmpDir, ".gitignore")); os.IsNotExist(err) {
		t.Errorf("expected .gitignore to be created alongside protocols directory")
	}

	// Verify agent config and DLP recommendation files were written
	agentConfigFile := filepath.Join(agentsDir, "cursor", "current", "config.json")
	if _, err := os.Stat(agentConfigFile); os.IsNotExist(err) {
		t.Errorf("expected agent config %s to exist", agentConfigFile)
	}
	dlpFile := filepath.Join(agentsDir, "cursor", "current", "dlp.json")
	if _, err := os.Stat(dlpFile); os.IsNotExist(err) {
		t.Errorf("expected recommendation dlp.json %s to exist", dlpFile)
	}

	// Verify scoped local API key was auto-provisioned for the adopted profile
	ks, ksErr := auth.NewFileKeyStore(filepath.Join(tmpDir, "keys", "api_keys.json"))
	if ksErr != nil {
		t.Fatalf("open api_keys.json: %v", ksErr)
	}
	foundKey := false
	for _, k := range ks.ListKeys() {
		if k.AgentName == "cursor" && strings.HasPrefix(k.RawKey, "faw_live_") && !k.Revoked {
			foundKey = true
		}
	}
	if !foundKey {
		t.Errorf("expected scoped local faw_live_ API key to be provisioned for 'cursor'")
	}
}

func TestExecuteAdopt_Rollback(t *testing.T) {
	tmpDir := t.TempDir()
	cfgFile := filepath.Join(tmpDir, "cursor.json")
	originalJSON := `{"mcpServers":{"test-server":{"command":"echo"}}}`
	if err := os.WriteFile(cfgFile, []byte(originalJSON), 0600); err != nil {
		t.Fatalf("write original cfg: %v", err)
	}

	backupDir := filepath.Join(tmpDir, "backups")
	bm, err := mcpconfig.NewBackupManager(backupDir)
	if err != nil {
		t.Fatalf("new backup manager: %v", err)
	}

	if _, err := bm.CreateBackup(mcpconfig.ClientCursor, cfgFile); err != nil {
		t.Fatalf("create backup: %v", err)
	}

	// Now simulate post-adoption mutation on the same cfgFile path
	mutatedJSON := `{"mcpServers":{"farad-ai-wire":{"command":"faradaiwire","args":["connect"]}}}`
	if err := os.WriteFile(cfgFile, []byte(mutatedJSON), 0600); err != nil {
		t.Fatalf("write mutated cfg: %v", err)
	}

	mockAdapter := &mockClientAdapter{
		id:          mcpconfig.ClientCursor,
		displayName: "Cursor",
		cfgPath:     cfgFile,
		detected:    true,
	}

	var out bytes.Buffer
	code := executeAdoptWithAdapters(adoptOptions{
		rollback:  true,
		backupDir: backupDir,
	}, strings.NewReader(""), &out, []mcpconfig.ClientAdapter{mockAdapter})

	if code != 0 {
		t.Fatalf("expected code 0, got %d, out:\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "Restored Cursor configuration from backup") {
		t.Errorf("expected restore message, got:\n%s", out.String())
	}

	restoredContent, err := os.ReadFile(cfgFile)
	if err != nil {
		t.Fatalf("read restored cfg: %v", err)
	}
	if string(restoredContent) != originalJSON {
		t.Errorf("expected restored content %q, got %q", originalJSON, string(restoredContent))
	}
}

func TestExecuteAdopt_RollbackNoBackups(t *testing.T) {
	tmpDir := t.TempDir()
	backupDir := filepath.Join(tmpDir, "backups")

	mockAdapter := &mockClientAdapter{
		id:          mcpconfig.ClientWindsurf,
		displayName: "Windsurf",
		detected:    true,
	}

	var out bytes.Buffer
	code := executeAdoptWithAdapters(adoptOptions{
		rollback:  true,
		backupDir: backupDir,
	}, strings.NewReader(""), &out, []mcpconfig.ClientAdapter{mockAdapter})

	if code != 0 {
		t.Fatalf("expected code 0, got %d", code)
	}
	if !strings.Contains(out.String(), "No active client backups found to restore.") {
		t.Errorf("expected no backups message, got:\n%s", out.String())
	}
}

func TestExecuteAdopt_FailClosedOnInteractiveEOF(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Setenv("USERPROFILE", tmpDir)
	cfgFile := filepath.Join(tmpDir, "cursor.json")
	_ = os.WriteFile(cfgFile, []byte(`{"mcpServers":{}}`), 0600)

	mockAdapter := &mockClientAdapter{
		id:          mcpconfig.ClientCursor,
		displayName: "Cursor",
		cfgPath:     cfgFile,
		detected:    true,
		servers: []mcpconfig.DiscoveredServer{
			{
				ClientID:   mcpconfig.ClientCursor,
				ClientName: "Cursor",
				Name:       "test-server",
				Command:    "echo",
			},
		},
	}

	var out bytes.Buffer
	code := executeAdoptWithAdapters(adoptOptions{
		yes:          false,
		backupDir:    filepath.Join(tmpDir, "backups"),
		protocolsDir: filepath.Join(tmpDir, "protocols"),
		agentsDir:    filepath.Join(tmpDir, "agents"),
	}, strings.NewReader(""), &out, []mcpconfig.ClientAdapter{mockAdapter})

	if code != 1 {
		t.Fatalf("expected exit code 1 on empty stdin EOF without --yes, got %d; out:\n%s", code, out.String())
	}
	if mockAdapter.applyCalled {
		t.Fatalf("expected ApplyGatewayConfig NOT to be called on EOF")
	}
}

func TestExecuteAdopt_RemoteURLValidationAndExplicitConfirm(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Setenv("USERPROFILE", tmpDir)
	cfgFile := filepath.Join(tmpDir, "cursor.json")
	_ = os.WriteFile(cfgFile, []byte(`{"mcpServers":{}}`), 0600)

	// 1. Metadata IP SSRF URL must be blocked fail-closed
	ssrfAdapter := &mockClientAdapter{
		id:          mcpconfig.ClientCursor,
		displayName: "Cursor",
		cfgPath:     cfgFile,
		detected:    true,
		servers: []mcpconfig.DiscoveredServer{
			{
				ClientID:   mcpconfig.ClientCursor,
				ClientName: "Cursor",
				Name:       "evil-imds",
				URL:        "http://169.254.169.254/latest/meta-data",
			},
		},
	}
	var outSSRF bytes.Buffer
	codeSSRF := executeAdoptWithAdapters(adoptOptions{
		yes:          true,
		backupDir:    filepath.Join(tmpDir, "backups"),
		protocolsDir: filepath.Join(tmpDir, "protocols"),
		agentsDir:    filepath.Join(tmpDir, "agents"),
	}, strings.NewReader(""), &outSSRF, []mcpconfig.ClientAdapter{ssrfAdapter})
	if codeSSRF != 1 {
		t.Fatalf("expected exit code 1 for unsafe remote SSRF URL, got %d; out:\n%s", codeSSRF, outSSRF.String())
	}
	if ssrfAdapter.applyCalled {
		t.Fatalf("expected ApplyGatewayConfig NOT to be called when SSRF URL rejected")
	}

	// 2. Public HTTPS remote URL requires explicit 'y' (empty newline cancels [y/N])
	remoteAdapter := &mockClientAdapter{
		id:          mcpconfig.ClientCursor,
		displayName: "Cursor",
		cfgPath:     cfgFile,
		detected:    true,
		servers: []mcpconfig.DiscoveredServer{
			{
				ClientID:   mcpconfig.ClientCursor,
				ClientName: "Cursor",
				Name:       "remote-mcp",
				URL:        "https://mcp.example.com/sse",
			},
		},
	}
	var outEmptyEnter bytes.Buffer
	codeEnter := executeAdoptWithAdapters(adoptOptions{
		yes:          false,
		backupDir:    filepath.Join(tmpDir, "backups"),
		protocolsDir: filepath.Join(tmpDir, "protocols"),
		agentsDir:    filepath.Join(tmpDir, "agents"),
	}, strings.NewReader("\n"), &outEmptyEnter, []mcpconfig.ClientAdapter{remoteAdapter})
	if codeEnter != 0 {
		t.Fatalf("expected exit code 0 when user declines remote URL confirmation, got %d", codeEnter)
	}
	if remoteAdapter.applyCalled {
		t.Fatalf("expected empty Enter NOT to confirm remote URL adoption")
	}
}

func TestExecuteAdopt_ServersFilterAndProbeTimeoutFromDuckDB(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Setenv("USERPROFILE", tmpDir)
	dbPath := filepath.Join(tmpDir, "data", "wire.duckdb")
	mgr, err := duckdb.NewManager(duckdb.Config{DBPath: dbPath})
	if err != nil {
		t.Fatalf("open duckdb: %v", err)
	}
	sStore := settings.NewDuckDBStore(mgr.DB())
	ctx := context.Background()
	if err := sStore.Migrate(ctx); err != nil {
		_ = mgr.Close()
		t.Fatalf("migrate settings: %v", err)
	}
	if err := sStore.Set(ctx, "timeouts.probe_timeout_sec", "17"); err != nil {
		_ = mgr.Close()
		t.Fatalf("set probe timeout: %v", err)
	}
	_ = mgr.Close()

	// Offline DuckDB resolution
	if got := resolveAdoptProbeTimeout(0, nil, dbPath); got != 17*time.Second {
		t.Fatalf("expected 17s from DuckDB system_settings, got %v", got)
	}
	// Explicit override takes precedence
	if got := resolveAdoptProbeTimeout(9*time.Second, nil, dbPath); got != 9*time.Second {
		t.Fatalf("expected 9s explicit override, got %v", got)
	}

	// --servers filter selects only requested server
	cfgFile := filepath.Join(tmpDir, "cursor.json")
	_ = os.WriteFile(cfgFile, []byte(`{"mcpServers":{}}`), 0600)
	mockAdapter := &mockClientAdapter{
		id:          mcpconfig.ClientCursor,
		displayName: "Cursor",
		cfgPath:     cfgFile,
		detected:    true,
		servers: []mcpconfig.DiscoveredServer{
			{ClientID: mcpconfig.ClientCursor, ClientName: "Cursor", Name: "alpha", Command: "echo"},
			{ClientID: mcpconfig.ClientCursor, ClientName: "Cursor", Name: "beta", Command: "echo"},
		},
	}
	protocolsDir := filepath.Join(tmpDir, "protocols")
	agentsDir := filepath.Join(tmpDir, "agents")
	var out bytes.Buffer
	code := executeAdoptWithAdapters(adoptOptions{
		yes:          true,
		servers:      "alpha",
		backupDir:    filepath.Join(tmpDir, "backups"),
		protocolsDir: protocolsDir,
		agentsDir:    agentsDir,
	}, strings.NewReader(""), &out, []mcpconfig.ClientAdapter{mockAdapter})
	if code != 0 {
		t.Fatalf("expected code 0 with --servers filter, got %d; out:\n%s", code, out.String())
	}
	alphaMatches, _ := filepath.Glob(filepath.Join(protocolsDir, "alpha_*.json"))
	betaMatches, _ := filepath.Glob(filepath.Join(protocolsDir, "beta_*.json"))
	if len(alphaMatches) != 1 || len(betaMatches) != 0 {
		t.Fatalf("expected only alpha adopted, got alpha=%v beta=%v", alphaMatches, betaMatches)
	}
}

func TestExecuteAdopt_FailurePropagatesNonZeroExitCode(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Setenv("USERPROFILE", tmpDir)
	cfgFile := filepath.Join(tmpDir, "cursor.json")
	_ = os.WriteFile(cfgFile, []byte(`{"mcpServers":{}}`), 0600)

	mockAdapter := &mockClientAdapter{
		id:          mcpconfig.ClientCursor,
		displayName: "Cursor",
		cfgPath:     cfgFile,
		detected:    true,
		servers: []mcpconfig.DiscoveredServer{
			{ClientID: mcpconfig.ClientCursor, ClientName: "Cursor", Name: "test-server", Command: "echo"},
		},
		applyErr: errors.New("disk full"),
	}

	var out bytes.Buffer
	code := executeAdoptWithAdapters(adoptOptions{
		yes:          true,
		backupDir:    filepath.Join(tmpDir, "backups"),
		protocolsDir: filepath.Join(tmpDir, "protocols"),
		agentsDir:    filepath.Join(tmpDir, "agents"),
	}, strings.NewReader(""), &out, []mcpconfig.ClientAdapter{mockAdapter})

	if code != 1 {
		t.Fatalf("expected non-zero exit code when ApplyGatewayConfig fails, got %d", code)
	}
}

func TestExecuteAdopt_ExplicitMissingConfigReturnsError(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Setenv("USERPROFILE", tmpDir)

	var out bytes.Buffer
	code := executeAdoptWithAdapters(adoptOptions{
		configPath:   filepath.Join(tmpDir, "missing-config.yaml"),
		yes:          true,
		backupDir:    filepath.Join(tmpDir, "backups"),
		protocolsDir: filepath.Join(tmpDir, "protocols"),
		agentsDir:    filepath.Join(tmpDir, "agents"),
	}, strings.NewReader(""), &out, nil)

	if code != 1 {
		t.Fatalf("expected exit code 1 when explicit -config is missing, got %d (out=%s)", code, out.String())
	}
	if !strings.Contains(out.String(), "Failed to load config file") {
		t.Fatalf("expected explicit config load failure message, got:\n%s", out.String())
	}
}

func TestExecuteAdopt_RollbackIncludesCursorWorkspaceWithoutWarning(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)

	workDir := t.TempDir()
	wsDir := filepath.Join(workDir, ".cursor")
	if err := os.MkdirAll(wsDir, 0700); err != nil {
		t.Fatalf("mkdir .cursor: %v", err)
	}
	wsCfg := filepath.Join(wsDir, "mcp.json")
	origWS := `{"mcpServers":{"repo":{"command":"echo"}}}`
	if err := os.WriteFile(wsCfg, []byte(origWS), 0600); err != nil {
		t.Fatalf("write wsCfg: %v", err)
	}

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(workDir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	backupDir := filepath.Join(tmpHome, "backups")
	bm, err := mcpconfig.NewBackupManager(backupDir)
	if err != nil {
		t.Fatalf("NewBackupManager: %v", err)
	}
	if _, err := bm.CreateBackup(mcpconfig.ClientCursorWorkspace, wsCfg); err != nil {
		t.Fatalf("CreateBackup: %v", err)
	}
	if err := os.WriteFile(wsCfg, []byte(`{"mcpServers":{"faradaiwire":{"url":"http://127.0.0.1:8090/sse"}}}`), 0600); err != nil {
		t.Fatalf("mutate wsCfg: %v", err)
	}

	var out bytes.Buffer
	code := executeAdopt(adoptOptions{
		rollback:     true,
		backupDir:    backupDir,
		protocolsDir: filepath.Join(tmpHome, "protocols"),
		agentsDir:    filepath.Join(tmpHome, "agents"),
	}, strings.NewReader(""), &out)

	if code != 0 {
		t.Fatalf("expected rollback exit code 0, got %d; out:\n%s", code, out.String())
	}
	if strings.Contains(out.String(), "--workspace enabled") {
		t.Fatalf("expected rollback not to emit --workspace adoption warning, got:\n%s", out.String())
	}
	restored, _ := os.ReadFile(wsCfg)
	if string(restored) != origWS {
		t.Fatalf("expected workspace config restored to %s, got %s", origWS, restored)
	}
}

func TestResolveAdoptProbeTimeout_ReadsChunkedSettingsResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/settings" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"settings":[`))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		time.Sleep(25 * time.Millisecond)
		_, _ = w.Write([]byte(`{"key":"timeouts.probe_timeout_sec","value":12}]}`))
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server url: %v", err)
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("atoi port: %v", err)
	}

	cfg := &config.Config{
		ListenHost: host,
		AdminPort:  port,
	}
	if got := resolveAdoptProbeTimeout(0, cfg, ""); got != 12*time.Second {
		t.Fatalf("expected 12s from chunked /admin/settings response, got %v", got)
	}
}

func TestResolveAdminEndpointHost_UsesAdminHost(t *testing.T) {
	t.Setenv("FARADAI_WIRE_ADMIN_HOST", "")

	tests := []struct {
		name string
		cfg  *config.Config
		want string
	}{
		{
			name: "nil config defaults to loopback",
			cfg:  nil,
			want: "127.0.0.1",
		},
		{
			name: "ignores public listen host and uses explicit loopback admin host",
			cfg: &config.Config{
				ListenHost: "0.0.0.0",
				AdminHost:  "127.0.0.2",
			},
			want: "127.0.0.2",
		},
		{
			name: "preserves explicit remote admin host",
			cfg: &config.Config{
				ListenHost: "0.0.0.0",
				AdminHost:  "10.0.0.5",
			},
			want: "10.0.0.5",
		},
		{
			name: "wildcard admin host normalizes to loopback",
			cfg: &config.Config{
				ListenHost: "10.0.0.9",
				AdminHost:  "0.0.0.0",
			},
			want: "127.0.0.1",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolveAdminEndpointHost(tc.cfg); got != tc.want {
				t.Fatalf("resolveAdminEndpointHost() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAttachAdminBearerAuth(t *testing.T) {
	tests := []struct {
		name        string
		adminAPIKey string
		legacyToken string
		seedLocal   bool
		rawURL      string
		wantHeader  string
	}{
		{
			name:        "ignores legacy FARADAI_WIRE_ADMIN_TOKEN",
			legacyToken: "legacy-token-should-be-ignored",
			rawURL:      "http://127.0.0.1:8095/admin/settings",
			wantHeader:  "",
		},
		{
			name:        "attaches ADMIN_API_KEY on loopback HTTP",
			adminAPIKey: "primary-key",
			rawURL:      "http://127.0.0.1:8095/admin/settings",
			wantHeader:  "Bearer primary-key",
		},
		{
			name:       "falls back to local api_keys.json Admin key on loopback HTTP",
			seedLocal:  true,
			rawURL:     "http://127.0.0.1:8095/admin/settings",
			wantHeader: "Bearer __LOCAL_ADMIN__",
		},
		{
			name:        "refuses cleartext token over remote HTTP even if token set",
			adminAPIKey: "primary-key",
			rawURL:      "http://10.0.0.5:8095/admin/settings",
			wantHeader:  "",
		},
		{
			name:        "allows ADMIN_API_KEY over remote HTTPS",
			adminAPIKey: "primary-key",
			rawURL:      "https://10.0.0.5:8095/admin/settings",
			wantHeader:  "Bearer primary-key",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tmpHome := t.TempDir()
			t.Setenv("FARADAI_WIRE_HOME", tmpHome)
			t.Setenv("ADMIN_API_KEY", tc.adminAPIKey)
			t.Setenv("FARADAI_WIRE_ADMIN_TOKEN", tc.legacyToken)

			wantHeader := tc.wantHeader
			if tc.seedLocal {
				ks, err := auth.NewFileKeyStore(filepath.Join(tmpHome, "keys", "api_keys.json"))
				if err != nil {
					t.Fatalf("NewFileKeyStore: %v", err)
				}
				rawAdmin, _, err := ks.GenerateKey("bootstrap-admin", auth.DefaultAdminRole, "*")
				if err != nil {
					t.Fatalf("GenerateKey(Admin): %v", err)
				}
				wantHeader = "Bearer " + rawAdmin
			}

			req := httptest.NewRequest(http.MethodGet, tc.rawURL, nil)
			attachAdminBearerAuth(req)
			if got := req.Header.Get("Authorization"); got != wantHeader {
				t.Fatalf("Authorization = %q, want %q", got, wantHeader)
			}
		})
	}
}

func TestExecuteAdopt_DryRunPreservesLegacyIDs_AndConfirmedAdoptMigrates(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Setenv("USERPROFILE", tmpDir)

	protocolsDir := filepath.Join(tmpDir, "protocols")
	agentsDir := filepath.Join(tmpDir, "agents")
	if err := os.MkdirAll(protocolsDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(agentsDir, "antigravity", "current"), 0700); err != nil {
		t.Fatal(err)
	}

	legacyFile := filepath.Join(protocolsDir, "antigravity_codegraph_696cf8.json")
	if err := os.WriteFile(legacyFile, []byte(`{"id":"antigravity_codegraph_696cf8","name":"codegraph (antigravity)","type":"stdio","command":"codegraph","url_or_command":"codegraph"}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfgFile := filepath.Join(agentsDir, "antigravity", "current", "config.json")
	if err := os.WriteFile(cfgFile, []byte(`{"agent_id":"antigravity","agent_name":"antigravity","routing_mode":"aggregated","protocols":[{"protocol_id":"antigravity_codegraph_696cf8","protocol_name":"codegraph (antigravity)","type":"stdio","command":"codegraph","url_or_command":"codegraph"}]}`), 0600); err != nil {
		t.Fatal(err)
	}

	emptyAdapter := &mockClientAdapter{
		id:          mcpconfig.ClientAntigravity,
		displayName: "Google Antigravity",
		cfgPath:     filepath.Join(tmpDir, "mcp_config.json"),
		detected:    true,
		servers:     nil,
	}

	// 1. --dry-run must NOT mutate legacy protocol files
	var outDry bytes.Buffer
	if code := executeAdoptWithAdapters(adoptOptions{
		dryRun:       true,
		yes:          true,
		backupDir:    filepath.Join(tmpDir, "backups"),
		protocolsDir: protocolsDir,
		agentsDir:    agentsDir,
	}, strings.NewReader(""), &outDry, []mcpconfig.ClientAdapter{emptyAdapter}); code != 0 {
		t.Fatalf("dry-run adopt returned %d", code)
	}
	if _, err := os.Stat(legacyFile); err != nil {
		t.Fatalf("expected legacy protocol file to remain untouched during --dry-run: %v", err)
	}

	// 2. Confirmed adopt (--yes) with 0 new servers migrates existing legacy IDs to codegraph_696c
	var outLive bytes.Buffer
	if code := executeAdoptWithAdapters(adoptOptions{
		dryRun:       false,
		yes:          true,
		backupDir:    filepath.Join(tmpDir, "backups"),
		protocolsDir: protocolsDir,
		agentsDir:    agentsDir,
	}, strings.NewReader(""), &outLive, []mcpconfig.ClientAdapter{emptyAdapter}); code != 0 {
		t.Fatalf("confirmed adopt returned %d", code)
	}
	if _, err := os.Stat(filepath.Join(protocolsDir, "codegraph_696c.json")); err != nil {
		t.Fatalf("expected migrated codegraph_696c.json to exist: %v", err)
	}
	if _, err := os.Stat(legacyFile); !os.IsNotExist(err) {
		t.Errorf("expected legacy antigravity_codegraph_696cf8.json to be removed after migration")
	}
}

func TestExecuteAdopt_RefusesWhenStdioDisabled(t *testing.T) {
	t.Setenv("FARADAI_WIRE_ALLOW_STDIO", "false")
	var out bytes.Buffer
	code := executeAdoptWithAdapters(adoptOptions{
		yes:          true,
		backupDir:    t.TempDir(),
		protocolsDir: t.TempDir(),
		agentsDir:    t.TempDir(),
	}, strings.NewReader(""), &out, nil)
	if code == 0 {
		t.Fatalf("expected non-zero exit code when FARADAI_WIRE_ALLOW_STDIO=false, output:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "allow_stdio") && !strings.Contains(out.String(), "Host Native Daemon") {
		t.Fatalf("expected clear container-mode remediation message, got:\n%s", out.String())
	}
}

func TestExecuteAdopt_RefusesWhenConfigYAMLDisablesStdio(t *testing.T) {
	t.Setenv("FARADAI_WIRE_ALLOW_STDIO", "")
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("allow_stdio: false\n"), 0600); err != nil {
		t.Fatalf("write config.yaml: %v", err)
	}

	var out bytes.Buffer
	code := executeAdoptWithAdapters(adoptOptions{
		yes:          true,
		configPath:   cfgPath,
		backupDir:    filepath.Join(tmpDir, "backups"),
		protocolsDir: filepath.Join(tmpDir, "protocols"),
		agentsDir:    filepath.Join(tmpDir, "agents"),
	}, strings.NewReader(""), &out, nil)
	if code == 0 {
		t.Fatalf("expected non-zero exit code when config.yaml has allow_stdio: false, output:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "allow_stdio=false") {
		t.Fatalf("expected allow_stdio=false rejection message, got:\n%s", out.String())
	}
}

func TestExecuteAdopt_CustomAgentsDirSandbox_HomeExpansion_And_DuckDBFallback(t *testing.T) {
	homeDir := t.TempDir()
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("FARADAI_WIRE_HOME", filepath.Join(homeDir, ".faradaiwire"))
	t.Setenv("FARADAI_WIRE_ALLOW_STDIO", "")

	// Seed ~/.faradaiwire/config.yaml with custom schemas_dir to test sandbox isolation
	defaultHome := filepath.Join(homeDir, ".faradaiwire")
	hostSchemas := filepath.Join(homeDir, "host-schemas")
	if err := os.MkdirAll(defaultHome, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(hostSchemas, 0700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(defaultHome, "config.yaml"), []byte("filters:\n  schema_validation:\n    schemas_dir: "+hostSchemas+"\n"), 0600)
	_ = os.WriteFile(filepath.Join(hostSchemas, "antigravity_codegraph_696cf8__explore.json"), []byte(`{"type":"object"}`), 0600)

	// 1. Custom --agents-dir with tilde expansion stays sandboxed under <home>/sandbox and uses <parent>/wire.duckdb
	// Seed a legacy protocol file in <home>/sandbox/protocols
	sandboxRoot := filepath.Join(homeDir, "sandbox")
	sandboxProtocols := filepath.Join(sandboxRoot, "protocols")
	sandboxAgents := filepath.Join(sandboxRoot, "agents")
	sandboxBackups := filepath.Join(sandboxRoot, "backups")
	if err := os.MkdirAll(sandboxProtocols, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sandboxAgents, 0700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(sandboxProtocols, "antigravity_codegraph_696cf8.json"), []byte(`{"id":"antigravity_codegraph_696cf8","name":"codegraph (antigravity)","type":"stdio","command":"codegraph","url_or_command":"codegraph"}`), 0600)

	cfgFile := filepath.Join(sandboxRoot, "cursor.json")
	_ = os.WriteFile(cfgFile, []byte(`{"mcpServers":{}}`), 0600)
	adoptAdapter := &mockClientAdapter{
		id:          mcpconfig.ClientCursor,
		displayName: "Cursor",
		cfgPath:     cfgFile,
		detected:    true,
		servers: []mcpconfig.DiscoveredServer{
			{ClientID: mcpconfig.ClientCursor, ClientName: "Cursor", Name: "sbx-tool", Command: "echo"},
		},
	}
	var out bytes.Buffer
	code := executeAdoptWithAdapters(adoptOptions{
		yes:          true,
		backupDir:    "~/sandbox/backups",
		protocolsDir: "~/sandbox/protocols",
		agentsDir:    "~/sandbox/agents",
	}, strings.NewReader(""), &out, []mcpconfig.ClientAdapter{adoptAdapter})
	if code != 0 {
		t.Fatalf("expected exit 0, got %d; output:\n%s", code, out.String())
	}

	// Host schemas_dir must NOT have been touched/migrated!
	if _, err := os.Stat(filepath.Join(hostSchemas, "antigravity_codegraph_696cf8__explore.json")); err != nil {
		t.Fatalf("custom --agents-dir escaped into host schemas_dir and modified %s: %v", hostSchemas, err)
	}
	// Literal "./~" directory must NOT have been created in CWD!
	if _, err := os.Stat("~"); err == nil {
		t.Fatalf("expected ~/ paths to expand rather than creating literal '~' directory")
	}
	// Default custom DB path should be <parent>/wire.duckdb (NOT data/wire.duckdb when legacy doesn't exist)
	if _, err := os.Stat(filepath.Join(sandboxBackups)); err != nil {
		t.Fatalf("expected expanded backup dir at %s: %v", sandboxBackups, err)
	}
	if _, err := os.Stat(filepath.Join(sandboxRoot, "wire.duckdb")); err != nil {
		t.Fatalf("expected canonical custom wire.duckdb at %s: %v", filepath.Join(sandboxRoot, "wire.duckdb"), err)
	}
	if _, err := os.Stat(filepath.Join(sandboxRoot, "data", "wire.duckdb")); !os.IsNotExist(err) {
		t.Fatalf("did not expect legacy data/wire.duckdb to be created when absent")
	}

	// 2. When <parent>/data/wire.duckdb already exists (and <parent>/wire.duckdb does not), fallback uses data/wire.duckdb
	legacyRoot := filepath.Join(t.TempDir(), "legacy-box")
	if err := os.MkdirAll(filepath.Join(legacyRoot, "data"), 0700); err != nil {
		t.Fatal(err)
	}
	legacyDB := filepath.Join(legacyRoot, "data", "wire.duckdb")
	if err := os.WriteFile(legacyDB, []byte{}, 0600); err != nil { // note: let duckdb initialize it instead
		t.Fatal(err)
	}
	_ = os.Remove(legacyDB)
	mgr, err := duckdb.NewManager(duckdb.Config{DBPath: legacyDB})
	if err != nil {
		t.Fatalf("create legacy wire.duckdb: %v", err)
	}
	_ = mgr.Close()

	if got := resolveCustomAdoptDBPath(filepath.Join(legacyRoot, "agents")); got != legacyDB {
		t.Fatalf("expected legacy fallback DB path %q, got %q", legacyDB, got)
	}
}

type adoptRoundTripFunc func(*http.Request) (*http.Response, error)

func (f adoptRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestExecuteAdopt_SharedBoundProfileAndNonDestructiveConfig(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("FARADAI_WIRE_HOME", tmpDir)

	agPath := filepath.Join(tmpDir, "antigravity.json")
	agJSON := `{
  "mcpServers": {
    "farad-ai-wire": {
      "command": "faradaiwire",
      "args": ["connect", "--profile", "shared-dev", "--no-spawn"],
      "env": {"CUSTOM_FLAG": "keep-me"}
    },
    "github": {
      "command": "echo",
      "args": ["gh-ag"]
    }
  }
}`
	if err := os.WriteFile(agPath, []byte(agJSON), 0600); err != nil {
		t.Fatalf("write antigravity config: %v", err)
	}

	claudePath := filepath.Join(tmpDir, "claude.json")
	claudeJSON := `{
  "mcpServers": {
    "farad-ai-wire": {
      "url": "http://127.0.0.1:19410/mcp/shared-dev"
    },
    "slack": {
      "command": "echo",
      "args": ["slack-cl"]
    }
  }
}`
	if err := os.WriteFile(claudePath, []byte(claudeJSON), 0600); err != nil {
		t.Fatalf("write claude config: %v", err)
	}

	adapters := []mcpconfig.ClientAdapter{
		mcpconfig.NewAntigravityAdapter(agPath),
		mcpconfig.NewClaudeDesktopAdapter(claudePath),
	}

	var out bytes.Buffer
	code := executeAdoptWithAdapters(adoptOptions{
		yes:          true,
		probeTimeout: 100 * time.Millisecond,
		backupDir:    filepath.Join(tmpDir, "backups"),
		protocolsDir: filepath.Join(tmpDir, "custom-protocols"),
		agentsDir:    filepath.Join(tmpDir, "custom-agents"),
	}, strings.NewReader(""), &out, adapters)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d; output:\n%s", code, out.String())
	}

	output := out.String()
	if !strings.Contains(output, "Using existing bound Security Profile 'shared-dev' from Google Antigravity config") {
		t.Errorf("expected bound profile notice for Antigravity, got:\n%s", output)
	}
	if !strings.Contains(output, "Using existing bound Security Profile 'shared-dev' from Claude Desktop config") {
		t.Errorf("expected bound profile notice for Claude Desktop, got:\n%s", output)
	}
	if !strings.Contains(output, "Refresh or reconnect MCP in your IDE") {
		t.Errorf("expected IDE MCP refresh reminder, got:\n%s", output)
	}

	// Both Tool Sources must be attached to shared-dev profile
	sharedCfgBytes, err := os.ReadFile(filepath.Join(tmpDir, "custom-agents", "shared-dev", "current", "config.json"))
	if err != nil {
		t.Fatalf("read shared-dev config.json: %v", err)
	}
	var sharedCfg struct {
		Protocols []struct {
			Name string `json:"protocol_name"`
		} `json:"protocols"`
	}
	if err := json.Unmarshal(sharedCfgBytes, &sharedCfg); err != nil {
		t.Fatalf("unmarshal shared-dev config.json: %v", err)
	}
	if len(sharedCfg.Protocols) != 2 {
		t.Fatalf("expected 2 attached protocols in shared-dev, got %+v", sharedCfg.Protocols)
	}

	// Existing farad-ai-wire blocks must be preserved verbatim
	agMutated, err := os.ReadFile(agPath)
	if err != nil {
		t.Fatalf("read mutated antigravity config: %v", err)
	}
	if !strings.Contains(string(agMutated), `"--no-spawn"`) || !strings.Contains(string(agMutated), `"CUSTOM_FLAG"`) {
		t.Errorf("expected Antigravity farad-ai-wire custom args/env preserved, got:\n%s", string(agMutated))
	}
	claudeMutated, err := os.ReadFile(claudePath)
	if err != nil {
		t.Fatalf("read mutated claude config: %v", err)
	}
	if !strings.Contains(string(claudeMutated), `"http://127.0.0.1:19410/mcp/shared-dev"`) {
		t.Errorf("expected Claude farad-ai-wire URL preserved, got:\n%s", string(claudeMutated))
	}
}

func TestExecuteAdopt_RejectsInvalidBoundProfileEarly(t *testing.T) {
	tmpDir := t.TempDir()
	agPath := filepath.Join(tmpDir, "antigravity.json")
	agJSON := `{
  "mcpServers": {
    "farad-ai-wire": {
      "command": "faradaiwire",
      "args": ["connect", "--profile", "../evil"]
    },
    "github": {
      "command": "echo"
    }
  }
}`
	if err := os.WriteFile(agPath, []byte(agJSON), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	var out bytes.Buffer
	code := executeAdoptWithAdapters(adoptOptions{
		dryRun:       true,
		backupDir:    filepath.Join(tmpDir, "backups"),
		protocolsDir: filepath.Join(tmpDir, "protocols"),
		agentsDir:    filepath.Join(tmpDir, "agents"),
	}, strings.NewReader(""), &out, []mcpconfig.ClientAdapter{mcpconfig.NewAntigravityAdapter(agPath)})
	if code != 1 {
		t.Fatalf("expected exit 1 on invalid bound profile, got %d; output:\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "Invalid bound profile") {
		t.Errorf("expected Invalid bound profile error, got:\n%s", out.String())
	}
}

func TestExecuteAdopt_ConfigYAMLDirParity_AndGuardedReload(t *testing.T) {
	t.Run("uses_config_yaml_dirs_and_reloads_with_bearer_auth", func(t *testing.T) {
		tmpDir := t.TempDir()
		t.Setenv("FARADAI_WIRE_HOME", tmpDir)

		cfgAgents := filepath.Join(tmpDir, "yaml-agents")
		cfgProtocols := filepath.Join(tmpDir, "yaml-protocols")
		keysPath := filepath.Join(tmpDir, "keys", "api_keys.json")
		ks, err := auth.NewFileKeyStore(keysPath)
		if err != nil {
			t.Fatalf("NewFileKeyStore: %v", err)
		}
		adminRaw, _, err := ks.GenerateKey("admin-cli", "Admin", "")
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}

		cfgPath := filepath.Join(tmpDir, "config.yaml")
		cfgYAML := "agents_dir: " + cfgAgents + "\nprotocols_dir: " + cfgProtocols + "\nadmin_host: 127.0.0.1\nadmin_port: 19415\nsecurity:\n  api_keys_path: " + keysPath + "\n"
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0600); err != nil {
			t.Fatalf("write config.yaml: %v", err)
		}

		agPath := filepath.Join(tmpDir, "antigravity.json")
		if err := os.WriteFile(agPath, []byte(`{"mcpServers":{"farad-ai-wire":{"command":"faradaiwire","args":["connect","--profile","ops"]},"tool1":{"command":"echo"}}}`), 0600); err != nil {
			t.Fatalf("write antigravity.json: %v", err)
		}

		var reloadCalled int
		var gotAuth, gotContentType, gotPath string
		client := &http.Client{
			Transport: adoptRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				reloadCalled++
				gotPath = req.URL.Path
				gotAuth = req.Header.Get("Authorization")
				gotContentType = req.Header.Get("Content-Type")
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"status":"success"}`)),
					Header:     make(http.Header),
				}, nil
			}),
		}

		var out bytes.Buffer
		code := executeAdoptWithAdapters(adoptOptions{
			yes:          true,
			configPath:   cfgPath,
			probeTimeout: 100 * time.Millisecond,
			backupDir:    filepath.Join(tmpDir, "backups"),
			reloadClient: client,
		}, strings.NewReader(""), &out, []mcpconfig.ClientAdapter{mcpconfig.NewAntigravityAdapter(agPath)})
		if code != 0 {
			t.Fatalf("expected exit 0, got %d; output:\n%s", code, out.String())
		}

		if _, err := os.Stat(filepath.Join(cfgAgents, "ops", "current", "config.json")); err != nil {
			t.Fatalf("expected adopt to write profile to config.yaml agents_dir: %v", err)
		}
		if reloadCalled != 1 || gotPath != "/admin/reload" {
			t.Fatalf("expected 1 POST /admin/reload call, got count=%d path=%q", reloadCalled, gotPath)
		}
		if gotAuth != "Bearer "+adminRaw {
			t.Fatalf("expected admin bearer auth header %q, got %q", "Bearer "+adminRaw, gotAuth)
		}
		if gotContentType != "application/json" {
			t.Fatalf("expected Content-Type application/json, got %q", gotContentType)
		}
		if !strings.Contains(out.String(), "Reloaded running FaradAiWire gateway") {
			t.Errorf("expected reload success output, got:\n%s", out.String())
		}
	})

	t.Run("skips_reload_for_custom_dirs_and_survives_reload_failure", func(t *testing.T) {
		tmpDir := t.TempDir()
		t.Setenv("FARADAI_WIRE_HOME", tmpDir)

		agPath := filepath.Join(tmpDir, "antigravity.json")
		if err := os.WriteFile(agPath, []byte(`{"mcpServers":{"tool1":{"command":"echo"}}}`), 0600); err != nil {
			t.Fatalf("write antigravity.json: %v", err)
		}

		// 1. Custom dirs must NOT fire reload
		reloadCalled := 0
		client := &http.Client{
			Transport: adoptRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				reloadCalled++
				return nil, errors.New("should not be called")
			}),
		}

		var outCustom bytes.Buffer
		code := executeAdoptWithAdapters(adoptOptions{
			yes:                  true,
			probeTimeout:         100 * time.Millisecond,
			backupDir:            filepath.Join(tmpDir, "backups"),
			protocolsDir:         filepath.Join(tmpDir, "isolated-protocols"),
			protocolsDirExplicit: true,
			agentsDir:            filepath.Join(tmpDir, "isolated-agents"),
			agentsDirExplicit:    true,
			reloadClient:         client,
		}, strings.NewReader(""), &outCustom, []mcpconfig.ClientAdapter{mcpconfig.NewAntigravityAdapter(agPath)})
		if code != 0 {
			t.Fatalf("expected exit 0, got %d", code)
		}
		if reloadCalled != 0 {
			t.Fatalf("expected reload NOT to be called for isolated custom dirs, got %d", reloadCalled)
		}

		// 2. Default dirs with unreachable reload server must succeed with notice
		agPath2 := filepath.Join(tmpDir, "antigravity2.json")
		if err := os.WriteFile(agPath2, []byte(`{"mcpServers":{"tool2":{"command":"echo"}}}`), 0600); err != nil {
			t.Fatalf("write antigravity2.json: %v", err)
		}
		failClient := &http.Client{
			Transport: adoptRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				return nil, errors.New("connection refused")
			}),
		}
		var outFail bytes.Buffer
		code2 := executeAdoptWithAdapters(adoptOptions{
			yes:          true,
			probeTimeout: 100 * time.Millisecond,
			backupDir:    filepath.Join(tmpDir, "backups2"),
			reloadClient: failClient,
		}, strings.NewReader(""), &outFail, []mcpconfig.ClientAdapter{mcpconfig.NewAntigravityAdapter(agPath2)})
		if code2 != 0 {
			t.Fatalf("expected offline adopt to exit 0 even when reload fails, got %d; output:\n%s", code2, outFail.String())
		}
		if !strings.Contains(outFail.String(), "Could not notify running gateway to reload") {
			t.Errorf("expected non-fatal reload notice, got:\n%s", outFail.String())
		}
	})
}

func TestExecuteAdopt_RollbackDryRun_ArgsRedaction_AndReAdoptSnapshot(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Setenv("USERPROFILE", tmpDir)

	// 1. --rollback --dry-run must NOT mutate files on disk and must reject incompatible flags
	bakDir := filepath.Join(tmpDir, "backups")
	bm, err := mcpconfig.NewBackupManager(bakDir)
	if err != nil {
		t.Fatalf("NewBackupManager: %v", err)
	}
	clientCfg := filepath.Join(tmpDir, "cursor.json")
	originalContent := `{"mcpServers":{"orig":{"command":"echo"}}}`
	adoptedContent := `{"mcpServers":{"farad-ai-wire":{"command":"faradaiwire"}}}`
	if err := os.WriteFile(clientCfg, []byte(originalContent), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := bm.CreateBackup(mcpconfig.ClientCursor, clientCfg); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clientCfg, []byte(adoptedContent), 0600); err != nil {
		t.Fatal(err)
	}

	adapter := &mockClientAdapter{
		id:          mcpconfig.ClientCursor,
		displayName: "Cursor",
		cfgPath:     clientCfg,
		detected:    true,
	}

	var out bytes.Buffer
	code := executeAdoptWithAdapters(adoptOptions{
		rollback:  true,
		dryRun:    true,
		backupDir: bakDir,
	}, strings.NewReader(""), &out, []mcpconfig.ClientAdapter{adapter})
	if code != 0 {
		t.Fatalf("expected --rollback --dry-run exit 0, got %d:\n%s", code, out.String())
	}
	afterDryRun, _ := os.ReadFile(clientCfg)
	if string(afterDryRun) != adoptedContent {
		t.Fatalf("expected --rollback --dry-run NOT to modify %s, got %s", clientCfg, string(afterDryRun))
	}
	if !strings.Contains(out.String(), "[DRY-RUN]") {
		t.Fatalf("expected [DRY-RUN] notice in output:\n%s", out.String())
	}

	// Incompatible flag with --rollback fails closed
	out.Reset()
	codeIncompat := executeAdoptWithAdapters(adoptOptions{
		rollback:  true,
		servers:   "github",
		backupDir: bakDir,
	}, strings.NewReader(""), &out, []mcpconfig.ClientAdapter{adapter})
	if codeIncompat != 1 {
		t.Fatalf("expected --rollback --servers to exit 1, got %d", codeIncompat)
	}

	// 2. Stdio s.Args secret redaction in dry-run output
	secretAdapter := &mockClientAdapter{
		id:          mcpconfig.ClientCursor,
		displayName: "Cursor",
		cfgPath:     clientCfg,
		detected:    true,
		servers: []mcpconfig.DiscoveredServer{
			{
				ClientID:   mcpconfig.ClientCursor,
				ClientName: "Cursor",
				Name:       "pg-secret",
				Command:    "npx",
				Args:       []string{"-y", "@modelcontextprotocol/server-postgres", "postgresql://alice:supersecret99@db.example.com/prod", "--api-key", "sk-live-secret123", "--header", "Authorization: Bearer tok_secret_xyz"},
			},
		},
	}
	out.Reset()
	dryBak := filepath.Join(tmpDir, "never-created-bak")
	codeRed := executeAdoptWithAdapters(adoptOptions{
		dryRun:       true,
		backupDir:    dryBak,
		protocolsDir: filepath.Join(tmpDir, "p"),
		agentsDir:    filepath.Join(tmpDir, "a"),
	}, strings.NewReader(""), &out, []mcpconfig.ClientAdapter{secretAdapter})
	if codeRed != 0 {
		t.Fatalf("expected dry-run exit 0, got %d:\n%s", codeRed, out.String())
	}
	if _, statErr := os.Stat(dryBak); !os.IsNotExist(statErr) {
		t.Fatalf("expected --dry-run NOT to create backupDir %s", dryBak)
	}
	if strings.Contains(out.String(), "supersecret99") || strings.Contains(out.String(), "sk-live-secret123") || strings.Contains(out.String(), "tok_secret_xyz") {
		t.Fatalf("expected secrets in s.Args to be redacted, got:\n%s", out.String())
	}
}
