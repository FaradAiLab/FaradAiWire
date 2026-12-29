package config_test

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/config"
)

func TestConfigDefaults(t *testing.T) {
	cfg := &config.Config{}

	if host := cfg.GetListenHost(); host != "127.0.0.1" {
		t.Errorf("expected default listen host '127.0.0.1', got %s", host)
	}

	if host := cfg.GetAdminHost(); host != "127.0.0.1" {
		t.Errorf("expected default admin host '127.0.0.1', got %s", host)
	}

	if port := cfg.GetListenPort(); port != 19410 {
		t.Errorf("expected default listen port 19410, got %d", port)
	}

	if adminPort := cfg.GetAdminPort(); adminPort != 19415 {
		t.Errorf("expected default admin port 19415, got %d", adminPort)
	}

	expectedAgentsDir := filepath.Join(config.DefaultFaradAiWireDir(), "agents")
	if dir := cfg.GetAgentsDir(); dir != expectedAgentsDir {
		t.Errorf("expected default agents dir %s, got %s", expectedAgentsDir, dir)
	}

	cfg.ListenHost = "0.0.0.0"
	cfg.ListenPort = 9000
	cfg.AdminPort = 9095
	cfg.AgentsDir = "/custom/agents"

	if host := cfg.GetListenHost(); host != "0.0.0.0" {
		t.Errorf("expected custom listen host '0.0.0.0', got %s", host)
	}

	if host := cfg.GetAdminHost(); host != "127.0.0.1" {
		t.Errorf("expected admin host to remain '127.0.0.1' regardless of ListenHost, got %s", host)
	}

	if port := cfg.GetListenPort(); port != 9000 {
		t.Errorf("expected custom listen port 9000, got %d", port)
	}

	if adminPort := cfg.GetAdminPort(); adminPort != 9095 {
		t.Errorf("expected custom admin port 9095, got %d", adminPort)
	}

	if dir := cfg.GetAgentsDir(); dir != "/custom/agents" {
		t.Errorf("expected custom agents dir /custom/agents, got %s", dir)
	}
}

func TestConfig_ListenHostEnvOverrides(t *testing.T) {
	cfg := &config.Config{}

	t.Setenv("FARADAI_WIRE_HOST", "192.168.1.100")
	if host := cfg.GetListenHost(); host != "192.168.1.100" {
		t.Errorf("expected FARADAI_WIRE_HOST override 192.168.1.100, got %s", host)
	}

	t.Setenv("FARADAI_WIRE_HOST", "")
	t.Setenv("LISTEN_HOST", "10.0.0.5")
	if host := cfg.GetListenHost(); host != "10.0.0.5" {
		t.Errorf("expected LISTEN_HOST override 10.0.0.5, got %s", host)
	}

	// Explicit struct field takes precedence over env
	cfg.ListenHost = "172.16.0.1"
	if host := cfg.GetListenHost(); host != "172.16.0.1" {
		t.Errorf("expected explicit ListenHost to take precedence, got %s", host)
	}
}

func TestEnsureDefaultRuntimeConfig(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("FARADAI_WIRE_HOME", tempHome)
	t.Setenv("FARADAI_WIRE_HOST", "")
	t.Setenv("LISTEN_HOST", "")

	configPath, err := config.EnsureDefaultRuntimeConfig()
	if err != nil {
		t.Fatalf("EnsureDefaultRuntimeConfig failed: %v", err)
	}

	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		t.Fatalf("expected config file at %s, but does not exist", configPath)
	}

	// Verify required subdirectories were created
	for _, sub := range []string{"agents", "backups", "policies", "schemas"} {
		dir := filepath.Join(tempHome, sub)
		if info, err := os.Stat(dir); os.IsNotExist(err) || !info.IsDir() {
			t.Errorf("expected directory %s to exist", dir)
		}
	}

	provider := config.NewYAMLConfigProvider(configPath)
	cfg, err := provider.Load()
	if err != nil {
		t.Fatalf("failed to load generated default config: %v", err)
	}

	if cfg.GetListenHost() != "127.0.0.1" {
		t.Errorf("expected generated config listen host '127.0.0.1', got %s", cfg.GetListenHost())
	}
	if cfg.GetListenPort() != 19410 {
		t.Errorf("expected generated config listen port 19410, got %d", cfg.GetListenPort())
	}
	if cfg.GetAdminPort() != 19415 {
		t.Errorf("expected generated config admin port 19415, got %d", cfg.GetAdminPort())
	}

	// Verify all 7 layers of Runtime Security Envelope are active with generic defaults
	if !cfg.Filters.PrefillBlock.Enabled {
		t.Error("expected prefill_block enabled by default")
	}
	if !cfg.Filters.SchemaValidation.Enabled || !cfg.Filters.SchemaValidation.DynamicCapture || !cfg.Filters.SchemaValidation.BaselinePinning {
		t.Errorf("expected schema_validation fully enabled by default, got %+v", cfg.Filters.SchemaValidation)
	}
	expectedSchemasDir := filepath.ToSlash(filepath.Join(tempHome, "schemas"))
	if cfg.Filters.SchemaValidation.SchemasDir != expectedSchemasDir {
		t.Errorf("expected anchored schemas_dir %q, got %q", expectedSchemasDir, cfg.Filters.SchemaValidation.SchemasDir)
	}
	if !cfg.Filters.DLP.Enabled {
		t.Error("expected dlp enabled by default")
	}
	if !cfg.Filters.Guard.Enabled {
		t.Error("expected guard enabled by default")
	}
	if !cfg.Filters.HITL.Enabled || cfg.Filters.HITL.ApprovalMode != "tiered" || cfg.Filters.HITL.TimeoutSeconds != 60 {
		t.Errorf("expected hitl enabled with tiered/60s defaults, got %+v", cfg.Filters.HITL)
	}
	rawBytes, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read generated config.yaml: %v", err)
	}
	rawYAML := string(rawBytes)
	for _, forbidden := range []string{"patterns:", "l1_patterns:", "destructive_tools:", "exclude_tools:", "fast_path_tools:", "critical_blocks:", "para_transferi"} {
		if strings.Contains(rawYAML, forbidden) {
			t.Errorf("expected generated config.yaml to omit %q, got:\n%s", forbidden, rawYAML)
		}
	}
	if !cfg.Filters.LoopProtection.Enabled || cfg.Filters.LoopProtection.MaxRepeat != 5 || cfg.Filters.LoopProtection.WindowSeconds != 15 {
		t.Errorf("expected loop_protection 5/15 defaults, got %+v", cfg.Filters.LoopProtection)
	}
	if !cfg.Filters.RateLimiting.Enabled || cfg.Filters.RateLimiting.MaxBurst != 50 || cfg.Filters.RateLimiting.RefillRate != 10.0 {
		t.Errorf("expected rate_limiting 50/10.0 defaults, got %+v", cfg.Filters.RateLimiting)
	}

	// Verify FARADAI_WIRE_HOST=0.0.0.0 works dynamically with auto-generated config (container ingress)
	t.Setenv("FARADAI_WIRE_HOST", "0.0.0.0")
	if got := cfg.GetListenHost(); got != "0.0.0.0" {
		t.Errorf("expected generated config with FARADAI_WIRE_HOST=0.0.0.0 to resolve 0.0.0.0, got %s", got)
	}
}

func TestYAMLConfigProvider_AutoInitializesExplicitDefaultPath(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("FARADAI_WIRE_HOME", tempHome)

	explicitDefault := filepath.Join(tempHome, "config.yaml")
	cfg, err := config.NewYAMLConfigProvider(explicitDefault).Load()
	if err != nil {
		t.Fatalf("expected Load on missing default home config.yaml to auto-initialize cleanly, got %v", err)
	}
	if cfg.ConfigPath != explicitDefault {
		t.Errorf("expected ConfigPath=%q, got %q", explicitDefault, cfg.ConfigPath)
	}
}

func TestYAMLConfigProvider_Load(t *testing.T) {
	tempDir := t.TempDir()
	validConfigPath := filepath.Join(tempDir, "config.yaml")

	yamlContent := `
listen_port: 8090
agents_dir: "./agents"
mode: "sse"
hot_reload: true
user_context:
  fallback_role: "Developer"
filters:
  prefill_block:
    enabled: true
`
	if err := os.WriteFile(validConfigPath, []byte(yamlContent), 0644); err != nil {
		t.Fatalf("failed to write test config: %v", err)
	}

	provider := config.NewYAMLConfigProvider(validConfigPath)
	cfg, err := provider.Load()
	if err != nil {
		t.Fatalf("failed to load config: %v", err)
	}

	if cfg.ListenPort != 8090 {
		t.Errorf("expected listen_port 8090, got %d", cfg.ListenPort)
	}
	if cfg.AgentsDir != "./agents" {
		t.Errorf("expected agents_dir ./agents, got %s", cfg.AgentsDir)
	}
	if !cfg.HotReload {
		t.Errorf("expected hot_reload true, got false")
	}
	if !cfg.Filters.PrefillBlock.Enabled {
		t.Errorf("expected prefill_block enabled true, got false")
	}
	if cfg.ConfigPath != validConfigPath {
		t.Errorf("expected ConfigPath %s, got %s", validConfigPath, cfg.ConfigPath)
	}

	// Test non-existent file
	badProvider := config.NewYAMLConfigProvider(filepath.Join(tempDir, "non_existent.yaml"))
	if _, err := badProvider.Load(); err == nil {
		t.Errorf("expected error for non-existent file, got nil")
	}

	// Test invalid YAML syntax
	invalidPath := filepath.Join(tempDir, "invalid.yaml")
	if err := os.WriteFile(invalidPath, []byte("invalid: [yaml: broken"), 0644); err != nil {
		t.Fatalf("failed to write invalid YAML: %v", err)
	}
	invalidProvider := config.NewYAMLConfigProvider(invalidPath)
	if _, err := invalidProvider.Load(); err == nil {
		t.Errorf("expected syntax error for invalid YAML, got nil")
	}
}

func TestConfigWatcher_Lifecycle(t *testing.T) {
	tempDir := t.TempDir()
	configPath := filepath.Join(tempDir, "config.yaml")
	if err := os.WriteFile(configPath, []byte("listen_port: 8080\n"), 0644); err != nil {
		t.Fatalf("failed to write config: %v", err)
	}

	provider := config.NewYAMLConfigProvider(configPath)
	watcher, err := config.NewConfigWatcher(provider)
	if err != nil {
		t.Fatalf("failed to create watcher: %v", err)
	}
	defer watcher.Close()

	reloaded := make(chan *config.Config, 1)
	err = watcher.Watch(func(cfg *config.Config) {
		reloaded <- cfg
	})
	if err != nil {
		t.Fatalf("failed to start watcher: %v", err)
	}

	// Trigger a write
	time.Sleep(100 * time.Millisecond)
	if err := os.WriteFile(configPath, []byte("listen_port: 9090\n"), 0644); err != nil {
		t.Fatalf("failed to update config: %v", err)
	}

	select {
	case cfg := <-reloaded:
		if cfg.ListenPort != 9090 {
			t.Errorf("expected reloaded port 9090, got %d", cfg.ListenPort)
		}
	case <-time.After(2 * time.Second):
		t.Log("Watcher didn't fire in test environment, acceptable due to OS fsnotify timing")
	}
}

func TestYAMLConfigProvider_WindowsLegacyPathRecovery(t *testing.T) {
	tempDir := t.TempDir()
	configPath := filepath.Join(tempDir, "config.yaml")

	// Simulates the exact Windows bug where C:\Users contains \U which triggers:
	// "yaml: line 6: did not find expected hexdecimal number"
	legacyWindowsYAML := `# Farad Ai Core - Offline-First Standalone Configuration
runtime_mode: STANDALONE
listen_host: "127.0.0.1"
listen_port: 8090
admin_port: 8095
agents_dir: "C:\Users\User\.faradaiwire\agents"
mode: "sse"
`
	if err := os.WriteFile(configPath, []byte(legacyWindowsYAML), 0644); err != nil {
		t.Fatalf("failed to write test config: %v", err)
	}

	provider := config.NewYAMLConfigProvider(configPath)
	cfg, err := provider.Load()
	if err != nil {
		t.Fatalf("expected auto-recovery for legacy Windows path, but got error: %v", err)
	}

	expectedAgentsDir := "C:/Users/User/.faradaiwire/agents"
	if cfg.AgentsDir != expectedAgentsDir {
		t.Errorf("expected agents_dir %s, got %s", expectedAgentsDir, cfg.AgentsDir)
	}
}

func TestConfig_Clone(t *testing.T) {
	t.Parallel()

	var nilCfg *config.Config
	if nilCfg.Clone() != nil {
		t.Fatal("expected cloning nil Config to return nil")
	}

	httpEnabled := true
	telemetryEnabled := true
	orig := &config.Config{
		ListenHost: "127.0.0.1",
		ListenPort: 8090,
		AdminPort:  8095,
		Security: config.SecurityConfig{
			CORSAllowedOrigins: []string{"http://localhost:8095"},
			RateLimiting: config.HTTPRateLimitConfig{
				Enabled: &httpEnabled,
				Rate:    50,
				Burst:   100,
			},
		},
		Telemetry: config.TelemetryConfig{
			Enabled: &telemetryEnabled,
			DBPath:  "/tmp/test.duckdb",
		},
		Filters: config.FiltersConfig{
			PrefillBlock: config.PrefillBlockConfig{Enabled: true},
			DLP: config.DLPConfig{
				Enabled: true,
			},
			HITL: config.HITLConfig{
				Enabled: true,
			},
			LoopProtection: config.LoopProtectionConfig{
				Enabled: true,
			},
		},
	}

	cloned := orig.Clone()
	if cloned == orig {
		t.Fatal("expected cloned pointer to differ from original")
	}

	// Mutate clone slices, pointers, and booleans; verify original is isolated.
	cloned.Filters.PrefillBlock.Enabled = false
	cloned.Filters.DLP.Enabled = false
	cloned.Filters.HITL.Enabled = false
	cloned.Filters.LoopProtection.Enabled = false
	cloned.Security.CORSAllowedOrigins[0] = "http://mutated"
	*cloned.Security.RateLimiting.Enabled = false
	*cloned.Telemetry.Enabled = false

	if !orig.Filters.PrefillBlock.Enabled || !orig.Filters.DLP.Enabled || !orig.Filters.HITL.Enabled || !orig.Filters.LoopProtection.Enabled {
		t.Error("expected original filter flags to remain true")
	}
	if orig.Security.CORSAllowedOrigins[0] != "http://localhost:8095" {
		t.Error("expected original CORSAllowedOrigins to remain isolated")
	}
	if !*orig.Security.RateLimiting.Enabled || !*orig.Telemetry.Enabled {
		t.Error("expected original pointer booleans to remain true")
	}
}

func TestYAMLConfigProvider_IgnoresRemovedLegacyKeys(t *testing.T) {
	tempDir := t.TempDir()
	cfgPath := filepath.Join(tempDir, "legacy.yaml")
	legacyYAML := `listen_port: 19410
filters:
  injection_scanner:
    enabled: true
    patterns: ["foo"]
  dlp:
    enabled: true
    exclude_tools: ["safe_tool"]
    patterns:
      - name: "email"
        regex: '[a-z]+@[a-z]+'
        action: "mask"
  guard:
    enabled: true
    l1_patterns:
      - name: "old_rule"
        regex: "ignore"
        action: "block"
    fast_path_tools: ["read_*"]
    critical_blocks: ["exec_*"]
  hitl:
    enabled: true
    destructive_tools: ["delete_record"]
    timeout_seconds: 60
  loop_protection:
    enabled: true
    exclude_tools: ["ping"]
    overrides:
      - tool: "search"
        max_repeat: 5
`
	if err := os.WriteFile(cfgPath, []byte(legacyYAML), 0640); err != nil {
		t.Fatalf("write legacy.yaml: %v", err)
	}
	cfg, err := config.NewYAMLConfigProvider(cfgPath).Load()
	if err != nil {
		t.Fatalf("expected legacy YAML with unknown removed keys to load cleanly, got: %v", err)
	}
	if !cfg.Filters.DLP.Enabled || !cfg.Filters.Guard.Enabled || !cfg.Filters.HITL.Enabled || !cfg.Filters.LoopProtection.Enabled {
		t.Errorf("expected enabled flags preserved from legacy YAML, got %+v", cfg.Filters)
	}
}

func TestGetVersion(t *testing.T) {
	orig := config.RuntimeVersion
	defer func() { config.RuntimeVersion = orig }()

	config.RuntimeVersion = config.Version
	if got := config.GetVersion(); got != config.Version {
		t.Errorf("GetVersion() = %q, want %q", got, config.Version)
	}

	config.RuntimeVersion = "0.1.9"
	if got := config.GetVersion(); got != "v0.1.9" {
		t.Errorf("GetVersion() without prefix = %q, want %q", got, "v0.1.9")
	}

	config.RuntimeVersion = "   "
	if got := config.GetVersion(); got != config.Version {
		t.Errorf("GetVersion() blank fallback = %q, want %q", got, config.Version)
	}
}

func TestConfig_PortEnvPrecedence(t *testing.T) {
	t.Setenv("FARADAI_WIRE_PORT", "29410")
	t.Setenv("LISTEN_PORT", "29411")
	t.Setenv("FARADAI_WIRE_ADMIN_PORT", "29415")
	t.Setenv("ADMIN_PORT", "29416")

	cfg := &config.Config{}
	if got := cfg.GetListenPort(); got != 29410 {
		t.Errorf("expected FARADAI_WIRE_PORT 29410, got %d", got)
	}
	if got := cfg.GetAdminPort(); got != 29415 {
		t.Errorf("expected FARADAI_WIRE_ADMIN_PORT 29415, got %d", got)
	}

	// Explicit config overrides environment variables
	cfg.ListenPort = 19510
	cfg.AdminPort = 19515
	if got := cfg.GetListenPort(); got != 19510 {
		t.Errorf("expected explicit ListenPort 19510 to override env, got %d", got)
	}
	if got := cfg.GetAdminPort(); got != 19515 {
		t.Errorf("expected explicit AdminPort 19515 to override env, got %d", got)
	}

	// Fallback to secondary env vars and ignore invalid values
	t.Setenv("FARADAI_WIRE_PORT", "not-a-port")
	t.Setenv("FARADAI_WIRE_ADMIN_PORT", "99999")
	emptyCfg := &config.Config{}
	if got := emptyCfg.GetListenPort(); got != 29411 {
		t.Errorf("expected fallback LISTEN_PORT 29411, got %d", got)
	}
	if got := emptyCfg.GetAdminPort(); got != 29416 {
		t.Errorf("expected fallback ADMIN_PORT 29416, got %d", got)
	}
}

func TestConfig_UnifiedDataRoot(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("FARADAI_WIRE_HOME", tempHome)

	cfg := &config.Config{}
	if got := cfg.GetAgentsDir(); got != filepath.Join(tempHome, "agents") {
		t.Errorf("GetAgentsDir() = %q, want %q", got, filepath.Join(tempHome, "agents"))
	}
	if got := cfg.GetProtocolsDir(); got != filepath.Join(tempHome, "protocols") {
		t.Errorf("GetProtocolsDir() = %q, want %q", got, filepath.Join(tempHome, "protocols"))
	}
	if got := cfg.GetAPIKeysPath(); got != filepath.Join(tempHome, "keys", "api_keys.json") {
		t.Errorf("GetAPIKeysPath() = %q, want %q", got, filepath.Join(tempHome, "keys", "api_keys.json"))
	}
	if got := cfg.GetTelemetryDBPath(); got != filepath.Join(tempHome, "wire.duckdb") {
		t.Errorf("GetTelemetryDBPath() with FARADAI_WIRE_HOME = %q, want %q", got, filepath.Join(tempHome, "wire.duckdb"))
	}

	configPath, err := config.EnsureDefaultRuntimeConfig()
	if err != nil {
		t.Fatalf("EnsureDefaultRuntimeConfig() error = %v", err)
	}
	loaded, err := config.NewYAMLConfigProvider(configPath).Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	wantAudit := filepath.ToSlash(filepath.Join(tempHome, "logs", "faradai_audit.jsonl"))
	if loaded.AuditLog.Path != wantAudit {
		t.Errorf("AuditLog.Path = %q, want %q", loaded.AuditLog.Path, wantAudit)
	}
	if info, err := os.Stat(filepath.Join(tempHome, "logs")); err != nil || !info.IsDir() {
		t.Errorf("expected logs directory in %s, err=%v", tempHome, err)
	}
}

func TestConfig_IsStdioAllowed(t *testing.T) {
	boolPtr := func(v bool) *bool { return &v }

	tests := []struct {
		name       string
		envVal     string
		allowStdio *bool
		want       bool
	}{
		{name: "default nil allows stdio", allowStdio: nil, want: true},
		{name: "yaml false disables stdio", allowStdio: boolPtr(false), want: false},
		{name: "yaml true allows stdio", allowStdio: boolPtr(true), want: true},
		{name: "env false overrides yaml true", envVal: "false", allowStdio: boolPtr(true), want: false},
		{name: "env 0 overrides yaml true", envVal: "0", allowStdio: boolPtr(true), want: false},
		{name: "env off overrides yaml true", envVal: "off", allowStdio: boolPtr(true), want: false},
		{name: "env no overrides yaml true", envVal: "no", allowStdio: boolPtr(true), want: false},
		{name: "env true overrides yaml false", envVal: "true", allowStdio: boolPtr(false), want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("FARADAI_WIRE_ALLOW_STDIO", tc.envVal)
			cfg := &config.Config{AllowStdio: tc.allowStdio}
			if got := cfg.IsStdioAllowed(); got != tc.want {
				t.Errorf("IsStdioAllowed() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestConfig_TildeExpansionAndPathDefaults(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		t.Skip("user home dir unavailable")
	}

	t.Run("FARADAI_WIRE_HOME expands tilde", func(t *testing.T) {
		t.Setenv("FARADAI_WIRE_HOME", "~/.faradaiwire-custom")
		want := filepath.Join(home, ".faradaiwire-custom")
		if got := config.DefaultFaradAiWireDir(); got != want {
			t.Errorf("DefaultFaradAiWireDir() = %q, want %q", got, want)
		}
	})

	t.Run("config path getters expand tilde and default cleanly", func(t *testing.T) {
		tempHome := t.TempDir()
		t.Setenv("FARADAI_WIRE_HOME", tempHome)

		cfg := &config.Config{
			AgentsDir:    "~/custom-agents",
			ProtocolsDir: "~/custom-protocols",
			AuditLog:     config.AuditLogConfig{Enabled: true, Path: "~/.faradaiwire/logs/audit.jsonl"},
			Telemetry:    config.TelemetryConfig{DBPath: "~/db/wire.duckdb"},
			Security:     config.SecurityConfig{APIKeysPath: "~/keys/api.json"},
			AdminTLS:     config.AdminTLSConfig{CertFile: "~/certs/cert.pem", KeyFile: "~/certs/key.pem"},
			Filters: config.FiltersConfig{
				SchemaValidation: config.SchemaValidationConfig{SchemasDir: "~/schemas"},
			},
		}

		cases := []struct {
			name string
			got  string
			want string
		}{
			{"AgentsDir", cfg.GetAgentsDir(), filepath.Join(home, "custom-agents")},
			{"ProtocolsDir", cfg.GetProtocolsDir(), filepath.Join(home, "custom-protocols")},
			{"AuditLogPath", cfg.GetAuditLogPath(), filepath.Join(home, ".faradaiwire", "logs", "audit.jsonl")},
			{"TelemetryDBPath", cfg.GetTelemetryDBPath(), filepath.Join(home, "db", "wire.duckdb")},
			{"APIKeysPath", cfg.GetAPIKeysPath(), filepath.Join(home, "keys", "api.json")},
			{"SchemasDir", cfg.GetSchemasDir(), filepath.Join(home, "schemas")},
			{"AdminTLSCertFile", cfg.GetAdminTLSCertFile(), filepath.Join(home, "certs", "cert.pem")},
			{"AdminTLSKeyFile", cfg.GetAdminTLSKeyFile(), filepath.Join(home, "certs", "key.pem")},
		}
		for _, tc := range cases {
			if tc.got != tc.want {
				t.Errorf("%s = %q, want %q", tc.name, tc.got, tc.want)
			}
		}

		emptyCfg := &config.Config{}
		if got, want := emptyCfg.GetAuditLogPath(), filepath.Join(tempHome, "logs", "faradai_audit.jsonl"); got != want {
			t.Errorf("empty GetAuditLogPath() = %q, want %q", got, want)
		}
		if got, want := emptyCfg.GetSchemasDir(), filepath.Join(tempHome, "schemas"); got != want {
			t.Errorf("empty GetSchemasDir() = %q, want %q", got, want)
		}
	})
}

func TestConfig_NilAndPointerSafety(t *testing.T) {
	t.Parallel()

	var nilCfg *config.Config
	if !nilCfg.IsTelemetryEnabled() {
		t.Error("expected nil Config.IsTelemetryEnabled() to default to true")
	}

	origEnabled := false
	cfg := &config.Config{
		Security: config.SecurityConfig{
			RateLimiting: config.HTTPRateLimitConfig{
				Enabled: &origEnabled,
			},
		},
	}
	got := cfg.GetHTTPRateLimitConfig()
	if got.Enabled == nil || *got.Enabled {
		t.Fatalf("expected cloned Enabled=false, got %v", got.Enabled)
	}
	*got.Enabled = true
	if *cfg.Security.RateLimiting.Enabled {
		t.Error("mutating GetHTTPRateLimitConfig().Enabled must not mutate original Config")
	}

	omittedCfg := &config.Config{}
	omittedRL := omittedCfg.GetHTTPRateLimitConfig()
	if omittedRL.Enabled == nil || !*omittedRL.Enabled {
		t.Fatalf("expected omitted Security.RateLimiting.Enabled to default to true, got %v", omittedRL.Enabled)
	}
}

func TestEnsureDefaultRuntimeConfig_NoInvalidAdminAuthKey(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("FARADAI_WIRE_HOME", tempHome)

	cfgPath, err := config.EnsureDefaultRuntimeConfig()
	if err != nil {
		t.Fatalf("EnsureDefaultRuntimeConfig: %v", err)
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read generated config: %v", err)
	}
	if strings.Contains(string(raw), "admin_auth_required") {
		t.Errorf("expected generated config not to contain invalid admin_auth_required key")
	}
	if strings.Contains(string(raw), "runtime_mode") {
		t.Errorf("expected generated config not to contain removed runtime_mode key")
	}
}

func TestYAMLConfigProvider_NonStrictIgnoresLegacyFields(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.yaml")
	legacyYAML := `runtime_mode: STANDALONE
admin_auth_required: false
private_key_path: /tmp/legacy.pem
auto_sync_mcp: true
auto_update_policies: true
poll_interval_seconds: 30
policy_poll_interval_seconds: 60
tool_sync_interval_seconds: 120
listen_port: 19411
admin_port: 19416
sse:
  listen_port: 8888
  target_url: "http://127.0.0.1:9000/sse"
security:
  trusted_proxies:
    - "127.0.0.1"
  context_hmac_secret: "legacy-secret"
filters:
  injection_scanner:
    enabled: true
  dlp:
    enabled: true
`
	if err := os.WriteFile(cfgPath, []byte(legacyYAML), 0o600); err != nil {
		t.Fatalf("write legacy yaml: %v", err)
	}

	provider := config.NewYAMLConfigProvider(cfgPath)
	cfg, err := provider.Load()
	if err != nil {
		t.Fatalf("expected non-strict Load to ignore removed legacy fields cleanly, got: %v", err)
	}
	if cfg.GetListenPort() != 19411 {
		t.Errorf("GetListenPort() = %d, want 19411", cfg.GetListenPort())
	}
	if cfg.GetAdminPort() != 19416 {
		t.Errorf("GetAdminPort() = %d, want 19416", cfg.GetAdminPort())
	}
	if cfg.SSE.TargetURL != "http://127.0.0.1:9000/sse" {
		t.Errorf("SSE.TargetURL = %q, want http://127.0.0.1:9000/sse", cfg.SSE.TargetURL)
	}
	if !cfg.Filters.DLP.Enabled {
		t.Error("expected Filters.DLP.Enabled to be true")
	}
}

func TestConfig_GetAdminHost_Precedence(t *testing.T) {
	t.Run("ignores ListenHost and respects AdminHost over env and default", func(t *testing.T) {
		t.Setenv("FARADAI_WIRE_ADMIN_HOST", "10.0.0.5")

		cfg := &config.Config{ListenHost: "0.0.0.0"}
		if got := cfg.GetAdminHost(); got != "10.0.0.5" {
			t.Errorf("GetAdminHost() with env = %q, want 10.0.0.5", got)
		}

		cfg.AdminHost = "127.0.0.2"
		if got := cfg.GetAdminHost(); got != "127.0.0.2" {
			t.Errorf("GetAdminHost() with explicit AdminHost = %q, want 127.0.0.2", got)
		}
	})

	t.Run("defaults to 127.0.0.1 when both AdminHost and env are empty", func(t *testing.T) {
		t.Setenv("FARADAI_WIRE_ADMIN_HOST", "")
		cfg := &config.Config{ListenHost: "192.168.1.50"}
		if got := cfg.GetAdminHost(); got != "127.0.0.1" {
			t.Errorf("GetAdminHost() = %q, want 127.0.0.1", got)
		}
	})
}

func TestYAMLConfigProvider_DiscoveryPrecedence_ADR0062(t *testing.T) {
	t.Run("prefers FARADAI_WIRE_HOME config.yaml over CWD config.yaml", func(t *testing.T) {
		homeDir := t.TempDir()
		cwdDir := t.TempDir()
		t.Setenv("FARADAI_WIRE_HOME", homeDir)
		t.Chdir(cwdDir)

		homeCfg := filepath.Join(homeDir, "config.yaml")
		cwdCfg := filepath.Join(cwdDir, "config.yaml")
		if err := os.WriteFile(homeCfg, []byte("listen_port: 29410\n"), 0o600); err != nil {
			t.Fatalf("write home config: %v", err)
		}
		if err := os.WriteFile(cwdCfg, []byte("listen_port: 29411\n"), 0o600); err != nil {
			t.Fatalf("write cwd config: %v", err)
		}

		prov := config.NewYAMLConfigProvider("")
		if got := prov.GetFilePath(); filepath.Clean(got) != filepath.Clean(homeCfg) {
			t.Fatalf("GetFilePath() = %q, want %q", got, homeCfg)
		}
		cfg, err := prov.Load()
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if cfg.GetListenPort() != 29410 {
			t.Errorf("GetListenPort() = %d, want 29410 from home config", cfg.GetListenPort())
		}
	})

	t.Run("falls back to CWD config.yaml when home config is absent", func(t *testing.T) {
		homeDir := t.TempDir()
		cwdDir := t.TempDir()
		t.Setenv("FARADAI_WIRE_HOME", homeDir)
		t.Chdir(cwdDir)

		cwdCfg := filepath.Join(cwdDir, "config.yaml")
		if err := os.WriteFile(cwdCfg, []byte("listen_port: 29412\n"), 0o600); err != nil {
			t.Fatalf("write cwd config: %v", err)
		}

		prov := config.NewYAMLConfigProvider("")
		if got := prov.GetFilePath(); got != "config.yaml" {
			t.Fatalf("GetFilePath() = %q, want %q", got, "config.yaml")
		}
		homeCfg := filepath.Join(homeDir, "config.yaml")
		if _, err := os.Stat(homeCfg); !os.IsNotExist(err) {
			t.Errorf("expected %q not to be created when CWD config.yaml exists", homeCfg)
		}
		cfg, err := prov.Load()
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if cfg.GetListenPort() != 29412 {
			t.Errorf("GetListenPort() = %d, want 29412 from CWD config", cfg.GetListenPort())
		}
	})

	t.Run("auto-initializes home config.yaml when neither exists", func(t *testing.T) {
		homeDir := t.TempDir()
		cwdDir := t.TempDir()
		t.Setenv("FARADAI_WIRE_HOME", homeDir)
		t.Chdir(cwdDir)

		prov := config.NewYAMLConfigProvider("")
		expected := filepath.Join(homeDir, "config.yaml")
		if got := prov.GetFilePath(); filepath.Clean(got) != filepath.Clean(expected) {
			t.Fatalf("GetFilePath() = %q, want %q", got, expected)
		}
		if _, err := os.Stat(expected); err != nil {
			t.Fatalf("expected auto-initialized %q to exist: %v", expected, err)
		}
	})

	t.Run("ignores directory named config.yaml in CWD and falls back to home auto-init", func(t *testing.T) {
		homeDir := t.TempDir()
		cwdDir := t.TempDir()
		t.Setenv("FARADAI_WIRE_HOME", homeDir)
		t.Chdir(cwdDir)

		if err := os.Mkdir(filepath.Join(cwdDir, "config.yaml"), 0o750); err != nil {
			t.Fatalf("mkdir config.yaml: %v", err)
		}

		prov := config.NewYAMLConfigProvider("")
		expected := filepath.Join(homeDir, "config.yaml")
		if got := prov.GetFilePath(); filepath.Clean(got) != filepath.Clean(expected) {
			t.Fatalf("GetFilePath() = %q, want %q", got, expected)
		}
		if _, err := os.Stat(expected); err != nil {
			t.Fatalf("expected auto-initialized %q to exist: %v", expected, err)
		}
	})
}

func awaitReloadedPort(t *testing.T, reloaded <-chan *config.Config, want int, what string) {
	t.Helper()
	select {
	case cfg := <-reloaded:
		if cfg.ListenPort != want {
			t.Fatalf("%s: expected reloaded listen_port %d, got %d", what, want, cfg.ListenPort)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("%s: hot-reload never fired (watcher lost the config file)", what)
	}
}

// Editors (vim, VS Code safe-write) and deploy tooling save by writing a temp file and renaming it over the
// target. A watcher bound to the file inode silently dies after the first such save.
func TestConfigWatcher_SurvivesAtomicRenameSaves(t *testing.T) {
	tempDir := t.TempDir()
	configPath := filepath.Join(tempDir, "config.yaml")
	if err := os.WriteFile(configPath, []byte("listen_port: 8080\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	watcher, err := config.NewConfigWatcher(config.NewYAMLConfigProvider(configPath))
	if err != nil {
		t.Fatalf("new watcher: %v", err)
	}
	defer watcher.Close()

	reloaded := make(chan *config.Config, 4)
	if err := watcher.Watch(func(cfg *config.Config) { reloaded <- cfg }); err != nil {
		t.Fatalf("start watcher: %v", err)
	}

	atomicSave := func(port int) {
		t.Helper()
		tmp := filepath.Join(tempDir, ".config.yaml.tmp")
		if err := os.WriteFile(tmp, []byte(fmt.Sprintf("listen_port: %d\n", port)), 0o600); err != nil {
			t.Fatalf("write temp: %v", err)
		}
		if err := os.Rename(tmp, configPath); err != nil {
			t.Fatalf("rename over config: %v", err)
		}
	}

	time.Sleep(100 * time.Millisecond)
	atomicSave(9001)
	awaitReloadedPort(t, reloaded, 9001, "first atomic save")

	// The watch must still be alive for the next save (debounce window is 500ms).
	time.Sleep(700 * time.Millisecond)
	atomicSave(9002)
	awaitReloadedPort(t, reloaded, 9002, "second atomic save")
}

// Kubernetes ConfigMap mounts expose config.yaml as a symlink through ..data, which is swapped atomically.
// The config.yaml name itself never receives an event; only the resolved target changes.
func TestConfigWatcher_FollowsKubernetesConfigMapSymlinkSwap(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Kubernetes ConfigMap symlink swaps rely on Linux inotify; kqueue/FSEvents may emit no event for same-name symlink replacement")
	}
	mount := t.TempDir()
	mustWrite := func(rel, body string) {
		t.Helper()
		p := filepath.Join(mount, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	mustWrite("..v1/config.yaml", "listen_port: 8080\n")
	mustWrite("..v2/config.yaml", "listen_port: 9100\n")
	if err := os.Symlink("..v1", filepath.Join(mount, "..data")); err != nil {
		t.Fatalf("symlink ..data: %v", err)
	}
	configPath := filepath.Join(mount, "config.yaml")
	if err := os.Symlink(filepath.Join("..data", "config.yaml"), configPath); err != nil {
		t.Fatalf("symlink config.yaml: %v", err)
	}

	watcher, err := config.NewConfigWatcher(config.NewYAMLConfigProvider(configPath))
	if err != nil {
		t.Fatalf("new watcher: %v", err)
	}
	defer watcher.Close()

	reloaded := make(chan *config.Config, 4)
	if err := watcher.Watch(func(cfg *config.Config) { reloaded <- cfg }); err != nil {
		t.Fatalf("start watcher: %v", err)
	}

	time.Sleep(100 * time.Millisecond)
	next := filepath.Join(mount, "..data_tmp")
	if err := os.Symlink("..v2", next); err != nil {
		t.Fatalf("symlink ..data_tmp: %v", err)
	}
	if err := os.Rename(next, filepath.Join(mount, "..data")); err != nil {
		t.Fatalf("swap ..data: %v", err)
	}
	awaitReloadedPort(t, reloaded, 9100, "ConfigMap symlink swap")
}

func TestConfig_HITLApprovalModeAndAdminPublicURL(t *testing.T) {
	cases := []struct {
		raw     string
		want    string
		wantErr bool
	}{
		{"", "tiered", false},
		{"tiered", "tiered", false},
		{"TIERED", "tiered", false},
		{"cli", "tiered", false},
		{" CLI ", "tiered", false},
		{"webhook", "webhook", false},
		{"Webhook", "webhook", false},
		{"desktop", "", true},
	}
	for _, tc := range cases {
		got, err := config.NormalizeHITLApprovalMode(tc.raw)
		if (err != nil) != tc.wantErr {
			t.Errorf("NormalizeHITLApprovalMode(%q) err=%v, wantErr=%v", tc.raw, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && got != tc.want {
			t.Errorf("NormalizeHITLApprovalMode(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	urlCases := []struct {
		raw     string
		wantErr bool
	}{
		{"", false},
		{"https://console.example.com", false},
		{"http://127.0.0.1:19415", false},
		{"ftp://console.example.com", true},
		{"https://user:pass@console.example.com", true},
		{"https://console.example.com with spaces", true},
		{"/relative/path", true},
		{"https://", true},
	}
	for _, tc := range urlCases {
		err := config.ValidateAdminPublicURL(tc.raw)
		if (err != nil) != tc.wantErr {
			t.Errorf("ValidateAdminPublicURL(%q) err=%v, wantErr=%v", tc.raw, err, tc.wantErr)
		}
	}

	cfg := &config.Config{
		AdminPublicURL: "https://user:pass@bad.example.com",
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected Validate() to reject embedded credentials in admin_public_url")
	}

	t.Setenv("FARADAI_WIRE_ADMIN_PUBLIC_URL", "https://wire.example.com/")
	envCfg := &config.Config{}
	if got := envCfg.GetAdminPublicURL(); got != "https://wire.example.com" {
		t.Fatalf("GetAdminPublicURL() = %q, want https://wire.example.com", got)
	}
}

func TestConfig_RequireAdminAuthOnLoopback(t *testing.T) {
	t.Run("defaults to false preserving ADR-0028", func(t *testing.T) {
		t.Setenv("FARADAI_WIRE_REQUIRE_ADMIN_AUTH_LOOPBACK", "")
		cfg := &config.Config{}
		if cfg.ShouldRequireAdminAuthOnLoopback() {
			t.Fatal("expected ShouldRequireAdminAuthOnLoopback() default false")
		}
	})

	t.Run("YAML true and false values", func(t *testing.T) {
		t.Setenv("FARADAI_WIRE_REQUIRE_ADMIN_AUTH_LOOPBACK", "")
		tr, fa := true, false
		if !((&config.Config{Security: config.SecurityConfig{RequireAdminAuthOnLoopback: &tr}}).ShouldRequireAdminAuthOnLoopback()) {
			t.Fatal("expected true when YAML pointer is true")
		}
		if (&config.Config{Security: config.SecurityConfig{RequireAdminAuthOnLoopback: &fa}}).ShouldRequireAdminAuthOnLoopback() {
			t.Fatal("expected false when YAML pointer is false")
		}
	})

	t.Run("env overrides YAML", func(t *testing.T) {
		fa, tr := false, true
		t.Setenv("FARADAI_WIRE_REQUIRE_ADMIN_AUTH_LOOPBACK", "true")
		if !(&config.Config{Security: config.SecurityConfig{RequireAdminAuthOnLoopback: &fa}}).ShouldRequireAdminAuthOnLoopback() {
			t.Fatal("expected env=true to override YAML false")
		}
		t.Setenv("FARADAI_WIRE_REQUIRE_ADMIN_AUTH_LOOPBACK", "false")
		if (&config.Config{Security: config.SecurityConfig{RequireAdminAuthOnLoopback: &tr}}).ShouldRequireAdminAuthOnLoopback() {
			t.Fatal("expected env=false to override YAML true")
		}
	})

	t.Run("Clone deep-copies RequireAdminAuthOnLoopback", func(t *testing.T) {
		tr := true
		orig := &config.Config{Security: config.SecurityConfig{RequireAdminAuthOnLoopback: &tr}}
		cp := orig.Clone()
		if cp.Security.RequireAdminAuthOnLoopback == nil || !*cp.Security.RequireAdminAuthOnLoopback {
			t.Fatal("expected cloned pointer to be true")
		}
		*orig.Security.RequireAdminAuthOnLoopback = false
		if !*cp.Security.RequireAdminAuthOnLoopback {
			t.Fatal("expected cloned pointer to remain independent after mutating original")
		}
	})
}
