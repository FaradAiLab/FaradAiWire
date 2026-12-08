package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/auth"
	"github.com/FaradAiLab/FaradAiWire/internal/config"
	"github.com/FaradAiLab/FaradAiWire/internal/gateway"
	"github.com/FaradAiLab/FaradAiWire/internal/guard"
)

func TestPrintStartupBanner_Standby(t *testing.T) {
	cfg := &config.Config{
		ListenHost: "0.0.0.0",
		ListenPort: 19410,
		AdminHost:  "127.0.0.1",
		AdminPort:  19415,
	}
	cfg.Filters.DLP.Enabled = true
	cfg.Filters.LoopProtection.Enabled = true
	cfg.Filters.Guard.Enabled = true
	cfg.Filters.Guard.Discovery.CustomURL = ""

	var buf strings.Builder
	printStartupBanner(cfg, &buf)
	out := buf.String()

	if !strings.Contains(out, "FaradAiWire v") {
		t.Errorf("expected banner to contain FaradAiWire header")
	}
	if strings.Contains(out, "FaradAiWire vv") {
		t.Errorf("expected single 'v' prefix in banner header, got: %s", out)
	}
	if !strings.Contains(out, "http://0.0.0.0:19410") {
		t.Errorf("expected banner to contain ingress address http://0.0.0.0:19410, got: %s", out)
	}
	if !strings.Contains(out, "http://127.0.0.1:19415") {
		t.Errorf("expected banner to contain admin address http://127.0.0.1:19415, got: %s", out)
	}
	if !strings.Contains(out, "DLP & Secrets Redaction  : [ACTIVE]") {
		t.Errorf("expected DLP active tag")
	}
	if !strings.Contains(out, "AI Guard                 : [STANDBY - REGEX]") {
		t.Errorf("expected AI Guard standby tag")
	}
	if !strings.Contains(out, "💡 Hint:") {
		t.Errorf("expected hint line in standby mode")
	}
}

func TestPrintStartupBanner_Disabled(t *testing.T) {
	cfg := &config.Config{
		ListenHost: "127.0.0.1",
		ListenPort: 8090,
		AdminPort:  8095,
	}
	cfg.Filters.Guard.Enabled = false

	var buf strings.Builder
	printStartupBanner(cfg, &buf)
	out := buf.String()

	if !strings.Contains(out, "AI Guard                 : [DISABLED]") {
		t.Errorf("expected AI Guard disabled tag")
	}
}

func TestIsInteractiveTerminal_InTests(t *testing.T) {
	// In go test, CI can be simulated or stdout is not a character device
	t.Setenv("CI", "true")
	if isInteractiveTerminal() {
		t.Errorf("expected isInteractiveTerminal() to be false when CI=true")
	}

	t.Setenv("CI", "")
	t.Setenv("FARADAI_WIRE_NO_BANNER", "true")
	if isInteractiveTerminal() {
		t.Errorf("expected isInteractiveTerminal() to be false when FARADAI_WIRE_NO_BANNER=true")
	}
}

func TestPrintStartupBanner_ZeroBleedTokenMasking(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("FARADAI_WIRE_HOME", tempHome)

	ks, err := auth.NewFileKeyStore(filepath.Join(tempHome, "keys", "api_keys.json"))
	if err != nil {
		t.Fatalf("NewFileKeyStore: %v", err)
	}
	rawKey, _, err := ks.GenerateKey("bootstrap-admin", "Admin", "*")
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	allowStdio := false
	cfg := &config.Config{
		AllowStdio: &allowStdio,
		ListenHost: "0.0.0.0",
		ListenPort: 19410,
		AdminHost:  "0.0.0.0",
		AdminPort:  19415,
	}

	var buf strings.Builder
	printStartupBanner(cfg, &buf)
	out := buf.String()

	if strings.Contains(out, rawKey) {
		t.Fatalf("CRITICAL: startup banner leaked raw secret key into stdout logs:\n%s", out)
	}
	if !strings.Contains(out, auth.MaskTokenPrefix(rawKey)) {
		t.Errorf("expected masked token prefix %q in banner:\n%s", auth.MaskTokenPrefix(rawKey), out)
	}
	if !strings.Contains(out, "docker exec <container_name> faradaiwire token") {
		t.Errorf("expected containerized recovery CLI hint in banner:\n%s", out)
	}
	if !strings.Contains(out, "--port <host_port>") {
		t.Errorf("expected containerized port hint in banner:\n%s", out)
	}
}

func TestCLI_TokenCommand_RecoversBootstrapAdminKeyAndMagicLink(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("FARADAI_WIRE_HOME", tempHome)

	ks, err := auth.NewFileKeyStore(filepath.Join(tempHome, "keys", "api_keys.json"))
	if err != nil {
		t.Fatalf("NewFileKeyStore: %v", err)
	}
	rawKey, _, err := ks.GenerateKey("bootstrap-admin", "Admin", "*")
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := runCLI([]string{"token"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("faradaiwire token exited %d (stderr=%s stdout=%s)", code, stderr.String(), stdout.String())
	}
	out := stdout.String()
	if !strings.Contains(out, rawKey) {
		t.Fatalf("expected raw bootstrap key %q in token output:\n%s", rawKey, out)
	}
	if !strings.Contains(out, "/admin/dashboard?token="+rawKey) {
		t.Fatalf("expected Magic Link in token output:\n%s", out)
	}

	// Verify --json output
	stdout.Reset()
	stderr.Reset()
	code = runCLI([]string{"token", "--json"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("faradaiwire token --json exited %d: %s", code, stderr.String())
	}
	var payload map[string]string
	if err := json.Unmarshal(stdout.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal json token output: %v (%s)", err, stdout.String())
	}
	if payload["api_key"] != rawKey || !strings.Contains(payload["magic_link"], "?token="+rawKey) {
		t.Fatalf("unexpected json token payload: %+v", payload)
	}

	// Verify containerized port hint and --port override
	t.Setenv("FARADAI_WIRE_ALLOW_STDIO", "false")
	stdout.Reset()
	stderr.Reset()
	code = runCLI([]string{"token"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("faradaiwire token (containerized) exited %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "--port <host_port>") {
		t.Fatalf("expected containerized port hint in token output:\n%s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = runCLI([]string{"token", "--port", "19425"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("faradaiwire token --port 19425 exited %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), ":19425/admin/dashboard?token="+rawKey) {
		t.Fatalf("expected overridden port in Magic Link:\n%s", stdout.String())
	}
	if strings.Contains(stdout.String(), "--port <host_port>") {
		t.Fatalf("did not expect port hint when --port override is provided:\n%s", stdout.String())
	}
}

func TestPrintStartupBanner_IgnoresLegacyAPIKeyEnv(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("FARADAI_WIRE_HOME", tempHome)
	t.Setenv("FARADAI_WIRE_API_KEY", "faw_live_env_should_never_be_shown_in_banner")

	ks, err := auth.NewFileKeyStore(filepath.Join(tempHome, "keys", "api_keys.json"))
	if err != nil {
		t.Fatalf("NewFileKeyStore: %v", err)
	}
	rawKey, _, err := ks.GenerateKey("bootstrap-admin", auth.DefaultAdminRole, "*")
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	cfg := &config.Config{
		ListenHost: "127.0.0.1",
		ListenPort: 19410,
		AdminHost:  "127.0.0.1",
		AdminPort:  19415,
	}

	var buf strings.Builder
	printStartupBanner(cfg, &buf)
	out := buf.String()

	if strings.Contains(out, "faw_live_env") {
		t.Fatalf("startup banner must ignore FARADAI_WIRE_API_KEY env var:\n%s", out)
	}
	if !strings.Contains(out, auth.MaskTokenPrefix(rawKey)) {
		t.Fatalf("expected keystore Admin masked prefix %q in banner:\n%s", auth.MaskTokenPrefix(rawKey), out)
	}
}

func TestCLI_TokenCommand_RotateAtomicallyReplacesAdminKey(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("FARADAI_WIRE_HOME", tempHome)
	keysPath := filepath.Join(tempHome, "keys", "api_keys.json")

	ks, err := auth.NewFileKeyStore(keysPath)
	if err != nil {
		t.Fatalf("NewFileKeyStore: %v", err)
	}
	oldAdmin, _, err := ks.GenerateKey("bootstrap-admin", auth.DefaultAdminRole, "*")
	if err != nil {
		t.Fatalf("GenerateKey(Admin): %v", err)
	}
	agentKey, _, err := ks.GenerateKey("cursor-agent", auth.DefaultIngressRole, "cursor")
	if err != nil {
		t.Fatalf("GenerateKey(Agent): %v", err)
	}

	// 1. Rotate with --json
	var stdout, stderr bytes.Buffer
	code := runCLI([]string{"token", "--rotate", "--json"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("faradaiwire token --rotate --json exited %d (stderr=%s stdout=%s)", code, stderr.String(), stdout.String())
	}
	var payload map[string]string
	if err := json.Unmarshal(stdout.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal json: %v (%s)", err, stdout.String())
	}
	rotated1 := payload["api_key"]
	if rotated1 == "" || rotated1 == oldAdmin {
		t.Fatalf("expected fresh rotated admin key, got %q (old=%q)", rotated1, oldAdmin)
	}
	if payload["role"] != auth.DefaultAdminRole || !strings.Contains(payload["magic_link"], "?token="+rotated1) {
		t.Fatalf("unexpected rotated JSON payload: %+v", payload)
	}

	reloaded, err := auth.NewFileKeyStore(keysPath)
	if err != nil {
		t.Fatalf("reload keystore: %v", err)
	}
	if _, ok := reloaded.ValidateKeyWithoutUsage(oldAdmin); ok {
		t.Error("old admin key must be revoked after --rotate")
	}
	if _, ok := reloaded.ValidateKeyWithoutUsage(rotated1); !ok {
		t.Error("new rotated admin key must be active after --rotate")
	}
	if _, ok := reloaded.ValidateKeyWithoutUsage(agentKey); !ok {
		t.Error("existing Agent key must remain active after admin --rotate")
	}

	// 2. Rotate again in human-readable text mode
	stdout.Reset()
	stderr.Reset()
	code = runCLI([]string{"token", "--rotate"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("faradaiwire token --rotate exited %d: %s", code, stderr.String())
	}
	out := stdout.String()
	if strings.Contains(out, rotated1) {
		t.Fatalf("expected second --rotate to produce a new key, still saw %q", rotated1)
	}
	if !strings.Contains(out, "Magic Link") || !strings.Contains(out, "/admin/dashboard?token=faw_live_") {
		t.Fatalf("expected Magic Link in rotated text output:\n%s", out)
	}
}

func TestBannerAndToken_NilSafetyAndHostValidation(t *testing.T) {
	var buf bytes.Buffer
	printStartupBanner(nil, &buf)
	if !strings.Contains(buf.String(), "AI Guard") {
		t.Fatalf("expected nil-safe startup banner output, got:\n%s", buf.String())
	}

	tempHome := t.TempDir()
	t.Setenv("FARADAI_WIRE_HOME", tempHome)
	ks, err := auth.NewFileKeyStore(filepath.Join(tempHome, "keys", "api_keys.json"))
	if err != nil {
		t.Fatalf("NewFileKeyStore: %v", err)
	}
	if _, _, err := ks.GenerateKey("bootstrap-admin", auth.DefaultAdminRole, "*"); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	// Bracketed IPv6 --host should normalize cleanly into http://[::1]:19415/...
	var out, errOut bytes.Buffer
	code := runCLI([]string{"token", "--host", "[::1]", "--json"}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("expected exit 0 for bracketed IPv6 host, got %d (stderr=%s)", code, errOut.String())
	}
	var payload map[string]string
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal json: %v", err)
	}
	if !strings.HasPrefix(payload["magic_link"], "http://[::1]:") {
		t.Fatalf("expected normalized IPv6 magic_link, got %q", payload["magic_link"])
	}

	// Explicit missing --config must fail closed (exit 1)
	out.Reset()
	errOut.Reset()
	if code := runCLI([]string{"token", "--rotate", "--config", filepath.Join(tempHome, "missing.yaml")}, strings.NewReader(""), &out, &errOut); code != 1 {
		t.Fatalf("expected exit 1 for missing --config, got %d", code)
	}

	// Malformed --host with scheme must fail (exit 1)
	out.Reset()
	errOut.Reset()
	if code := runCLI([]string{"token", "--host", "https://example.com"}, strings.NewReader(""), &out, &errOut); code != 1 {
		t.Fatalf("expected exit 1 for malformed --host, got %d", code)
	}
}

type stubBannerCatalogStore struct {
	models    []*guard.Model
	active    *guard.Model
	listCalls int
}

func (s *stubBannerCatalogStore) Migrate(context.Context) error { return nil }
func (s *stubBannerCatalogStore) Seed(context.Context) error    { return nil }
func (s *stubBannerCatalogStore) List(context.Context) ([]*guard.Model, error) {
	s.listCalls++
	return s.models, nil
}
func (s *stubBannerCatalogStore) Get(context.Context, string) (*guard.Model, error)   { return nil, nil }
func (s *stubBannerCatalogStore) UpdateStatus(context.Context, string, guard.InstallStatus) error {
	return nil
}
func (s *stubBannerCatalogStore) UpdatePolicy(context.Context, string, guard.ThreatAction, string) error {
	return nil
}
func (s *stubBannerCatalogStore) UpdateConnection(context.Context, string, string, string) error {
	return nil
}
func (s *stubBannerCatalogStore) UpdateContextWindow(context.Context, string, int) error {
	return nil
}
func (s *stubBannerCatalogStore) SetActive(context.Context, string, bool) error { return nil }
func (s *stubBannerCatalogStore) GetActive(context.Context) (*guard.Model, error) {
	return s.active, nil
}
func (s *stubBannerCatalogStore) Close() error { return nil }

func TestPrintStartupBannerWithRuntime_RuntimeStoresAndAdminDisabled(t *testing.T) {
	t.Run("uses injected memory keystore without leaking raw key", func(t *testing.T) {
		ks := auth.NewMemoryKeyStore()
		rawKey, _, err := ks.GenerateKey("bootstrap-admin", auth.DefaultAdminRole, "*")
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}

		cfg := &config.Config{
			ListenHost: "127.0.0.1",
			ListenPort: 19410,
			AdminHost:  "127.0.0.1",
			AdminPort:  19415,
		}
		var buf bytes.Buffer
		printStartupBannerWithRuntime(cfg, &buf, ks, nil)
		out := buf.String()

		if strings.Contains(out, rawKey) {
			t.Fatalf("CRITICAL: banner leaked raw secret key:\n%s", out)
		}
		if !strings.Contains(out, auth.MaskTokenPrefix(rawKey)) {
			t.Fatalf("expected masked token prefix %q in banner:\n%s", auth.MaskTokenPrefix(rawKey), out)
		}
	})

	t.Run("omits Bootstrap Key when AdminDisabled is true", func(t *testing.T) {
		ks := auth.NewMemoryKeyStore()
		if _, _, err := ks.GenerateKey("bootstrap-admin", auth.DefaultAdminRole, "*"); err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		allowStdio := false
		cfg := &config.Config{
			AllowStdio:    &allowStdio,
			AdminDisabled: true,
			ListenHost:    "0.0.0.0",
			ListenPort:    19410,
			AdminHost:     "0.0.0.0",
			AdminPort:     19415,
		}
		var buf bytes.Buffer
		printStartupBannerWithRuntime(cfg, &buf, ks, nil)
		if strings.Contains(buf.String(), "Bootstrap Key") {
			t.Fatalf("expected Bootstrap Key line to be omitted when AdminDisabled=true, got:\n%s", buf.String())
		}
	})

	t.Run("reads active guard model from injected CatalogStore without disk DuckDB", func(t *testing.T) {
		activeModel := &guard.Model{
			ID:                "qwen3guard-0.6b",
			Name:              "Qwen3Guard-0.6B",
			BenchmarkAccuracy: 0.942,
			IsActive:          true,
		}
		catalog := &stubBannerCatalogStore{
			models: []*guard.Model{activeModel},
			active: activeModel,
		}
		cfg := &config.Config{
			ListenHost: "127.0.0.1",
			ListenPort: 19410,
			AdminHost:  "127.0.0.1",
			AdminPort:  19415,
			Telemetry: config.TelemetryConfig{
				DBPath: filepath.Join(t.TempDir(), "does-not-exist-dir"),
			},
		}
		cfg.Filters.Guard.Enabled = true

		var buf bytes.Buffer
		printStartupBannerWithRuntime(cfg, &buf, nil, catalog)
		out := buf.String()

		if !strings.Contains(out, "[ACTIVE - NEURAL] (Qwen3Guard-0.6B, 94.2%)") {
			t.Fatalf("expected active neural guard from CatalogStore in banner, got:\n%s", out)
		}
	})

	t.Run("does not scan CatalogStore.List when GetActive returns nil without error", func(t *testing.T) {
		catalog := &stubBannerCatalogStore{
			models: []*guard.Model{{ID: "qwen3guard-0.6b", Name: "Qwen3Guard-0.6B", IsActive: false}},
			active: nil,
		}
		cfg := &config.Config{
			ListenHost: "127.0.0.1",
			ListenPort: 19410,
			AdminHost:  "127.0.0.1",
			AdminPort:  19415,
		}
		cfg.Filters.Guard.Enabled = true

		var buf bytes.Buffer
		printStartupBannerWithRuntime(cfg, &buf, nil, catalog)

		if catalog.listCalls != 0 {
			t.Fatalf("expected CatalogStore.List not to be called when GetActive succeeds with nil, got %d calls", catalog.listCalls)
		}
		if !strings.Contains(buf.String(), "[STANDBY - REGEX]") {
			t.Fatalf("expected standby status when no model is active, got:\n%s", buf.String())
		}
	})
}

func TestPrintStartupBannerWithRuntime_RealServerOpenDuckDBAndFreshBootstrapKey(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("FARADAI_WIRE_HOME", tempHome)

	allowStdio := false
	dbPath := filepath.Join(tempHome, "wire.duckdb")
	cfg := &config.Config{
		AllowStdio: &allowStdio,
		Mode:       "sse",
		ListenHost: "127.0.0.1",
		ListenPort: 19488,
		AdminHost:  "127.0.0.1",
		AdminPort:  19489,
		Telemetry: config.TelemetryConfig{
			DBPath: dbPath,
		},
	}
	cfg.Filters.Guard.Enabled = true

	server, err := gateway.NewServer(cfg, nil)
	if err != nil {
		t.Fatalf("gateway.NewServer failed: %v", err)
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	models, err := server.GuardCatalog().List(ctx)
	if err != nil {
		t.Fatalf("GuardCatalog.List failed: %v", err)
	}
	if len(models) == 0 {
		t.Fatal("expected seeded guard models in real GuardCatalog")
	}
	if err := server.GuardCatalog().SetActive(ctx, models[0].ID, true); err != nil {
		t.Fatalf("GuardCatalog.SetActive(%q) failed: %v", models[0].ID, err)
	}

	var buf bytes.Buffer
	printStartupBannerWithRuntime(cfg, &buf, server.KeyStore(), server.GuardCatalog())
	out := buf.String()

	adminMeta := findActiveAdminKey(server.KeyStore())
	if adminMeta == nil || adminMeta.RawKey == "" {
		t.Fatal("expected freshly provisioned active Bootstrap Master Key on first boot")
	}
	if strings.Contains(out, adminMeta.RawKey) {
		t.Fatalf("CRITICAL: banner leaked raw Bootstrap Master Key:\n%s", out)
	}
	if !strings.Contains(out, auth.MaskTokenPrefix(adminMeta.RawKey)) {
		t.Fatalf("expected masked prefix %q in banner:\n%s", auth.MaskTokenPrefix(adminMeta.RawKey), out)
	}
	if !strings.Contains(out, "docker exec <container_name> faradaiwire token") {
		t.Fatalf("expected pipe-safe docker exec hint in banner:\n%s", out)
	}
	if strings.Contains(out, "docker exec -it") {
		t.Fatalf("unexpected -it flag in banner:\n%s", out)
	}
	if !strings.Contains(out, "[ACTIVE - NEURAL]") || !strings.Contains(out, models[0].Name) {
		t.Fatalf("expected active neural guard %q while DuckDB RW pool is open, got:\n%s", models[0].Name, out)
	}
}
