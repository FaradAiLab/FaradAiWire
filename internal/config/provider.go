package config

import (
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultListenPort is the canonical gateway MCP ingress port (amendment to ADR-0025).
	DefaultListenPort = 19410
	// DefaultAdminPort is the canonical administrative console & API port (amendment to ADR-0025).
	DefaultAdminPort = 19415
	// DefaultWebDevPort is the canonical Vite dev server port for the standalone Web Studio.
	DefaultWebDevPort = 19418
)

// ErrNoConfigProvider is returned when Reload is invoked without a backing config.Provider.
var ErrNoConfigProvider = errors.New("no configuration provider configured for reload")

// Provider defines the abstract contract for loading configuration.
// It allows FaradAiWire to read configuration locally or from pluggable providers.
type Provider interface {
	Load() (*Config, error)
	Watch(onChange func(*Config)) error
}

// Config is the top-level configuration structure for FaradAiWire.
type Config struct {
	mu                    sync.RWMutex    `yaml:"-" json:"-"`
	AllowStdio            *bool           `yaml:"allow_stdio,omitempty" json:"allow_stdio,omitempty"`
	ListenHost            string          `yaml:"listen_host" json:"listen_host"`     // Interface host to bind HTTP listeners (default 127.0.0.1)
	ListenPort            int             `yaml:"listen_port"`                        // Multi-agent gateway listen port
	AgentsDir             string          `yaml:"agents_dir"`                         // Root directory containing agent subdirectories
	ProtocolsDir          string          `yaml:"protocols_dir" json:"protocols_dir"` // Root directory containing protocol definition files (defaults to ~/.faradaiwire/protocols)
	Mode                  string          `yaml:"mode"`                               // "stdio" or "sse"
	Stdio                 StdioConfig     `yaml:"stdio"`
	SSE                   SSEConfig       `yaml:"sse"`
	Filters               FiltersConfig   `yaml:"filters"`
	AuditLog              AuditLogConfig  `yaml:"audit_log"`
	Telemetry             TelemetryConfig `yaml:"telemetry" json:"telemetry"`
	Logging               LoggingConfig   `yaml:"logging" json:"logging"`
	HotReload             bool            `yaml:"hot_reload"`
	AdminHost             string          `yaml:"admin_host" json:"admin_host"` // Interface host to bind Admin HTTP server (defaults to 127.0.0.1 per ADR-0028)
	AdminPort             int             `yaml:"admin_port"`
	AdminPublicURL        string          `yaml:"admin_public_url,omitempty" json:"admin_public_url,omitempty"`
	AdminTLS              AdminTLSConfig  `yaml:"admin_tls"`
	AdminDisabled         bool            `yaml:"-" json:"-"` // Programmatic-only: disables embedded AdminServer entirely (headless/embedded hub)
	AdminListenerDisabled bool            `yaml:"-" json:"-"` // Programmatic-only: constructs AdminHandler() without binding TCP listener
	Security              SecurityConfig  `yaml:"security"`
	ConfigPath            string          `yaml:"-"`
}

func cloneBoolPtr(p *bool) *bool {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// Clone returns a deep copy of Config with a fresh zero-value mutex so callers
// can safely update configuration snapshots and swap them atomically without races.
func (c *Config) Clone() *Config {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()

	cp := &Config{
		AllowStdio:            cloneBoolPtr(c.AllowStdio),
		ListenHost:            c.ListenHost,
		ListenPort:            c.ListenPort,
		AgentsDir:             c.AgentsDir,
		ProtocolsDir:          c.ProtocolsDir,
		Mode:                  c.Mode,
		Stdio:                 c.Stdio,
		SSE:                   c.SSE,
		Filters:               c.Filters,
		AuditLog:              c.AuditLog,
		Telemetry:             c.Telemetry,
		Logging:               c.Logging,
		HotReload:             c.HotReload,
		AdminHost:             c.AdminHost,
		AdminPort:             c.AdminPort,
		AdminPublicURL:        c.AdminPublicURL,
		AdminTLS:              c.AdminTLS,
		AdminDisabled:         c.AdminDisabled,
		AdminListenerDisabled: c.AdminListenerDisabled,
		Security:              c.Security,
		ConfigPath:            c.ConfigPath,
	}

	cp.Stdio.Args = slices.Clone(c.Stdio.Args)
	cp.Security.CORSAllowedOrigins = slices.Clone(c.Security.CORSAllowedOrigins)
	cp.Security.SSRFProtection.AllowedDomains = slices.Clone(c.Security.SSRFProtection.AllowedDomains)
	cp.Security.SSRFProtection.Enabled = cloneBoolPtr(c.Security.SSRFProtection.Enabled)
	cp.Security.SSRFProtection.BlockPrivateIPs = cloneBoolPtr(c.Security.SSRFProtection.BlockPrivateIPs)
	cp.Security.RateLimiting.Enabled = cloneBoolPtr(c.Security.RateLimiting.Enabled)
	cp.Security.RequireAdminAuthOnLoopback = cloneBoolPtr(c.Security.RequireAdminAuthOnLoopback)
	cp.Telemetry.Enabled = cloneBoolPtr(c.Telemetry.Enabled)

	cp.Filters.Adaptive.FastPathTools = slices.Clone(c.Filters.Adaptive.FastPathTools)
	cp.Filters.Adaptive.DeepPathTools = slices.Clone(c.Filters.Adaptive.DeepPathTools)
	cp.Filters.DLP.ExcludeTools = slices.Clone(c.Filters.DLP.ExcludeTools)
	cp.Filters.DLP.Patterns = slices.Clone(c.Filters.DLP.Patterns)
	cp.Filters.Guard.L1Patterns = slices.Clone(c.Filters.Guard.L1Patterns)
	cp.Filters.Guard.FastPathTools = slices.Clone(c.Filters.Guard.FastPathTools)
	cp.Filters.Guard.CriticalBlocks = slices.Clone(c.Filters.Guard.CriticalBlocks)
	cp.Filters.HITL.DestructiveTools = slices.Clone(c.Filters.HITL.DestructiveTools)
	cp.Filters.LoopProtection.ExcludeTools = slices.Clone(c.Filters.LoopProtection.ExcludeTools)
	cp.Filters.LoopProtection.Overrides = slices.Clone(c.Filters.LoopProtection.Overrides)

	return cp
}

// IsStdioAllowed returns whether local stdio MCP subprocess execution and IDE preset onboarding are permitted.
// FARADAI_WIRE_ALLOW_STDIO takes highest precedence over config.yaml, defaulting to true for native workstations.
func (c *Config) IsStdioAllowed() bool {
	if raw := strings.TrimSpace(os.Getenv("FARADAI_WIRE_ALLOW_STDIO")); raw != "" {
		switch strings.ToLower(raw) {
		case "false", "0", "no", "off":
			return false
		case "true", "1", "yes", "on":
			return true
		}
	}
	if c != nil {
		c.mu.RLock()
		allowPtr := c.AllowStdio
		c.mu.RUnlock()
		if allowPtr != nil {
			return *allowPtr
		}
	}
	return true
}

// ShouldRequireAdminAuthOnLoopback reports whether the Admin Console enforces authentication
// on loopback hosts (127.0.0.1 / localhost / ::1).
// Precedence: FARADAI_WIRE_REQUIRE_ADMIN_AUTH_LOOPBACK > security.require_admin_auth_on_loopback > false (ADR-0028).
func (c *Config) ShouldRequireAdminAuthOnLoopback() bool {
	if v, ok := envBoolOverride("FARADAI_WIRE_REQUIRE_ADMIN_AUTH_LOOPBACK"); ok {
		return v
	}
	if c != nil {
		c.mu.RLock()
		ptr := c.Security.RequireAdminAuthOnLoopback
		c.mu.RUnlock()
		if ptr != nil {
			return *ptr
		}
	}
	return false
}

// GetListenHost resolves the host interface address to bind HTTP listeners to.
// Defaults strictly to "127.0.0.1" (safe loopback) to prevent unauthorized local network exposure (SEC-016 / SPEC-SEC-003).
// Can be overridden via CLI --host, config yaml listen_host, or FARADAI_WIRE_HOST / LISTEN_HOST environment variables.
func (c *Config) GetListenHost() string {
	if c != nil {
		c.mu.RLock()
		host := strings.TrimSpace(c.ListenHost)
		c.mu.RUnlock()
		if host != "" {
			return host
		}
	}
	if env := strings.TrimSpace(os.Getenv("FARADAI_WIRE_HOST")); env != "" {
		return env
	}
	if env := strings.TrimSpace(os.Getenv("LISTEN_HOST")); env != "" {
		return env
	}
	return "127.0.0.1"
}

// GetAdminHost resolves the host interface address to bind the Admin HTTP server to.
// Precedence: explicit config.AdminHost (or CLI --admin-host) > FARADAI_WIRE_ADMIN_HOST >
// "127.0.0.1" (preserving ADR-0028 loopback default).
func (c *Config) GetAdminHost() string {
	if c != nil {
		c.mu.RLock()
		host := strings.TrimSpace(c.AdminHost)
		c.mu.RUnlock()
		if host != "" {
			return host
		}
	}
	if env := strings.TrimSpace(os.Getenv("FARADAI_WIRE_ADMIN_HOST")); env != "" {
		return env
	}
	return "127.0.0.1"
}

func resolvePositivePortEnv(envKeys ...string) int {
	for _, key := range envKeys {
		raw := strings.TrimSpace(os.Getenv(key))
		if raw == "" {
			continue
		}
		if p, err := strconv.Atoi(raw); err == nil && p > 0 && p <= 65535 {
			return p
		}
	}
	return 0
}

// GetListenPort resolves the gateway ingress port.
// Precedence: explicit config.ListenPort (or CLI --port) >
// FARADAI_WIRE_PORT / LISTEN_PORT > DefaultListenPort (19410).
func (c *Config) GetListenPort() int {
	if c != nil {
		c.mu.RLock()
		listenPort := c.ListenPort
		c.mu.RUnlock()
		if listenPort > 0 {
			return listenPort
		}
	}
	if p := resolvePositivePortEnv("FARADAI_WIRE_PORT", "LISTEN_PORT"); p > 0 {
		return p
	}
	return DefaultListenPort
}

// GetAdminPort resolves the administrative console port.
// Precedence: explicit config.AdminPort (or CLI --admin-port) >
// FARADAI_WIRE_ADMIN_PORT / ADMIN_PORT > DefaultAdminPort (19415).
func (c *Config) GetAdminPort() int {
	if c != nil {
		c.mu.RLock()
		adminPort := c.AdminPort
		c.mu.RUnlock()
		if adminPort > 0 {
			return adminPort
		}
	}
	if p := resolvePositivePortEnv("FARADAI_WIRE_ADMIN_PORT", "ADMIN_PORT"); p > 0 {
		return p
	}
	return DefaultAdminPort
}

// GetAdminPublicURL resolves the optional public operator-facing Admin Console base URL.
// Precedence: explicit config.AdminPublicURL > FARADAI_WIRE_ADMIN_PUBLIC_URL.
func (c *Config) GetAdminPublicURL() string {
	raw := ""
	if c != nil {
		c.mu.RLock()
		raw = strings.TrimSpace(c.AdminPublicURL)
		c.mu.RUnlock()
	}
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("FARADAI_WIRE_ADMIN_PUBLIC_URL"))
	}
	return strings.TrimRight(raw, "/")
}

// ValidateAdminPublicURL validates an optional admin_public_url as an absolute http/https URL
// without embedded userinfo credentials, whitespace, or control characters.
func ValidateAdminPublicURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	for _, r := range trimmed {
		if r <= ' ' || r == 0x7f {
			return fmt.Errorf("admin_public_url must not contain whitespace or control characters")
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid admin_public_url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("invalid admin_public_url scheme %q: must be http or https", u.Scheme)
	}
	if u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("invalid admin_public_url: missing host")
	}
	if u.User != nil {
		return fmt.Errorf("invalid admin_public_url: embedded credentials are not allowed")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("invalid admin_public_url: query strings and fragments are not allowed")
	}
	return nil
}

// NormalizeHITLApprovalMode canonicalizes filters.hitl.approval_mode.
// Defaults to "tiered", accepts "cli" as a backward-compatibility alias for "tiered",
// and preserves "webhook".
func NormalizeHITLApprovalMode(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "tiered", "cli":
		return "tiered", nil
	case "webhook":
		return "webhook", nil
	default:
		return "", fmt.Errorf("invalid filters.hitl.approval_mode %q: must be 'tiered', 'cli', or 'webhook'", raw)
	}
}

// Validate checks runtime configuration invariants introduced by ADR-0067.
func (c *Config) Validate() error {
	if c == nil {
		return nil
	}
	if err := ValidateAdminPublicURL(c.GetAdminPublicURL()); err != nil {
		return err
	}
	c.mu.RLock()
	mode := c.Filters.HITL.ApprovalMode
	c.mu.RUnlock()
	if _, err := NormalizeHITLApprovalMode(mode); err != nil {
		return err
	}
	return nil
}

// ExpandHomePath expands a leading "~", "~/", or "~\" segment using os.UserHomeDir().
func ExpandHomePath(p string) string {
	return expandHomePath(p)
}

// expandHomePath expands a leading "~", "~/", or "~\" segment using os.UserHomeDir().
func expandHomePath(p string) string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return ""
	}
	if trimmed == "~" || strings.HasPrefix(trimmed, "~/") || strings.HasPrefix(trimmed, `~\`) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if trimmed == "~" {
				return home
			}
			return filepath.Join(home, trimmed[2:])
		}
	}
	return trimmed
}

// GetAgentsDir resolves the active agents root directory.
// Defaults to ~/.faradaiwire/agents (or FARADAI_WIRE_HOME/agents) unless explicitly configured.
func (c *Config) GetAgentsDir() string {
	if c != nil {
		c.mu.RLock()
		dir := c.AgentsDir
		c.mu.RUnlock()
		if expanded := expandHomePath(dir); expanded != "" {
			return expanded
		}
	}
	return filepath.Join(DefaultFaradAiWireDir(), "agents")
}

// GetProtocolsDir resolves the active protocols root directory.
// Defaults to ~/.faradaiwire/protocols (or FARADAI_WIRE_HOME/protocols) unless explicitly configured.
func (c *Config) GetProtocolsDir() string {
	if c != nil {
		c.mu.RLock()
		dir := c.ProtocolsDir
		c.mu.RUnlock()
		if expanded := expandHomePath(dir); expanded != "" {
			return expanded
		}
	}
	return filepath.Join(DefaultFaradAiWireDir(), "protocols")
}

// GetSchemasDir resolves the active schema validation directory.
// Defaults to ~/.faradaiwire/schemas (or FARADAI_WIRE_HOME/schemas) unless explicitly configured.
func (c *Config) GetSchemasDir() string {
	if c != nil {
		c.mu.RLock()
		dir := c.Filters.SchemaValidation.SchemasDir
		c.mu.RUnlock()
		if expanded := expandHomePath(dir); expanded != "" {
			return expanded
		}
	}
	return filepath.Join(DefaultFaradAiWireDir(), "schemas")
}

// GetAuditLogPath resolves the active JSONL audit log file path.
// Defaults to ~/.faradaiwire/logs/faradai_audit.jsonl (or FARADAI_WIRE_HOME/logs/faradai_audit.jsonl) unless explicitly configured.
func (c *Config) GetAuditLogPath() string {
	if c != nil {
		c.mu.RLock()
		raw := c.AuditLog.Path
		c.mu.RUnlock()
		if expanded := expandHomePath(raw); expanded != "" {
			return expanded
		}
	}
	return filepath.Join(DefaultFaradAiWireDir(), "logs", "faradai_audit.jsonl")
}

// GetAdminTLSCertFile resolves the configured Admin TLS certificate file path with tilde expansion.
func (c *Config) GetAdminTLSCertFile() string {
	if c == nil {
		return ""
	}
	c.mu.RLock()
	raw := c.AdminTLS.CertFile
	c.mu.RUnlock()
	return expandHomePath(raw)
}

// GetAdminTLSKeyFile resolves the configured Admin TLS private key file path with tilde expansion.
func (c *Config) GetAdminTLSKeyFile() string {
	if c == nil {
		return ""
	}
	c.mu.RLock()
	raw := c.AdminTLS.KeyFile
	c.mu.RUnlock()
	return expandHomePath(raw)
}

// GetAPIKeysPath resolves the storage file path for hashed API keys.
// Defaults to ~/.faradaiwire/keys/api_keys.json (or FARADAI_WIRE_HOME/keys/api_keys.json).
func (c *Config) GetAPIKeysPath() string {
	if c != nil {
		c.mu.RLock()
		raw := c.Security.APIKeysPath
		c.mu.RUnlock()
		if expanded := expandHomePath(raw); expanded != "" {
			return expanded
		}
	}
	return filepath.Join(DefaultFaradAiWireDir(), "keys", "api_keys.json")
}

// DefaultFaradAiWireDir returns the path to ~/.faradaiwire (or FARADAI_WIRE_HOME if set).
func DefaultFaradAiWireDir() string {
	if env := expandHomePath(os.Getenv("FARADAI_WIRE_HOME")); env != "" {
		return env
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".", ".faradaiwire")
	}
	return filepath.Join(home, ".faradaiwire")
}

// EnsureDefaultRuntimeConfig ensures the ~/.faradaiwire directory structure exists
// and generates a default offline-first standalone configuration if none exists.
func EnsureDefaultRuntimeConfig() (string, error) {
	wireDir := DefaultFaradAiWireDir()

	subdirs := []string{
		wireDir,
		filepath.Join(wireDir, "agents"),
		filepath.Join(wireDir, "backups"),
		filepath.Join(wireDir, "policies"),
		filepath.Join(wireDir, "keys"),
		filepath.Join(wireDir, "protocols"),
		filepath.Join(wireDir, "schemas"),
		filepath.Join(wireDir, "logs"),
	}
	for _, dir := range subdirs {
		if err := os.MkdirAll(dir, 0750); err != nil {
			return "", fmt.Errorf("failed to create runtime directory %s: %w", dir, err)
		}
	}

	configPath := filepath.Join(wireDir, "config.yaml")
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		agentsDir := strings.ReplaceAll(filepath.ToSlash(filepath.Join(wireDir, "agents")), `"`, `\"`)
		protocolsDir := strings.ReplaceAll(filepath.ToSlash(filepath.Join(wireDir, "protocols")), `"`, `\"`)
		schemasDir := strings.ReplaceAll(filepath.ToSlash(filepath.Join(wireDir, "schemas")), `"`, `\"`)
		auditLogPath := strings.ReplaceAll(filepath.ToSlash(filepath.Join(wireDir, "logs", "faradai_audit.jsonl")), `"`, `\"`)
		listenPortStr := strconv.Itoa(DefaultListenPort)
		adminPortStr := strconv.Itoa(DefaultAdminPort)
		defaultYAML := `# Farad Ai Core - Offline-First Standalone Configuration
# listen_host: "127.0.0.1" # Defaults to 127.0.0.1 (or FARADAI_WIRE_HOST / LISTEN_HOST)
listen_port: ` + listenPortStr + `
admin_port: ` + adminPortStr + `
agents_dir: "` + agentsDir + `"
protocols_dir: "` + protocolsDir + `"
mode: "sse"
security:
  ssrf_protection:
    enabled: true
    block_private_ips: false
  cors_allowed_origins:
    - "http://localhost:` + listenPortStr + `"
    - "http://127.0.0.1:` + listenPortStr + `"
    - "http://localhost:` + adminPortStr + `"
    - "http://127.0.0.1:` + adminPortStr + `"
  rate_limiting:
    enabled: true
    rate: 50.0
    burst: 100
    login_max_attempts: 5
    login_lockout_sec: 900
filters:
  prefill_block:
    enabled: true
  schema_validation:
    enabled: true
    schemas_dir: "` + schemasDir + `"
    dynamic_capture: true
    baseline_pinning: true
  guard:
    enabled: true
    discovery:
      mode: "auto"
      ollama_url: "` + DefaultOllamaURL() + `"
      docker_url: "http://127.0.0.1:8088"
      custom_url: ""
  hitl:
    enabled: true
    destructive_tools:
      - "write_to_db"
      - "delete_record"
      - "send_email"
    approval_mode: "tiered"
    timeout_seconds: 60
  loop_protection:
    enabled: true
    max_repeat: 5
    window_seconds: 15
  rate_limiting:
    enabled: true
    max_burst: 50
    refill_rate: 10.0
  dlp:
    enabled: true
    patterns:
      - name: "private_keys"
        regex: '-----BEGIN (RSA|EC|OPENSSH|DSA|PGP) PRIVATE KEY-----'
        action: "block"
      - name: "sensitive_files"
        regex: '(?i)(?:(?P<prefix>^|[^A-Za-z0-9_])\.env(?:rc|[._-][A-Za-z0-9._-]+|[0-9]+)?\b|\.aws/credentials|id_rsa|id_ed25519|/etc/shadow|/etc/passwd)'
        action: "block"
        direction: "request"
      - name: "sensitive_file_contents"
        regex: '(?m)(?:(?:^|[\n\r"'']|\\[nr])root:(?:[^:\s]*:0:0:|\$[0-9a-z]+\$[^\s:"'']+)|(?i)(?:^|[\n\r"'']|\\[nr])(?:DATABASE_URL|JWT_SECRET|POSTGRES_PASSWORD|MYSQL_ROOT_PASSWORD|REDIS_PASSWORD|STRIPE_SECRET_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY)\s*=\s*(?:\\?["''])?[^\s"''\\]{8,})'
        action: "block"
        direction: "response"
      - name: "aws_credentials"
        regex: '(?i)(?P<prefix>["'']?(?:aws_secret_access_key|aws_access_key_id)["'']?\s*[:=]?\s*["'']?)[A-Za-z0-9/+=]{16,}'
        action: "mask"
      - name: "email"
        regex: '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
        action: "mask"
      - name: "credit_card"
        regex: '\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b'
        action: "mask"
audit_log:
  enabled: true
  path: "` + auditLogPath + `"
`
		if err := os.WriteFile(configPath, []byte(defaultYAML), 0640); err != nil {
			return "", fmt.Errorf("failed to write default runtime configuration: %w", err)
		}
	}

	return configPath, nil
}

// SecurityConfig defines top-level security parameters for FaradAiWire.
type SecurityConfig struct {
	CORSAllowedOrigins         []string             `yaml:"cors_allowed_origins"`
	SSRFProtection             SSRFProtectionConfig `yaml:"ssrf_protection"`
	APIKeysPath                string               `yaml:"api_keys_path"`
	RateLimiting               HTTPRateLimitConfig  `yaml:"rate_limiting"`
	StrictStdioPinning         bool                 `yaml:"strict_stdio_pinning"`
	RequireAdminAuthOnLoopback *bool                `yaml:"require_admin_auth_on_loopback,omitempty" json:"require_admin_auth_on_loopback,omitempty"`
}

// HTTPRateLimitConfig defines HTTP ingress rate limiting and brute force defense parameters.
type HTTPRateLimitConfig struct {
	Enabled          *bool   `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Rate             float64 `yaml:"rate"`               // Requests per second (e.g. 50.0)
	Burst            int     `yaml:"burst"`              // Max burst capacity (e.g. 100)
	LoginMaxAttempts int     `yaml:"login_max_attempts"` // Max failed attempts before lockout (e.g. 5)
	LoginLockoutSec  int     `yaml:"login_lockout_sec"`  // Lockout duration in seconds (e.g. 900 for 15 min)
}

// SSRFProtectionConfig defines egress sandbox settings.
type SSRFProtectionConfig struct {
	Enabled         *bool    `yaml:"enabled"`
	AllowedDomains  []string `yaml:"allowed_domains"`
	BlockPrivateIPs *bool    `yaml:"block_private_ips"`
}

// IsEnabled returns true unless SSRF protection is explicitly set to false in config.
func (s SSRFProtectionConfig) IsEnabled() bool {
	if s.Enabled != nil {
		return *s.Enabled
	}
	return true
}

func envBoolOverride(key string) (bool, bool) {
	raw, ok := os.LookupEnv(key)
	if !ok {
		return false, false
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	default:
		return false, false
	}
}

// ShouldBlockPrivateIPs resolves private/loopback blocking with defaultVal when omitted.
// FARADAI_WIRE_ALLOW_LOCAL_TARGETS explicitly overrides configured YAML values.
func (s SSRFProtectionConfig) ShouldBlockPrivateIPs(defaultVal bool) bool {
	if allowLocal, ok := envBoolOverride("FARADAI_WIRE_ALLOW_LOCAL_TARGETS"); ok {
		return !allowLocal
	}
	if s.BlockPrivateIPs != nil {
		return *s.BlockPrivateIPs
	}
	if allowStdio, ok := envBoolOverride("FARADAI_WIRE_ALLOW_STDIO"); ok && !allowStdio {
		return false
	}
	return defaultVal
}

// AdminTLSConfig configures TLS/HTTPS for the Admin HTTP server.
type AdminTLSConfig struct {
	Enabled  bool   `yaml:"enabled"`
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

// StdioConfig configures the MCP server started as a subprocess.
type StdioConfig struct {
	Command     string   `yaml:"command"`
	Args        []string `yaml:"args"`
	AutoRestart bool     `yaml:"auto_restart"`
}

// SSEConfig configures the HTTP SSE reverse proxy.
type SSEConfig struct {
	TargetURL string `yaml:"target_url"`
}

// FiltersConfig toggles and configures the different filter types.
type FiltersConfig struct {
	Adaptive         AdaptiveConfig         `yaml:"adaptive" json:"adaptive"`
	PrefillBlock     PrefillBlockConfig     `yaml:"prefill_block"`
	SchemaValidation SchemaValidationConfig `yaml:"schema_validation"`
	DLP              DLPConfig              `yaml:"dlp"`
	Guard            GuardConfig            `yaml:"guard" json:"guard"`
	HITL             HITLConfig             `yaml:"hitl"`
	LoopProtection   LoopProtectionConfig   `yaml:"loop_protection"`
	RateLimiting     RateLimitingConfig     `yaml:"rate_limiting"`
}

// AdaptiveConfig configures risk-tiered adaptive fast-path routing (ADR-0010 / TICK-002).
type AdaptiveConfig struct {
	Enabled       bool     `yaml:"enabled" json:"enabled"`
	DefaultPath   string   `yaml:"default_path" json:"default_path"` // "deep" (default) or "fast"
	FastPathTools []string `yaml:"fast_path_tools" json:"fast_path_tools"`
	DeepPathTools []string `yaml:"deep_path_tools" json:"deep_path_tools"`
}

// PrefillBlockConfig configures the sockpuppeting/assistant prefill defense.
type PrefillBlockConfig struct {
	Enabled bool `yaml:"enabled"`
}

// SchemaValidationConfig configures tool parameter schema validation and drift detection.
type SchemaValidationConfig struct {
	Enabled         bool   `yaml:"enabled"`
	SchemasDir      string `yaml:"schemas_dir"`
	DynamicCapture  bool   `yaml:"dynamic_capture"`
	BaselinePinning bool   `yaml:"baseline_pinning"`
}

// DLPConfig configures PII regex-based masking, auditing, or blocking.
type DLPConfig struct {
	Enabled                 bool         `yaml:"enabled" json:"enabled"`
	ExcludeTools            []string     `yaml:"exclude_tools" json:"exclude_tools"`
	Patterns                []DLPPattern `yaml:"patterns" json:"patterns"`
	DebugRetainUnmaskedDiff bool         `yaml:"debug_retain_unmasked_diff" json:"debug_retain_unmasked_diff"`
}

// DLPPattern defines a single regex rule for sensitive data.
type DLPPattern struct {
	Name        string `yaml:"name" json:"name"`
	Regex       string `yaml:"regex" json:"regex"`
	Action      string `yaml:"action" json:"action"`                           // "mask", "block", "hitl", or "audit"
	Direction   string `yaml:"direction,omitempty" json:"direction,omitempty"` // "request", "response", or "both"
	Placeholder string `yaml:"placeholder,omitempty" json:"placeholder,omitempty"`
}

// GuardL1Pattern defines a single fast L1 regex rule for AI Guard (Order 55).
type GuardL1Pattern struct {
	Name      string `yaml:"name" json:"name"`
	Regex     string `yaml:"regex" json:"regex"`
	Action    string `yaml:"action" json:"action"`                           // "block", "verify", or "mask"
	Direction string `yaml:"direction,omitempty" json:"direction,omitempty"` // "request", "response", or "both"
}

// DiscoveryConfig configures AI Guard inference provider auto-detection and custom endpoints.
type DiscoveryConfig struct {
	Mode      string `yaml:"mode" json:"mode"`             // "auto" | "ollama" | "docker" | "custom"
	OllamaURL string `yaml:"ollama_url" json:"ollama_url"` // default "http://127.0.0.1:11434"
	DockerURL string `yaml:"docker_url" json:"docker_url"` // default "http://127.0.0.1:8088"
	CustomURL string `yaml:"custom_url" json:"custom_url"`
}

var isRunningInContainer = sync.OnceValue(detectContainerRuntime)

func detectContainerRuntime() bool {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return true
	}
	if _, err := os.Stat("/run/.containerenv"); err == nil {
		return true
	}
	return false
}

// DefaultOllamaURL returns the default Ollama endpoint URL for the current runtime environment:
// "http://host.docker.internal:11434" inside containers and "http://127.0.0.1:11434" on native hosts.
func DefaultOllamaURL() string {
	if isRunningInContainer() {
		return "http://host.docker.internal:11434"
	}
	return "http://127.0.0.1:11434"
}

// GetEffectiveOllamaURL resolves the Ollama endpoint with environment precedence:
// FARADAI_WIRE_GUARD_OLLAMA_URL > OllamaURL > DefaultOllamaURL().
func (d DiscoveryConfig) GetEffectiveOllamaURL() string {
	if v := strings.TrimSpace(os.Getenv("FARADAI_WIRE_GUARD_OLLAMA_URL")); v != "" {
		return strings.TrimRight(v, "/")
	}
	if v := strings.TrimSpace(d.OllamaURL); v != "" {
		return strings.TrimRight(v, "/")
	}
	return DefaultOllamaURL()
}

// GetEffectiveDockerURL resolves the Docker Prompt-Guard endpoint with environment precedence:
// FARADAI_WIRE_GUARD_DOCKER_URL > DockerURL > http://127.0.0.1:8088.
func (d DiscoveryConfig) GetEffectiveDockerURL() string {
	if v := strings.TrimSpace(os.Getenv("FARADAI_WIRE_GUARD_DOCKER_URL")); v != "" {
		return strings.TrimRight(v, "/")
	}
	if v := strings.TrimSpace(d.DockerURL); v != "" {
		return strings.TrimRight(v, "/")
	}
	return "http://127.0.0.1:8088"
}

// GuardConfig configures the extensible AI Guard security engine (GUARD-004).
type GuardConfig struct {
	Enabled          bool             `yaml:"enabled" json:"enabled"`
	L1Patterns       []GuardL1Pattern `yaml:"l1_patterns" json:"l1_patterns"`
	FastPathTools    []string         `yaml:"fast_path_tools" json:"fast_path_tools"`
	CriticalBlocks   []string         `yaml:"critical_blocks" json:"critical_blocks"`
	MaxPayloadLength int              `yaml:"max_payload_length" json:"max_payload_length"` // Defaults to 128
	MinWordCount     int              `yaml:"min_word_count" json:"min_word_count"`         // Defaults to 5
	Discovery        DiscoveryConfig  `yaml:"discovery" json:"discovery"`
}

// HITLConfig configures human-in-the-loop approval hooks.
type HITLConfig struct {
	Enabled          bool     `yaml:"enabled"`
	DestructiveTools []string `yaml:"destructive_tools"`
	ApprovalMode     string   `yaml:"approval_mode"` // "tiered" (default; "cli" alias) or "webhook"
	WebhookURL       string   `yaml:"webhook_url"`
	TimeoutSeconds   int      `yaml:"timeout_seconds"`
}

// AuditLogConfig configures the immutable audit trail log path, size rotation, and file retention.
type AuditLogConfig struct {
	Enabled   bool   `yaml:"enabled"`
	Path      string `yaml:"path"`
	MaxSizeMB int    `yaml:"max_size_mb,omitempty"`
	MaxFiles  int    `yaml:"max_files,omitempty"`
}

// LoopProtectionConfig configures the loop detection mechanism.
type LoopProtectionConfig struct {
	Enabled                bool               `yaml:"enabled"`
	MaxRepeat              int                `yaml:"max_repeat"`     // Max consecutive identical tool calls allowed
	WindowSeconds          int                `yaml:"window_seconds"` // Time window to monitor consecutive calls
	ExcludeTools           []string           `yaml:"exclude_tools"`
	Overrides              []LoopToolOverride `yaml:"overrides"`
	TTLSeconds             int                `yaml:"ttl_seconds"`              // TTL for inactive entries
	CleanupIntervalSeconds int                `yaml:"cleanup_interval_seconds"` // Cleanup background worker interval
	MaxKeys                int                `yaml:"max_keys"`                 // Max tracked keys (bounded memory)
}

// LoopToolOverride defines custom thresholds for specific tools.
type LoopToolOverride struct {
	Tool      string `yaml:"tool"`
	MaxRepeat int    `yaml:"max_repeat"`
}

// RateLimitingConfig configures the Token-Bucket rate limiter on tool calls.
type RateLimitingConfig struct {
	Enabled                bool    `yaml:"enabled"`
	MaxBurst               int     `yaml:"max_burst"`                // Maximum bucket capacity (tokens)
	RefillRate             float64 `yaml:"refill_rate"`              // Tokens refilled per second
	TTLSeconds             int     `yaml:"ttl_seconds"`              // TTL for inactive entries
	CleanupIntervalSeconds int     `yaml:"cleanup_interval_seconds"` // Cleanup background worker interval
	MaxKeys                int     `yaml:"max_keys"`                 // Max tracked keys (bounded memory)
}

// TelemetryConfig defines local DuckDB telemetry storage, retention, and truncation parameters.
type TelemetryConfig struct {
	Enabled         *bool  `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	DBPath          string `yaml:"db_path" json:"db_path"`
	RetentionDays   int    `yaml:"retention_days" json:"retention_days"`       // Default: 30 days
	MaxSizeBytes    int64  `yaml:"max_size_bytes" json:"max_size_bytes"`       // Default: 1 GB (1073741824)
	MaxPayloadBytes int    `yaml:"max_payload_bytes" json:"max_payload_bytes"` // Default: 512 KB (524288)
	BufferSize      int    `yaml:"buffer_size" json:"buffer_size"`             // Default: 4096 events
	BatchFlushMs    int    `yaml:"batch_flush_ms" json:"batch_flush_ms"`       // Default: 100 ms
}

// IsTelemetryEnabled returns whether the local DuckDB telemetry engine should be activated.
// Defaults to true unless explicitly disabled.
func (c *Config) IsTelemetryEnabled() bool {
	if c == nil {
		return true
	}
	c.mu.RLock()
	enabledPtr := c.Telemetry.Enabled
	c.mu.RUnlock()
	if enabledPtr != nil {
		return *enabledPtr
	}
	return true
}

// GetTelemetryDBPath resolves the DuckDB database file path.
// Defaults to ~/.faradaiwire/wire.duckdb (or FARADAI_WIRE_HOME/wire.duckdb) per Open Core spec, ADR-0043, and ADR-0057.
// When running in automated test suites without an explicit FARADAI_WIRE_HOME override, it defaults to an isolated temporary path.
func (c *Config) GetTelemetryDBPath() string {
	if c != nil {
		c.mu.RLock()
		raw := c.Telemetry.DBPath
		c.mu.RUnlock()
		if expanded := expandHomePath(raw); expanded != "" {
			return expanded
		}
	}
	if strings.TrimSpace(os.Getenv("FARADAI_WIRE_HOME")) != "" {
		return filepath.Join(DefaultFaradAiWireDir(), "wire.duckdb")
	}
	if flag.Lookup("test.v") != nil {
		return filepath.Join(os.TempDir(), fmt.Sprintf("faradai_test_telemetry_%d_%d.duckdb", os.Getpid(), time.Now().UnixNano()))
	}
	return filepath.Join(DefaultFaradAiWireDir(), "wire.duckdb")
}

// GetDBPath returns the DuckDB database file path (alias for GetTelemetryDBPath).
func (c *Config) GetDBPath() string {
	return c.GetTelemetryDBPath()
}

// IsHTTPRateLimitEnabled checks if HTTP rate limiting is enabled.
func (c *Config) IsHTTPRateLimitEnabled() bool {
	if c == nil {
		return true
	}
	c.mu.RLock()
	enabledPtr := c.Security.RateLimiting.Enabled
	c.mu.RUnlock()
	if enabledPtr == nil {
		return true
	}
	return *enabledPtr
}

// GetHTTPRateLimitConfig returns HTTP ingress rate limiting configuration with safe production defaults.
func (c *Config) GetHTTPRateLimitConfig() HTTPRateLimitConfig {
	if c == nil {
		return DefaultHTTPRateLimitConfig()
	}
	c.mu.RLock()
	cfg := c.Security.RateLimiting
	cfg.Enabled = cloneBoolPtr(c.Security.RateLimiting.Enabled)
	c.mu.RUnlock()
	if cfg.Enabled == nil {
		enabled := true
		cfg.Enabled = &enabled
	}
	if cfg.Rate <= 0 {
		cfg.Rate = 50.0 // 50 req/sec default ingress
	}
	if cfg.Burst <= 0 {
		cfg.Burst = 100
	}
	if cfg.LoginMaxAttempts <= 0 {
		cfg.LoginMaxAttempts = 5
	}
	if cfg.LoginLockoutSec <= 0 {
		cfg.LoginLockoutSec = 900 // 15 minutes lockout
	}
	return cfg
}

// LoggingConfig configures structured runtime logging verbosity.
type LoggingConfig struct {
	Level string `yaml:"level" json:"level"` // debug, info, warn, error (default: info)
}

// ParseLogLevel converts a configured level string into a slog.Level, defaulting to slog.LevelInfo.
func ParseLogLevel(raw string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// GetLogLevel returns the effective runtime slog.Level.
// Precedence: FARADAI_WIRE_LOG_LEVEL > config.logging.level > slog.LevelInfo.
func (c *Config) GetLogLevel() slog.Level {
	if env := strings.TrimSpace(os.Getenv("FARADAI_WIRE_LOG_LEVEL")); env != "" {
		return ParseLogLevel(env)
	}
	if c == nil {
		return slog.LevelInfo
	}
	c.mu.RLock()
	raw := c.Logging.Level
	c.mu.RUnlock()
	return ParseLogLevel(raw)
}

// DefaultHTTPRateLimitConfig returns production defaults for HTTP rate limiting.
func DefaultHTTPRateLimitConfig() HTTPRateLimitConfig {
	enabled := true
	return HTTPRateLimitConfig{
		Enabled:          &enabled,
		Rate:             50.0,
		Burst:            100,
		LoginMaxAttempts: 5,
		LoginLockoutSec:  900,
	}
}
