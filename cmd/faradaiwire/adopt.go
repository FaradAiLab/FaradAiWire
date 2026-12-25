package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/auth"
	"github.com/FaradAiLab/FaradAiWire/internal/config"
	"github.com/FaradAiLab/FaradAiWire/internal/db/duckdb"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/schema"
	"github.com/FaradAiLab/FaradAiWire/internal/mcpconfig"
	"github.com/FaradAiLab/FaradAiWire/internal/pathguard"
	"github.com/FaradAiLab/FaradAiWire/internal/policy"
	"github.com/FaradAiLab/FaradAiWire/internal/protocol"
	"github.com/FaradAiLab/FaradAiWire/internal/settings"
	"github.com/FaradAiLab/FaradAiWire/internal/transport"
)

type adoptOptions struct {
	rollback             bool
	dryRun               bool
	yes                  bool
	allowUnpinned        bool
	workspace            bool
	servers              string
	probeTimeout         time.Duration
	backupDir            string
	protocolsDir         string
	protocolsDirExplicit bool
	agentsDir            string
	agentsDirExplicit    bool
	configPath           string
	keysPath             string
	dbPath               string
	reloadClient         *http.Client
	rollbackIncompatible []string
}

// executeAdopt discovers MCP servers across Antigravity, Claude Desktop, Cursor,
// Windsurf, Claude Code, Cline, and Roo Code, prompts the user for confirmation,
// imports them into FaradAiWire, backs up IDE configs, and mutates client configurations
// to route traffic through the FaradAiWire gateway.
func executeAdopt(opts adoptOptions, in io.Reader, out io.Writer) int {
	return executeAdoptWithStreams(opts, in, out, out)
}

func executeAdoptWithStreams(opts adoptOptions, in io.Reader, out, errOut io.Writer) int {
	if out == nil {
		out = os.Stdout
	}
	if errOut == nil {
		errOut = os.Stderr
	}
	adapters := []mcpconfig.ClientAdapter{
		mcpconfig.NewAntigravityAdapter(),
		mcpconfig.NewClaudeDesktopAdapter(),
		mcpconfig.NewCursorAdapter(),
		mcpconfig.NewWindsurfAdapter(),
		mcpconfig.NewClaudeCodeAdapter(),
		mcpconfig.NewClineAdapter(),
		mcpconfig.NewRooCodeAdapter(),
	}
	if opts.rollback {
		// Rollback discovers both global and workspace-local backups if run inside a workspace.
		adapters = append(adapters, mcpconfig.NewCursorWorkspaceAdapter())
	} else if opts.workspace {
		fmt.Fprintln(out, "[!] Warning: --workspace enabled; workspace-local ./.cursor/mcp.json may define commands controlled by this repository. Review all discovered commands carefully before confirming.")
		adapters = append(adapters, mcpconfig.NewCursorWorkspaceAdapter())
	}
	return executeAdoptWithAdaptersAndErr(opts, in, out, errOut, adapters)
}

func profileNameForAdapter(a mcpconfig.ClientAdapter) string {
	if a.ID() == mcpconfig.ClientCursorWorkspace || (a.ID() == mcpconfig.ClientCursor && a.DisplayName() == "Cursor (Workspace)") {
		return "cursor-workspace"
	}
	return string(a.ID())
}

func parseServerFilter(raw string) map[string]struct{} {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	allowed := make(map[string]struct{})
	for _, part := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			allowed[strings.ToLower(trimmed)] = struct{}{}
		}
	}
	if len(allowed) == 0 {
		return nil
	}
	return allowed
}

func resolveAdoptProbeTimeout(explicit time.Duration, cfg *config.Config, dbPath string) time.Duration {
	return resolveAdoptProbeTimeoutWithOptions(explicit, cfg, dbPath, "", false)
}

func resolveAdoptProbeTimeoutWithOptions(explicit time.Duration, cfg *config.Config, dbPath string, keysPath string, dryRun bool) time.Duration {
	if explicit > 0 {
		return explicit
	}
	fallback := time.Duration(settings.DefaultOperationalSettings().Timeouts.ProbeTimeoutSec) * time.Second
	if fallback <= 0 {
		fallback = 5 * time.Second
	}

	// 1. Query running gateway Admin API /admin/settings (loopback standalone admin port)
	if timeout, ok := queryAdminProbeTimeout(cfg, keysPath); ok {
		return timeout
	}

	// 2. Fallback to offline DuckDB system_settings when gateway is stopped (skip RW DuckDB during --dry-run)
	if !dryRun && dbPath != "" {
		if fi, statErr := os.Stat(dbPath); statErr == nil && !fi.IsDir() {
			mgr, err := duckdb.NewManager(duckdb.Config{DBPath: dbPath})
			if err == nil {
				defer mgr.Close()
				store := settings.NewDuckDBStore(mgr.DB())
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				val, exists, getErr := store.Get(ctx, "timeouts.probe_timeout_sec")
				cancel()
				if getErr == nil && exists {
					if sec, convErr := strconv.Atoi(strings.TrimSpace(val)); convErr == nil && sec > 0 {
						return time.Duration(sec) * time.Second
					}
				}
			}
		}
	}

	return fallback
}

func resolveAdminEndpointHost(cfg *config.Config) string {
	if cfg == nil {
		return "127.0.0.1"
	}
	return normalizeGatewayHost(cfg.GetAdminHost())
}

func adminScheme(cfg *config.Config) string {
	if cfg != nil && cfg.AdminTLS.Enabled {
		return "https"
	}
	return "http"
}

func resolveAdminBearerTokenForConfig(cfg *config.Config, allowLocalKeystore bool) string {
	return resolveAdminBearerTokenWithKeysPath(cfg, allowLocalKeystore, "")
}

// attachAdminBearerAuth attaches the configured admin Bearer token to req only when
// req targets a strict loopback host or uses an encrypted https:// scheme.
func attachAdminBearerAuth(req *http.Request) {
	attachAdminBearerAuthForConfig(req, nil)
}

func attachAdminBearerAuthForConfig(req *http.Request, cfg *config.Config) {
	attachAdminBearerAuthWithKeysPath(req, cfg, "")
}

func attachAdminBearerAuthWithKeysPath(req *http.Request, cfg *config.Config, keysPathOverride string) {
	if req == nil || req.URL == nil {
		return
	}
	useTLS := strings.EqualFold(req.URL.Scheme, "https")
	isLoopback := isStrictLoopbackHost(req.URL.Hostname())
	if !isLoopback && !useTLS {
		return
	}
	if adminKey := resolveAdminBearerTokenWithKeysPath(cfg, isLoopback, keysPathOverride); adminKey != "" {
		req.Header.Set("Authorization", "Bearer "+adminKey)
	}
}

func resolveAdminBearerTokenWithKeysPath(cfg *config.Config, allowLocalKeystore bool, keysPathOverride string) string {
	if tok := strings.TrimSpace(os.Getenv("ADMIN_API_KEY")); tok != "" {
		return tok
	}
	if !allowLocalKeystore {
		return ""
	}
	if cfg == nil {
		loaded, _, err := loadCLIReadOnlyConfig("")
		if err == nil {
			cfg = loaded
		}
	}
	if cfg == nil {
		cfg = &config.Config{}
	}
	keysPath := strings.TrimSpace(keysPathOverride)
	if keysPath == "" {
		keysPath = cfg.GetAPIKeysPath()
	}
	if _, err := os.Stat(keysPath); err != nil {
		return ""
	}
	ks, err := auth.NewFileKeyStore(keysPath)
	if err != nil {
		return ""
	}
	if adminMeta := findActiveAdminKey(ks); adminMeta != nil {
		return strings.TrimSpace(adminMeta.RawKey)
	}
	return ""
}

func triggerAdoptGatewayReload(cfg *config.Config, keysPath string, client *http.Client) error {
	if cfg == nil {
		cfg = &config.Config{}
	}
	if client == nil {
		client = newAdminHTTPClient(cfg, 5*time.Second, true)
	}
	host := resolveAdminEndpointHost(cfg)
	adminPort := cfg.GetAdminPort()
	scheme := adminScheme(cfg)
	reloadURL := fmt.Sprintf("%s://%s/admin/reload", scheme, net.JoinHostPort(host, strconv.Itoa(adminPort)))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reloadURL, strings.NewReader("{}"))
	if err != nil {
		return fmt.Errorf("build reload request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	attachAdminBearerAuthWithKeysPath(req, cfg, keysPath)

	resp, reqErr := client.Do(req)
	if reqErr != nil {
		return fmt.Errorf("request failed: %w", reqErr)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("admin reload returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func resolveCustomAdoptDBPath(agentsDir string) string {
	parentDir := filepath.Dir(agentsDir)
	canonicalDB := filepath.Join(parentDir, "wire.duckdb")
	legacyDB := filepath.Join(parentDir, "data", "wire.duckdb")
	if _, err := os.Stat(canonicalDB); os.IsNotExist(err) {
		if _, legacyErr := os.Stat(legacyDB); legacyErr == nil {
			return legacyDB
		}
	}
	return canonicalDB
}

func queryAdminProbeTimeout(cfg *config.Config, keysPath string) (time.Duration, bool) {
	if cfg == nil || cfg.AdminDisabled {
		return 0, false
	}
	host := resolveAdminEndpointHost(cfg)
	adminPort := cfg.GetAdminPort()
	scheme := adminScheme(cfg)
	settingsURL := fmt.Sprintf("%s://%s/admin/settings", scheme, net.JoinHostPort(host, strconv.Itoa(adminPort)))
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, settingsURL, nil)
	if err != nil {
		return 0, false
	}
	attachAdminBearerAuthWithKeysPath(req, cfg, keysPath)
	resp, reqErr := newAdminHTTPClient(cfg, 1500*time.Millisecond, true).Do(req)
	if reqErr != nil || resp == nil {
		return 0, false
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		return 0, false
	}

	var payload struct {
		Settings []struct {
			Key   string `json:"key"`
			Value any    `json:"value"`
		} `json:"settings"`
	}
	if decErr := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); decErr != nil {
		return 0, false
	}
	for _, item := range payload.Settings {
		if item.Key == "timeouts.probe_timeout_sec" {
			if sec := parsePositiveSeconds(item.Value); sec > 0 {
				return time.Duration(sec) * time.Second, true
			}
		}
	}
	return 0, false
}

func parsePositiveSeconds(v any) int {
	switch tv := v.(type) {
	case float64:
		if tv > 0 {
			return int(tv)
		}
	case int:
		if tv > 0 {
			return tv
		}
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(tv)); err == nil && n > 0 {
			return n
		}
	}
	return 0
}

func isDuckDBLockError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "lock") || strings.Contains(msg, "conflicting")
}

func ensureProfileAPIKey(ks *auth.FileKeyStore, profileName string) (created bool, prefix string, err error) {
	if ks == nil {
		return false, "", nil
	}
	for _, k := range ks.ListKeys() {
		if !k.Revoked && k.RawKey != "" && strings.EqualFold(k.AgentName, profileName) {
			return false, k.Prefix, nil
		}
	}
	_, rec, genErr := ks.GenerateKey("adopt-"+profileName, "Agent", profileName)
	if genErr != nil {
		return false, "", fmt.Errorf("generate scoped key for %q: %w", profileName, genErr)
	}
	return true, rec.Prefix, nil
}

func rejectAdoptStdioDisabled(out io.Writer) int {
	fmt.Fprintln(out, "Error: 'faradaiwire adopt' is disabled when allow_stdio=false (Containerized Security Gateway mode). Run 'faradaiwire adopt' only on local Host Native Daemon workstations.")
	return 1
}

func executeAdoptWithAdapters(opts adoptOptions, in io.Reader, out io.Writer, adapters []mcpconfig.ClientAdapter) int {
	return executeAdoptWithAdaptersAndErr(opts, in, out, out, adapters)
}

func executeAdoptWithAdaptersAndErr(opts adoptOptions, in io.Reader, out, errOut io.Writer, adapters []mcpconfig.ClientAdapter) int {
	if in == nil {
		in = os.Stdin
	}
	if out == nil {
		out = os.Stdout
	}
	if errOut == nil {
		errOut = os.Stderr
	}
	if opts.probeTimeout < 0 {
		fmt.Fprintf(errOut, "Error: --probe-timeout cannot be negative (%v)\n", opts.probeTimeout)
		return 1
	}
	if !opts.rollback && !(&config.Config{}).IsStdioAllowed() {
		return rejectAdoptStdioDisabled(errOut)
	}

	defaultDataDir := config.DefaultFaradAiWireDir()
	defaultProtocolsDir := filepath.Join(defaultDataDir, "protocols")
	defaultAgentsDir := filepath.Join(defaultDataDir, "agents")
	opts.backupDir = config.ExpandHomePath(opts.backupDir)
	opts.protocolsDir = config.ExpandHomePath(opts.protocolsDir)
	opts.agentsDir = config.ExpandHomePath(opts.agentsDir)
	opts.configPath = config.ExpandHomePath(opts.configPath)
	if opts.protocolsDir == "" {
		opts.protocolsDir = defaultProtocolsDir
	}
	if opts.agentsDir == "" {
		opts.agentsDir = defaultAgentsDir
	}

	// --- ROLLBACK WORKFLOW ---
	if opts.rollback {
		return executeAdoptRollback(opts, out, errOut, adapters)
	}

	// Load existing config fail-closed without mutating disk before creating any backup directories.
	cfg, _, cfgErr := loadCLIReadOnlyConfig(opts.configPath)
	if cfgErr != nil {
		if strings.TrimSpace(opts.configPath) != "" {
			fmt.Fprintf(errOut, "Error: Failed to load config file %q: %v\n", opts.configPath, cfgErr)
		} else {
			fmt.Fprintf(errOut, "Error: Failed to load config: %v\n", cfgErr)
		}
		return 1
	}
	if cfg == nil {
		cfg = &config.Config{}
	}
	if !cfg.IsStdioAllowed() {
		return rejectAdoptStdioDisabled(errOut)
	}

	var backupMgr *mcpconfig.BackupManager
	if opts.dryRun {
		backupMgr = mcpconfig.NewReadOnlyBackupManager(opts.backupDir)
	} else {
		var bmErr error
		backupMgr, bmErr = mcpconfig.NewBackupManager(opts.backupDir)
		if bmErr != nil {
			fmt.Fprintf(out, "Error: Failed to initialize backup manager: %v\n", bmErr)
			return 1
		}
	}

	if !opts.protocolsDirExplicit && (opts.protocolsDir == "" || filepath.Clean(opts.protocolsDir) == filepath.Clean(defaultProtocolsDir)) {
		if cfgDir := strings.TrimSpace(cfg.GetProtocolsDir()); cfgDir != "" {
			opts.protocolsDir = config.ExpandHomePath(cfgDir)
		}
	}
	if !opts.agentsDirExplicit && (opts.agentsDir == "" || filepath.Clean(opts.agentsDir) == filepath.Clean(defaultAgentsDir)) {
		if cfgDir := strings.TrimSpace(cfg.GetAgentsDir()); cfgDir != "" {
			opts.agentsDir = config.ExpandHomePath(cfgDir)
		}
	}

	configuredAgentsDir := filepath.Clean(config.ExpandHomePath(cfg.GetAgentsDir()))
	configuredProtocolsDir := filepath.Clean(config.ExpandHomePath(cfg.GetProtocolsDir()))
	usingDefaultAgentsDir := filepath.Clean(opts.agentsDir) == configuredAgentsDir
	usingConfiguredGatewayDirs := usingDefaultAgentsDir && filepath.Clean(opts.protocolsDir) == configuredProtocolsDir
	keysPath := opts.keysPath
	if keysPath == "" {
		if usingDefaultAgentsDir {
			keysPath = cfg.GetAPIKeysPath()
		} else {
			keysPath = filepath.Join(filepath.Dir(opts.agentsDir), "keys", "api_keys.json")
		}
	}
	dbPath := opts.dbPath
	if dbPath == "" {
		if usingDefaultAgentsDir {
			dbPath = cfg.GetTelemetryDBPath()
		} else {
			dbPath = resolveCustomAdoptDBPath(opts.agentsDir)
		}
	}

	// --- ADOPTION WORKFLOW ---
	fmt.Fprintln(out, "\nFaradAiWire - Zero-Trust MCP Adoption Wizard")
	fmt.Fprintln(out, "===========================================")
	fmt.Fprintln(out, "Scanning developer environment for installed MCP clients...")

	serverFilter := parseServerFilter(opts.servers)
	ssrfOpts := transport.OptionsFromConfig(cfg.Security.SSRFProtection)

	type clientCandidate struct {
		adapter         mcpconfig.ClientAdapter
		profile         string
		boundFromConfig bool
		servers         []mcpconfig.DiscoveredServer
	}

	var candidates []clientCandidate
	totalServers := 0
	rawDiscoveredCount := 0
	hasRemoteURLs := false
	blockedURLCount := 0

	for _, adapter := range adapters {
		if !adapter.Detect() {
			continue
		}

		servers, err := adapter.ReadServers()
		if err != nil {
			fmt.Fprintf(out, "[!] Warning: Error reading %s config: %v\n", adapter.DisplayName(), err)
			continue
		}
		rawDiscoveredCount += len(servers)

		targetProfile := profileNameForAdapter(adapter)
		boundFromConfig := false
		if bpr, ok := adapter.(mcpconfig.BoundProfileReader); ok {
			boundProfile, found, bErr := bpr.ResolveBoundProfile()
			if bErr != nil {
				fmt.Fprintf(out, "[X] Invalid bound profile in %s config: %v\n", adapter.DisplayName(), bErr)
				return 1
			}
			if found && boundProfile != "" {
				targetProfile = boundProfile
				boundFromConfig = true
			}
		}

		filtered := make([]mcpconfig.DiscoveredServer, 0, len(servers))
		for _, s := range servers {
			if serverFilter != nil {
				if _, ok := serverFilter[strings.ToLower(s.Name)]; !ok {
					continue
				}
			}
			if s.URL != "" {
				if urlErr := transport.ValidateURL(s.URL, ssrfOpts); urlErr != nil {
					blockedURLCount++
					fmt.Fprintf(out, "[X] Blocked unsafe MCP URL for %s '%s' (%s): %v\n",
						adapter.DisplayName(), s.Name, protocol.RedactURLCredentials(s.URL), urlErr)
					continue
				}
				hasRemoteURLs = true
			}
			filtered = append(filtered, s)
		}

		if len(filtered) > 0 {
			if idErr := pathguard.ValidateSafeIdentifier(targetProfile); idErr != nil {
				fmt.Fprintf(out, "[X] Invalid target Security Profile %q for %s: %v\n", targetProfile, adapter.DisplayName(), idErr)
				return 1
			}
			candidates = append(candidates, clientCandidate{
				adapter:         adapter,
				profile:         targetProfile,
				boundFromConfig: boundFromConfig,
				servers:         filtered,
			})
			totalServers += len(filtered)
		}
	}

	if blockedURLCount > 0 {
		fmt.Fprintf(out, "\n[X] Adoption aborted: %d discovered remote MCP URL(s) violated SSRF safety policy.\n", blockedURLCount)
		return 1
	}

	var schemasDir string
	if !usingDefaultAgentsDir && strings.TrimSpace(opts.configPath) == "" {
		schemasDir = filepath.Join(filepath.Dir(opts.agentsDir), "schemas")
	} else {
		schemasDir = cfg.GetSchemasDir()
	}

	if totalServers == 0 {
		if serverFilter != nil && rawDiscoveredCount > 0 {
			fmt.Fprintf(out, "\nNo discovered MCP servers matched --servers filter (%q).\n", opts.servers)
			return 0
		}
		pendingLegacy := mcpconfig.CountPendingLegacyProtocolIDs(mcpconfig.MigrateOptions{
			ProtocolsDir: opts.protocolsDir,
			AgentsDir:    opts.agentsDir,
		})
		if pendingLegacy > 0 {
			if opts.dryRun {
				fmt.Fprintf(out, "\n[DRY-RUN] Would normalize %d legacy Tool Source ID(s) to compact format.\n", pendingLegacy)
				fmt.Fprintln(out, "[DRY-RUN] No files were modified on disk.")
				return 0
			}
			confirmed := opts.yes
			if !confirmed {
				fmt.Fprintf(out, "\nFound %d legacy bloated Tool Source ID(s). Normalize to compact format? [Y/n]: ", pendingLegacy)
				scanner := bufio.NewScanner(in)
				if !scanner.Scan() {
					if scanErr := scanner.Err(); scanErr != nil {
						fmt.Fprintf(out, "\nMigration aborted: failed to read confirmation input: %v\n", scanErr)
					} else {
						fmt.Fprintln(out, "\nMigration aborted: interactive confirmation required (pass --yes for non-interactive runs).")
					}
					return 1
				}
				ans := strings.TrimSpace(strings.ToLower(scanner.Text()))
				confirmed = (ans == "" || ans == "y" || ans == "yes")
			}
			if confirmed {
				protoStore, _ := protocol.NewFSStore(opts.protocolsDir)
				schemaStore, policyStore, closeDB, dbErr := openAdoptDuckDBStores(dbPath, true)
				if dbErr == nil {
					defer closeDB()
				}
				if migrated, mErr := mcpconfig.MigrateLegacyProtocolIDs(context.Background(), mcpconfig.MigrateOptions{
					ProtocolsDir:  opts.protocolsDir,
					AgentsDir:     opts.agentsDir,
					SchemasDir:    schemasDir,
					ProtocolStore: protoStore,
					SchemaStore:   schemaStore,
					PolicyStore:   policyStore,
				}); mErr != nil {
					fmt.Fprintf(out, "\n[!] Warning migrating legacy Tool Source ID(s): %v\n", mErr)
				} else if migrated > 0 {
					fmt.Fprintf(out, "\n[✓] Migrated %d legacy Tool Source ID(s) to compact format.\n", migrated)
				}
			}
		}
		fmt.Fprintln(out, "\nNo MCP servers detected across supported AI clients.")
		fmt.Fprintln(out, "To manually connect an agent, run: faradaiwire run")
		return 0
	}

	probeTimeout := resolveAdoptProbeTimeoutWithOptions(opts.probeTimeout, cfg, dbPath, keysPath, opts.dryRun)
	presets := protocol.GetPresets()

	fmt.Fprintf(out, "\nDiscovered %d MCP server(s) across %d client(s) (probe timeout: %s):\n", totalServers, len(candidates), probeTimeout)
	counter := 1

	for _, c := range candidates {
		if c.boundFromConfig {
			fmt.Fprintf(out, "\n📁 %s (profile: %s — existing bound profile):\n", c.adapter.DisplayName(), c.profile)
		} else {
			fmt.Fprintf(out, "\n📁 %s (profile: %s):\n", c.adapter.DisplayName(), c.profile)
		}
		for _, s := range c.servers {
			match := mcpconfig.MatchPreset(s, presets)
			typeLabel := "Stdio"
			if s.URL != "" {
				typeLabel = "SSE/HTTP"
			}

			fmt.Fprintf(out, "  [%d] %s (%s)\n", counter, s.Name, typeLabel)
			if s.Command != "" {
				fmt.Fprintf(out, "      ↳ Command : %s %s\n", s.Command, redactCLIArgs(s.Args))
			} else if s.URL != "" {
				fmt.Fprintf(out, "      ↳ URL     : %s\n", protocol.RedactURLCredentials(s.URL))
			}

			if match.Preset != nil {
				fmt.Fprintf(out, "      ↳ Preset  : %s\n", match.Preset.Name)
				if len(match.RecommendedDLP) > 0 {
					fmt.Fprintf(out, "      ↳ Policy  : Recommended %s\n", match.RecommendedDLP[0])
				}
			} else {
				fmt.Fprintln(out, "      ↳ Type    : Custom Tool Source")
			}
			counter++
		}
	}

	fmt.Fprintln(out)

	if opts.dryRun {
		fmt.Fprintln(out, "[DRY-RUN] Planned changes:")
		for _, c := range candidates {
			p, _ := c.adapter.ConfigPath()
			if c.boundFromConfig {
				fmt.Fprintf(out, "  • Use existing bound Security Profile '%s' from %s config\n", c.profile, c.adapter.DisplayName())
			}
			fmt.Fprintf(out, "  • Backup %s to %s\n", p, backupMgr.BackupPathForConfig(c.adapter.ID(), p))
			fmt.Fprintf(out, "  • Register %d Tool Source(s) in %s\n", len(c.servers), opts.protocolsDir)
			fmt.Fprintf(out, "  • Initialize/update Security Profile '%s' and DLP/HITL rules in %s/%s\n", c.profile, opts.agentsDir, c.profile)
			fmt.Fprintf(out, "  • Ensure scoped local API key in %s\n", keysPath)
			fmt.Fprintf(out, "  • Mutate %s to route through FaradAiWire Gateway\n", p)
		}
		fmt.Fprintln(out, "\n[DRY-RUN] No files were modified on disk.")
		return 0
	}

	// Interactive user confirmation (fail-closed on EOF/error; require explicit 'y' when remote URLs are present)
	if !opts.yes {
		if hasRemoteURLs {
			fmt.Fprintln(out, "[!] Remote HTTP/SSE MCP endpoint(s) detected. Proxied MCP payloads will leave this host.")
			fmt.Fprintf(out, "Confirm importing remote URL(s) and protecting all %d MCP servers? [y/N]: ", totalServers)
		} else {
			fmt.Fprintf(out, "Import and protect all %d discovered MCP servers? [Y/n]: ", totalServers)
		}
		scanner := bufio.NewScanner(in)
		if !scanner.Scan() {
			if scanErr := scanner.Err(); scanErr != nil {
				fmt.Fprintf(out, "\nAdoption aborted: failed to read confirmation input: %v\n", scanErr)
			} else {
				fmt.Fprintln(out, "\nAdoption aborted: interactive confirmation required (pass --yes for non-interactive runs).")
			}
			return 1
		}
		ans := strings.TrimSpace(strings.ToLower(scanner.Text()))
		if hasRemoteURLs {
			if ans != "y" && ans != "yes" {
				fmt.Fprintln(out, "Adoption cancelled by user.")
				return 0
			}
		} else {
			if ans != "" && ans != "y" && ans != "yes" {
				fmt.Fprintln(out, "Adoption cancelled by user.")
				return 0
			}
		}
	}

	// Ensure runtime config.yaml exists only when writing to default FaradAiWire location or explicit -config
	runtimeConfigPath := strings.TrimSpace(opts.configPath)
	if runtimeConfigPath == "" && usingDefaultAgentsDir {
		if ensuredCfg, cfgErr := config.EnsureDefaultRuntimeConfig(); cfgErr != nil {
			fmt.Fprintf(out, "[!] Warning: could not ensure default config.yaml: %v\n", cfgErr)
		} else {
			runtimeConfigPath = ensuredCfg
		}
	}

	protoStore, err := protocol.NewFSStore(opts.protocolsDir)
	if err != nil {
		fmt.Fprintf(out, "Error: Failed to initialize protocol store in %s: %v\n", opts.protocolsDir, err)
		return 1
	}
	_ = protoStore.EnsureGitIgnore(filepath.Dir(opts.protocolsDir))

	keyStore, keyErr := auth.NewFileKeyStore(keysPath)
	if keyErr != nil {
		fmt.Fprintf(out, "Error: Failed to initialize local API key store (%s): %v\n", keysPath, keyErr)
		return 1
	}

	schemaStore, policyStore, closeDB, sErr := openAdoptDuckDBStores(dbPath, false)
	if sErr != nil {
		if isDuckDBLockError(sErr) {
			fmt.Fprintln(out, "[!] Notice: DuckDB database is currently locked by the running gateway; tool schema baselines will be indexed when the gateway reloads.")
		} else {
			fmt.Fprintf(out, "[!] Warning: Unable to open DuckDB schema store (%s): %v\n", dbPath, sErr)
		}
	} else {
		defer closeDB()
	}

	fmt.Fprintln(out, "\nExecuting adoption and security shielding...")

	if migrated, mErr := mcpconfig.MigrateLegacyProtocolIDs(context.Background(), mcpconfig.MigrateOptions{
		ProtocolsDir:  opts.protocolsDir,
		AgentsDir:     opts.agentsDir,
		SchemasDir:    schemasDir,
		ProtocolStore: protoStore,
		SchemaStore:   schemaStore,
		PolicyStore:   policyStore,
	}); mErr != nil {
		fmt.Fprintf(out, "[!] Warning normalizing legacy Tool Source ID(s): %v\n", mErr)
	} else if migrated > 0 {
		fmt.Fprintf(out, "[✓] Normalized %d legacy Tool Source ID(s) to compact format\n", migrated)
	}

	succeededCount := 0
	failedCount := 0

	for _, c := range candidates {
		cfgPath, err := c.adapter.ConfigPath()
		if err != nil {
			fmt.Fprintf(out, "[X] Error resolving path for %s: %v\n", c.adapter.DisplayName(), err)
			failedCount++
			continue
		}

		// 1. Create pristine application-level backup keyed by client + canonical path
		backupPath, err := backupMgr.CreateBackup(c.adapter.ID(), cfgPath)
		if err != nil {
			fmt.Fprintf(out, "[X] Failed to backup %s: %v\n", c.adapter.DisplayName(), err)
			failedCount++
			continue
		}
		fmt.Fprintf(out, "[✓] Created backup: %s\n", backupPath)
		if c.boundFromConfig {
			fmt.Fprintf(out, "[✓] Using existing bound Security Profile '%s' from %s config\n", c.profile, c.adapter.DisplayName())
		}

		// 2. Persist Tool Sources via FSStore and Security Profile
		if err := mcpconfig.PersistAdoptedProtocols(c.profile, c.servers, protoStore, opts.protocolsDir, opts.agentsDir); err != nil {
			fmt.Fprintf(out, "[X] Failed to persist protocols for %s: %v\n", c.adapter.DisplayName(), err)
			failedCount++
			continue
		}
		fmt.Fprintf(out, "[✓] Registered %d Tool Source(s) and Security Profile '%s'\n", len(c.servers), c.profile)

		// 3. Probe upstream tools and generate tools_manifest.json
		ctx := context.Background()
		fmt.Fprintf(out, "    ↳ Introspecting upstream tool schemas for %s (timeout: %s)...\n", c.adapter.DisplayName(), probeTimeout)
		probeRes, probeErr := mcpconfig.ProbeAndCompileManifest(ctx, c.profile, c.servers, opts.agentsDir, probeTimeout)
		if probeErr != nil {
			fmt.Fprintf(out, "    [!] Notice compiling manifest: %v\n", probeErr)
		}
		activeCount := 0
		for _, pr := range probeRes {
			if pr.Success {
				activeCount += pr.ToolCount
			} else if pr.Warning != "" {
				fmt.Fprintf(out, "    [!] %s: %s\n", pr.ServerName, pr.Warning)
			}
		}
		fmt.Fprintf(out, "[✓] Compiled tools manifest (%d active tools ready)\n", activeCount)

		// 4. Persist preset DLP & HITL recommendations
		recSummary, recErr := mcpconfig.PersistMatchRecommendations(c.profile, c.servers, opts.agentsDir, runtimeConfigPath)
		if recErr != nil {
			fmt.Fprintf(out, "    [!] Warning persisting preset policies for %s: %v\n", c.adapter.DisplayName(), recErr)
		} else if recSummary != nil && (recSummary.DLPPatternsAdded > 0 || recSummary.HITLGovernanceAdded > 0) {
			fmt.Fprintf(out, "[✓] Applied preset recommendations (%d DLP rule(s), %d HITL governance rule(s))\n",
				recSummary.DLPPatternsAdded, recSummary.HITLGovernanceAdded)
		}

		// 5. Seed DuckDB mcp_tool_schemas baselines when DB is accessible
		if schemaStore != nil {
			seededCount, seedErr := mcpconfig.SeedDiscoveredSchemas(ctx, c.profile, c.servers, probeRes, schemaStore)
			if seedErr != nil {
				fmt.Fprintf(out, "    [!] Warning seeding schema baselines for %s: %v\n", c.adapter.DisplayName(), seedErr)
			} else if seededCount > 0 {
				fmt.Fprintf(out, "[✓] Seeded %d tool schema baseline(s) in DuckDB\n", seededCount)
			}
		}

		// 6. Auto-provision a scoped local API key for this adopted profile (Zero-Trust ingress)
		createdKey, keyPrefix, keyProvErr := ensureProfileAPIKey(keyStore, c.profile)
		if keyProvErr != nil {
			fmt.Fprintf(out, "[X] Failed to provision local API key for '%s': %v\n", c.profile, keyProvErr)
			failedCount++
			continue
		}
		if createdKey {
			fmt.Fprintf(out, "[✓] Provisioned scoped local API key (%s...) for profile '%s'\n", keyPrefix, c.profile)
		}

		// 7. Mutate client IDE config to connect via FaradAiWire (capture pre-run snapshot for re-adoption safety)
		serverNames := make([]string, 0, len(c.servers))
		for _, s := range c.servers {
			serverNames = append(serverNames, s.Name)
		}

		preRunData, preRunReadErr := os.ReadFile(cfgPath)
		preRunMode := os.FileMode(0600)
		if info, statErr := os.Stat(cfgPath); statErr == nil {
			preRunMode = info.Mode().Perm()
		}

		if err := c.adapter.ApplyGatewayConfig(c.profile, serverNames); err != nil {
			fmt.Fprintf(out, "[X] Failed to update %s config: %v (Restoring pre-run snapshot...)\n", c.adapter.DisplayName(), err)
			if preRunReadErr == nil {
				if wErr := atomicWriteSnapshotFile(cfgPath, preRunData, preRunMode); wErr != nil {
					fmt.Fprintf(errOut, "[X] Warning: failed to restore pre-run %s config: %v\n", c.adapter.DisplayName(), wErr)
				}
			} else if rErr := backupMgr.RestoreBackup(c.adapter.ID(), cfgPath); rErr != nil {
				fmt.Fprintf(errOut, "[X] Warning: failed to restore backup for %s: %v\n", c.adapter.DisplayName(), rErr)
			}
			failedCount++
			continue
		}
		fmt.Fprintf(out, "[✓] Successfully updated %s to route via FaradAiWire Gateway\n", c.adapter.DisplayName())
		succeededCount++
	}

	if succeededCount > 0 && usingConfiguredGatewayDirs && !cfg.AdminDisabled {
		if reloadErr := triggerAdoptGatewayReload(cfg, keysPath, opts.reloadClient); reloadErr != nil {
			fmt.Fprintf(out, "[!] Notice: Could not notify running gateway to reload (%v); changes will apply on next reload or restart.\n", reloadErr)
		} else {
			fmt.Fprintln(out, "[✓] Reloaded running FaradAiWire gateway to apply updated Security Profile(s)")
		}
	}

	if failedCount > 0 || succeededCount == 0 {
		fmt.Fprintf(out, "\n[X] Adoption finished with errors (%d succeeded, %d failed).\n", succeededCount, failedCount)
		return 1
	}

	fmt.Fprintln(out, "\n🎉 FaradAiWire adoption completed successfully!")
	fmt.Fprintln(out, "All client tool calls are now shielded by FaradAiWire's Zero-Trust guardrails.")
	fmt.Fprintln(out, "\n💡 Useful commands:")
	adminEndpoint := fmt.Sprintf("%s://%s", adminScheme(cfg), net.JoinHostPort(resolveAdminEndpointHost(cfg), strconv.Itoa(cfg.GetAdminPort())))
	fmt.Fprintf(out, "  • View live traffic and audit logs : faradaiwire run (then open %s)\n", adminEndpoint)
	fmt.Fprintln(out, "  • Active IDE sessions              : Refresh or reconnect MCP in your IDE to see newly added tools")
	fmt.Fprintf(out, "  • Revert back to original configs  : faradaiwire adopt --rollback\n")
	return 0
}

func executeAdoptRollback(opts adoptOptions, out, errOut io.Writer, adapters []mcpconfig.ClientAdapter) int {
	if strings.TrimSpace(opts.configPath) != "" {
		if _, _, cfgErr := loadCLIReadOnlyConfig(opts.configPath); cfgErr != nil {
			fmt.Fprintf(errOut, "Error: Failed to load config: %v\n", cfgErr)
			return 1
		}
	}

	var incompatible []string
	incompatible = append(incompatible, opts.rollbackIncompatible...)
	if len(incompatible) == 0 {
		if strings.TrimSpace(opts.servers) != "" {
			incompatible = append(incompatible, "--servers")
		}
		if opts.probeTimeout > 0 {
			incompatible = append(incompatible, "--probe-timeout")
		}
		if opts.protocolsDirExplicit {
			incompatible = append(incompatible, "--protocols-dir")
		}
		if opts.agentsDirExplicit {
			incompatible = append(incompatible, "--agents-dir")
		}
		if opts.workspace {
			incompatible = append(incompatible, "--workspace")
		}
	}
	if len(incompatible) > 0 {
		fmt.Fprintf(errOut, "Error: --rollback cannot be combined with %s\n", strings.Join(incompatible, ", "))
		return 1
	}

	var backupMgr *mcpconfig.BackupManager
	if opts.dryRun {
		backupMgr = mcpconfig.NewReadOnlyBackupManager(opts.backupDir)
		fmt.Fprintln(out, "\nFaradAiWire MCP Rollback (Dry Run)")
		fmt.Fprintln(out, "=================================")
	} else {
		var bmErr error
		backupMgr, bmErr = mcpconfig.NewBackupManager(opts.backupDir)
		if bmErr != nil {
			fmt.Fprintf(errOut, "Error: Failed to initialize backup manager: %v\n", bmErr)
			return 1
		}
		fmt.Fprintln(out, "\nFaradAiWire MCP Rollback")
		fmt.Fprintln(out, "=======================")
	}

	restoredCount := 0
	failedCount := 0

	for _, adapter := range adapters {
		clientID := adapter.ID()
		cfgPath, err := adapter.ConfigPath()
		if err != nil {
			if backupMgr.HasBackup(clientID) {
				fmt.Fprintf(errOut, "[!] Warning: Cannot resolve config path for %s: %v\n", adapter.DisplayName(), err)
				failedCount++
			}
			continue
		}

		if backupMgr.HasBackupForConfig(clientID, cfgPath) {
			if opts.dryRun {
				fmt.Fprintf(out, "[DRY-RUN] Would restore %s configuration (%s) from backup %s\n",
					adapter.DisplayName(), cfgPath, backupMgr.BackupPathForConfig(clientID, cfgPath))
				restoredCount++
				continue
			}
			if err := backupMgr.RestoreBackup(clientID, cfgPath); err != nil {
				fmt.Fprintf(errOut, "[X] Failed to restore %s: %v\n", adapter.DisplayName(), err)
				failedCount++
			} else {
				fmt.Fprintf(out, "[✓] Restored %s configuration from backup\n", adapter.DisplayName())
				restoredCount++
			}
		}
	}

	if failedCount > 0 {
		fmt.Fprintf(errOut, "\n[X] Rollback encountered %d error(s) (%d restored).\n", failedCount, restoredCount)
		return 1
	}
	if restoredCount == 0 {
		fmt.Fprintln(out, "No active client backups found to restore.")
		return 0
	}

	if opts.dryRun {
		fmt.Fprintln(out, "\n[DRY-RUN] No files were modified on disk.")
		return 0
	}
	fmt.Fprintln(out, "\n🎉 Rollback complete. Original client configurations have been restored.")
	return 0
}

func atomicWriteSnapshotFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".rollback-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmp.Chmod(mode); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, path)
}

// openAdoptDuckDBStores opens a single DuckDB connection pool shared by schema and policy stores
// to avoid single-process DuckDB file-lock conflicts and returns untyped nil interfaces when unavailable.
func openAdoptDuckDBStores(dbPath string, onlyIfExists bool) (schema.Store, policy.Store, func(), error) {
	noop := func() {}
	if dbPath == "" {
		return nil, nil, noop, nil
	}
	if onlyIfExists {
		if _, err := os.Stat(dbPath); err != nil {
			return nil, nil, noop, nil
		}
	}
	mgr, err := duckdb.NewManager(duckdb.Config{DBPath: dbPath})
	if err != nil {
		return nil, nil, noop, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ss := schema.NewDuckDBSchemaStore(mgr.DB())
	ps := policy.NewDuckDBStore(mgr.DB())
	if mErr := ps.Migrate(ctx); mErr != nil {
		_ = mgr.Close()
		return nil, nil, noop, mErr
	}
	return ss, ps, func() { _ = mgr.Close() }, nil
}

// redactCLIArgs masks secret values in stdio MCP command arguments before stdout display.
func redactCLIArgs(args []string) string {
	if len(args) == 0 {
		return ""
	}
	redacted := make([]string, len(args))
	maskNext := false
	for i, arg := range args {
		if maskNext {
			redacted[i] = "[REDACTED]"
			maskNext = false
			continue
		}
		if strings.Contains(arg, "://") {
			redacted[i] = protocol.RedactURLCredentials(arg)
			continue
		}
		lower := strings.ToLower(arg)
		if isSecretFlagName(lower) {
			redacted[i] = arg
			maskNext = true
			continue
		}
		if eqIdx := strings.IndexByte(arg, '='); eqIdx > 0 {
			key := strings.ToLower(arg[:eqIdx])
			if isSecretFlagName(key) || isSecretEnvKey(key) {
				redacted[i] = arg[:eqIdx+1] + "[REDACTED]"
				continue
			}
		}
		if containsSensitiveHeader(lower) {
			if colonIdx := strings.IndexByte(arg, ':'); colonIdx > 0 {
				redacted[i] = arg[:colonIdx+1] + " [REDACTED]"
				continue
			}
			redacted[i] = "[REDACTED]"
			continue
		}
		redacted[i] = arg
	}
	return strings.Join(redacted, " ")
}

func isSecretFlagName(flagLower string) bool {
	if !strings.HasPrefix(flagLower, "-") {
		return false
	}
	trimmed := strings.TrimLeft(flagLower, "-")
	if trimmed == "" || strings.ContainsAny(trimmed, ": ") {
		return false
	}
	switch trimmed {
	case "api-key", "apikey", "token", "secret", "password", "passwd", "pass", "auth", "bearer", "client-secret", "access-token", "key":
		return true
	}
	normalized := strings.ReplaceAll(trimmed, "-", "_")
	return isSecretEnvKey(normalized) || strings.HasSuffix(normalized, "_key")
}

func isSecretEnvKey(keyLower string) bool {
	return strings.Contains(keyLower, "secret") ||
		strings.Contains(keyLower, "token") ||
		strings.Contains(keyLower, "password") ||
		strings.Contains(keyLower, "passwd") ||
		strings.Contains(keyLower, "api_key") ||
		strings.Contains(keyLower, "apikey") ||
		strings.Contains(keyLower, "credential") ||
		strings.Contains(keyLower, "auth")
}

func containsSensitiveHeader(argLower string) bool {
	return strings.Contains(argLower, "authorization:") ||
		strings.Contains(argLower, "bearer ") ||
		strings.Contains(argLower, "x-api-key:")
}
