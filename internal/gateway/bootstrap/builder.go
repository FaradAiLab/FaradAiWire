package bootstrap

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/admin"
	"github.com/FaradAiLab/FaradAiWire/internal/agent"
	"github.com/FaradAiLab/FaradAiWire/internal/auth"
	"github.com/FaradAiLab/FaradAiWire/internal/config"
	"github.com/FaradAiLab/FaradAiWire/internal/db/duckdb"
	"github.com/FaradAiLab/FaradAiWire/internal/filter"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/adaptive"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/contract"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/dlp"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/hitl"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/limit"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/schema"
	"github.com/FaradAiLab/FaradAiWire/internal/guard"
	"github.com/FaradAiLab/FaradAiWire/internal/guard/hitltypes"
	"github.com/FaradAiLab/FaradAiWire/internal/logger"
	"github.com/FaradAiLab/FaradAiWire/internal/mcpconfig"
	"github.com/FaradAiLab/FaradAiWire/internal/mcpstore"
	"github.com/FaradAiLab/FaradAiWire/internal/metrics"
	"github.com/FaradAiLab/FaradAiWire/internal/policy"
	"github.com/FaradAiLab/FaradAiWire/internal/protocol"
	"github.com/FaradAiLab/FaradAiWire/internal/proxy"
	"github.com/FaradAiLab/FaradAiWire/internal/revision"
	"github.com/FaradAiLab/FaradAiWire/internal/session"
	"github.com/FaradAiLab/FaradAiWire/internal/settings"
	"github.com/FaradAiLab/FaradAiWire/internal/telemetry/broker"
	duckdbTelemetry "github.com/FaradAiLab/FaradAiWire/internal/telemetry/duckdb"
	"github.com/FaradAiLab/FaradAiWire/internal/transport"
	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

// Dependencies contains the fully wired, immutable runtime components of FaradAiWire.
type Dependencies struct {
	Config              *config.Config
	Provider            config.Provider
	DBManager           *duckdb.Manager
	AuditLog            *logger.FileAuditLogger
	TelemetryEngine     *duckdbTelemetry.Engine
	EventBroker         *broker.EventBroker
	WSAlertObserver     *filter.WSAlertObserver
	CombinedLogger      filter.AuditLogger
	SecurityAuditLogger filter.SecurityAuditLogger
	GuardCatalog        guard.CatalogStore
	PolicyStore         policy.Store
	SchemaStore         schema.Store
	RevisionManager     *revision.Manager
	PromotionGate       *revision.PromotionGate
	DiscoveryEngine     *revision.DiscoveryEngine
	SettingsStore       settings.Store
	SettingsCache       *settings.Cache
	Pipeline            *filter.Pipeline
	Router              *adaptive.Router
	AgentRepo           agent.Repository
	ProtocolStore       protocol.Store
	SessionMgr          *session.Manager
	KeyStore            auth.KeyStore
	GuardManager        guard.Manager
	GuardInstaller      guard.ModelInstaller
	GuardHITL           *guard.HITLDispatcher
	ApprovalStore       hitltypes.ApprovalStore
	SSEProxy            *proxy.SSEProxy
	StdioProxy          *proxy.StdioProxy
	AdminServer         *admin.AdminServer
	ToolDispatcher      session.ToolDispatcher
	Coordinator         *session.InboundCoordinator
}

// FilterWiringDependencies holds all shared stores and services needed to wire runtime filter instances.
type FilterWiringDependencies struct {
	SchemaStore           schema.Store
	SettingsCache         *settings.Cache
	GuardCatalog          guard.CatalogStore
	GuardManager          guard.Manager
	GuardHITL             *guard.HITLDispatcher
	GuardAlertBroadcaster guard.AlertBroadcaster
	AgentRepo             agent.Resolver
	SecurityAuditLogger   filter.SecurityAuditLogger
}

func hitlResolutionSecurityCallback(secLogger filter.SecurityAuditLogger) func(hitltypes.HITLResolutionInfo) {
	if secLogger == nil {
		return nil
	}
	return func(info hitltypes.HITLResolutionInfo) {
		var buf [8]byte
		id := fmt.Sprintf("sec-%d", time.Now().UnixNano())
		if _, err := rand.Read(buf[:]); err == nil {
			id = "sec-" + hex.EncodeToString(buf[:])
		}
		actorRole := "operator"
		if strings.HasPrefix(info.ApprovedBy, "system:") {
			actorRole = "system"
		}
		secLogger.LogSecurityEvent(&filter.SecurityAuditEvent{
			ID:           id,
			Timestamp:    time.Now().UTC(),
			SessionID:    info.SessionID,
			ClientName:   info.ClientName,
			EventType:    "HITL_RESOLVED",
			ActorID:      cmp.Or(info.ApprovedBy, "local-operator"),
			ActorRole:    actorRole,
			ClientIP:     info.ActorIP,
			ResourceType: "hitl_request",
			ResourceID:   cmp.Or(info.CallID, info.ToolName),
			Action:       "hitl_resolve",
			Outcome:      info.Outcome,
			Reason:       info.ApprovalChannel,
			Metadata: map[string]any{
				"approval_channel": info.ApprovalChannel,
				"approved":         info.Approved,
				"tool_name":        info.ToolName,
				"decision_engine":  info.DecisionEngine,
			},
		})
	}
}

// WireFilterDependencies binds all shared runtime stores and managers to pipeline filters.
func WireFilterDependencies(pipe *filter.Pipeline, cfg *config.Config, deps FilterWiringDependencies) {
	if pipe == nil {
		return
	}

	if deps.SettingsCache != nil {
		pipe.SetSettingsCache(deps.SettingsCache)
	}

	// 1. Schema Validation Store
	if deps.SchemaStore != nil {
		if sf, ok := pipe.GetFilter("schema_validation").(*schema.SchemaFilter); ok && sf != nil {
			sf.SetDuckDBStore(deps.SchemaStore)
		}
	}

	// 2. DLP & HITL Safety Dispatcher
	if hitlFilter, ok := pipe.GetFilter("hitl").(*hitl.HITLFilter); ok && hitlFilter != nil {
		if deps.GuardHITL != nil {
			hitlFilter.SetHITLDispatcher(deps.GuardHITL)
		}
		if deps.SettingsCache != nil {
			hitlFilter.SetSettingsCache(deps.SettingsCache)
		}
		if cb := hitlResolutionSecurityCallback(deps.SecurityAuditLogger); cb != nil {
			hitlFilter.SetOnResolved(cb)
		}
	}
	if deps.GuardHITL != nil {
		if dlpFilter, ok := pipe.GetFilter("dlp").(*dlp.DLPFilter); ok && dlpFilter != nil {
			deps.GuardHITL.SetPreviewMasker(dlpFilter)
		} else {
			deps.GuardHITL.SetPreviewMasker(nil)
		}
	}
	if dlpFilter, ok := pipe.GetFilter("dlp").(*dlp.DLPFilter); ok && dlpFilter != nil {
		if deps.GuardHITL != nil {
			dlpFilter.SetHITLDispatcher(deps.GuardHITL)
		}
		if deps.SettingsCache != nil {
			dlpFilter.SetSettingsCache(deps.SettingsCache)
		}
	}

	// 3. Agent Repo for Loop, Rate Limit, and Schema Validation filters
	if deps.AgentRepo != nil {
		if lf, ok := pipe.GetFilter("loop_protection").(*limit.LoopFilter); ok && lf != nil {
			lf.SetAgentRepository(deps.AgentRepo)
		}
		if rf, ok := pipe.GetFilter("rate_limiting").(*limit.RateLimitFilter); ok && rf != nil {
			rf.SetAgentRepository(deps.AgentRepo)
		}
		if sf, ok := pipe.GetFilter("schema_validation").(*schema.SchemaFilter); ok && sf != nil {
			sf.SetAgentRepository(deps.AgentRepo)
		}
	}

	// 4. Semantic Guard Filter registration & wiring
	gf, ok := pipe.GetFilter("guard").(*guard.GuardFilter)
	if (!ok || gf == nil) && cfg != nil && cfg.Filters.Guard.Enabled {
		gf = guard.NewFilter(guard.FilterConfig{
			Enabled:          true,
			MaxPayloadLength: cfg.Filters.Guard.MaxPayloadLength,
			MinWordCount:     cfg.Filters.Guard.MinWordCount,
		})
		pipe.RegisterFilter(gf)
	}
	if gf != nil {
		gf.SetContractScanner(contract.NewScanner())
		if deps.GuardManager != nil {
			gf.SetManager(deps.GuardManager)
		}
		if deps.GuardHITL != nil {
			gf.SetHITLDispatcher(deps.GuardHITL)
		}
		if deps.GuardAlertBroadcaster != nil {
			gf.SetAlertBroadcaster(deps.GuardAlertBroadcaster)
		}
		if deps.SettingsCache != nil {
			gf.SetSettingsCache(deps.SettingsCache)
		}
		if deps.GuardCatalog != nil {
			gf.SetCatalog(deps.GuardCatalog)
		}
		if deps.AgentRepo != nil {
			gf.SetAgentRepository(deps.AgentRepo)
		}
	}
}

// Callbacks holds runtime hooks for administrative triggers (reload, in-memory config swap, baseline clearing).
type Callbacks struct {
	OnReload         func() error
	OnReloadConfig   func(*config.Config) error
	OnClearBaselines func()
	SafeHTTPClient   *http.Client
	GuardManager     guard.Manager
}

// Build constructs and wires all Gateway subsystems according to the provided configuration.
func Build(cfg *config.Config, provider config.Provider, cb ...Callbacks) (*Dependencies, error) {
	if cfg == nil {
		return nil, fmt.Errorf("configuration cannot be nil")
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("configuration error: %w", err)
	}

	listenPort := cfg.GetListenPort()
	adminPort := cfg.GetAdminPort()
	if !cfg.AdminDisabled && listenPort == adminPort {
		return nil, fmt.Errorf("configuration error: listen_port (%d) and admin_port (%d) must be distinct; unified single-port mode has been removed", listenPort, adminPort)
	}
	if strings.EqualFold(strings.TrimSpace(cfg.Mode), "stdio") && !cfg.IsStdioAllowed() {
		return nil, fmt.Errorf("configuration error: top-level mode 'stdio' is disabled when allow_stdio=false (Containerized Security Gateway mode)")
	}

	deps := &Dependencies{
		Config:   cfg,
		Provider: provider,
	}

	// 1. Initialize append-only audit trail logger if enabled
	if cfg.AuditLog.Enabled && (cfg.AuditLog.Path != "" || strings.TrimSpace(os.Getenv("FARADAI_WIRE_HOME")) != "" || !testing.Testing()) {
		auditLog, err := logger.NewFileAuditLoggerWithOptions(
			cfg.GetAuditLogPath(),
			logger.WithMaxSizeMB(cfg.AuditLog.MaxSizeMB),
			logger.WithMaxFiles(cfg.AuditLog.MaxFiles),
			logger.WithRetentionDays(cfg.Telemetry.RetentionDays),
		)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize audit logger: %w", err)
		}
		deps.AuditLog = auditLog
	}

	// 2. Initialize Centralized DuckDB Connection Pool Manager (Slice 3, ADR-0048)
	dbMgr, err := duckdb.NewManager(duckdb.Config{
		DBPath:       cfg.GetTelemetryDBPath(),
		MaxOpenConns: 4,
		MaxIdleConns: 4,
	})
	if err != nil {
		slog.Warn("Failed to initialize centralized DuckDB connection manager", slog.String("error", err.Error()))
	} else {
		deps.DBManager = dbMgr
	}

	// 3. Initialize DuckDB Settings Store & Zero-I/O Overlay Cache BEFORE telemetry engine
	// so RetentionCleaner's boot sweep honors persisted maintenance.audit_retention_days (ADR-0053 / ARCH-034).
	var settingsStore settings.Store
	var settingsCache *settings.Cache

	if dbMgr != nil && dbMgr.DB() != nil {
		sStore := settings.NewDuckDBStore(dbMgr.DB())
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := sStore.Migrate(ctx); err != nil {
			slog.Warn("Failed to migrate system_settings table in DuckDB", slog.String("error", err.Error()))
		}
		overrides, err := sStore.GetAll(ctx)
		if err != nil {
			slog.Warn("Failed to load settings overrides from DuckDB", slog.String("error", err.Error()))
		}
		cancel()

		settings.ApplyFilterOverrides(cfg, overrides)
		settings.ApplyGuardDiscoveryOverrides(cfg, overrides)
		effective := settings.ResolveEffectiveSettings(cfg, overrides)
		settingsCache = settings.NewCache(effective)
		settingsStore = sStore
	} else {
		effective := settings.ResolveEffectiveSettings(cfg, nil)
		settingsCache = settings.NewCache(effective)
	}

	deps.SettingsStore = settingsStore
	deps.SettingsCache = settingsCache

	if deps.AuditLog != nil && settingsCache != nil {
		deps.AuditLog.SetSettingsCache(settingsCache)
	}

	// 4. Initialize analytical DuckDB telemetry engine if enabled
	if cfg.IsTelemetryEnabled() && dbMgr != nil {
		telemetryCfg := duckdbTelemetry.Config{
			DBPath:          cfg.GetTelemetryDBPath(),
			RetentionDays:   cfg.Telemetry.RetentionDays,
			MaxSizeBytes:    cfg.Telemetry.MaxSizeBytes,
			MaxPayloadBytes: cfg.Telemetry.MaxPayloadBytes,
			BufferSize:      cfg.Telemetry.BufferSize,
			BatchFlushMs:    cfg.Telemetry.BatchFlushMs,
			SettingsCache:   settingsCache,
		}
		tEngine, tErr := duckdbTelemetry.NewWithDB(dbMgr.DB(), telemetryCfg)
		if tErr != nil {
			slog.Warn("Failed to initialize DuckDB telemetry engine, proceeding without local analytics", slog.String("error", tErr.Error()))
		} else {
			deps.TelemetryEngine = tEngine
		}
	}

	// 5. Initialize and seed DuckDB Model Catalog (GUARD-001)
	if dbMgr != nil && dbMgr.DB() != nil {
		cat := guard.NewCatalog(dbMgr.DB())
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := cat.Migrate(ctx); err != nil {
			slog.Warn("Failed to migrate guard models table in DuckDB", slog.String("error", err.Error()))
		}
		if err := cat.Seed(ctx); err != nil {
			slog.Warn("Failed to seed official guard models into DuckDB", slog.String("error", err.Error()))
		}
		cancel()
		deps.GuardCatalog = cat
	}

	// 5.b. Initialize and seed DuckDB Policy Store & Canonical Packs (POL-001)
	if dbMgr != nil && dbMgr.DB() != nil {
		ps := policy.NewDuckDBStore(dbMgr.DB())
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := ps.Migrate(ctx); err != nil {
			slog.Warn("Failed to migrate policy tables in DuckDB", slog.String("error", err.Error()))
		}
		changedPacks, syncErr := policy.SyncBuiltinRules(ctx, ps)
		if syncErr != nil {
			slog.Warn("Failed to seed/sync canonical policy packs into DuckDB", slog.String("error", syncErr.Error()))
		} else if len(changedPacks) > 0 {
			bootCompiler := policy.NewCompiler(ps, policy.WithAgentsDir(cfg.GetAgentsDir()))
			propagatedAgents := 0
			for _, packID := range changedPacks {
				agents, propErr := bootCompiler.PropagatePackUpdate(ctx, packID)
				if propErr != nil {
					slog.Warn("Failed to propagate synced built-in policy pack to profiles",
						slog.String("pack_id", packID),
						slog.String("error", propErr.Error()),
					)
					continue
				}
				propagatedAgents += len(agents)
			}
			slog.Info("Synchronized built-in DLP policy packs",
				slog.Any("packs", changedPacks),
				slog.Int("propagated_agents", propagatedAgents),
			)
		}

		ss := schema.NewDuckDBSchemaStore(dbMgr.DB())
		if err := ss.Migrate(ctx); err != nil {
			slog.Warn("Failed to migrate mcp_tool_schemas table in DuckDB", slog.String("error", err.Error()))
		}
		cancel()
		deps.PolicyStore = ps
		deps.SchemaStore = ss
	}

	// 5.c. Normalize any legacy bloated protocol IDs (<profile>_<full_path>_<6hex> -> <stem_max10>_<4hex>)
	// before BuildPipeline (SchemaFilter.LoadSchemasFromDisk / AgentFileProvider) and FSRepository populate caches.
	{
		migCtx, migCancel := context.WithTimeout(context.Background(), 5*time.Second)
		migratedCount, migErr := mcpconfig.MigrateLegacyProtocolIDs(migCtx, mcpconfig.MigrateOptions{
			ProtocolsDir: cfg.GetProtocolsDir(),
			AgentsDir:    cfg.GetAgentsDir(),
			SchemasDir:   cfg.GetSchemasDir(),
			SchemaStore:  deps.SchemaStore,
			PolicyStore:  deps.PolicyStore,
		})
		migCancel()
		if migErr != nil {
			slog.Warn("Legacy protocol ID migration encountered an error", slog.String("error", migErr.Error()))
		} else if migratedCount > 0 {
			slog.Info("Migrated legacy bloated protocol IDs to compact format", slog.Int("count", migratedCount))
		}
	}

	// 6. Compose audit loggers into a single unified logger
	var loggers []filter.AuditLogger
	if deps.AuditLog != nil {
		loggers = append(loggers, deps.AuditLog)
	}
	if deps.TelemetryEngine != nil {
		loggers = append(loggers, deps.TelemetryEngine)
	}

	eventBroker := broker.NewEventBroker(150 * time.Millisecond)
	deps.EventBroker = eventBroker
	loggers = append(loggers, eventBroker)

	wsAlertObserver := filter.NewWSAlertObserver(nil)
	deps.WSAlertObserver = wsAlertObserver
	loggers = append(loggers, wsAlertObserver)

	if len(loggers) == 1 {
		deps.CombinedLogger = loggers[0]
	} else if len(loggers) > 1 {
		deps.CombinedLogger = filter.NewMultiAuditLogger(loggers...)
	}

	// 7. Assemble core filter pipeline and adaptive fast-path router
	pipe, rtr, err := filter.BuildPipeline(cfg, deps.CombinedLogger)
	if err != nil {
		deps.Cleanup()
		return nil, fmt.Errorf("failed to build security pipeline: %w", err)
	}
	deps.Pipeline = pipe
	deps.Router = rtr

	// 8. Agent Repository and Session Manager
	agentsDir := cfg.GetAgentsDir()
	agentRepo := agent.NewFSRepository(agentsDir, "/etc/faradaiwire/agents")
	deps.AgentRepo = agentRepo

	protocolsDir := cfg.GetProtocolsDir()
	protocolStore, pErr := protocol.NewFSStore(protocolsDir)
	if pErr != nil {
		slog.Warn("Failed to initialize protocol store", slog.String("dir", protocolsDir), slog.String("error", pErr.Error()))
	} else {
		protocolStore.SetAgentUsageChecker(func(protocolID string) ([]string, error) {
			snapshots, err := agentRepo.ListAgentSnapshots()
			if err != nil {
				return nil, err
			}
			var inUse []string
			for _, snap := range snapshots {
				for _, p := range snap.Config.Protocols {
					if strings.EqualFold(p.ID, protocolID) || strings.EqualFold(p.Name, protocolID) {
						inUse = append(inUse, snap.Name)
						break
					}
				}
			}
			return inUse, nil
		})
		if protocolsDir == "./protocols" || protocolsDir == "protocols" {
			_ = protocolStore.EnsureGitIgnore(".")
		} else if cleanWireDir := filepath.Clean(config.DefaultFaradAiWireDir()); filepath.Clean(protocolsDir) == filepath.Join(cleanWireDir, "protocols") {
			_ = protocolStore.EnsureGitIgnore(cleanWireDir)
		}
		deps.ProtocolStore = protocolStore
	}

	// 8b. Seed a single default Security Profile on first startup when no profiles exist yet.
	// Avoid mutating the real user home directory during unit tests that omit AgentsDir/FARADAI_WIRE_HOME.
	allowSeedDefault := !(testing.Testing() && strings.TrimSpace(cfg.AgentsDir) == "" && strings.TrimSpace(os.Getenv("FARADAI_WIRE_HOME")) == "")
	if allowSeedDefault {
		if existingAgents, listErr := agentRepo.ListAgentSnapshots(); listErr == nil && len(existingAgents) == 0 {
			desc := "Default agent security profile"
			if !cfg.IsStdioAllowed() {
				desc = "Default containerized agent security profile"
			}
			defaultProfile := &agent.RouteConfig{
				AgentID:     "default",
				AgentName:   "default",
				Description: desc,
				RoutingMode: "aggregated",
				Protocols:   []agent.ProtocolConfig{},
			}
			if saveErr := agentRepo.SaveAgentConfig("default", defaultProfile); saveErr != nil {
				slog.Warn("Failed to seed default Security Profile", slog.String("error", saveErr.Error()))
			}
		}
	}

	runtimeSSRFOpts := transport.OptionsFromConfig(cfg.Security.SSRFProtection)
	runtimeSSRFOpts.BlockPrivateIPs = cfg.Security.SSRFProtection.ShouldBlockPrivateIPs(false)
	if deps.SettingsCache != nil {
		if active := deps.SettingsCache.Get(); active != nil && active.Timeouts.IdleTimeoutSec > 0 {
			runtimeSSRFOpts.IdleConnTimeout = time.Duration(active.Timeouts.IdleTimeoutSec) * time.Second
		}
	}
	runtimeHTTPClient := transport.NewSafeStreamingHTTPClient(runtimeSSRFOpts, 10*time.Second)

	sessionMgr := session.NewManager(agentRepo, runtimeHTTPClient)
	sessionMgr.SetStdioAllowed(cfg.IsStdioAllowed())
	if deps.SettingsCache != nil {
		sessionMgr.SetSettingsCache(deps.SettingsCache)
	}
	deps.SessionMgr = sessionMgr

	// 9. KeyStore & Zero-Config Bootstrap Master Key
	var keyStore auth.KeyStore
	if testing.Testing() && strings.TrimSpace(cfg.Security.APIKeysPath) == "" && strings.TrimSpace(os.Getenv("FARADAI_WIRE_HOME")) == "" {
		keyStore = auth.NewMemoryKeyStore()
	} else {
		keyStorePath := cfg.GetAPIKeysPath()
		fsKeyStore, kErr := auth.NewFileKeyStore(keyStorePath)
		if kErr != nil {
			slog.Warn("Failed to initialize file keystore, falling back to memory keystore", slog.String("error", kErr.Error()))
			keyStore = auth.NewMemoryKeyStore()
		} else {
			keyStore = fsKeyStore
		}
	}
	if adminMeta, created, bootErr := auth.EnsureBootstrapAdminKey(keyStore, ""); bootErr != nil {
		slog.Warn("Failed to ensure Bootstrap Master Key", slog.String("error", bootErr.Error()))
	} else if adminMeta != nil && !cfg.AdminDisabled {
		containerized := !cfg.IsStdioAllowed()
		recoverCmd := auth.TokenRecoveryCommand(containerized)
		attrs := []any{
			slog.String("key_id", adminMeta.ID),
			slog.String("key_prefix", auth.MaskTokenPrefix(adminMeta.RawKey)),
			slog.Bool("newly_provisioned", created),
			slog.String("recover_cmd", recoverCmd),
		}
		if containerized {
			attrs = append(attrs, slog.String("port_hint", auth.TokenRecoveryPortHint(cfg.GetAdminPort())))
		}
		slog.Info("Bootstrap Master Key ready (Zero-Bleed Token Recovery)", attrs...)
	}
	deps.KeyStore = keyStore

	// 10. Decoupled AI Guard HTTP Inference Provider Client
	var guardManager guard.Manager
	if len(cb) > 0 && cb[0].GuardManager != nil {
		guardManager = cb[0].GuardManager
		if httpProv, ok := guardManager.(*guard.HTTPProvider); ok && httpProv != nil && deps.SettingsCache != nil {
			httpProv.SetSettingsCache(deps.SettingsCache)
		}
	} else {
		httpCfg := guard.DefaultHTTPProviderConfig()
		httpCfg.BaseURL, httpCfg.UseOllamaAPI = ResolveGuardDiscoveryEndpoint(cfg.Filters.Guard.Discovery)
		httpProv := guard.NewHTTPProvider(httpCfg)
		if deps.SettingsCache != nil {
			httpProv.SetSettingsCache(deps.SettingsCache)
		}
		guardManager = httpProv
	}
	deps.GuardManager = guardManager

	var securitySinks []filter.SecurityAuditLogger
	if deps.TelemetryEngine != nil {
		securitySinks = append(securitySinks, deps.TelemetryEngine)
	}
	if deps.AuditLog != nil {
		securitySinks = append(securitySinks, deps.AuditLog)
	}
	var combinedSecLogger filter.SecurityAuditLogger
	if len(securitySinks) > 0 {
		combinedSecLogger = filter.NewMultiSecurityAuditLogger(securitySinks...)
	}
	deps.SecurityAuditLogger = combinedSecLogger

	// 11. Web Console HITL Safety Dispatcher (GUARD-005, ADR-0067)
	hitlCfg := guard.DefaultHITLDispatcherConfig()
	hitlCfg.SettingsCache = deps.SettingsCache
	hitlCfg.AdminDisabled = cfg.AdminDisabled
	hitlCfg.AdminHost = cfg.GetAdminHost()
	hitlCfg.AdminPort = adminPort
	hitlCfg.AdminTLSEnabled = cfg.AdminTLS.Enabled && cfg.GetAdminTLSCertFile() != "" && cfg.GetAdminTLSKeyFile() != ""
	hitlCfg.AdminPublicURL = cfg.GetAdminPublicURL()
	var approvalStoreErr string
	if dbMgr != nil && dbMgr.DB() != nil {
		approvalStore, aErr := duckdbTelemetry.NewApprovalStore(dbMgr.DB())
		if aErr != nil {
			approvalStoreErr = aErr.Error()
			slog.Warn("Failed to initialize DuckDB HITL approval store", slog.String("error", aErr.Error()))
		} else {
			deps.ApprovalStore = approvalStore
			hitlCfg.ApprovalStore = approvalStore
			if deps.TelemetryEngine != nil {
				if rc := deps.TelemetryEngine.RetentionCleaner(); rc != nil {
					rc.SetOnRetentionPrune(func(ctx context.Context) {
						approvalStore.PruneExpired(ctx)
					})
				}
			}
		}
	}
	if combinedSecLogger != nil {
		hitlCfg.OnResolved = hitlResolutionSecurityCallback(combinedSecLogger)
	}
	hitlDispatcher := guard.NewHITLDispatcher(hitlCfg)
	deps.GuardHITL = hitlDispatcher

	// Auto-restore active guard model if configured in DuckDB catalog (DEC-01, ADR-0045)
	if deps.GuardCatalog != nil {
		bootCtx, bootCancel := context.WithTimeout(context.Background(), 10*time.Second)
		if activeModel, aErr := deps.GuardCatalog.GetActive(bootCtx); aErr == nil && activeModel != nil && (activeModel.EndpointURL != "" || activeModel.InstallStatus == guard.InstallStatusInstalled) {
			if startErr := guardManager.Start(bootCtx, activeModel); startErr != nil {
				slog.Warn("Failed to auto-start active guard model at boot", slog.String("model", activeModel.ID), slog.String("error", startErr.Error()))
			} else {
				slog.Info("Successfully booted active Semantic Security Guard model",
					slog.String("model", activeModel.ID),
					slog.String("endpoint", activeModel.EndpointURL),
					slog.String("runtime", activeModel.RuntimeType),
				)
			}
		}
		bootCancel()
	}

	// 12. Wire all pipeline filters with shared runtime dependencies
	WireFilterDependencies(pipe, cfg, FilterWiringDependencies{
		SchemaStore:         deps.SchemaStore,
		SettingsCache:       deps.SettingsCache,
		GuardCatalog:        deps.GuardCatalog,
		GuardManager:        guardManager,
		GuardHITL:           hitlDispatcher,
		AgentRepo:           agentRepo,
		SecurityAuditLogger: combinedSecLogger,
	})

	// 12b. Initialize Versioned Tool Source Revision Registry, Promotion Gate & Zero-Egress Discovery (ARCH-100..103)
	if dbMgr != nil && dbMgr.DB() != nil {
		revStore := revision.NewDuckDBStore(dbMgr.DB())
		migCtx, migCancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := revStore.Migrate(migCtx); err != nil {
			slog.Warn("Failed to migrate tool_source_revisions tables in DuckDB", slog.String("error", err.Error()))
		} else {
			mcpStoreRoot := filepath.Join(filepath.Dir(cfg.GetSchemasDir()), "mcp-store")
			var stager revision.ArtifactStager
			if ms, msErr := mcpstore.NewStore(mcpstore.StoreConfig{
				RootDir:     mcpStoreRoot,
				AllowStdio:  cfg.IsStdioAllowed(),
				SSRFOptions: runtimeSSRFOpts,
			}); msErr == nil {
				stager = ms
			} else {
				slog.Warn("Failed to initialize mcp-store artifact stager", slog.String("error", msErr.Error()))
			}
			revMgr := revision.NewManager(revision.ManagerConfig{
				Store:         revStore,
				ProtocolStore: deps.ProtocolStore,
				Stager:        stager,
				MCPStoreRoot:  mcpStoreRoot,
				OnActivate: func(actCtx context.Context, rev *revision.ToolSourceRevision) error {
					if rev == nil || sessionMgr == nil {
						return nil
					}
					var toolNames []string
					for _, raw := range rev.ToolsJSON {
						var meta struct {
							Name string `json:"name"`
						}
						if err := json.Unmarshal(raw, &meta); err == nil && meta.Name != "" {
							toolNames = append(toolNames, meta.Name)
						}
					}
					var newProto *agent.ProtocolConfig
					if rev.LaunchSpec != nil {
						newProto = &agent.ProtocolConfig{
							ID:             rev.ToolSourceID,
							Name:           rev.ToolSourceID,
							Type:           rev.LaunchSpec.Type,
							Command:        rev.LaunchSpec.Command,
							Args:           append([]string(nil), rev.LaunchSpec.BaseArgs...),
							URLOrCommand:   rev.LaunchSpec.URLOrCommand,
							ArtifactKind:   rev.ArtifactKind,
							ArtifactDigest: rev.ArtifactDigest,
						}
					}
					_, err := sessionMgr.CutoverToolSource(actCtx, session.CutoverRequest{
						ToolSourceID:      rev.ToolSourceID,
						RevisionID:        rev.RevisionID,
						NewProtocol:       newProto,
						AllowedToolNames:  toolNames,
						RequireInitialize: true,
					})
					return err
				},
				OnSuspend: func(actCtx context.Context, toolSourceID, revokedRevID string) error {
					if sessionMgr == nil {
						return nil
					}
					_, err := sessionMgr.CutoverToolSource(actCtx, session.CutoverRequest{
						ToolSourceID: toolSourceID,
						RevisionID:   revokedRevID,
						Suspended:    true,
					})
					return err
				},
			})
			_ = revMgr.ReconcileStartup(migCtx)

			// Bind Cross-Rollback & active revision launch-spec resolver into AgentRepo (ARCH-101)
			agentRepo.SetActiveRevisionResolver(func(protocolID string) (*agent.ActiveRevisionSpec, bool) {
				qCtx, qCancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer qCancel()
				rev, err := revStore.GetActiveRevision(qCtx, protocolID)
				if err != nil || rev == nil {
					if deps.ProtocolStore != nil {
						if p, pErr := deps.ProtocolStore.Get(protocolID); pErr == nil && p != nil && strings.EqualFold(p.Status, "suspended") {
							return &agent.ActiveRevisionSpec{Status: "suspended"}, true
						}
					}
					return nil, false
				}
				spec := &agent.ActiveRevisionSpec{
					RevisionID:         rev.RevisionID,
					ArtifactDir:        rev.ArtifactDir,
					ArtifactKind:       rev.ArtifactKind,
					ArtifactDigest:     rev.ArtifactDigest,
					ResolvedEntrypoint: rev.ResolvedEntrypoint,
					Status:             "active",
				}
				if rev.LaunchSpec != nil {
					spec.Type = rev.LaunchSpec.Type
					spec.Command = rev.LaunchSpec.Command
					spec.BaseArgs = append([]string(nil), rev.LaunchSpec.BaseArgs...)
					spec.URLOrCommand = rev.LaunchSpec.URLOrCommand
				}
				return spec, true
			})

			var dlpF *dlp.DLPFilter
			if f, ok := pipe.GetFilter("dlp").(*dlp.DLPFilter); ok {
				dlpF = f
			}
			var guardF *guard.GuardFilter
			if f, ok := pipe.GetFilter("guard").(*guard.GuardFilter); ok {
				guardF = f
			}
			gate := revision.NewPromotionGate(revision.GateConfig{
				Manager:     revMgr,
				DLPFilter:   dlpF,
				GuardFilter: guardF,
				AgentRepo:   agentRepo,
			})
			disc := revision.NewDiscoveryEngine(revision.DiscoveryConfig{
				Enabled:       false, // Strictly Zero-Egress default
				AllowStdio:    cfg.IsStdioAllowed(),
				HTTPClient:    runtimeHTTPClient,
				Manager:       revMgr,
				Gate:          gate,
				ProtocolStore: deps.ProtocolStore,
			})
			deps.RevisionManager = revMgr
			deps.PromotionGate = gate
			deps.DiscoveryEngine = disc
		}
		migCancel()
	}

	// 13. AI Guard Model Installer
	guardInstaller := guard.NewInstaller(guard.InstallerConfig{
		Catalog:   deps.GuardCatalog,
		OllamaURL: cfg.Filters.Guard.Discovery.GetEffectiveOllamaURL(),
	})
	deps.GuardInstaller = guardInstaller

	// 14. Inbound Coordinator and Proxy Transports
	cStore := proxy.NewMemoryCorrelationStore()
	fwd := session.NewForwarder(runtimeHTTPClient, pipe, cStore)
	if deps.SettingsCache != nil {
		fwd.SetSettingsCache(deps.SettingsCache)
	}
	aggregator := agent.NewManifestAggregator(agentRepo)
	dispatcher := session.NewToolDispatcher(agentRepo, sessionMgr)
	dispatcher.SetHTTPClient(runtimeHTTPClient)
	if deps.SettingsCache != nil {
		dispatcher.SetSettingsCache(deps.SettingsCache)
	}
	deps.ToolDispatcher = dispatcher
	coordinator := session.NewInboundCoordinator(pipe, agentRepo, sessionMgr, aggregator, dispatcher, cStore, fwd, cfg.SSE.TargetURL)
	if deps.TelemetryEngine != nil {
		coordinator.ClientStore().SetBackingStore(&duckdbClientBackingAdapter{engine: deps.TelemetryEngine})
	}
	fwd.SetClientInfoResolver(func(ctx context.Context, sessionID, agentName, ownerAPIKeyID string) (string, string, bool) {
		if cs := coordinator.ClientStore(); cs != nil {
			return cs.Get(ctx, sessionID, agentName, ownerAPIKeyID)
		}
		return "", "", false
	})
	deps.Coordinator = coordinator

	if cfg.Mode == "stdio" {
		stdioP := proxy.NewStdioProxy(cfg.Stdio.Command, cfg.Stdio.Args, cfg.Stdio.AutoRestart, pipe)
		if deps.SettingsCache != nil {
			stdioP.SetSettingsCache(deps.SettingsCache)
		}
		if fbStore, fbErr := schema.NewFileBaselineStore(filepath.Join(cfg.GetSchemasDir(), "stdio-proxy")); fbErr == nil {
			stdioP.SetFileBaselineStore(fbStore)
			if deps.SchemaStore == nil {
				deps.SchemaStore = fbStore
				if sf, ok := pipe.GetFilter("schema_validation").(*schema.SchemaFilter); ok && sf != nil {
					sf.SetDuckDBStore(fbStore)
				}
			}
		} else {
			slog.Warn("Failed to initialize lock-free stdio-proxy baseline store", slog.String("error", fbErr.Error()))
		}
		deps.StdioProxy = stdioP
		hitlDispatcher.SetElicitationRequester(&stdioElicitationAdapter{stdio: stdioP})
	} else {
		listenHost := cfg.GetListenHost()
		secCfg := cfg.Security
		secCfg.RateLimiting = cfg.GetHTTPRateLimitConfig()
		sseP := proxy.NewSSEProxyWithCoordinator(listenPort, cfg.SSE.TargetURL, coordinator, secCfg)
		sseP.SetHost(listenHost)
		sseP.SetKeyValidator(keyStore)
		if deps.SettingsCache != nil {
			sseP.SetSettingsCache(deps.SettingsCache)
		}
		if combinedSecLogger != nil {
			sseP.SetSecurityAuditLogger(combinedSecLogger)
		}
		deps.SSEProxy = sseP
		hitlDispatcher.SetElicitationRequester(&coordinatorElicitationAdapter{coord: coordinator})
	}
	hitlDispatcher.SetAgentRepository(agentRepo)

	// 15. Admin HTTP Server
	var reloadHook func() error
	var reloadConfigHook func(*config.Config) error
	var clearBaselinesHook func()
	if len(cb) > 0 {
		reloadHook = cb[0].OnReload
		reloadConfigHook = cb[0].OnReloadConfig
		clearBaselinesHook = cb[0].OnClearBaselines
	}
	if reloadHook == nil {
		reloadHook = func() error { return nil }
	}
	if clearBaselinesHook == nil {
		clearBaselinesHook = func() {
			if pipe != nil {
				pipe.ClearBaselines()
			}
		}
	}

	metricsReg := metrics.Default()
	metricsReg.SetActiveSessionsProvider(sessionMgr.ActiveBridgesCount)
	metricsReg.SetCorrelationEntriesProvider(cStore.Count)
	metricsReg.SetHITLPendingProvider(func() (int, int) {
		live := hitlDispatcher.PendingCount()
		deferred := 0
		if as, ok := deps.ApprovalStore.(*duckdbTelemetry.DuckDBApprovalStore); ok && as != nil {
			deferred = as.PendingCount()
		}
		return live, deferred
	})
	if deps.TelemetryEngine != nil {
		eng := deps.TelemetryEngine
		metricsReg.SetDroppedEventsProvider("duckdb", eng.DroppedEvents)
	} else {
		metricsReg.SetDroppedEventsProvider("duckdb", nil)
	}
	if deps.EventBroker != nil {
		eb := deps.EventBroker
		metricsReg.SetDroppedEventsProvider("broker", eb.DroppedCount)
	} else {
		metricsReg.SetDroppedEventsProvider("broker", nil)
	}
	if deps.AuditLog != nil {
		al := deps.AuditLog
		metricsReg.SetDroppedEventsProvider("jsonl", al.DroppedEvents)
	} else {
		metricsReg.SetDroppedEventsProvider("jsonl", nil)
	}

	if !cfg.AdminDisabled && adminPort > 0 {
		var safeClient *http.Client
		if len(cb) > 0 {
			safeClient = cb[0].SafeHTTPClient
		}
		var yamlProv *config.YAMLConfigProvider
		if p, ok := provider.(*config.YAMLConfigProvider); ok {
			yamlProv = p
		}
		var adminSrv *admin.AdminServer
		var policyCompiler *policy.Compiler
		if deps.PolicyStore != nil {
			reloader := dlp.ReloaderFunc(func(agentName string) {
				if adminSrv == nil {
					return
				}
				if activePipe := adminSrv.GetPipeline(); activePipe != nil {
					if dlpFilter, ok := activePipe.GetFilter("dlp").(*dlp.DLPFilter); ok && dlpFilter != nil {
						dlpFilter.ReloadAgentDLP(agentName)
					}
				}
			})
			policyCompiler = policy.NewCompiler(deps.PolicyStore, policy.WithReloader(reloader))
		}
		var auditLoggers []admin.AuditEventLogger
		var securityAuditLoggers []admin.SecurityAuditEventLogger
		if deps.TelemetryEngine != nil {
			auditLoggers = append(auditLoggers, deps.TelemetryEngine)
			securityAuditLoggers = append(securityAuditLoggers, deps.TelemetryEngine)
		}
		if deps.AuditLog != nil {
			securityAuditLoggers = append(securityAuditLoggers, deps.AuditLog)
		}
		if deps.EventBroker != nil {
			auditLoggers = append(auditLoggers, deps.EventBroker)
		}

		adminDeps := admin.AdminDependencies{
			Config:               cfg,
			ConfigProvider:       yamlProv,
			AgentRepo:            agentRepo,
			ProtocolStore:        deps.ProtocolStore,
			KeyStore:             keyStore,
			GuardCatalog:         deps.GuardCatalog,
			GuardManager:         guardManager,
			GuardInstaller:       guardInstaller,
			GuardHITL:            hitlDispatcher,
			PolicyStore:          deps.PolicyStore,
			PolicyCompiler:       policyCompiler,
			SchemaStore:          deps.SchemaStore,
			RevisionManager:      deps.RevisionManager,
			PromotionGate:        deps.PromotionGate,
			DiscoveryEngine:      deps.DiscoveryEngine,
			SettingsStore:        deps.SettingsStore,
			SettingsCache:        deps.SettingsCache,
			ApprovalStoreErr:     approvalStoreErr,
			AuditLoggers:         auditLoggers,
			SecurityAuditLoggers: securityAuditLoggers,
			Pipeline:             pipe,
			SafeHTTPClient:       safeClient,
			ReloadFunc:           reloadHook,
			ReloadConfigFunc:     reloadConfigHook,
			SchemaClearFunc:      clearBaselinesHook,
			ActiveSessionChecker: sessionMgr.HasActiveSessions,
			Metrics:              metricsReg,
		}
		if deps.AuditLog != nil {
			adminDeps.AuditLogDroppedFn = deps.AuditLog.DroppedEvents
		}
		if deps.TelemetryEngine != nil {
			adminDeps.TelemetryEngine = deps.TelemetryEngine
		}
		if deps.EventBroker != nil {
			adminDeps.EventBroker = deps.EventBroker
		}

		adminSrv = admin.NewAdminServer(adminDeps)
		if hub := adminSrv.WSHub(); hub != nil {
			hitlDispatcher.SetWSHub(hub)
			wsAlertObserver.SetBroadcaster(hub)
			if gf, ok := pipe.GetFilter("guard").(*guard.GuardFilter); ok && gf != nil {
				gf.SetAlertBroadcaster(hub)
			}
		}
		deps.AdminServer = adminSrv
	}

	return deps, nil
}

// Cleanup releases all held resources if bootstrap fails midway.
func (d *Dependencies) Cleanup() {
	if d.ApprovalStore != nil {
		_ = d.ApprovalStore.Close()
	}
	if d.AuditLog != nil {
		_ = d.AuditLog.Close()
	}
	if d.TelemetryEngine != nil {
		_ = d.TelemetryEngine.Close()
	}
	if d.EventBroker != nil {
		_ = d.EventBroker.Close()
	}
	if d.DBManager != nil {
		_ = d.DBManager.Close()
	}
}

// ResolveGuardDiscoveryEndpoint resolves the effective inference BaseURL and UseOllamaAPI flag
// from DiscoveryConfig.
func ResolveGuardDiscoveryEndpoint(d config.DiscoveryConfig) (baseURL string, useOllamaAPI bool) {
	if custom := strings.TrimSpace(d.CustomURL); custom != "" {
		return custom, strings.EqualFold(strings.TrimSpace(d.Mode), "ollama")
	}
	if strings.EqualFold(strings.TrimSpace(d.Mode), "docker") {
		return d.GetEffectiveDockerURL(), false
	}
	return d.GetEffectiveOllamaURL(), strings.EqualFold(strings.TrimSpace(d.Mode), "ollama")
}

type duckdbClientBackingAdapter struct {
	engine *duckdbTelemetry.Engine
}

func (a *duckdbClientBackingAdapter) SaveSessionClientInfo(rec session.SessionClientRecord) {
	if a == nil || a.engine == nil {
		return
	}
	a.engine.SaveSessionClientInfo(duckdbTelemetry.SessionClientRecord{
		SessionID:          rec.SessionID,
		AgentName:          rec.AgentName,
		APIKeyID:           rec.OwnerAPIKeyID,
		ClientName:         rec.ClientName,
		ClientVersion:      rec.ClientVersion,
		ElicitationCapable: rec.ElicitationCapable,
		LastSeen:           rec.LastSeen,
	})
}

func (a *duckdbClientBackingAdapter) LookupSessionClientInfo(ctx context.Context, sessionID string) (session.SessionClientRecord, bool, error) {
	if a == nil || a.engine == nil {
		return session.SessionClientRecord{}, false, nil
	}
	rec, found, err := a.engine.LookupSessionClientInfo(ctx, sessionID)
	if err != nil || !found {
		return session.SessionClientRecord{}, found, err
	}
	return session.SessionClientRecord{
		SessionID:          rec.SessionID,
		AgentName:          rec.AgentName,
		OwnerAPIKeyID:      rec.APIKeyID,
		ClientName:         rec.ClientName,
		ClientVersion:      rec.ClientVersion,
		ElicitationCapable: rec.ElicitationCapable,
		LastSeen:           rec.LastSeen,
	}, true, nil
}

type coordinatorElicitationAdapter struct {
	coord *session.InboundCoordinator
}

func (a *coordinatorElicitationAdapter) IsElicitationCapable(ctx context.Context, sessionID, agentName, ownerAPIKeyID string) bool {
	if a == nil || a.coord == nil || a.coord.ClientStore() == nil {
		return false
	}
	return a.coord.ClientStore().IsElicitationCapable(ctx, sessionID, agentName, ownerAPIKeyID)
}

func (a *coordinatorElicitationAdapter) HasClientChannel(sessionID string) bool {
	if a == nil || a.coord == nil || a.coord.ClientRequester() == nil {
		return false
	}
	return a.coord.ClientRequester().HasSender(sessionID)
}

func (a *coordinatorElicitationAdapter) RequestClient(ctx context.Context, sessionID, method string, params interface{}) (*mcp.Response, error) {
	if a == nil || a.coord == nil || a.coord.ClientRequester() == nil {
		return nil, session.ErrNoClientChannel
	}
	return a.coord.ClientRequester().Request(ctx, sessionID, method, params)
}

type stdioElicitationAdapter struct {
	stdio *proxy.StdioProxy
}

func (a *stdioElicitationAdapter) IsElicitationCapable(_ context.Context, sessionID, _, _ string) bool {
	if a == nil || a.stdio == nil {
		return false
	}
	return a.stdio.IsElicitationCapable(sessionID)
}

func (a *stdioElicitationAdapter) HasClientChannel(sessionID string) bool {
	if a == nil || a.stdio == nil || a.stdio.ClientRequester() == nil {
		return false
	}
	return a.stdio.ClientRequester().HasSender(sessionID)
}

func (a *stdioElicitationAdapter) RequestClient(ctx context.Context, sessionID, method string, params interface{}) (*mcp.Response, error) {
	if a == nil || a.stdio == nil || a.stdio.ClientRequester() == nil {
		return nil, session.ErrNoClientChannel
	}
	return a.stdio.ClientRequester().Request(ctx, sessionID, method, params)
}
