package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/auth"
	"github.com/FaradAiLab/FaradAiWire/internal/config"
	"github.com/FaradAiLab/FaradAiWire/internal/guard"
	"github.com/FaradAiLab/FaradAiWire/internal/guardprobe"
)

func isEnvTruthy(key string) bool {
	v := strings.TrimSpace(os.Getenv(key))
	return strings.EqualFold(v, "true") || v == "1"
}

// isInteractiveTerminal returns true if stdout is an interactive character device and not a CI pipeline.
func isInteractiveTerminal() bool {
	if isEnvTruthy("CI") || isEnvTruthy("FARADAI_WIRE_NO_BANNER") {
		return false
	}
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

// statusTag formats a boolean filter status into a clean bracketed label.
func statusTag(enabled bool) string {
	if enabled {
		return "[ACTIVE]"
	}
	return "[DISABLED]"
}

// printStartupBanner renders a developer-friendly status summary and contextual AI Guard hints.
func printStartupBanner(cfg *config.Config, out io.Writer) {
	printStartupBannerWithRuntime(cfg, out, nil, nil)
}

// printStartupBannerWithRuntime renders the startup banner using already-initialized runtime stores
// when available so it never opens conflicting DuckDB read_only connections or misses freshly
// provisioned bootstrap keys.
func printStartupBannerWithRuntime(cfg *config.Config, out io.Writer, ks auth.KeyStore, catalog guard.CatalogStore) {
	adminScheme := "http"
	if cfg != nil && cfg.AdminTLS.Enabled {
		adminScheme = "https"
	}
	transportDesc := "MCP SSE / Stdio"
	if cfg != nil && !cfg.IsStdioAllowed() {
		transportDesc = "MCP HTTP / SSE Only (Containerized)"
	}
	fmt.Fprintf(out, "\nFaradAiWire v%s\n", strings.TrimPrefix(version, "v"))
	fmt.Fprintf(out, "├── Ingress Proxy   : http://%s (%s)\n", net.JoinHostPort(cfg.GetListenHost(), strconv.Itoa(cfg.GetListenPort())), transportDesc)
	fmt.Fprintf(out, "├── Admin Console   : %s://%s\n", adminScheme, net.JoinHostPort(cfg.GetAdminHost(), strconv.Itoa(cfg.GetAdminPort())))
	if cfg == nil || !cfg.AdminDisabled {
		adminKeyPrefix := ""
		if ks != nil {
			if adminMeta := findActiveAdminKey(ks); adminMeta != nil && adminMeta.RawKey != "" {
				adminKeyPrefix = auth.MaskTokenPrefix(adminMeta.RawKey)
			}
		} else {
			adminKeyPrefix = lookupBannerAdminKeyPrefix(cfg)
		}
		if adminKeyPrefix != "" || (cfg != nil && !cfg.IsStdioAllowed()) {
			containerized := cfg != nil && !cfg.IsStdioAllowed()
			recoverCmd := auth.TokenRecoveryCommand(containerized)
			portNote := ""
			if containerized {
				portNote = " (" + auth.TokenRecoveryPortHint(cfg.GetAdminPort()) + ")"
			}
			if adminKeyPrefix != "" {
				fmt.Fprintf(out, "├── Bootstrap Key   : %s (recover full key & Magic Link: %s)%s\n", adminKeyPrefix, recoverCmd, portNote)
			} else {
				fmt.Fprintf(out, "├── Bootstrap Key   : recover full key & Magic Link via '%s'%s\n", recoverCmd, portNote)
			}
		}
	}
	fmt.Fprintln(out, "└── Security Engine :")

	// DLP & Secrets
	dlpEnabled := cfg != nil && cfg.Filters.DLP.Enabled
	dlpStatus := statusTag(dlpEnabled)
	fmt.Fprintf(out, "    ├── DLP & Secrets Redaction  : %s\n", dlpStatus)

	// Loop & Rate
	loopOrRate := cfg != nil && (cfg.Filters.LoopProtection.Enabled || cfg.Filters.RateLimiting.Enabled)
	fmt.Fprintf(out, "    ├── Loop & Rate Protection   : %s\n", statusTag(loopOrRate))

	// AI Guard Discovery Hint
	if cfg == nil || !cfg.Filters.Guard.Enabled {
		fmt.Fprintln(out, "    └── AI Guard                 : [DISABLED]")
		fmt.Fprintln(out)
		return
	}

	customURL := strings.TrimSpace(cfg.Filters.Guard.Discovery.CustomURL)
	probeCtx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	probeRes := guardprobe.ProbeWithDiscovery(
		probeCtx,
		customURL,
		cfg.Filters.Guard.Discovery.GetEffectiveDockerURL(),
		cfg.Filters.Guard.Discovery.GetEffectiveOllamaURL(),
	)

	// Check local DuckDB Model Catalog (GUARD-001 / DEC-01)
	dbCtx, dbCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer dbCancel()
	var activeGuardModel *guard.Model
	if catalog != nil {
		if active, err := catalog.GetActive(dbCtx); err == nil {
			activeGuardModel = active
		} else if models, listErr := catalog.List(dbCtx); listErr == nil {
			for _, m := range models {
				if m != nil && m.IsActive {
					activeGuardModel = m
					break
				}
			}
		}
	} else {
		dbPath := cfg.GetTelemetryDBPath()
		models, _ := fetchModelsFromDuckDBReadOnly(dbCtx, dbPath)
		for _, m := range models {
			if m.IsActive {
				activeGuardModel = m
				break
			}
		}
	}

	if activeGuardModel != nil {
		fmt.Fprintf(out, "    └── AI Guard                 : [ACTIVE - NEURAL] (%s, %.1f%%)\n", activeGuardModel.Name, activeGuardModel.BenchmarkAccuracy*100)
	} else if probeRes.ConfiguredActive {
		modelStr := ""
		if probeRes.ModelName != "" {
			modelStr = fmt.Sprintf(" (%s, %dms)", probeRes.ModelName, probeRes.LatencyMs)
		}
		fmt.Fprintf(out, "    └── AI Guard                 : [ACTIVE - NEURAL]%s\n", modelStr)
	} else {
		fmt.Fprintln(out, "    └── AI Guard                 : [STANDBY - REGEX]")
		if probeRes.Detected {
			providerName := "Ollama"
			if probeRes.DetectedProvider == guardprobe.ProviderPromptGuard {
				providerName = "Docker FaradAiGuard"
			}
			fmt.Fprintf(out, "        ↳ 💡 Hint: Detected local %s on %s. Run 'faradaiwire doctor' to activate AI Guard.\n", providerName, probeRes.DetectedURL)
		} else {
			fmt.Fprintln(out, "        ↳ 💡 Hint: Running with fast regex guard. Connect local AI Guard models ('faradaiwire guard list') or Docker ('faradaiwire doctor').")
		}
	}
	fmt.Fprintln(out)
}

func lookupBannerAdminKeyPrefix(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	keysPath := cfg.GetAPIKeysPath()
	if _, err := os.Stat(keysPath); err != nil {
		return ""
	}
	ks, err := auth.NewFileKeyStore(keysPath)
	if err != nil {
		return ""
	}
	if adminMeta := findActiveAdminKey(ks); adminMeta != nil && adminMeta.RawKey != "" {
		return auth.MaskTokenPrefix(adminMeta.RawKey)
	}
	return ""
}
