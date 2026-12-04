package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/config"
	"github.com/FaradAiLab/FaradAiWire/internal/guard"
	"github.com/FaradAiLab/FaradAiWire/internal/guardprobe"
)

type portCheckResult struct {
	inUse        bool
	faradai      bool
	inconclusive bool
	err          error
}

func isConnRefusedErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "connection refused")
}

// checkPortStatus checks if a local TCP port is free, occupied by FaradAiWire, or held by another process.
func checkPortStatus(ctx context.Context, cfg *config.Config, transport *http.Transport, scheme, host string, port int, probePath string) portCheckResult {
	if port < 1 || port > 65535 {
		return portCheckResult{err: fmt.Errorf("invalid port %d (must be 1..65535)", port)}
	}
	host = normalizeGatewayHost(host)
	target := net.JoinHostPort(host, strconv.Itoa(port))
	conn, dialErr := net.DialTimeout("tcp", target, 120*time.Millisecond)
	if dialErr != nil {
		if isConnRefusedErr(dialErr) {
			return portCheckResult{inUse: false}
		}
		return portCheckResult{inconclusive: true, err: dialErr}
	}
	_ = conn.Close()

	if scheme == "" {
		scheme = "http"
	}
	client := &http.Client{
		Timeout:       250 * time.Millisecond,
		Transport:     transport,
		CheckRedirect: blockRedirects,
	}
	probeURL := fmt.Sprintf("%s://%s%s", scheme, target, probePath)
	reqCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, probeURL, nil)
	if err != nil {
		return portCheckResult{inUse: true}
	}
	if strings.HasPrefix(probePath, "/admin") {
		attachAdminBearerAuthForConfig(req, cfg)
	}
	resp, err := client.Do(req)
	if err != nil {
		return portCheckResult{inUse: true, faradai: false}
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	_ = resp.Body.Close()

	if resp.StatusCode == http.StatusOK {
		return portCheckResult{inUse: true, faradai: true}
	}
	if strings.HasPrefix(probePath, "/admin") && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
		// Authenticated Admin API returning 401/403 JSON confirms a FaradAiWire Admin listener
		if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "application/json") || strings.Contains(string(body), "error") {
			return portCheckResult{inUse: true, faradai: true}
		}
	}
	return portCheckResult{inUse: true, faradai: false}
}

func collectDoctorStorageDirs(cfg *config.Config) []string {
	candidates := []string{config.DefaultFaradAiWireDir()}
	if cfg != nil {
		if db := strings.TrimSpace(cfg.GetTelemetryDBPath()); db != "" && db != ":memory:" {
			candidates = append(candidates, filepath.Dir(db))
		}
		if ad := strings.TrimSpace(cfg.GetAgentsDir()); ad != "" {
			candidates = append(candidates, ad)
		}
		if pd := strings.TrimSpace(cfg.GetProtocolsDir()); pd != "" {
			candidates = append(candidates, pd)
		}
		if al := strings.TrimSpace(cfg.GetAuditLogPath()); al != "" {
			candidates = append(candidates, filepath.Dir(al))
		}
		if ak := strings.TrimSpace(cfg.GetAPIKeysPath()); ak != "" {
			candidates = append(candidates, filepath.Dir(ak))
		}
	}
	seen := make(map[string]struct{}, len(candidates))
	out := make([]string, 0, len(candidates))
	for _, c := range candidates {
		cleaned := filepath.Clean(c)
		if cleaned == "" || cleaned == "." {
			continue
		}
		if _, ok := seen[cleaned]; !ok {
			seen[cleaned] = struct{}{}
			out = append(out, cleaned)
		}
	}
	return out
}

// executeDoctor runs all system and AI Guard diagnostic checks in strict read-only mode.
func executeDoctor(configPath string, out io.Writer) int {
	if out == nil {
		out = os.Stdout
	}
	fmt.Fprintln(out, "FaradAiWire Diagnostic Report (Doctor)")
	fmt.Fprintln(out, "==========================================")

	allOK := true

	// 1. Read-Only Config Discovery & Validation
	cfg, foundCfg, cfgErr := loadCLIReadOnlyConfig(configPath)
	if cfgErr != nil {
		fmt.Fprintf(out, "[✗] Configuration: Failed to load config (%v)\n", cfgErr)
		return 1
	}
	if cfg == nil || !foundCfg {
		cfg = &config.Config{}
		fmt.Fprintln(out, "[!] Configuration: No config.yaml found (using built-in defaults)")
	} else {
		fmt.Fprintf(out, "[✓] Configuration: %s\n", cfg.ConfigPath)
	}

	sharedTransport := newAdminHTTPTransport(cfg, true)
	defer sharedTransport.CloseIdleConnections()

	// 2. Port Validation & Availability / Status
	ingressPort := cfg.GetListenPort()
	adminPort := cfg.GetAdminPort()
	if ingressPort == adminPort {
		fmt.Fprintf(out, "[✗] Ports        : listen_port (%d) and admin_port (%d) collide\n", ingressPort, adminPort)
		allOK = false
	}

	ingressRes := checkPortStatus(context.Background(), cfg, sharedTransport, "http", cfg.GetListenHost(), ingressPort, "/health")
	if ingressRes.err != nil && !ingressRes.inconclusive {
		fmt.Fprintf(out, "[✗] Ingress Port :%d: Invalid (%v)\n", ingressPort, ingressRes.err)
		allOK = false
	} else if ingressRes.inconclusive {
		fmt.Fprintf(out, "[!] Ingress Port :%d: Check inconclusive (%v)\n", ingressPort, ingressRes.err)
	} else if ingressRes.inUse {
		if ingressRes.faradai {
			fmt.Fprintf(out, "[✓] Ingress Port :%d: In use / active (FaradAiWire)\n", ingressPort)
		} else {
			fmt.Fprintf(out, "[✗] Ingress Port :%d: Port conflict (occupied by another process)\n", ingressPort)
			allOK = false
		}
	} else {
		fmt.Fprintf(out, "[✓] Ingress Port :%d: Available\n", ingressPort)
	}

	adminSchemeVal := adminScheme(cfg)
	adminRes := checkPortStatus(context.Background(), cfg, sharedTransport, adminSchemeVal, cfg.GetAdminHost(), adminPort, "/admin/readyz")
	if adminRes.err != nil && !adminRes.inconclusive {
		fmt.Fprintf(out, "[✗] Admin Port   :%d: Invalid (%v)\n", adminPort, adminRes.err)
		allOK = false
	} else if adminRes.inconclusive {
		fmt.Fprintf(out, "[!] Admin Port   :%d: Check inconclusive (%v)\n", adminPort, adminRes.err)
	} else if adminRes.inUse {
		if adminRes.faradai {
			fmt.Fprintf(out, "[✓] Admin Port   :%d: In use / active (FaradAiWire)\n", adminPort)
		} else {
			fmt.Fprintf(out, "[✗] Admin Port   :%d: Port conflict (occupied by another process)\n", adminPort)
			allOK = false
		}
	} else {
		fmt.Fprintf(out, "[✓] Admin Port   :%d: Available\n", adminPort)
	}

	// Validate Admin TLS files when enabled
	if cfg.AdminTLS.Enabled {
		certPath := config.ExpandHomePath(strings.TrimSpace(cfg.AdminTLS.CertFile))
		keyPath := config.ExpandHomePath(strings.TrimSpace(cfg.AdminTLS.KeyFile))
		if certPath != "" {
			if _, err := os.Stat(certPath); err != nil {
				fmt.Fprintf(out, "[✗] Admin TLS    : Cert file inaccessible (%s: %v)\n", certPath, err)
				allOK = false
			}
		}
		if keyPath != "" {
			if _, err := os.Stat(keyPath); err != nil {
				fmt.Fprintf(out, "[✗] Admin TLS    : Key file inaccessible (%s: %v)\n", keyPath, err)
				allOK = false
			}
		}
	}

	// 3. Read-Only Storage & Directory Permissions (checks configured --config paths)
	storageDirs := collectDoctorStorageDirs(cfg)
	var storageErrs []string
	for _, dir := range storageDirs {
		if err := checkDirWritableReadOnly(dir); err != nil {
			storageErrs = append(storageErrs, fmt.Sprintf("%s (%v)", dir, err))
		}
	}
	if len(storageErrs) > 0 {
		fmt.Fprintf(out, "[✗] Storage      : Directory not writable (%s)\n", strings.Join(storageErrs, "; "))
		allOK = false
	} else {
		fmt.Fprintf(out, "[✓] Storage      : Writable (%s)\n", strings.Join(storageDirs, ", "))
	}

	// 4. AI Guard Discovery & Diagnosis
	if !cfg.Filters.Guard.Enabled {
		fmt.Fprintln(out, "------------------------------------------")
		fmt.Fprintln(out, "[-] AI Guard     : DISABLED (filters.guard.enabled is false)")
		fmt.Fprintln(out, "==========================================")
		if !allOK {
			return 1
		}
		return 0
	}

	customURL := cfg.Filters.Guard.Discovery.CustomURL
	probeCtx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()

	probeRes := guardprobe.ProbeWithDiscovery(
		probeCtx,
		customURL,
		cfg.Filters.Guard.Discovery.GetEffectiveDockerURL(),
		cfg.Filters.Guard.Discovery.GetEffectiveOllamaURL(),
	)

	adminHostVal := resolveAdminEndpointHost(cfg)

	var models []*guard.Model
	var catErr error
	var catUnavailable bool
	if adminRes.inUse && adminRes.faradai {
		httpCtx, httpCancel := context.WithTimeout(context.Background(), 2*time.Second)
		sharedClient := &http.Client{Timeout: 2 * time.Second, Transport: sharedTransport, CheckRedirect: blockRedirects}
		models, catErr = fetchModelsFromGatewayForConfig(httpCtx, cfg, adminSchemeVal, adminHostVal, adminPort, sharedClient)
		httpCancel()
		if catErr != nil {
			catUnavailable = true
		}
	} else {
		dbPath := cfg.GetTelemetryDBPath()
		if _, statErr := os.Stat(dbPath); statErr != nil {
			if !os.IsNotExist(statErr) {
				catErr = statErr
				catUnavailable = true
			}
		} else {
			duckCtx, duckCancel := context.WithTimeout(context.Background(), 2*time.Second)
			models, catErr = fetchModelsFromDuckDBReadOnly(duckCtx, dbPath)
			duckCancel()
			if catErr != nil {
				catUnavailable = true
			}
		}
	}

	var activeGuardModel *guard.Model
	var installedModels []*guard.Model
	for _, m := range models {
		if m == nil {
			continue
		}
		if m.IsActive {
			activeGuardModel = m
		}
		if m.InstallStatus == guard.InstallStatusInstalled {
			installedModels = append(installedModels, m)
		}
	}

	fmt.Fprintln(out, "------------------------------------------")
	if catUnavailable {
		fmt.Fprintf(out, "[✗] AI Guard     : Catalog unavailable (%v)\n", catErr)
		allOK = false
	} else if activeGuardModel != nil {
		runtimeLabel := activeGuardModel.RuntimeType
		if activeGuardModel.EndpointURL != "" {
			runtimeLabel = activeGuardModel.EndpointURL
		} else if probeRes.ConfiguredActive && probeRes.ConfiguredURL != "" {
			runtimeLabel = probeRes.ConfiguredURL
		} else if runtimeLabel == "" {
			runtimeLabel = "HTTP Guard"
		}
		fmt.Fprintf(out, "[✓] AI Guard     : ACTIVE (%s via %s)\n", activeGuardModel.Name, runtimeLabel)
		fmt.Fprintf(out, "    ↳ Model       : %s (%s, %.1f%% Benchmark Accuracy)\n", activeGuardModel.ID, activeGuardModel.Family, activeGuardModel.BenchmarkAccuracy*100)
		fmt.Fprintf(out, "    ↳ Best For    : %s\n", activeGuardModel.RecommendedFor)
		if probeRes.ConfiguredActive {
			fmt.Fprintf(out, "    ↳ External    : %s (%dms)\n", probeRes.ConfiguredURL, probeRes.LatencyMs)
		}
	} else if probeRes.ConfiguredActive {
		fmt.Fprintf(out, "[✓] AI Guard     : ACTIVE (connected to %s)\n", probeRes.ConfiguredURL)
		if probeRes.ModelName != "" {
			fmt.Fprintf(out, "    ↳ Model       : %s\n", probeRes.ModelName)
		}
		fmt.Fprintf(out, "    ↳ Latency     : %dms round-trip\n", probeRes.LatencyMs)
	} else if len(installedModels) > 0 {
		fmt.Fprintf(out, "[!] AI Guard     : Standby (%d local model(s) installed, but none active)\n", len(installedModels))
		fmt.Fprintf(out, "    ↳ Installed   : %s\n", installedModels[0].Name)
		fmt.Fprintf(out, "    ↳ To activate : Activate via Web Console (%s://%s) or inspect with 'faradaiwire guard list'\n", adminSchemeVal, net.JoinHostPort(adminHostVal, strconv.Itoa(adminPort)))
	} else if probeRes.Detected {
		fmt.Fprintf(out, "[!] AI Guard     : Standby (Detected local %s at %s, but not active in config)\n", probeRes.DetectedProvider, probeRes.DetectedURL)
		if probeRes.ModelName != "" {
			fmt.Fprintf(out, "    ↳ Model       : %s\n", probeRes.ModelName)
		}
		fmt.Fprintln(out, "    ↳ To activate : Add to your config.yaml under filters.guard.discovery:")
		fmt.Fprintf(out, "                    custom_url: \"%s\"\n", probeRes.DetectedURL)
	} else {
		fmt.Fprintln(out, "[-] AI Guard     : Standby (Static Heuristics & Regex active)")
		fmt.Fprintln(out, "    ↳ Tip         : Connect or activate AI Guard for zero-day prompt injection defense:")
		fmt.Fprintln(out, "      • Option A (Ollama - Recommended):")
		fmt.Fprintln(out, "        $ ollama run hf.co/faradailab/guard-qwen3guard")
		fmt.Fprintln(out, "        Auto-detected on :11434 with zero configuration.")
		fmt.Fprintln(out, "      • Option B (Docker Container):")
		fmt.Fprintln(out, "        $ docker run -d -p 8088:8088 ghcr.io/faradailab/farad-ai-guard:qwen3guard")
		fmt.Fprintln(out, "        Auto-detected on :8088 with zero configuration.")
		fmt.Fprintln(out, "      • Option C (Admin Web Console):")
		fmt.Fprintf(out, "        Visit %s://%s -> Overview -> Live Probe Guard\n", adminSchemeVal, net.JoinHostPort(adminHostVal, strconv.Itoa(adminPort)))
	}
	fmt.Fprintln(out, "==========================================")

	if !allOK {
		return 1
	}
	return 0
}
