package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/config"
	"github.com/FaradAiLab/FaradAiWire/internal/guard"
	"github.com/FaradAiLab/FaradAiWire/internal/pathguard"
)

type gatewayHTTPError struct {
	statusCode int
	endpoint   string
}

func (e *gatewayHTTPError) Error() string {
	return fmt.Sprintf("gateway returned HTTP %d", e.statusCode)
}

const maxGuardAdminResponseBytes = 4 << 20

func normalizeGuardHost(host string) string {
	return normalizeGatewayHost(host)
}

// ANSI color codes for terminal rendering
const (
	ansiReset     = "\033[0m"
	ansiBold      = "\033[1m"
	ansiDim       = "\033[2m"
	ansiCyan      = "\033[36m"
	ansiBoldCyan  = "\033[1;36m"
	ansiBoldWhite = "\033[1;37m"
	ansiGreen     = "\033[32m"
	ansiBoldGreen = "\033[1;32m"
	ansiYellow    = "\033[33m"
	ansiBoldRed   = "\033[1;31m"
)

// fetchModelsFromGateway attempts to retrieve models from a running gateway admin API.
func fetchModelsFromGateway(ctx context.Context, host string, port int, clients ...*http.Client) ([]*guard.Model, error) {
	return fetchModelsFromGatewayWithScheme(ctx, "http", host, port, clients...)
}

func fetchModelsFromGatewayWithScheme(ctx context.Context, scheme string, host string, port int, clients ...*http.Client) ([]*guard.Model, error) {
	return fetchModelsFromGatewayForConfig(ctx, nil, scheme, host, port, clients...)
}

func fetchModelsFromGatewayForConfig(ctx context.Context, cfg *config.Config, scheme string, host string, port int, clients ...*http.Client) ([]*guard.Model, error) {
	if scheme == "" {
		scheme = "http"
	}
	normalizedHost := normalizeGuardHost(host)
	endpoint := fmt.Sprintf("%s://%s/admin/guards/models", scheme, net.JoinHostPort(normalizedHost, strconv.Itoa(port)))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create guard models request: %w", err)
	}
	attachAdminBearerAuthForConfig(req, cfg)

	var client *http.Client
	if len(clients) > 0 && clients[0] != nil {
		client = clients[0]
	} else {
		client = newAdminHTTPClient(cfg, 500*time.Millisecond, true)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch guard models from gateway: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, &gatewayHTTPError{statusCode: resp.StatusCode, endpoint: endpoint}
	}

	var data struct {
		Models []*guard.Model `json:"models"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxGuardAdminResponseBytes)).Decode(&data); err != nil {
		return nil, fmt.Errorf("decode guard models response: %w", err)
	}
	return data.Models, nil
}

// fetchModelsFromDuckDB retrieves models directly from the local DuckDB database.
func fetchModelsFromDuckDB(ctx context.Context, dbPath string) ([]*guard.Model, error) {
	catalog, err := guard.OpenCatalog(dbPath)
	if err != nil {
		return nil, err
	}
	defer catalog.Close()

	if err := catalog.Migrate(ctx); err != nil {
		return nil, err
	}
	if err := catalog.Seed(ctx); err != nil {
		return nil, err
	}

	return catalog.List(ctx)
}

// fetchModelsFromDuckDBReadOnly reads models without creating or mutating DuckDB files.
// If dbPath does not exist yet, it returns the built-in curated catalog with zero disk writes.
func fetchModelsFromDuckDBReadOnly(ctx context.Context, dbPath string) ([]*guard.Model, error) {
	if strings.TrimSpace(dbPath) == "" {
		return guard.DefaultModels(), nil
	}
	info, statErr := os.Stat(dbPath)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return guard.DefaultModels(), nil
		}
		return nil, statErr
	}
	if info.IsDir() {
		return nil, fmt.Errorf("telemetry db path %q is a directory", dbPath)
	}
	db, err := sql.Open("duckdb", dbPath+"?access_mode=read_only")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		return nil, err
	}
	models, listErr := guard.NewCatalog(db).List(ctx)
	if listErr != nil {
		// Existing telemetry DB without guard_models table yet: return curated defaults read-only
		if strings.Contains(strings.ToLower(listErr.Error()), "guard_models") {
			return guard.DefaultModels(), nil
		}
		return nil, listErr
	}
	if len(models) == 0 {
		return guard.DefaultModels(), nil
	}
	return models, nil
}

// RenderModelsTable formats and prints the models catalog as an ANSI-colored table.
func RenderModelsTable(models []*guard.Model, out io.Writer, useColor bool) {
	type rowData struct {
		id       string
		name     string
		family   string
		ram      string
		latency  string
		accuracy string
		status   string
		active   string
	}

	headers := []string{"MODEL", "FAMILY", "RAM REQ", "LATENCY (AVG/P95)", "ACCURACY (FP)", "STATUS", "ACTIVE"}
	rows := make([]rowData, 0, len(models))

	// Initial column widths from headers
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = len(h)
	}

	for _, m := range models {
		if m == nil {
			continue
		}
		displayName := fmt.Sprintf("%s (%s)", m.Name, m.ID)
		ramStr := fmt.Sprintf("%d MB", m.RAMRequiredMB)
		latStr := fmt.Sprintf("%.1fms / %.1fms", m.BenchmarkAvgLatencyMS, m.BenchmarkP95LatencyMS)
		accStr := fmt.Sprintf("%.1f%% (%.1f%%)", m.BenchmarkAccuracy*100, m.BenchmarkFPRate*100)
		statusStr := string(m.InstallStatus)
		activeStr := "NO"
		if m.IsActive {
			activeStr = "YES"
		}

		r := rowData{
			id:       m.ID,
			name:     displayName,
			family:   m.Family,
			ram:      ramStr,
			latency:  latStr,
			accuracy: accStr,
			status:   statusStr,
			active:   activeStr,
		}
		rows = append(rows, r)

		if len(r.name) > widths[0] {
			widths[0] = len(r.name)
		}
		if len(r.family) > widths[1] {
			widths[1] = len(r.family)
		}
		if len(r.ram) > widths[2] {
			widths[2] = len(r.ram)
		}
		if len(r.latency) > widths[3] {
			widths[3] = len(r.latency)
		}
		if len(r.accuracy) > widths[4] {
			widths[4] = len(r.accuracy)
		}
		if len(r.status) > widths[5] {
			widths[5] = len(r.status)
		}
		if len(r.active) > widths[6] {
			widths[6] = len(r.active)
		}
	}

	borderH := func(left, mid, cross, right string) string {
		var parts []string
		for _, w := range widths {
			parts = append(parts, strings.Repeat(mid, w+2))
		}
		return left + strings.Join(parts, cross) + right
	}

	borderColor := ""
	headerColor := ""
	reset := ""
	if useColor {
		borderColor = ansiCyan
		headerColor = ansiBoldWhite
		reset = ansiReset
	}

	// Top border
	fmt.Fprintf(out, "%s%s%s\n", borderColor, borderH("┌", "─", "┬", "┐"), reset)

	// Header row
	var headerCells []string
	for i, h := range headers {
		cell := fmt.Sprintf(" %-*s ", widths[i], h)
		if useColor {
			cell = fmt.Sprintf(" %s%-*s%s ", headerColor, widths[i], h, reset)
		}
		headerCells = append(headerCells, cell)
	}
	fmt.Fprintf(out, "%s│%s%s%s│%s\n", borderColor, reset, strings.Join(headerCells, borderColor+"│"+reset), borderColor, reset)

	// Header separator
	fmt.Fprintf(out, "%s%s%s\n", borderColor, borderH("├", "─", "┼", "┤"), reset)

	// Data rows
	for _, r := range rows {
		coloredStatus := r.status
		coloredActive := r.active
		coloredName := r.name

		if useColor {
			coloredName = fmt.Sprintf("%s%s%s", ansiBoldCyan, r.name, reset)
			switch r.status {
			case string(guard.InstallStatusInstalled):
				coloredStatus = fmt.Sprintf("%s%s%s", ansiBoldGreen, r.status, reset)
			case string(guard.InstallStatusInstalling):
				coloredStatus = fmt.Sprintf("%s%s%s", ansiYellow, r.status, reset)
			case string(guard.InstallStatusFailed):
				coloredStatus = fmt.Sprintf("%s%s%s", ansiBoldRed, r.status, reset)
			default:
				coloredStatus = fmt.Sprintf("%s%s%s", ansiDim, r.status, reset)
			}

			if r.active == "YES" {
				coloredActive = fmt.Sprintf("%s%s%s", ansiBoldGreen, r.active, reset)
			} else {
				coloredActive = fmt.Sprintf("%s%s%s", ansiDim, r.active, reset)
			}
		}

		c0 := fmt.Sprintf(" %s%s ", coloredName, strings.Repeat(" ", widths[0]-len(r.name)))
		c1 := fmt.Sprintf(" %-*s ", widths[1], r.family)
		c2 := fmt.Sprintf(" %-*s ", widths[2], r.ram)
		c3 := fmt.Sprintf(" %-*s ", widths[3], r.latency)
		c4 := fmt.Sprintf(" %-*s ", widths[4], r.accuracy)
		c5 := fmt.Sprintf(" %s%s ", coloredStatus, strings.Repeat(" ", widths[5]-len(r.status)))
		c6 := fmt.Sprintf(" %s%s ", coloredActive, strings.Repeat(" ", widths[6]-len(r.active)))

		cells := []string{c0, c1, c2, c3, c4, c5, c6}
		rowStr := fmt.Sprintf("%s│%s%s%s│%s", borderColor, reset, strings.Join(cells, borderColor+"│"+reset), borderColor, reset)
		fmt.Fprintln(out, rowStr)
	}

	// Bottom border
	fmt.Fprintf(out, "%s%s%s\n", borderColor, borderH("└", "─", "┴", "┘"), reset)
}

// executeGuardList implements the 'faradai guard list' command.
func executeGuardList(configPath string, out io.Writer) int {
	return executeGuardListWithStreams(configPath, out, out)
}

func executeGuardListWithStreams(configPath string, out, errOut io.Writer) int {
	if out == nil {
		out = os.Stdout
	}
	if errOut == nil {
		errOut = os.Stderr
	}
	cfg, _, cfgErr := loadCLIReadOnlyConfig(configPath)
	if cfgErr != nil {
		fmt.Fprintf(errOut, "Error: Failed to load config: %v\n", cfgErr)
		return 1
	}
	if cfg == nil {
		cfg = &config.Config{}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var models []*guard.Model

	// 1. Try querying running gateway admin REST endpoint first
	host := resolveAdminEndpointHost(cfg)
	adminPort := cfg.GetAdminPort()
	if target := net.JoinHostPort(host, strconv.Itoa(adminPort)); target != "" {
		m, gwErr := fetchModelsFromGatewayForConfig(ctx, cfg, adminScheme(cfg), host, adminPort)
		if gwErr == nil {
			if len(m) > 0 {
				models = m
			}
		} else {
			var httpErr *gatewayHTTPError
			if errors.As(gwErr, &httpErr) {
				fmt.Fprintf(errOut, "Error: %v\n", gwErr)
				return 1
			}
		}
	}

	// 2. If gateway is offline, read from embedded DuckDB read-only (zero-write)
	if len(models) == 0 {
		dbPath := cfg.GetTelemetryDBPath()
		m, err := fetchModelsFromDuckDBReadOnly(ctx, dbPath)
		if err != nil {
			fmt.Fprintf(errOut, "Error: unable to query DuckDB guard catalog (%v)\n", err)
			return 1
		}
		models = m
	}

	useColor := os.Getenv("NO_COLOR") == ""
	RenderModelsTable(models, out, useColor)
	return 0
}

func fetchGuardStatusFromGatewayForConfig(ctx context.Context, cfg *config.Config, scheme string, host string, port int, clients ...*http.Client) (*guard.ProcessStatus, error) {
	if scheme == "" {
		scheme = "http"
	}
	normalizedHost := normalizeGuardHost(host)
	endpoint := fmt.Sprintf("%s://%s/admin/guards/status", scheme, net.JoinHostPort(normalizedHost, strconv.Itoa(port)))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create guard status request: %w", err)
	}
	attachAdminBearerAuthForConfig(req, cfg)

	var client *http.Client
	if len(clients) > 0 && clients[0] != nil {
		client = clients[0]
	} else {
		client = newAdminHTTPClient(cfg, 500*time.Millisecond, true)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch guard status from gateway: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, &gatewayHTTPError{statusCode: resp.StatusCode, endpoint: endpoint}
	}

	var status guard.ProcessStatus
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxGuardAdminResponseBytes)).Decode(&status); err != nil {
		return nil, fmt.Errorf("decode guard status response: %w", err)
	}
	return &status, nil
}

// RenderGuardStatus formats and prints the active process status to out.
func RenderGuardStatus(status *guard.ProcessStatus, out io.Writer, useColor bool) {
	reset := ansiReset
	bold := ansiBold
	dim := ansiDim
	cyan := ansiBoldCyan
	green := ansiBoldGreen
	yellow := ansiYellow
	red := ansiBoldRed

	if !useColor {
		reset = ""
		bold = ""
		dim = ""
		cyan = ""
		green = ""
		yellow = ""
		red = ""
	}

	fmt.Fprintln(out)
	fmt.Fprintf(out, "%s╭────────────────────────────────────────────────────────────╮%s\n", cyan, reset)
	fmt.Fprintf(out, "%s│%s         %sFaradAiWire AI Guard Process Status%s              %s│%s\n", cyan, reset, bold, reset, cyan, reset)
	fmt.Fprintf(out, "%s╰────────────────────────────────────────────────────────────╯%s\n", cyan, reset)
	fmt.Fprintln(out)

	if status == nil || !status.Running {
		healthStr := "STOPPED"
		if status != nil && status.HealthStatus != "" {
			healthStr = status.HealthStatus
		}
		fmt.Fprintf(out, "  %sShield Mode%s    : %sL1 Static Rules Only (Fast Regex / Heuristics)%s\n", bold, reset, dim, reset)
		fmt.Fprintf(out, "  %sHealth Status%s  : %s%s%s\n", bold, reset, yellow, healthStr, reset)
		fmt.Fprintf(out, "  %sSubprocess%s     : %sInactive (No L2 AI Guard running)%s\n", bold, reset, dim, reset)
		fmt.Fprintln(out)
		fmt.Fprintf(out, "  %s💡 Hint:%s Run %sfaradaiwire guard list%s to inspect models or activate via admin console.\n", dim, reset, bold, reset)
		fmt.Fprintln(out)
		return
	}

	statusColor := green
	if status.HealthStatus == "DEGRADED" {
		statusColor = yellow
	} else if status.HealthStatus == "FAILED" {
		statusColor = red
	}

	modelID := status.ModelID
	if modelID == "" {
		modelID = "unknown"
	}

	uptimeStr := "n/a"
	if status.StartedAt != nil {
		uptime := time.Since(*status.StartedAt).Round(time.Second)
		uptimeStr = uptime.String()
	}

	fmt.Fprintf(out, "  %sShield Mode%s    : %sFail-Fast Cascade (L1 Heuristics + L2 AI Guard)%s\n", bold, reset, green, reset)
	fmt.Fprintf(out, "  %sHealth Status%s  : %s%s%s\n", bold, reset, statusColor, status.HealthStatus, reset)
	fmt.Fprintf(out, "  %sActive Model%s   : %s%s%s\n", bold, reset, cyan, modelID, reset)
	fmt.Fprintf(out, "  %sPID%s            : %s%d%s\n", bold, reset, bold, status.PID, reset)
	fmt.Fprintf(out, "  %sMemory (RSS)%s   : %s%.1f MB%s\n", bold, reset, bold, status.MemoryRSSMB, reset)
	fmt.Fprintf(out, "  %sUptime%s         : %s%s%s\n", bold, reset, dim, uptimeStr, reset)
	fmt.Fprintln(out)
}

// executeGuardStatus implements the 'faradai guard status' command.
func executeGuardStatus(configPath string, out io.Writer, client ...*http.Client) int {
	return executeGuardStatusWithStreams(configPath, out, out, client...)
}

func executeGuardStatusWithStreams(configPath string, out, errOut io.Writer, client ...*http.Client) int {
	if out == nil {
		out = os.Stdout
	}
	if errOut == nil {
		errOut = os.Stderr
	}
	cfg, _, cfgErr := loadCLIReadOnlyConfig(configPath)
	if cfgErr != nil {
		fmt.Fprintf(errOut, "Error: Failed to load config: %v\n", cfgErr)
		return 1
	}
	if cfg == nil {
		cfg = &config.Config{}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	host := resolveAdminEndpointHost(cfg)
	adminPort := cfg.GetAdminPort()

	useColor := os.Getenv("NO_COLOR") == ""

	status, err := fetchGuardStatusFromGatewayForConfig(ctx, cfg, adminScheme(cfg), host, adminPort, client...)
	if err != nil {
		var httpErr *gatewayHTTPError
		if errors.As(err, &httpErr) {
			fmt.Fprintf(errOut, "Error: %v\n", err)
			return 1
		}
		if !isConnRefusedErr(err) {
			fmt.Fprintf(errOut, "Error: failed to reach admin API at %s: %v\n", net.JoinHostPort(host, strconv.Itoa(adminPort)), err)
			return 1
		}
		dimStart, dimEnd := ansiDim, ansiReset
		if !useColor {
			dimStart, dimEnd = "", ""
		}
		fmt.Fprintf(out, "\n%sFaradAiWire is offline or admin API unreachable at %s.%s\n", dimStart, net.JoinHostPort(host, strconv.Itoa(adminPort)), dimEnd)
		// Render offline/stopped state
		RenderGuardStatus(&guard.ProcessStatus{
			Running:      false,
			HealthStatus: "STOPPED",
		}, out, useColor)
		return 0
	}

	RenderGuardStatus(status, out, useColor)
	return 0
}

// executeGuardInstall implements the 'faradai guard install <id>' command.
func executeGuardInstall(configPath string, modelID string, out io.Writer, client ...*http.Client) int {
	return executeGuardInstallWithStreams(configPath, modelID, out, out, client...)
}

func executeGuardInstallWithStreams(configPath string, modelID string, out, errOut io.Writer, client ...*http.Client) int {
	if out == nil {
		out = os.Stdout
	}
	if errOut == nil {
		errOut = os.Stderr
	}
	modelID = strings.TrimSpace(modelID)
	if modelID == "" {
		fmt.Fprintln(errOut, "Error: model ID is required")
		return 1
	}

	if err := pathguard.ValidateSafeIdentifier(modelID); err != nil {
		fmt.Fprintf(errOut, "Error: invalid model ID '%s': %v\n", modelID, err)
		return 1
	}

	cfg, _, cfgErr := loadCLIReadOnlyConfig(configPath)
	if cfgErr != nil {
		fmt.Fprintf(errOut, "Error: Failed to load config: %v\n", cfgErr)
		return 1
	}
	if cfg == nil {
		cfg = &config.Config{}
	}

	host := resolveAdminEndpointHost(cfg)
	adminPort := cfg.GetAdminPort()
	scheme := adminScheme(cfg)
	hostPort := net.JoinHostPort(host, strconv.Itoa(adminPort))
	escapedModelID := url.PathEscape(modelID)
	installURL := fmt.Sprintf("%s://%s/admin/guards/models/%s/install", scheme, hostPort, escapedModelID)

	var httpClient *http.Client
	if len(client) > 0 && client[0] != nil {
		httpClient = client[0]
	} else {
		httpClient = newAdminHTTPClient(cfg, 5*time.Second, false)
		defer httpClient.CloseIdleConnections()
	}

	sigCtx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()

	ctx, cancel := context.WithTimeout(sigCtx, 5*time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, installURL, nil)
	if err != nil {
		cancel()
		fmt.Fprintf(errOut, "Error: failed to construct install request: %v\n", err)
		return 1
	}
	attachAdminBearerAuthForConfig(req, cfg)
	authHeader := req.Header.Get("Authorization")
	resp, err := httpClient.Do(req)

	// If gateway responded
	if err != nil || resp == nil {
		cancel()
		if sigCtx.Err() != nil {
			fmt.Fprintln(errOut, "Error: installation aborted by signal")
			return 1
		}
	} else {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		cancel()
		if resp.StatusCode == http.StatusNotFound {
			fmt.Fprintf(errOut, "Error: model '%s' not found in catalog\n", modelID)
			return 1
		}
		if resp.StatusCode == http.StatusConflict {
			fmt.Fprintf(errOut, "Installation already in progress for model '%s'\n", modelID)
			return 1
		}
		if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK {
			fmt.Fprintf(errOut, "Error: gateway returned HTTP %d\n", resp.StatusCode)
			return 1
		}

		fmt.Fprintf(out, "Initiating installation for model '%s' via FaradAiWire...\n", modelID)

		// Poll progress
		progressURL := fmt.Sprintf("%s://%s/admin/guards/models/%s/progress", scheme, hostPort, escapedModelID)
		lastStep := ""
		deadline := time.Now().Add(5 * time.Minute)
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for time.Now().Before(deadline) {
			select {
			case <-sigCtx.Done():
				fmt.Fprintln(errOut, "Error: installation aborted by signal")
				return 1
			case <-ticker.C:
			}
			pCtx, pCancel := context.WithTimeout(sigCtx, 2*time.Second)
			pReq, pErr := http.NewRequestWithContext(pCtx, http.MethodGet, progressURL, nil)
			if pErr != nil {
				pCancel()
				continue
			}
			if authHeader != "" {
				pReq.Header.Set("Authorization", authHeader)
			}
			pResp, pErr := httpClient.Do(pReq)
			if pErr != nil {
				pCancel()
				continue
			}

			if pResp.StatusCode != http.StatusOK {
				rawErr, _ := io.ReadAll(io.LimitReader(pResp.Body, 1024))
				pResp.Body.Close()
				pCancel()
				if detail := extractGatewayErrorDetail(rawErr); detail != "" {
					fmt.Fprintf(errOut, "Error: progress check returned HTTP %d: %s\n", pResp.StatusCode, detail)
				} else {
					fmt.Fprintf(errOut, "Error: progress check returned HTTP %d\n", pResp.StatusCode)
				}
				return 1
			}

			var prog guard.InstallProgress
			pErr = json.NewDecoder(io.LimitReader(pResp.Body, maxGuardAdminResponseBytes)).Decode(&prog)
			_, _ = io.Copy(io.Discard, io.LimitReader(pResp.Body, 4096))
			pResp.Body.Close()
			pCancel()
			if pErr != nil {
				continue
			}

			if string(prog.Step) != lastStep {
				lastStep = string(prog.Step)
				if prog.Step != guard.StepCompleted && prog.Step != guard.StepFailed {
					fmt.Fprintf(out, "  [%s] %s (%.0f%%)\n", prog.Step, prog.Message, prog.Progress*100)
				}
			}

			if prog.Status == guard.InstallStatusInstalled || prog.Step == guard.StepCompleted {
				fmt.Fprintf(out, "Successfully installed model '%s'. Status is now INSTALLED.\n", modelID)
				return 0
			}
			if prog.Status == guard.InstallStatusFailed || prog.Step == guard.StepFailed {
				errMsg := strings.TrimSpace(prog.Error)
				if errMsg == "" {
					errMsg = "unknown error"
				}
				fmt.Fprintf(errOut, "Installation failed: %s\n", errMsg)
				return 1
			}
		}

		fmt.Fprintln(errOut, "Installation timed out waiting for progress completion")
		return 1
	}

	// Gateway unreachable: execute standalone direct installation via embedded DuckDB
	fmt.Fprintf(out, "FaradAiWire offline, executing standalone direct installation for '%s'...\n", modelID)
	dbPath := cfg.GetTelemetryDBPath()
	catalog, catErr := guard.OpenCatalog(dbPath)
	if catErr != nil {
		fmt.Fprintf(errOut, "Error: unable to open DuckDB catalog (%v)\n", catErr)
		return 1
	}
	defer catalog.Close()

	directCtx, directCancel := context.WithTimeout(sigCtx, 10*time.Minute)
	defer directCancel()

	if migErr := catalog.Migrate(directCtx); migErr != nil {
		fmt.Fprintf(errOut, "Error: unable to migrate DuckDB catalog (%v)\n", migErr)
		return 1
	}
	if seedErr := catalog.Seed(directCtx); seedErr != nil {
		fmt.Fprintf(errOut, "Error: unable to seed DuckDB catalog (%v)\n", seedErr)
		return 1
	}

	installer := guard.NewInstaller(guard.InstallerConfig{
		BaseDir: os.Getenv("FARADAI_WIRE_GUARDS_DIR"),
		Catalog: catalog,
	})
	if installErr := installer.Install(directCtx, modelID); installErr != nil {
		fmt.Fprintf(errOut, "Installation failed: %v\n", installErr)
		return 1
	}

	fmt.Fprintf(out, "Successfully installed model '%s'. Status is now INSTALLED.\n", modelID)
	return 0
}

// executeGuardUninstall implements the 'faradai guard uninstall <id>' command.
func executeGuardUninstall(configPath string, modelID string, out io.Writer, client ...*http.Client) int {
	return executeGuardUninstallWithStreams(configPath, modelID, out, out, client...)
}

func executeGuardUninstallWithStreams(configPath string, modelID string, out, errOut io.Writer, client ...*http.Client) int {
	if out == nil {
		out = os.Stdout
	}
	if errOut == nil {
		errOut = os.Stderr
	}
	modelID = strings.TrimSpace(modelID)
	if modelID == "" {
		fmt.Fprintln(errOut, "Error: model ID is required")
		return 1
	}
	if err := pathguard.ValidateSafeIdentifier(modelID); err != nil {
		fmt.Fprintf(errOut, "Error: invalid model ID '%s': %v\n", modelID, err)
		return 1
	}

	cfg, _, cfgErr := loadCLIReadOnlyConfig(configPath)
	if cfgErr != nil {
		fmt.Fprintf(errOut, "Error: Failed to load config: %v\n", cfgErr)
		return 1
	}
	if cfg == nil {
		cfg = &config.Config{}
	}

	host := resolveAdminEndpointHost(cfg)
	adminPort := cfg.GetAdminPort()
	scheme := adminScheme(cfg)
	deleteURL := fmt.Sprintf("%s://%s/admin/guards/models/%s", scheme, net.JoinHostPort(host, strconv.Itoa(adminPort)), url.PathEscape(modelID))

	var httpClient *http.Client
	if len(client) > 0 && client[0] != nil {
		httpClient = client[0]
	} else {
		httpClient = newAdminHTTPClient(cfg, 5*time.Second, true)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, deleteURL, nil)
	if err != nil {
		fmt.Fprintf(errOut, "Error: failed to construct uninstall request: %v\n", err)
		return 1
	}
	attachAdminBearerAuthForConfig(req, cfg)
	resp, err := httpClient.Do(req)

	// If gateway responded
	if err == nil && resp != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		cancel()
		if resp.StatusCode == http.StatusNotFound {
			fmt.Fprintf(errOut, "Error: model '%s' not found in catalog\n", modelID)
			return 1
		}
		if resp.StatusCode != http.StatusOK {
			fmt.Fprintf(errOut, "Error: gateway returned HTTP %d\n", resp.StatusCode)
			return 1
		}
		fmt.Fprintf(out, "Successfully uninstalled model '%s'. Purged model directory and reverted state to NOT_INSTALLED.\n", modelID)
		return 0
	}

	// Gateway unreachable: execute standalone direct uninstallation via embedded DuckDB
	fmt.Fprintf(out, "FaradAiWire offline, executing standalone direct uninstallation for '%s'...\n", modelID)
	dbPath := cfg.GetTelemetryDBPath()
	catalog, catErr := guard.OpenCatalog(dbPath)
	if catErr != nil {
		fmt.Fprintf(errOut, "Error: unable to open DuckDB catalog (%v)\n", catErr)
		return 1
	}
	defer catalog.Close()

	directCtx, directCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer directCancel()

	if migErr := catalog.Migrate(directCtx); migErr != nil {
		fmt.Fprintf(errOut, "Error: unable to migrate DuckDB catalog (%v)\n", migErr)
		return 1
	}
	if seedErr := catalog.Seed(directCtx); seedErr != nil {
		fmt.Fprintf(errOut, "Error: unable to seed DuckDB catalog (%v)\n", seedErr)
		return 1
	}

	installer := guard.NewInstaller(guard.InstallerConfig{
		BaseDir: os.Getenv("FARADAI_WIRE_GUARDS_DIR"),
		Catalog: catalog,
	})
	if unErr := installer.Uninstall(directCtx, modelID); unErr != nil {
		fmt.Fprintf(errOut, "Uninstall failed: %v\n", unErr)
		return 1
	}

	fmt.Fprintf(out, "Successfully uninstalled model '%s'. Purged model directory and reverted state to NOT_INSTALLED.\n", modelID)
	return 0
}

func printGuardUsage() {
	printGuardUsageTo(os.Stdout)
}
