package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/auth"
	"github.com/FaradAiLab/FaradAiWire/internal/config"
)

func blockRedirects(*http.Request, []*http.Request) error {
	return errors.New("redirects are disallowed on gateway connection")
}

var healthCheckHTTPClient = &http.Client{
	Timeout:       150 * time.Millisecond,
	CheckRedirect: blockRedirects,
}

func normalizeGatewayHost(host string) string {
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	switch h {
	case "", "0.0.0.0":
		return "127.0.0.1"
	case "::":
		return "::1"
	default:
		return h
	}
}

func parseConnectTarget(rawHost string, useTLS bool) (host string, scheme string, err error) {
	trimmed := strings.TrimSpace(rawHost)
	if trimmed == "" {
		if useTLS {
			return "127.0.0.1", "https", nil
		}
		return "127.0.0.1", "http", nil
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return "", "", fmt.Errorf("invalid --host %q: contains whitespace", rawHost)
	}

	scheme = "http"
	if useTLS {
		scheme = "https"
	}

	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		parsed, pErr := url.Parse(trimmed)
		if pErr != nil || parsed.Host == "" {
			return "", "", fmt.Errorf("invalid --host URL %q", rawHost)
		}
		if parsed.User != nil {
			return "", "", fmt.Errorf("invalid --host %q: must not embed credentials", rawHost)
		}
		if (parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" || parsed.Fragment != "" {
			return "", "", fmt.Errorf("invalid --host %q: must not include path or query", rawHost)
		}
		if parsed.Port() != "" {
			return "", "", fmt.Errorf("invalid --host %q: specify port via --port instead", rawHost)
		}
		if strings.EqualFold(parsed.Scheme, "https") {
			scheme = "https"
		}
		trimmed = parsed.Hostname()
	} else {
		if strings.Contains(trimmed, "://") || strings.ContainsAny(trimmed, "/?#") {
			return "", "", fmt.Errorf("invalid --host %q: unsupported scheme or path", rawHost)
		}
		if _, _, splitErr := net.SplitHostPort(trimmed); splitErr == nil {
			return "", "", fmt.Errorf("invalid --host %q: specify port via --port instead", rawHost)
		}
	}

	unbracketed := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(trimmed), "]"), "[")
	if unbracketed == "" || unbracketed == "0.0.0.0" || unbracketed == "::" {
		return "", "", fmt.Errorf("invalid --host %q: unspecified bind address cannot be used as an outbound target", rawHost)
	}

	return normalizeGatewayHost(trimmed), scheme, nil
}

// isTrustedHTTPTarget reports whether host is safe for plaintext HTTP bearer transport
// without TLS (loopback, RFC1918/ULA private container networks, single-label internal DNS,
// .internal/.localhost hostnames, or explicit FARADAI_WIRE_ALLOW_INSECURE_HTTP=true).
func isTrustedHTTPTarget(host string) bool {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("FARADAI_WIRE_ALLOW_INSECURE_HTTP")), "true") {
		return true
	}
	if isStrictLoopbackHost(host) {
		return true
	}
	h := strings.Trim(strings.TrimSpace(host), "[]")
	h = strings.TrimSuffix(h, ".")
	if h == "" || h == "0.0.0.0" || h == "::" {
		return false
	}
	if ip := net.ParseIP(h); ip != nil {
		// Explicitly exclude link-local / cloud metadata (169.254.0.0/16, fe80::/10)
		return ip.IsPrivate() || ip.IsLoopback()
	}
	lower := strings.ToLower(h)
	if !strings.Contains(lower, ".") {
		return true
	}
	return strings.HasSuffix(lower, ".internal") ||
		strings.HasSuffix(lower, ".localhost")
}

func resolveDefaultConnectPort() int {
	return resolveDefaultConnectPortWithErr(nil)
}

func resolveDefaultConnectPortWithErr(errOut io.Writer) int {
	cfg, _, err := loadCLIHomeOnlyReadOnlyConfig()
	if err != nil && errOut != nil {
		fmt.Fprintf(errOut, "[faradaiwire connect] warning: ignoring unreadable home config: %v\n", err)
	}
	if err == nil && cfg != nil {
		return cfg.GetListenPort()
	}
	return (&config.Config{}).GetListenPort()
}

type connectOptions struct {
	profile string
	host    string
	port    int
	token   string
	noSpawn bool
	useTLS  bool
	in      io.Reader
	out     io.Writer
	errOut  io.Writer
}

// executeConnect establishes a thin stdio-to-HTTP/SSE bridge to the FaradAiWire gateway daemon.
// It binds no ports, acquires no locks, and auto-spawns the daemon detachedly if offline.
func executeConnect(profile string, host string, port int, token string, noSpawn bool, in io.Reader, out io.Writer) int {
	return executeConnectWithOptions(connectOptions{
		profile: profile,
		host:    host,
		port:    port,
		token:   token,
		noSpawn: noSpawn,
		in:      in,
		out:     out,
		errOut:  os.Stderr,
	})
}

func executeConnectWithOptions(opts connectOptions) int {
	errOut := opts.errOut
	if errOut == nil {
		errOut = os.Stderr
	}
	// Only override the process-global default logger for real CLI execution (stderr)
	// so parallel tests using in-memory buffers do not race on slog.SetDefault.
	if opts.errOut == nil || opts.errOut == os.Stderr {
		slog.SetDefault(buildRuntimeLogger(&config.Config{Mode: "stdio"}, errOut, errOut))
	}

	profile := strings.TrimSpace(opts.profile)
	if profile == "" {
		profile = "default"
	}

	host, scheme, targetErr := parseConnectTarget(opts.host, opts.useTLS)
	if targetErr != nil {
		fmt.Fprintf(errOut, "Error: %v\n", targetErr)
		return 1
	}

	port := opts.port
	if port <= 0 {
		port = resolveDefaultConnectPortWithErr(errOut)
	}

	ctx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()

	// 1. Healthcheck to verify if daemon is active
	if !isDaemonHealthyContext(ctx, scheme, host, port) {
		if !isStrictLoopbackHost(host) {
			fmt.Fprintf(errOut, "Error: remote FaradAiWire gateway is unreachable at %s://%s\n", scheme, net.JoinHostPort(host, strconv.Itoa(port)))
			return 1
		}
		if opts.noSpawn {
			fmt.Fprintf(errOut, "Error: FaradAiWire daemon is not running on %s\n", net.JoinHostPort(host, strconv.Itoa(port)))
			return 1
		}

		if err := spawnDetachedDaemonWithWriter(ctx, host, port, errOut); err != nil {
			fmt.Fprintf(errOut, "Error: Failed to auto-spawn FaradAiWire daemon: %v\n", err)
			return 1
		}
	}

	// 2. Resolve token if not explicitly provided
	token := opts.token
	if token == "" {
		var tokErr error
		token, tokErr = resolveActiveTokenWithErr(profile, host, errOut)
		if tokErr != nil {
			fmt.Fprintf(errOut, "Error: %v\n", tokErr)
			return 1
		}
	}
	if token != "" && scheme != "https" && !isTrustedHTTPTarget(host) {
		fmt.Fprintf(errOut, "Error: refusing to send bearer token over unencrypted http:// to untrusted non-loopback host %q (use --tls or set FARADAI_WIRE_ALLOW_INSECURE_HTTP=true to override)\n", host)
		return 1
	}

	// 3. Run the stdio <-> SSE bidirectional bridge
	err := runBridgeWithOptions(ctx, bridgeOptions{
		profile: profile,
		scheme:  scheme,
		host:    host,
		port:    port,
		token:   token,
		in:      opts.in,
		out:     opts.out,
		errOut:  errOut,
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(errOut, "Bridge error: %v\n", err)
		return 1
	}

	return 0
}

func isDaemonHealthy(host string, port int) bool {
	return isDaemonHealthyContext(context.Background(), "http", host, port)
}

func isDaemonHealthyContext(ctx context.Context, scheme, host string, port int) bool {
	if scheme == "" {
		scheme = "http"
	}
	target := net.JoinHostPort(normalizeGatewayHost(host), strconv.Itoa(port))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+target+"/health", nil)
	if err != nil {
		return false
	}
	resp, err := healthCheckHTTPClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
	return resp.StatusCode == http.StatusOK
}

type detachedDaemonOptions struct {
	binPath string
	homeDir string
	host    string
	port    int
	logFile *os.File
	errOut  io.Writer
}

// buildDetachedDaemonCmd constructs the detached `faradaiwire run` command pinned to homeDir
// so auto-spawned daemons do not inherit an IDE workspace working directory or ./config.yaml.
func buildDetachedDaemonCmd(opts detachedDaemonOptions) *exec.Cmd {
	errOut := opts.errOut
	if errOut == nil {
		errOut = os.Stderr
	}

	args := []string{"run"}
	if h := normalizeGatewayHost(opts.host); h != "" {
		args = append(args, "-host", h)
	}
	if opts.port > 0 {
		args = append(args, "-port", strconv.Itoa(opts.port))
	}
	cmd := exec.Command(opts.binPath, args...)
	if opts.homeDir == "" {
		fmt.Fprintln(errOut, "[faradaiwire connect] warning: home directory is empty; daemon inheriting current working directory")
	} else if info, err := os.Stat(opts.homeDir); err != nil {
		fmt.Fprintf(errOut, "[faradaiwire connect] warning: home directory %q unavailable (%v); daemon inheriting current working directory\n", opts.homeDir, err)
	} else if !info.IsDir() {
		fmt.Fprintf(errOut, "[faradaiwire connect] warning: home directory %q is not a directory; daemon inheriting current working directory\n", opts.homeDir)
	} else {
		cmd.Dir = opts.homeDir
	}
	if opts.logFile != nil {
		// Strict stdout/stderr redirection: prevent ANY logs/banners from corrupting IDE stdio stream
		cmd.Stdout = opts.logFile
		cmd.Stderr = opts.logFile
	}

	// Detach process group so closing IDE doesn't kill shared daemon
	configureDetachedDaemon(cmd)
	return cmd
}

func spawnDetachedDaemon(ctx context.Context, host string, port int) error {
	return spawnDetachedDaemonWithWriter(ctx, host, port, os.Stderr)
}

func spawnDetachedDaemonWithWriter(ctx context.Context, host string, port int, errOut io.Writer) error {
	if errOut == nil {
		errOut = os.Stderr
	}
	binPath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable path: %w", err)
	}

	// Ensure logs directory exists without polluting workspace CWD
	homeDir := config.DefaultFaradAiWireDir()
	logsDir := filepath.Join(homeDir, "logs")
	if err := os.MkdirAll(logsDir, 0700); err != nil {
		fallbackLogsDir, mkErr := os.MkdirTemp("", "faradaiwire-logs-*")
		if mkErr != nil {
			return fmt.Errorf("create logs dir %q (%w) and temp fallback (%w)", logsDir, err, mkErr)
		}
		fmt.Fprintf(errOut, "[faradaiwire connect] warning: failed to create logs dir %q (%v); falling back to %q\n", logsDir, err, fallbackLogsDir)
		logsDir = fallbackLogsDir
	}

	logFilePath := filepath.Join(logsDir, "daemon.log")
	// Enforce 0600 permissions to protect daemon log files containing connection info
	logFile, err := os.OpenFile(logFilePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("open daemon log file '%s': %w", logFilePath, err)
	}

	cmd := buildDetachedDaemonCmd(detachedDaemonOptions{
		binPath: binPath,
		homeDir: homeDir,
		host:    host,
		port:    port,
		logFile: logFile,
		errOut:  errOut,
	})

	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return fmt.Errorf("start detached daemon: %w", err)
	}

	_ = logFile.Close()
	// Reap daemon asynchronously if it exits while connect stays open so no zombie accumulates
	go func() {
		_ = cmd.Wait()
	}()

	// Poll healthcheck up to 3000ms with 100ms intervals respecting context cancellation
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.Now().Add(3 * time.Second)

	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if isDaemonHealthyContext(ctx, "http", host, port) {
				return nil
			}
		}
	}

	return fmt.Errorf("daemon failed to respond to /health on %s within 3s (inspect %s)", net.JoinHostPort(normalizeGatewayHost(host), strconv.Itoa(port)), logFilePath)
}

func resolveActiveToken(profile, host string) (string, error) {
	return resolveActiveTokenWithErr(profile, host, nil)
}

func resolveActiveTokenWithErr(profile, host string, errOut io.Writer) (string, error) {
	envTok := strings.TrimSpace(os.Getenv("AGENT_API_KEY"))

	// Remote hosts must NEVER read or auto-provision keys from the local workstation keystore.
	if !isStrictLoopbackHost(host) {
		if envTok != "" {
			return envTok, nil
		}
		return "", fmt.Errorf("no Agent ingress API key configured for remote host %q; pass --token <AGENT_API_KEY> or set AGENT_API_KEY", host)
	}

	cfg, _, cfgErr := loadCLIHomeOnlyReadOnlyConfig()
	if cfgErr != nil && errOut != nil {
		fmt.Fprintf(errOut, "[faradaiwire connect] warning: ignoring unreadable home config: %v\n", cfgErr)
	}
	if cfg == nil {
		cfg = &config.Config{}
	}
	keyStorePath := cfg.GetAPIKeysPath()
	ks, ksErr := auth.NewFileKeyStore(keyStorePath)

	if envTok != "" {
		isLocalAdmin := false
		if ks != nil {
			if rec, ok := ks.ValidateKeyWithoutUsage(envTok); ok && rec != nil && auth.IsAdminRole(rec.Role) {
				isLocalAdmin = true
			}
		}
		if !isLocalAdmin {
			return envTok, nil
		}
	}

	if ksErr != nil {
		if _, statErr := os.Stat(keyStorePath); statErr == nil {
			return "", fmt.Errorf("load keystore %s: %w", keyStorePath, ksErr)
		}
		return "", fmt.Errorf("open keystore %s: %w", keyStorePath, ksErr)
	}

	if ks != nil {
		keys := ks.ListKeys()
		sort.Slice(keys, func(i, j int) bool {
			if !keys[i].CreatedAt.Equal(keys[j].CreatedAt) {
				return keys[i].CreatedAt.After(keys[j].CreatedAt)
			}
			return keys[i].ID < keys[j].ID
		})

		for _, k := range keys {
			if k != nil && !k.Revoked && k.RawKey != "" && !auth.IsAdminRole(k.Role) && strings.EqualFold(k.AgentName, profile) {
				return k.RawKey, nil
			}
		}
		for _, k := range keys {
			if k != nil && !k.Revoked && k.RawKey != "" && !auth.IsAdminRole(k.Role) && k.AgentName == "*" {
				return k.RawKey, nil
			}
		}

		rawTok, _, genErr := ks.GenerateKey("connect-"+profile, auth.DefaultIngressRole, profile)
		if genErr != nil {
			return "", fmt.Errorf("auto-provision Agent ingress key: %w", genErr)
		}
		return rawTok, nil
	}

	return "", nil
}

func extractGatewayErrorDetail(raw []byte) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ""
	}
	var payload struct {
		Message string `json:"message"`
		Error   string `json:"error"`
	}
	if json.Unmarshal(trimmed, &payload) == nil {
		if msg := strings.Join(strings.Fields(payload.Message), " "); msg != "" {
			return msg
		}
		if errStr := strings.Join(strings.Fields(payload.Error), " "); errStr != "" {
			return errStr
		}
	}
	return strings.Join(strings.Fields(string(trimmed)), " ")
}

type bridgeOptions struct {
	profile string
	scheme  string
	host    string
	port    int
	token   string
	in      io.Reader
	out     io.Writer
	errOut  io.Writer
}

func runBridge(ctx context.Context, profile, host string, port int, token string, in io.Reader, out io.Writer) error {
	return runBridgeWithOptions(ctx, bridgeOptions{
		profile: profile,
		scheme:  "http",
		host:    host,
		port:    port,
		token:   token,
		in:      in,
		out:     out,
		errOut:  os.Stderr,
	})
}

const maxSSEEventBytes = 10 << 20

var errSSEFrameTooLarge = errors.New("SSE frame exceeds maximum allowed 10MiB size")

func readBoundedLine(r *bufio.Reader, maxBytes int) (string, error) {
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(buf)+len(frag) > maxBytes {
			return "", errSSEFrameTooLarge
		}
		if len(buf) == 0 && !errors.Is(err, bufio.ErrBufferFull) {
			return string(frag), err
		}
		buf = append(buf, frag...)
		if !errors.Is(err, bufio.ErrBufferFull) {
			return string(buf), err
		}
	}
}

func runBridgeWithOptions(ctx context.Context, opts bridgeOptions) error {
	in := opts.in
	if in == nil {
		in = os.Stdin
	}
	out := opts.out
	if out == nil {
		out = os.Stdout
	}
	errOut := opts.errOut
	if errOut == nil {
		errOut = os.Stderr
	}
	scheme := strings.ToLower(strings.TrimSpace(opts.scheme))
	if scheme == "" {
		scheme = "http"
	}
	host := normalizeGatewayHost(opts.host)
	token := opts.token
	if token != "" && scheme != "https" && !isTrustedHTTPTarget(host) {
		return fmt.Errorf("refusing to send bearer token over unencrypted http:// to untrusted non-loopback host %q (use --tls or set FARADAI_WIRE_ALLOW_INSECURE_HTTP=true to override)", host)
	}

	bridgeCtx, bridgeCancel := context.WithCancel(ctx)
	var (
		ioMu          sync.Mutex
		ioClosed      bool
		sseDone       chan struct{}
		closerDone    chan struct{}
		resp          *http.Response
		postTransport *http.Transport
	)
	var shutdownOnce sync.Once
	shutdownBridge := func() {
		shutdownOnce.Do(func() {
			bridgeCancel()
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			if closerDone != nil {
				<-closerDone
			}
			if sseDone != nil {
				<-sseDone
			}
			if postTransport != nil {
				postTransport.CloseIdleConnections()
			}
			ioMu.Lock()
			ioClosed = true
			ioMu.Unlock()
		})
	}
	defer shutdownBridge()

	hostPort := net.JoinHostPort(host, strconv.Itoa(opts.port))
	baseURLStr := scheme + "://" + hostPort
	sseURL := fmt.Sprintf("%s/sse/%s", baseURLStr, url.PathEscape(opts.profile))
	req, err := http.NewRequestWithContext(bridgeCtx, http.MethodGet, sseURL, nil)
	if err != nil {
		return fmt.Errorf("create SSE request: %w", err)
	}

	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-cache")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	sseClient := &http.Client{
		Timeout:       0,
		CheckRedirect: blockRedirects,
	}
	resp, err = sseClient.Do(req)
	if err != nil {
		return fmt.Errorf("connect to gateway SSE: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		if detail := extractGatewayErrorDetail(rawBody); detail != "" {
			return fmt.Errorf("gateway returned HTTP %d on %s: %s", resp.StatusCode, sseURL, detail)
		}
		return fmt.Errorf("gateway returned HTTP %d on %s", resp.StatusCode, sseURL)
	}

	// Guarantee that closing the response unblocks any blocking read when bridgeCtx cancels.
	closerDone = make(chan struct{})
	go func() {
		defer close(closerDone)
		<-bridgeCtx.Done()
		_ = resp.Body.Close()
	}()

	writeOutputRaw := func(raw []byte) error {
		ioMu.Lock()
		defer ioMu.Unlock()
		if ioClosed {
			return bridgeCtx.Err()
		}
		if _, wErr := out.Write(raw); wErr != nil {
			return wErr
		}
		if flusher, ok := out.(interface{ Flush() error }); ok {
			if fErr := flusher.Flush(); fErr != nil {
				return fErr
			}
		}
		return nil
	}
	writeOutputLine := func(line string) error {
		ioMu.Lock()
		defer ioMu.Unlock()
		if ioClosed {
			return bridgeCtx.Err()
		}
		if _, wErr := fmt.Fprintln(out, line); wErr != nil {
			return wErr
		}
		if flusher, ok := out.(interface{ Flush() error }); ok {
			if fErr := flusher.Flush(); fErr != nil {
				return fErr
			}
		}
		return nil
	}
	writeErrf := func(format string, args ...any) {
		ioMu.Lock()
		defer ioMu.Unlock()
		if ioClosed {
			return
		}
		_, _ = fmt.Fprintf(errOut, format, args...)
	}

	reader := bufio.NewReaderSize(resp.Body, 64*1024)
	endpointCh := make(chan string, 1)
	errCh := make(chan error, 4)
	sendErrOnce := func(sendErr error) {
		select {
		case errCh <- sendErr:
		default:
		}
		bridgeCancel()
	}
	sseDone = make(chan struct{})

	// Goroutine 1: Read SSE stream, assemble multi-line data events, and write messages to out.
	go func() {
		defer close(sseDone)
		var currentEvent string
		var dataLines []string
		var eventBytes int

		dispatchEvent := func() error {
			if len(dataLines) == 0 {
				currentEvent = ""
				eventBytes = 0
				return nil
			}
			payload := strings.Join(dataLines, "\n")
			ev := currentEvent
			currentEvent = ""
			clear(dataLines)
			dataLines = dataLines[:0]
			eventBytes = 0

			if ev == "endpoint" {
				select {
				case endpointCh <- payload:
				default:
				}
			} else if ev == "shutdown" {
				// Internal gateway shutdown notification must not pollute JSON-RPC stdout
			} else if ev == "message" || (ev == "" && strings.HasPrefix(payload, "{")) {
				if wErr := writeOutputLine(payload); wErr != nil {
					return fmt.Errorf("write stdout: %w", wErr)
				}
			}
			return nil
		}

		processLine := func(raw string) error {
			trimmed := strings.TrimRight(raw, "\r\n")
			if trimmed == "" {
				return dispatchEvent()
			}
			if strings.HasPrefix(trimmed, ":") {
				return nil
			}
			if strings.HasPrefix(trimmed, "event:") {
				currentEvent = strings.TrimSpace(strings.TrimPrefix(trimmed, "event:"))
			} else if strings.HasPrefix(trimmed, "data:") {
				val := strings.TrimPrefix(trimmed, "data:")
				val = strings.TrimPrefix(val, " ")
				addedBytes := len(val)
				if len(dataLines) > 0 {
					addedBytes++
				}
				if eventBytes+addedBytes > maxSSEEventBytes {
					return errSSEFrameTooLarge
				}
				eventBytes += addedBytes
				dataLines = append(dataLines, val)
			}
			return nil
		}

		for {
			line, readErr := readBoundedLine(reader, maxSSEEventBytes)
			if len(line) > 0 {
				if pErr := processLine(line); pErr != nil {
					sendErrOnce(pErr)
					return
				}
			}
			if readErr != nil {
				if errors.Is(readErr, io.EOF) && len(dataLines) > 0 {
					if pErr := dispatchEvent(); pErr != nil {
						sendErrOnce(pErr)
						return
					}
				}
				if bridgeCtx.Err() == nil {
					sendErrOnce(readErr)
				}
				return
			}
		}
	}()

	// Wait for the "event: endpoint" handshake
	var postURLStr string
	select {
	case <-bridgeCtx.Done():
		return bridgeCtx.Err()
	case err := <-errCh:
		return fmt.Errorf("error reading initial SSE handshake: %w", err)
	case endpoint := <-endpointCh:
		base, parseErr := url.Parse(baseURLStr)
		if parseErr != nil {
			return fmt.Errorf("invalid gateway base URL %q: %w", baseURLStr, parseErr)
		}
		rel, err := url.Parse(endpoint)
		if err != nil {
			return fmt.Errorf("invalid endpoint URL '%s': %w", endpoint, err)
		}
		resolved := base.ResolveReference(rel)
		if resolved.User != nil {
			return errors.New("SSRF attempt detected: endpoint URL must not embed credentials")
		}
		// Security: Prevent SSRF / token exfiltration by strictly validating host and scheme
		if resolved.Host != base.Host || resolved.Scheme != base.Scheme {
			return fmt.Errorf("SSRF attempt detected: endpoint host '%s' must match gateway host '%s'", resolved.Host, base.Host)
		}
		postURLStr = resolved.String()
	case <-time.After(5 * time.Second):
		return errors.New("timed out waiting for SSE 'event: endpoint'")
	}

	// Setup dedicated connection-pooled HTTP client with HITL-safe per-request deadlines.
	// Default 660s covers the maximum guard.hitl_timeout_sec (600s) plus 60s buffer.
	const (
		maxConcurrentConnectPOSTs = 16
		defaultConnectPOSTTimeout = 660 * time.Second
	)
	postTimeout := defaultConnectPOSTTimeout
	if raw := strings.TrimSpace(os.Getenv("FARADAI_WIRE_CONNECT_TIMEOUT_SEC")); raw != "" {
		if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
			postTimeout = time.Duration(secs) * time.Second
		}
	}

	if baseTr, ok := http.DefaultTransport.(*http.Transport); ok && baseTr != nil {
		postTransport = baseTr.Clone()
	} else {
		postTransport = &http.Transport{}
	}
	postTransport.MaxIdleConnsPerHost = 16
	postTransport.IdleConnTimeout = 90 * time.Second
	postClient := &http.Client{
		Transport:     postTransport,
		Timeout:       0,
		CheckRedirect: blockRedirects,
	}

	// Goroutine 2: Read host stdin line by line and dispatch POSTs concurrently (bounded worker pool)
	// so elicitation/create responses are never blocked behind an in-flight tools/call POST.
	stdinScanner := bufio.NewScanner(in)
	// Support up to 10MB token size for large MCP write_file/schema payloads
	stdinScanner.Buffer(make([]byte, 64*1024), 10*1024*1024)
	stdinDone := make(chan struct{})
	postSem := make(chan struct{}, maxConcurrentConnectPOSTs)
	var postWg sync.WaitGroup

	dispatchPost := func(payload []byte) {
		defer func() {
			<-postSem
			postWg.Done()
		}()
		if bridgeCtx.Err() != nil {
			return
		}

		reqCtx, reqCancel := context.WithTimeout(bridgeCtx, postTimeout)
		defer reqCancel()

		pReq, pErr := http.NewRequestWithContext(reqCtx, http.MethodPost, postURLStr, bytes.NewReader(payload))
		if pErr != nil {
			writeErrf("[faradaiwire connect] failed to construct POST request: %v\n", pErr)
			return
		}
		pReq.Header.Set("Content-Type", "application/json")
		if token != "" {
			pReq.Header.Set("Authorization", "Bearer "+token)
		}

		pResp, pErr := postClient.Do(pReq)
		if pErr != nil {
			if bridgeCtx.Err() != nil {
				return
			}
			writeErrf("[faradaiwire connect] gateway POST error: %v\n", pErr)
			return
		}

		ct := strings.ToLower(pResp.Header.Get("Content-Type"))
		if pResp.StatusCode == http.StatusUnauthorized || pResp.StatusCode == http.StatusForbidden {
			_, _ = io.Copy(io.Discard, io.LimitReader(pResp.Body, 4096))
			_ = pResp.Body.Close()
			sendErrOnce(fmt.Errorf("gateway rejected POST message with HTTP %d", pResp.StatusCode))
			return
		}
		if pResp.StatusCode >= http.StatusOK && pResp.StatusCode < http.StatusMultipleChoices && strings.Contains(ct, "application/json") {
			rawBody, readErr := io.ReadAll(io.LimitReader(pResp.Body, maxSSEEventBytes))
			_ = pResp.Body.Close()
			if readErr != nil {
				writeErrf("[faradaiwire connect] failed to read gateway JSON response: %v\n", readErr)
				return
			}
			trimmedBody := bytes.TrimSpace(rawBody)
			if len(trimmedBody) > 0 && (trimmedBody[0] == '{' || trimmedBody[0] == '[') {
				var compact bytes.Buffer
				compact.Grow(len(trimmedBody) + 1)
				if cErr := json.Compact(&compact, trimmedBody); cErr == nil {
					compact.WriteByte('\n')
					if wErr := writeOutputRaw(compact.Bytes()); wErr != nil {
						if bridgeCtx.Err() == nil {
							sendErrOnce(fmt.Errorf("write stdout: %w", wErr))
						}
						return
					}
				} else {
					writeErrf("[faradaiwire connect] invalid JSON response from gateway: %v\n", cErr)
				}
			}
		} else {
			if pResp.StatusCode >= http.StatusBadRequest {
				rawErrBody, _ := io.ReadAll(io.LimitReader(pResp.Body, 4096))
				if detail := extractGatewayErrorDetail(rawErrBody); detail != "" {
					writeErrf("[faradaiwire connect] gateway POST returned HTTP %d: %s\n", pResp.StatusCode, detail)
				} else {
					writeErrf("[faradaiwire connect] gateway POST returned HTTP %d\n", pResp.StatusCode)
				}
			} else {
				_, _ = io.Copy(io.Discard, io.LimitReader(pResp.Body, 4096))
			}
			_ = pResp.Body.Close()
		}
	}

	go func() {
		defer close(stdinDone)
	stdinLoop:
		for stdinScanner.Scan() {
			if bridgeCtx.Err() != nil {
				break stdinLoop
			}
			line := stdinScanner.Bytes()
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}
			payload := append([]byte(nil), line...)
			select {
			case <-bridgeCtx.Done():
				break stdinLoop
			case postSem <- struct{}{}:
				postWg.Add(1)
				go dispatchPost(payload)
			}
		}
		if scanErr := stdinScanner.Err(); scanErr != nil {
			if bridgeCtx.Err() == nil {
				sendErrOnce(scanErr)
			}
		}
		postWg.Wait()
	}()

	select {
	case <-bridgeCtx.Done():
		return bridgeCtx.Err()
	case err := <-errCh:
		return err
	case <-stdinDone:
		select {
		case err := <-errCh:
			return err
		default:
			return nil
		}
	}
}
