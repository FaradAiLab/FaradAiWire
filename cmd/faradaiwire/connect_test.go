package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/auth"
)

func TestIsDaemonHealthy(t *testing.T) {
	t.Parallel()

	// 1. Healthy server
	tsHealthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer tsHealthy.Close()

	u, _ := url.Parse(tsHealthy.URL)
	h, pStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(pStr)

	if !isDaemonHealthy(h, port) {
		t.Errorf("expected isDaemonHealthy=true for healthy server")
	}

	// 2. Dead port
	if isDaemonHealthy("127.0.0.1", 59999) {
		t.Errorf("expected isDaemonHealthy=false for dead port")
	}
}

func TestRunBridge_BidirectionalRelay(t *testing.T) {
	t.Parallel()

	receivedPost := make(chan string, 1)

	// Mock SSE server
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/sse/test-profile" {
			w.Header().Set("Content-Type", "text/event-stream")
			flusher, ok := w.(http.Flusher)
			if !ok {
				http.Error(w, "no flush", http.StatusInternalServerError)
				return
			}

			// Send endpoint handshake
			fmt.Fprintf(w, "event: endpoint\ndata: /message?sessionId=sess-123\n\n")
			flusher.Flush()

			// Send a mock MCP message
			fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"status\":\"ok\"}}\n\n")
			flusher.Flush()

			// Keep open briefly
			time.Sleep(200 * time.Millisecond)
			return
		}

		if strings.HasPrefix(r.URL.Path, "/message") {
			buf := new(bytes.Buffer)
			_, _ = buf.ReadFrom(r.Body)
			receivedPost <- buf.String()
			w.WriteHeader(http.StatusAccepted)
			return
		}

		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	u, _ := url.Parse(ts.URL)
	h, pStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(pStr)

	inBuf := bytes.NewBufferString("{\"jsonrpc\":\"2.0\",\"method\":\"tools/list\",\"id\":1}\n")
	outBuf := new(bytes.Buffer)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	err := runBridge(ctx, "test-profile", h, port, "test-token", inBuf, outBuf)
	if err != nil && err != context.DeadlineExceeded && err != context.Canceled {
		t.Fatalf("runBridge error: %v", err)
	}

	// Verify incoming SSE message was written to stdout
	outStr := outBuf.String()
	if !strings.Contains(outStr, `{"jsonrpc":"2.0","id":1,"result":{"status":"ok"}}`) {
		t.Errorf("expected JSON-RPC response in out buffer, got: %s", outStr)
	}

	// Verify stdin line was POSTed to /message
	select {
	case posted := <-receivedPost:
		if !strings.Contains(posted, "tools/list") {
			t.Errorf("expected posted payload to contain 'tools/list', got: %s", posted)
		}
	case <-time.After(500 * time.Millisecond):
		t.Errorf("timed out waiting for POST request to be received")
	}
}

func TestRunBridge_SSRF_Rejected(t *testing.T) {
	t.Parallel()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/sse/") {
			w.Header().Set("Content-Type", "text/event-stream")
			if f, ok := w.(http.Flusher); ok {
				// Attacker tries to redirect endpoint to external target
				fmt.Fprintf(w, "event: endpoint\ndata: http://attacker.com/steal?token=123\n\n")
				f.Flush()
			}
		}
	}))
	defer ts.Close()

	u, _ := url.Parse(ts.URL)
	h, pStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(pStr)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	err := runBridge(ctx, "test-profile", h, port, "token", strings.NewReader(""), &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "SSRF attempt detected") {
		t.Fatalf("expected SSRF error, got: %v", err)
	}
}

func TestConfigureDetachedDaemon(t *testing.T) {
	t.Parallel()

	// Nil safety check
	configureDetachedDaemon(nil)

	cmd := exec.Command("faradaiwire", "run")
	configureDetachedDaemon(cmd)
	if cmd.SysProcAttr == nil {
		t.Fatal("expected configureDetachedDaemon to initialize SysProcAttr")
	}
}

func TestBuildDetachedDaemonCmd(t *testing.T) {
	t.Parallel()

	validDir := t.TempDir()
	filePath := filepath.Join(validDir, "not-a-dir")
	if err := os.WriteFile(filePath, []byte("x"), 0600); err != nil {
		t.Fatalf("write temp file: %v", err)
	}
	logFile, err := os.CreateTemp(validDir, "daemon-*.log")
	if err != nil {
		t.Fatalf("create temp log file: %v", err)
	}
	t.Cleanup(func() {
		_ = logFile.Close()
	})

	tests := []struct {
		name               string
		opts               detachedDaemonOptions
		wantDir            string
		wantArgs           []string
		wantLogWired       bool
		wantErrOutContains string
	}{
		{
			name: "valid homeDir pins cmd.Dir and normalizes 0.0.0.0",
			opts: detachedDaemonOptions{
				binPath: "/usr/local/bin/faradaiwire",
				homeDir: validDir,
				host:    "0.0.0.0",
				port:    8090,
			},
			wantDir:  validDir,
			wantArgs: []string{"/usr/local/bin/faradaiwire", "run", "-host", "127.0.0.1", "-port", "8090"},
		},
		{
			name: "empty homeDir warns and leaves cmd.Dir empty",
			opts: detachedDaemonOptions{
				binPath: "/usr/local/bin/faradaiwire",
				homeDir: "",
				host:    "127.0.0.1",
				port:    8090,
			},
			wantDir:            "",
			wantArgs:           []string{"/usr/local/bin/faradaiwire", "run", "-host", "127.0.0.1", "-port", "8090"},
			wantErrOutContains: "home directory is empty",
		},
		{
			name: "missing homeDir warns and leaves cmd.Dir empty",
			opts: detachedDaemonOptions{
				binPath: "/usr/local/bin/faradaiwire",
				homeDir: filepath.Join(validDir, "does-not-exist"),
				host:    "127.0.0.1",
				port:    8090,
			},
			wantDir:            "",
			wantArgs:           []string{"/usr/local/bin/faradaiwire", "run", "-host", "127.0.0.1", "-port", "8090"},
			wantErrOutContains: "unavailable",
		},
		{
			name: "file homeDir warns and leaves cmd.Dir empty",
			opts: detachedDaemonOptions{
				binPath: "/usr/local/bin/faradaiwire",
				homeDir: filePath,
				host:    "127.0.0.1",
				port:    8090,
			},
			wantDir:            "",
			wantArgs:           []string{"/usr/local/bin/faradaiwire", "run", "-host", "127.0.0.1", "-port", "8090"},
			wantErrOutContains: "is not a directory",
		},
		{
			name: "empty host normalizes to 127.0.0.1 and non-positive port omits flag with logFile wired",
			opts: detachedDaemonOptions{
				binPath: "/usr/local/bin/faradaiwire",
				homeDir: validDir,
				host:    "",
				port:    0,
				logFile: logFile,
			},
			wantDir:      validDir,
			wantArgs:     []string{"/usr/local/bin/faradaiwire", "run", "-host", "127.0.0.1"},
			wantLogWired: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var errBuf bytes.Buffer
			opts := tc.opts
			opts.errOut = &errBuf

			cmd := buildDetachedDaemonCmd(opts)
			if cmd.Dir != tc.wantDir {
				t.Fatalf("expected cmd.Dir=%q, got %q", tc.wantDir, cmd.Dir)
			}
			if cmd.SysProcAttr == nil {
				t.Fatal("expected SysProcAttr to be configured")
			}
			if len(cmd.Args) != len(tc.wantArgs) {
				t.Fatalf("expected args %v, got %v", tc.wantArgs, cmd.Args)
			}
			for i := range tc.wantArgs {
				if cmd.Args[i] != tc.wantArgs[i] {
					t.Fatalf("arg[%d]: expected %q, got %q", i, tc.wantArgs[i], cmd.Args[i])
				}
			}
			if tc.wantLogWired {
				if cmd.Stdout != opts.logFile || cmd.Stderr != opts.logFile {
					t.Fatal("expected Stdout and Stderr to be wired to logFile")
				}
			} else if cmd.Stdout != nil || cmd.Stderr != nil {
				t.Fatal("expected Stdout and Stderr to be nil when logFile is nil")
			}
			if tc.wantErrOutContains == "" {
				if errBuf.Len() != 0 {
					t.Fatalf("expected no stderr warning, got %q", errBuf.String())
				}
			} else if !strings.Contains(errBuf.String(), tc.wantErrOutContains) {
				t.Fatalf("expected stderr warning containing %q, got %q", tc.wantErrOutContains, errBuf.String())
			}
		})
	}
}

func TestConnect_HostNormalizationAndLoopbackChecks(t *testing.T) {
	if got := normalizeGatewayHost("0.0.0.0"); got != "127.0.0.1" {
		t.Errorf("expected 0.0.0.0 -> 127.0.0.1, got %q", got)
	}
	if got := normalizeGatewayHost("[::]"); got != "::1" {
		t.Errorf("expected [::] -> ::1, got %q", got)
	}
	if !isLoopbackHost("::1") || !isLoopbackHost("127.0.0.1") || !isLoopbackHost("localhost") {
		t.Errorf("expected loopback hosts to return true")
	}
	if isLoopbackHost("gateway.example.com") {
		t.Errorf("expected public host to return false")
	}

	err := runBridge(context.Background(), "cursor", "gateway.example.com", 8090, "faw_live_secret", strings.NewReader(""), &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "non-loopback") {
		t.Fatalf("expected plaintext non-loopback bearer refusal, got: %v", err)
	}
}

func TestConnect_TrustedInternalContainerHostsAllowed(t *testing.T) {
	tests := []struct {
		host string
		want bool
	}{
		{"127.0.0.1", true},
		{"localhost", true},
		{"faradaiwire", true},
		{"host.docker.internal", true},
		{"172.17.0.2", true},
		{"10.0.0.5", true},
		{"192.168.1.25", true},
		{"gateway.example.com", false},
	}
	for _, tc := range tests {
		if got := isTrustedHTTPTarget(tc.host); got != tc.want {
			t.Errorf("isTrustedHTTPTarget(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestResolveActiveToken_DeterministicPrecedence(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("FARADAI_WIRE_HOME", tmpHome)
	t.Setenv("AGENT_API_KEY", "")
	t.Setenv("FARADAI_WIRE_API_KEY", "")

	keysPath := filepath.Join(tmpHome, "keys", "api_keys.json")
	ks, err := auth.NewFileKeyStore(keysPath)
	if err != nil {
		t.Fatalf("new file key store: %v", err)
	}
	if _, _, err := ks.GenerateKey("bootstrap-admin", auth.DefaultAdminRole, "*"); err != nil {
		t.Fatalf("gen admin key: %v", err)
	}
	wildcardTok, _, err := ks.GenerateKey("global", auth.DefaultIngressRole, "*")
	if err != nil {
		t.Fatalf("gen wildcard key: %v", err)
	}
	cursorTok, _, err := ks.GenerateKey("adopt-cursor", auth.DefaultIngressRole, "cursor")
	if err != nil {
		t.Fatalf("gen cursor key: %v", err)
	}

	got, err := resolveActiveToken("cursor", "127.0.0.1")
	if err != nil || got != cursorTok {
		t.Fatalf("expected exact profile token %q, got %q (err=%v)", cursorTok, got, err)
	}
	got, err = resolveActiveToken("windsurf", "127.0.0.1")
	if err != nil || got != wildcardTok {
		t.Fatalf("expected wildcard fallback token %q, got %q (err=%v)", wildcardTok, got, err)
	}

	t.Setenv("AGENT_API_KEY", "faw_live_env_override")
	got, err = resolveActiveToken("cursor", "127.0.0.1")
	if err != nil || got != "faw_live_env_override" {
		t.Fatalf("expected AGENT_API_KEY env var override token, got %q (err=%v)", got, err)
	}
}

func TestResolveActiveToken_SkipsAdminAndAutoProvisionsLocally(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("FARADAI_WIRE_HOME", tmpHome)
	t.Setenv("AGENT_API_KEY", "")

	keysPath := filepath.Join(tmpHome, "keys", "api_keys.json")
	ks, err := auth.NewFileKeyStore(keysPath)
	if err != nil {
		t.Fatalf("new file key store: %v", err)
	}
	adminTok, _, err := ks.GenerateKey("bootstrap-admin", auth.DefaultAdminRole, "*")
	if err != nil {
		t.Fatalf("gen admin key: %v", err)
	}

	// Remote non-loopback target with no non-Admin key must fail with guidance instead of writing a local key.
	if _, err := resolveActiveToken("cursor", "gateway.example.com"); err == nil || !strings.Contains(err.Error(), "AGENT_API_KEY") {
		t.Fatalf("expected remote host error mentioning AGENT_API_KEY, got %v", err)
	}

	// AGENT_API_KEY accidentally set to local Admin key must be skipped, triggering local Agent key auto-provisioning.
	t.Setenv("AGENT_API_KEY", adminTok)
	got, err := resolveActiveToken("cursor", "127.0.0.1")
	if err != nil {
		t.Fatalf("resolveActiveToken local auto-provision failed: %v", err)
	}
	if got == "" || got == adminTok {
		t.Fatalf("expected freshly provisioned Agent token distinct from admin key, got %q", got)
	}

	reloaded, err := auth.NewFileKeyStore(keysPath)
	if err != nil {
		t.Fatalf("reload keystore: %v", err)
	}
	rec, ok := reloaded.ValidateKeyWithoutUsage(got)
	if !ok || rec == nil {
		t.Fatalf("auto-provisioned token not found in keystore")
	}
	if rec.Role != auth.DefaultIngressRole || rec.AgentName != "cursor" {
		t.Fatalf("auto-provisioned key role=%q agent=%q, want Agent/cursor", rec.Role, rec.AgentName)
	}
}

func TestResolveActiveToken_HonorsConfigAPIKeysPath(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("FARADAI_WIRE_HOME", tmpHome)
	t.Setenv("AGENT_API_KEY", "")

	customKeysPath := filepath.Join(t.TempDir(), "custom_keys.json")
	ks, err := auth.NewFileKeyStore(customKeysPath)
	if err != nil {
		t.Fatalf("new custom key store: %v", err)
	}
	customTok, _, err := ks.GenerateKey("custom-agent", auth.DefaultIngressRole, "cursor")
	if err != nil {
		t.Fatalf("gen custom key: %v", err)
	}

	cfgContent := fmt.Sprintf("security:\n  api_keys_path: %q\n", customKeysPath)
	if err := os.WriteFile(filepath.Join(tmpHome, "config.yaml"), []byte(cfgContent), 0600); err != nil {
		t.Fatalf("write config.yaml: %v", err)
	}

	got, err := resolveActiveToken("cursor", "127.0.0.1")
	if err != nil || got != customTok {
		t.Fatalf("expected custom api_keys_path token %q, got %q (err=%v)", customTok, got, err)
	}
}

func TestRunBridge_FiltersShutdownAndForwardsSyncJSONResponse(t *testing.T) {
	t.Parallel()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/sse/cursor" {
			w.Header().Set("Content-Type", "text/event-stream")
			flusher := w.(http.Flusher)
			_, _ = fmt.Fprintf(w, "event: endpoint\ndata: /message?sessionId=s1\n\n")
			// Internal shutdown event must not be forwarded to IDE stdout
			_, _ = fmt.Fprintf(w, "event: shutdown\ndata: {\"reason\":\"draining\"}\n\n")
			flusher.Flush()
			time.Sleep(250 * time.Millisecond)
			return
		}
		if r.URL.Path == "/message" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("{\n  \"jsonrpc\": \"2.0\",\n  \"id\": 99,\n  \"result\": {\"sync\": true}\n}"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	u, _ := url.Parse(ts.URL)
	h, pStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(pStr)

	inBuf := bytes.NewBufferString("{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":99}\n")
	var outBuf bytes.Buffer

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	_ = runBridge(ctx, "cursor", h, port, "tok", inBuf, &outBuf)
	outStr := outBuf.String()
	if strings.Contains(outStr, `"draining"`) {
		t.Fatalf("expected internal shutdown SSE event to be filtered, got: %s", outStr)
	}
	if !strings.Contains(outStr, `{"jsonrpc":"2.0","id":99,"result":{"sync":true}}`) {
		t.Fatalf("expected compacted synchronous JSON response in stdout, got: %s", outStr)
	}
}

func TestResolveDefaultConnectPort(t *testing.T) {
	home := t.TempDir()
	t.Setenv("FARADAI_WIRE_HOME", home)
	t.Setenv("FARADAI_WIRE_PORT", "")
	t.Setenv("LISTEN_PORT", "")

	// 1. Canonical default without config.yaml or env
	if got := resolveDefaultConnectPort(); got != 19410 {
		t.Fatalf("expected default connect port 19410, got %d", got)
	}

	// 2. Environment override when config.yaml absent
	t.Setenv("FARADAI_WIRE_PORT", "29410")
	if got := resolveDefaultConnectPort(); got != 29410 {
		t.Fatalf("expected env connect port 29410, got %d", got)
	}

	// 3. Explicit config.yaml takes precedence over env
	cfgPath := filepath.Join(home, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("listen_port: 19555\n"), 0600); err != nil {
		t.Fatalf("write config.yaml: %v", err)
	}
	if got := resolveDefaultConnectPort(); got != 19555 {
		t.Fatalf("expected config.yaml connect port 19555, got %d", got)
	}
}

func TestRunBridge_IncludesGatewayErrorBodyOnNon200(t *testing.T) {
	t.Parallel()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/sse/antigravity" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"Routing Error","message":"AGENT_NOT_FOUND: agent config not found: Agent 'antigravity' config not found"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	u, _ := url.Parse(ts.URL)
	h, pStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(pStr)

	err := runBridge(context.Background(), "antigravity", h, port, "tok", strings.NewReader(""), &bytes.Buffer{})
	if err == nil {
		t.Fatal("expected non-200 HTTP error")
	}
	if !strings.Contains(err.Error(), "HTTP 404") || !strings.Contains(err.Error(), "AGENT_NOT_FOUND") {
		t.Fatalf("expected error containing HTTP 404 and AGENT_NOT_FOUND, got: %v", err)
	}
}
