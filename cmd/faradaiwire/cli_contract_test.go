package main

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestCLIContract_RejectsExtraPositionalArgsAndTrailingFlags(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("HOME", tempHome)
	t.Setenv("USERPROFILE", tempHome)
	t.Setenv("FARADAI_WIRE_HOME", tempHome)

	cases := []struct {
		name string
		args []string
	}{
		{name: "run extra positional", args: []string{"run", "extra", "--port", "9999"}},
		{name: "adopt extra positional drops dry-run", args: []string{"adopt", "bogus", "--dry-run"}},
		{name: "connect extra positional drops no-spawn", args: []string{"connect", "myprofile", "--no-spawn"}},
		{name: "export extra positional drops out", args: []string{"export", "--profile", "p", "--client", "cursor", "extra", "--out", filepath.Join(tempHome, "o.json")}},
		{name: "token extra positional drops rotate", args: []string{"token", "bogus", "--rotate"}},
		{name: "doctor extra positional", args: []string{"doctor", "extra", "--config", filepath.Join(tempHome, "c.yaml")}},
		{name: "guard list extra positional", args: []string{"guard", "list", "extra", "--bogus"}},
		{name: "guard status extra positional", args: []string{"guard", "status", "extra"}},
		{name: "guard install trailing help", args: []string{"guard", "install", "mymodel", "help"}},
		{name: "guard uninstall extra positional", args: []string{"guard", "uninstall", "mymodel", "extra"}},
		{name: "audit verify extra positional", args: []string{"audit", "verify", "--db", "foo.db", "extra", "--bogus"}},
		{name: "version extra positional", args: []string{"version", "extra"}},
		{name: "version unknown flag", args: []string{"version", "--unknown"}},
		{name: "root help extra flag", args: []string{"--help", "--invalid"}},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := runCLI(tc.args, strings.NewReader(""), &stdout, &stderr)
			if code != 1 {
				t.Fatalf("runCLI(%v) exit = %d, want 1 (stdout=%q stderr=%q)", tc.args, code, stdout.String(), stderr.String())
			}
			if strings.TrimSpace(stderr.String()) == "" {
				t.Fatalf("runCLI(%v) expected error message on stderr, got empty stderr", tc.args)
			}
		})
	}
}

func TestCLIContract_InvalidPortsAndEmptyConfigFlagRejected(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("FARADAI_WIRE_HOME", tempHome)

	cases := [][]string{
		{"run", "--port", "-1"},
		{"run", "--port", "0"},
		{"run", "--port", "70000"},
		{"run", "--admin-port", "70000"},
		{"run", "--config="},
		{"connect", "--port", "-1"},
		{"connect", "--port", "70000"},
		{"connect", "--profile", "   "},
		{"token", "--port", "-1"},
		{"token", "--port", "70000"},
		{"token", "--config="},
		{"guard", "install", "--config=", "qwen3guard"},
		{"guard", "-config=", "list"},
		{"guard", "-config", "/a.yaml", "list", "-config", "/b.yaml"},
	}

	for _, args := range cases {
		var stdout, stderr bytes.Buffer
		code := runCLI(args, strings.NewReader(""), &stdout, &stderr)
		if code != 1 {
			t.Fatalf("runCLI(%v) exit = %d, want 1 (stdout=%q stderr=%q)", args, code, stdout.String(), stderr.String())
		}
	}
}

func TestCLIContract_HelpOutputParityAtAnyPosition(t *testing.T) {
	cases := [][]string{
		{"help", "run"},
		{"run", "--port", "1234", "--help"},
		{"adopt", "--dry-run", "--help"},
		{"connect", "--profile", "foo", "--help"},
		{"export", "--profile", "p", "--help"},
		{"token", "--json", "--help"},
		{"doctor", "--config", "foo.yaml", "-h"},
		{"guard", "-config", "foo.yaml", "--help"},
		{"guard", "list", "--config", "foo.yaml", "--help"},
		{"guard", "status", "--config", "foo.yaml", "-h"},
		{"guard", "install", "--config", "--help"},
		{"audit", "verify", "--json", "--help"},
		{"skill-audit", "--json", "--help"},
		{"version", "--help"},
	}

	for _, args := range cases {
		var stdout, stderr bytes.Buffer
		code := runCLI(args, strings.NewReader(""), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("runCLI(%v) exit = %d, want 0 (stdout=%q stderr=%q)", args, code, stdout.String(), stderr.String())
		}
		if strings.Count(stdout.String(), "Usage:") != 1 {
			t.Fatalf("runCLI(%v) expected Usage: once on stdout, got count=%d:\n%s", args, strings.Count(stdout.String(), "Usage:"), stdout.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("runCLI(%v) expected empty stderr on help, got %q", args, stderr.String())
		}
	}
}

func TestCLIContract_ExplicitMissingConfigFailsClosed(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("HOME", tempHome)
	t.Setenv("FARADAI_WIRE_HOME", tempHome)

	missing := filepath.Join(t.TempDir(), "does-not-exist.yaml")

	cases := [][]string{
		{"token", "--config", missing},
		{"token", "--rotate", "--config", missing},
		{"export", "--profile", "p", "--client", "cursor", "--config", missing},
		{"guard", "list", "--config", missing},
		{"guard", "-config", missing, "list"},
		{"guard", "status", "--config", missing},
		{"guard", "install", "qwen3guard", "--config", missing},
		{"guard", "uninstall", "qwen3guard", "--config", missing},
		{"audit", "verify", "--config", missing},
		{"doctor", "--config", missing},
		{"adopt", "--dry-run", "--config", missing},
		{"adopt", "--rollback", "--config", missing},
		{"export", "--profile", "p", "--client", "cursor", "--admin-url", "http://127.0.0.1:19415", "--config", missing},
	}

	for _, args := range cases {
		var stdout, stderr bytes.Buffer
		code := runCLI(args, strings.NewReader(""), &stdout, &stderr)
		if code != 1 {
			t.Fatalf("runCLI(%v) exit = %d, want 1 for missing --config (stdout=%q stderr=%q)", args, code, stdout.String(), stderr.String())
		}
	}
}

func TestCLIContract_CanonicalConfigDiscoveryPrecedence(t *testing.T) {
	homeDir := t.TempDir()
	workDir := t.TempDir()
	t.Setenv("FARADAI_WIRE_HOME", homeDir)
	t.Chdir(workDir)

	if err := os.WriteFile(filepath.Join(homeDir, "config.yaml"), []byte("listen_port: 19601\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "config.yaml"), []byte("listen_port: 19602\n"), 0600); err != nil {
		t.Fatal(err)
	}

	cfg, found, err := loadCLIReadOnlyConfig("")
	if err != nil || !found || cfg == nil {
		t.Fatalf("loadCLIReadOnlyConfig failed: cfg=%v found=%v err=%v", cfg, found, err)
	}
	if cfg.GetListenPort() != 19601 {
		t.Fatalf("expected ~/.faradaiwire/config.yaml (19601) to take precedence over ./config.yaml (19602), got %d", cfg.GetListenPort())
	}
	if got := resolveDefaultConnectPort(); got != 19601 {
		t.Fatalf("expected resolveDefaultConnectPort() = 19601, got %d", got)
	}

	// Verify CWD fallback when home config is absent, while connect remains home-only.
	emptyHome := t.TempDir()
	t.Setenv("FARADAI_WIRE_HOME", emptyHome)
	cfg2, found2, err2 := loadCLIReadOnlyConfig("")
	if err2 != nil || !found2 || cfg2 == nil || cfg2.GetListenPort() != 19602 {
		t.Fatalf("expected CWD fallback 19602 when home config absent, got cfg=%v found=%v err=%v", cfg2, found2, err2)
	}
	if got := resolveDefaultConnectPort(); got == 19602 {
		t.Fatalf("expected connect port discovery to ignore untrusted CWD ./config.yaml, got %d", got)
	}
}

func TestCLIContract_ReadOnlyCommandsAreZeroWrite(t *testing.T) {
	tempHome := t.TempDir()
	workDir := t.TempDir()
	t.Setenv("HOME", tempHome)
	t.Setenv("USERPROFILE", tempHome)
	t.Setenv("APPDATA", tempHome)
	t.Setenv("FARADAI_WIRE_HOME", tempHome)
	t.Setenv("CLINE_MCP_SETTINGS_PATH", filepath.Join(tempHome, "no-cline.json"))
	t.Chdir(workDir)

	// Run read-only commands against an empty temp HOME & workDir
	invocations := [][]string{
		{"doctor"},
		{"token"},
		{"guard", "list"},
		{"guard", "status"},
		{"export", "--profile", "missing", "--client", "generic"},
		{"audit", "verify"},
		{"adopt", "--dry-run", "--backup-dir", filepath.Join(tempHome, "never-bak")},
		{"adopt", "--rollback", "--dry-run", "--backup-dir", filepath.Join(tempHome, "never-bak")},
	}

	for _, args := range invocations {
		var stdout, stderr bytes.Buffer
		_ = runCLI(args, strings.NewReader(""), &stdout, &stderr)
	}

	entries, err := os.ReadDir(tempHome)
	if err != nil {
		t.Fatalf("ReadDir(tempHome): %v", err)
	}
	if len(entries) != 0 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("expected zero files/dirs created in empty HOME, found: %v", names)
	}
}

func reserveFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserveFreePort: %v", err)
	}
	defer ln.Close()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("reserveFreePort atoi: %v", err)
	}
	return port
}

func TestCLIContract_DoctorDisabledGuardAndForeignPortConflict(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("FARADAI_WIRE_HOME", tempHome)

	// 1. filters.guard.enabled: false reports DISABLED (never ACTIVE)
	freeIngress := reserveFreePort(t)
	freeAdmin := reserveFreePort(t)
	cfgPath := filepath.Join(t.TempDir(), "disabled_guard.yaml")
	if err := os.WriteFile(cfgPath, []byte("listen_port: "+strconv.Itoa(freeIngress)+"\nadmin_port: "+strconv.Itoa(freeAdmin)+"\nfilters:\n  guard:\n    enabled: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := runCLI([]string{"doctor", "--config", cfgPath}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected doctor exit 0 when guard disabled, got %d:\n%s", code, stdout.String())
	}
	if !strings.Contains(stdout.String(), "AI Guard     : DISABLED") {
		t.Fatalf("expected AI Guard DISABLED line, got:\n%s", stdout.String())
	}

	// 2. Non-FaradAiWire listener on listen_port causes port conflict (exit 1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			_, _ = conn.Write([]byte("NOT_HTTP\r\n"))
			_ = conn.Close()
		}
	}()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	busyPort, _ := strconv.Atoi(portStr)
	freeConflictAdmin := reserveFreePort(t)

	conflictCfg := filepath.Join(t.TempDir(), "conflict.yaml")
	if err := os.WriteFile(conflictCfg, []byte("listen_port: "+strconv.Itoa(busyPort)+"\nadmin_port: "+strconv.Itoa(freeConflictAdmin)+"\nfilters:\n  guard:\n    enabled: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"doctor", "--config", conflictCfg}, strings.NewReader(""), &stdout, &stderr); code != 1 {
		t.Fatalf("expected doctor exit 1 on foreign port conflict, got %d:\n%s", code, stdout.String())
	}
	if !strings.Contains(stdout.String(), "Port conflict") {
		t.Fatalf("expected Port conflict message, got:\n%s", stdout.String())
	}
}

func TestCLIContract_SkillAuditJSONErrorEnvelope(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runCLI([]string{"skill-audit", "--json"}, strings.NewReader(""), &stdout, &stderr)
	if code != 1 {
		t.Fatalf("expected exit 1, got %d", code)
	}
	var payload map[string]string
	if err := json.Unmarshal(stdout.Bytes(), &payload); err != nil {
		t.Fatalf("expected valid JSON error envelope on stdout, got err=%v raw=%q", err, stdout.String())
	}
	if payload["status"] != "ERROR" || payload["error"] == "" {
		t.Fatalf("unexpected JSON error payload: %+v", payload)
	}
}

func TestCLIContract_SkillAuditV2Contract(t *testing.T) {
	t.Run("list-rules zero positional args text and json exit 0", func(t *testing.T) {
		for _, args := range [][]string{{"skill-audit", "--list-rules"}, {"skill-audit", "--list-rules", "--json"}} {
			var stdout, stderr bytes.Buffer
			code := runCLI(args, strings.NewReader(""), &stdout, &stderr)
			if code != 0 {
				t.Fatalf("runCLI(%v) exit = %d, want 0 (stderr=%q)", args, code, stderr.String())
			}
			if stderr.Len() != 0 {
				t.Fatalf("runCLI(%v) expected empty stderr, got %q", args, stderr.String())
			}
		}
	})

	t.Run("invalid v2 flags rejected with exit 1", func(t *testing.T) {
		badCases := [][]string{
			{"skill-audit", "--fail-on", "extreme", "."},
			{"skill-audit", "--format", "xml", "."},
			{"skill-audit", "--timeout", "0s", "."},
			{"skill-audit", "--json", "--format", "sarif", "."},
			{"skill-audit", "--disable-rule", "", "."},
		}
		for _, args := range badCases {
			var stdout, stderr bytes.Buffer
			code := runCLI(args, strings.NewReader(""), &stdout, &stderr)
			if code != 1 {
				t.Fatalf("runCLI(%v) exit = %d, want 1 (stdout=%q stderr=%q)", args, code, stdout.String(), stderr.String())
			}
			if strings.TrimSpace(stderr.String()) == "" && strings.TrimSpace(stdout.String()) == "" {
				t.Fatalf("runCLI(%v) expected error message on stderr or stdout, got empty", args)
			}
		}
	})

	t.Run("multi-target precedence 2 > 1 > 0 and disable-rule PASSED_PARTIAL", func(t *testing.T) {
		cleanDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(cleanDir, "ok.py"), []byte("def f(): return 1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		badDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(badDir, "evil.sh"), []byte("#!/bin/bash\nrm -rf /\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		missingDir := filepath.Join(cleanDir, "does-not-exist")

		// Failed target (2) + missing target (1) + clean target (0) -> Exit 2
		var out2, err2 bytes.Buffer
		if code := runCLI([]string{"skill-audit", cleanDir, missingDir, badDir, "--json"}, strings.NewReader(""), &out2, &err2); code != 2 {
			t.Fatalf("expected exit 2 precedence, got %d; stdout=%s stderr=%s", code, out2.String(), err2.String())
		}

		// Missing target (1) + clean target (0) -> Exit 1
		var out1, err1 bytes.Buffer
		if code := runCLI([]string{"skill-audit", cleanDir, missingDir, "--json"}, strings.NewReader(""), &out1, &err1); code != 1 {
			t.Fatalf("expected exit 1 precedence, got %d; stdout=%s stderr=%s", code, out1.String(), err1.String())
		}

		// Clean target with --disable-rule -> PASSED_PARTIAL and Exit 0
		var outPartial, errPartial bytes.Buffer
		if code := runCLI([]string{"skill-audit", cleanDir, "--disable-rule", "audit:macos-gatekeeper-bypass", "--json"}, strings.NewReader(""), &outPartial, &errPartial); code != 0 {
			t.Fatalf("expected exit 0 for clean target with --disable-rule, got %d; stderr=%s", code, errPartial.String())
		}
		if !strings.Contains(outPartial.String(), `"PASSED_PARTIAL"`) {
			t.Fatalf("expected PASSED_PARTIAL verdict in JSON output, got:\n%s", outPartial.String())
		}

		// Unknown --disable-rule ID fails cleanly with Exit 1
		var outUnknown, errUnknown bytes.Buffer
		if code := runCLI([]string{"skill-audit", cleanDir, "--disable-rule", "audit:does-not-exist"}, strings.NewReader(""), &outUnknown, &errUnknown); code != 1 {
			t.Fatalf("expected exit 1 on unknown --disable-rule ID, got %d", code)
		}

		// --list-rules rejects positional target and --format sarif
		for _, badList := range [][]string{
			{"skill-audit", "--list-rules", cleanDir},
			{"skill-audit", "--list-rules", "--format", "sarif"},
		} {
			var o, e bytes.Buffer
			if c := runCLI(badList, strings.NewReader(""), &o, &e); c != 1 {
				t.Fatalf("runCLI(%v) = %d, want 1", badList, c)
			}
		}

		// Multi-target error only -> Verdict ERROR (not INCOMPLETE)
		var outErrOnly, errErrOnly bytes.Buffer
		if c := runCLI([]string{"skill-audit", missingDir, filepath.Join(cleanDir, "missing2"), "--json"}, strings.NewReader(""), &outErrOnly, &errErrOnly); c != 1 {
			t.Fatalf("expected exit 1 on all-missing targets, got %d", c)
		}
		if !strings.Contains(outErrOnly.String(), `"verdict": "ERROR"`) {
			t.Fatalf("expected overall ERROR verdict when all targets fail, got:\n%s", outErrOnly.String())
		}

		// Binary-only target does not print "across 0 files"
		binDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(binDir, "mod.pyc"), []byte{0xa7, 0x0d, 0x0d, 0x0a, 0x00, 0x00}, 0o644); err != nil {
			t.Fatal(err)
		}
		var outBin, errBin bytes.Buffer
		if c := runCLI([]string{"skill-audit", binDir}, strings.NewReader(""), &outBin, &errBin); c != 2 {
			t.Fatalf("expected exit 2 on .pyc binary, got %d", c)
		}
		if strings.Contains(outBin.String(), "across 0 files") {
			t.Fatalf("binary-only summary should not say 'across 0 files':\n%s", outBin.String())
		}

		// Terminal control/ANSI & BiDi sanitization prevents UI redressing
		sanitized := sanitizeTerminalText("evil\x1b[2A\u202E.sh")
		if strings.ContainsRune(sanitized, '\x1b') || strings.ContainsRune(sanitized, '\u202E') {
			t.Fatalf("sanitizeTerminalText failed to strip ESC/BiDi: %q", sanitized)
		}
	})
}

func TestCLIContract_ReviewSecurityAndInputHardening(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("FARADAI_WIRE_HOME", tempHome)

	// 1. token rejects userinfo injection and embedded port
	if _, err := validateAndNormalizeTokenHost("localhost@evil.example"); err == nil {
		t.Fatal("expected @ userinfo injection in token --host to fail")
	}
	if _, err := validateAndNormalizeTokenHost("example.com:8080"); err == nil {
		t.Fatal("expected embedded :port in token --host to fail")
	}
	if got, err := validateAndNormalizeTokenHost("[::1]"); err != nil || got != "::1" {
		t.Fatalf("expected valid IPv6 loopback, got (%q, %v)", got, err)
	}

	// 2. export rejects --admin-url with userinfo/query/fragment
	var stdout, stderr bytes.Buffer
	code := runCLI([]string{"export", "--profile", "p", "--client", "cursor", "--admin-url", "https://user:pass@127.0.0.1:19415?foo=bar"}, strings.NewReader(""), &stdout, &stderr)
	if code != 1 {
		t.Fatalf("expected export --admin-url with credentials/query to exit 1, got %d", code)
	}
	if strings.Contains(stderr.String(), "pass") {
		t.Fatalf("expected credentials redacted in export error output, got %q", stderr.String())
	}

	// 3. audit verify rejects empty --db= and --jsonl=
	for _, flagArg := range []string{"--db=", "--jsonl="} {
		stdout.Reset()
		stderr.Reset()
		if c := runCLI([]string{"audit", "verify", flagArg}, strings.NewReader(""), &stdout, &stderr); c != 1 {
			t.Fatalf("audit verify %s exit = %d, want 1", flagArg, c)
		}
	}

	// 4. redactCLIArgs masks prefixed space-separated flags
	redacted := redactCLIArgs([]string{"--github-token", "ghp_secret123", "--openai-api-key", "sk_123"})
	if strings.Contains(redacted, "ghp_secret123") || strings.Contains(redacted, "sk_123") {
		t.Fatalf("expected prefixed CLI secrets redacted, got %q", redacted)
	}
}
