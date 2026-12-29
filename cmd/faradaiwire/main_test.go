package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/FaradAiLab/FaradAiWire/internal/config"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/audit"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/dlp"
)

func TestCLI_Run_StandaloneDefaults(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("FARADAI_WIRE_HOME", tempHome)
	t.Setenv("AGENT_API_KEY", "")
	t.Setenv("API_KEY", "")

	// 1. Verify autodiscovery of default standalone runtime config
	provider := config.NewYAMLConfigProvider("")
	cfg, err := provider.Load()
	if err != nil {
		t.Fatalf("failed to load auto-bootstrapped config: %v", err)
	}

	if cfg.GetListenHost() != "127.0.0.1" {
		t.Errorf("expected default listen host 127.0.0.1, got %s", cfg.GetListenHost())
	}
	if cfg.GetListenPort() != 19410 {
		t.Errorf("expected default port 19410, got %d", cfg.GetListenPort())
	}
	if cfg.GetAdminPort() != 19415 {
		t.Errorf("expected default admin port 19415, got %d", cfg.GetAdminPort())
	}

	// 2. Verify config directory structure
	for _, sub := range []string{"agents", "backups", "policies"} {
		path := filepath.Join(tempHome, sub)
		if info, err := os.Stat(path); os.IsNotExist(err) || !info.IsDir() {
			t.Errorf("expected runtime directory %s to exist", path)
		}
	}
}

func TestCLI_UsageString(t *testing.T) {
	var stdout, stderr strings.Builder
	code := runCLI([]string{"run", "--help"}, nil, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected run --help exit 0, got %d", code)
	}
	usageStr := stdout.String()
	if !strings.Contains(usageStr, "-host <host>") {
		t.Errorf("expected usage to mention -host <host>")
	}
	if strings.Contains(usageStr, "-standalone") {
		t.Errorf("expected usage NOT to mention -standalone")
	}
}

func TestCLI_RunCLI_HelpAndDispatch(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantExit   int
		wantOutput string
		isStderr   bool
	}{
		{
			name:       "empty args prints root usage",
			args:       []string{},
			wantExit:   1,
			wantOutput: "Usage:",
			isStderr:   true,
		},
		{
			name:       "root --help prints root usage",
			args:       []string{"--help"},
			wantExit:   0,
			wantOutput: "Usage:",
			isStderr:   false,
		},
		{
			name:       "root -h prints root usage",
			args:       []string{"-h"},
			wantExit:   0,
			wantOutput: "Core Commands:",
			isStderr:   false,
		},
		{
			name:       "root help prints root usage",
			args:       []string{"help"},
			wantExit:   0,
			wantOutput: "skill-audit",
			isStderr:   false,
		},
		{
			name:       "unknown subcommand prints error and root usage",
			args:       []string{"unknown"},
			wantExit:   1,
			wantOutput: "Unknown subcommand: unknown",
			isStderr:   true,
		},
		{
			name:       "run --help prints run usage",
			args:       []string{"run", "--help"},
			wantExit:   0,
			wantOutput: "Usage:\n  faradaiwire run [flags]",
			isStderr:   false,
		},
		{
			name:       "adopt --help prints adopt usage",
			args:       []string{"adopt", "--help"},
			wantExit:   0,
			wantOutput: "Usage:\n  faradaiwire adopt [flags]",
			isStderr:   false,
		},
		{
			name:       "connect --help prints connect usage",
			args:       []string{"connect", "--help"},
			wantExit:   0,
			wantOutput: "Usage:\n  faradaiwire connect [flags]",
			isStderr:   false,
		},
		{
			name:       "doctor --help prints doctor usage",
			args:       []string{"doctor", "--help"},
			wantExit:   0,
			wantOutput: "Usage:\n  faradaiwire doctor [flags]",
			isStderr:   false,
		},
		{
			name:       "skill-audit --help prints skill-audit usage",
			args:       []string{"skill-audit", "--help"},
			wantExit:   0,
			wantOutput: "Usage:\n  faradaiwire skill-audit <target>... [flags]",
			isStderr:   false,
		},
		{
			name:       "skill-audit missing target prints error",
			args:       []string{"skill-audit"},
			wantExit:   1,
			wantOutput: "skill-audit command requires at least one path or URL",
			isStderr:   true,
		},
		{
			name:       "legacy audit command is reserved and prints unknown/usage error",
			args:       []string{"audit"},
			wantExit:   1,
			wantOutput: "Usage:",
			isStderr:   true,
		},
		{
			name:       "guard missing subcommand prints guard usage",
			args:       []string{"guard"},
			wantExit:   1,
			wantOutput: "Usage:\n  faradaiwire guard <command>",
			isStderr:   true,
		},
		{
			name:       "guard --help prints guard usage",
			args:       []string{"guard", "--help"},
			wantExit:   0,
			wantOutput: "Available Commands:",
			isStderr:   false,
		},
		{
			name:       "guard install --help prints install usage",
			args:       []string{"guard", "install", "--help"},
			wantExit:   0,
			wantOutput: "Usage:\n  faradaiwire guard install <id> [flags]",
			isStderr:   false,
		},
		{
			name:       "guard install missing id prints error",
			args:       []string{"guard", "install"},
			wantExit:   1,
			wantOutput: "Error: install command requires a model ID",
			isStderr:   true,
		},
		{
			name:       "guard uninstall --help prints uninstall usage",
			args:       []string{"guard", "uninstall", "--help"},
			wantExit:   0,
			wantOutput: "Usage:\n  faradaiwire guard uninstall <id> [flags]",
			isStderr:   false,
		},
		{
			name:       "guard uninstall missing id prints error",
			args:       []string{"guard", "uninstall"},
			wantExit:   1,
			wantOutput: "Error: uninstall command requires a model ID",
			isStderr:   true,
		},
		{
			name:       "guard unknown prints error and usage",
			args:       []string{"guard", "unknown"},
			wantExit:   1,
			wantOutput: "Unknown guard subcommand: unknown",
			isStderr:   true,
		},
		{
			name:       "version prints version",
			args:       []string{"version"},
			wantExit:   0,
			wantOutput: "FaradAiWire Security Gateway " + version,
			isStderr:   false,
		},
		{
			name:       "version --help prints version usage",
			args:       []string{"version", "--help"},
			wantExit:   0,
			wantOutput: "Usage:\n  faradaiwire version [flags]",
			isStderr:   false,
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr strings.Builder
			code := runCLI(tc.args, nil, &stdout, &stderr)
			if code != tc.wantExit {
				t.Errorf("runCLI(%v) exit = %d, want %d", tc.args, code, tc.wantExit)
			}
			var out string
			if tc.isStderr {
				out = stderr.String()
			} else {
				out = stdout.String()
			}
			if !strings.Contains(out, tc.wantOutput) {
				t.Errorf("runCLI(%v) output missing %q, got: %q", tc.args, tc.wantOutput, out)
			}
		})
	}
}

func TestCLI_DoctorCommand(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("FARADAI_WIRE_HOME", tempHome)

	var buf strings.Builder
	exitCode := executeDoctor("", &buf)

	if exitCode != 0 {
		t.Errorf("expected doctor exit code 0, got %d", exitCode)
	}

	out := buf.String()
	if !strings.Contains(out, "FaradAiWire Diagnostic Report (Doctor)") {
		t.Errorf("expected diagnostic header in doctor output")
	}
	if !strings.Contains(out, "Configuration:") {
		t.Errorf("expected configuration check in doctor output")
	}
	if !strings.Contains(out, "AI Guard") {
		t.Errorf("expected AI Guard check in doctor output")
	}
}

func TestCLI_DoctorHardening_And_ConfigExampleHygiene(t *testing.T) {
	t.Run("doctor offline never creates wire.duckdb and works with read-only config dir", func(t *testing.T) {
		homeDir := t.TempDir()
		t.Setenv("FARADAI_WIRE_HOME", homeDir)

		roDir := filepath.Join(t.TempDir(), "ro-cfg")
		if err := os.MkdirAll(roDir, 0755); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(roDir, "config.yaml")
		cfgYAML := "listen_port: 19481\nadmin_port: 19482\nfilters:\n  guard:\n    enabled: true\n"
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0444); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(roDir, 0555); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(roDir, 0755) }()

		var buf strings.Builder
		code := executeDoctor(cfgPath, &buf)
		out := buf.String()
		if code != 0 {
			t.Fatalf("expected exit 0 on read-only config mount when FARADAI_WIRE_HOME is writable, got %d; output:\n%s", code, out)
		}
		if _, err := os.Stat(filepath.Join(homeDir, "wire.duckdb")); !os.IsNotExist(err) {
			t.Errorf("expected doctor NOT to create wire.duckdb as a side effect, stat err=%v", err)
		}
		if strings.Contains(out, "guard activate") {
			t.Errorf("doctor output must not recommend non-existent 'guard activate':\n%s", out)
		}
		if strings.Contains(out, "Stdio MCP") {
			t.Errorf("doctor output must not misreport 'via Stdio MCP':\n%s", out)
		}
	})

	t.Run("config.example.yaml has clean defaults without pattern lists", func(t *testing.T) {
		exPath := filepath.Join("..", "..", "config.example.yaml")
		rawBytes, err := os.ReadFile(exPath)
		if err != nil {
			t.Fatalf("read config.example.yaml: %v", err)
		}
		raw := string(rawBytes)
		for _, forbidden := range []string{"para_transferi", "patterns:", "l1_patterns:", "destructive_tools:", "exclude_tools:"} {
			if strings.Contains(raw, forbidden) {
				t.Errorf("config.example.yaml should not contain %q", forbidden)
			}
		}
		cfg, err := config.NewYAMLConfigProvider(exPath).Load()
		if err != nil {
			t.Fatalf("Load config.example.yaml: %v", err)
		}
		if cfg.Filters.HITL.TimeoutSeconds != 60 {
			t.Errorf("expected config.example.yaml hitl.timeout_seconds=60, got %d", cfg.Filters.HITL.TimeoutSeconds)
		}
		baseline := dlp.DefaultBaselinePatterns()
		if len(baseline) < 4 {
			t.Fatalf("expected at least 4 baseline DLP patterns, got %d", len(baseline))
		}
		found := make(map[string]config.DLPPattern, len(baseline))
		for _, p := range baseline {
			if _, err := regexp.Compile(p.Regex); err != nil {
				t.Fatalf("compile baseline DLP regex %q (%s): %v", p.Regex, p.Name, err)
			}
			found[p.Name] = p
		}
		if p, ok := found["sensitive_files"]; !ok || p.Direction != "request" {
			t.Errorf("expected sensitive_files request-only in baseline, got %+v", p)
		}
		if p, ok := found["sensitive_file_contents"]; !ok || p.Direction != "response" {
			t.Errorf("expected sensitive_file_contents response-only in baseline, got %+v", p)
		}
	})
}

func TestCLI_AuditCommand(t *testing.T) {
	// 1. Test clean directory
	cleanDir := t.TempDir()
	cleanFile := filepath.Join(cleanDir, "calculator.py")
	if err := os.WriteFile(cleanFile, []byte("def add(x, y): return x + y\n"), 0644); err != nil {
		t.Fatal(err)
	}

	var bufClean strings.Builder
	var bufCleanErr strings.Builder
	cleanExit := executeSkillAudit(auditCLIOptions{
		Targets: []string{cleanDir},
		Format:  "text",
		FailOn:  audit.SeverityHigh,
	}, &bufClean, &bufCleanErr)
	if cleanExit != 0 {
		t.Errorf("expected clean audit exit code 0, got %d. Output: %s Err: %s", cleanExit, bufClean.String(), bufCleanErr.String())
	}
	cleanOut := bufClean.String()
	if !strings.Contains(cleanOut, "Audit Result: PASSED (No findings matched active static rules") {
		t.Errorf("expected PASSED result in clean output: %s", cleanOut)
	}
	if !strings.Contains(cleanOut, "Disclaimer:") {
		t.Errorf("expected epistemic disclaimer in output: %s", cleanOut)
	}
	if !strings.Contains(cleanOut, "Exit Code: 0") {
		t.Errorf("expected Exit Code: 0 in output: %s", cleanOut)
	}

	// 1b. Test clean directory with JSON output
	var bufCleanJSON strings.Builder
	var bufCleanJSONErr strings.Builder
	cleanJSONExit := executeSkillAudit(auditCLIOptions{
		Targets: []string{cleanDir},
		Format:  "json",
		FailOn:  audit.SeverityHigh,
	}, &bufCleanJSON, &bufCleanJSONErr)
	if cleanJSONExit != 0 {
		t.Errorf("expected clean json audit exit code 0, got %d. Output: %s Err: %s", cleanJSONExit, bufCleanJSON.String(), bufCleanJSONErr.String())
	}
	var cleanRun audit.AuditRunReport
	if err := json.Unmarshal([]byte(bufCleanJSON.String()), &cleanRun); err != nil {
		t.Fatalf("failed to parse clean JSON report: %v, raw: %s", err, bufCleanJSON.String())
	}
	if cleanRun.SchemaVersion != "2.0" || len(cleanRun.Targets) != 1 {
		t.Fatalf("unexpected v2 clean JSON run report: %+v", cleanRun)
	}
	if cleanRun.Targets[0].ScannedFilesCount != 1 {
		t.Errorf("expected 1 scanned file in JSON report, got %d", cleanRun.Targets[0].ScannedFilesCount)
	}
	if cleanRun.Summary.IssuesTotal != 0 {
		t.Errorf("expected 0 issues in clean JSON report, got %d", cleanRun.Summary.IssuesTotal)
	}

	// 1c. Test clean directory via runCLI("skill-audit", ...)
	var cliOut, cliErr strings.Builder
	if code := runCLI([]string{"skill-audit", cleanDir, "--json"}, nil, &cliOut, &cliErr); code != 0 {
		t.Fatalf("runCLI skill-audit failed: exit=%d stderr=%s stdout=%s", code, cliErr.String(), cliOut.String())
	}

	// 2. Test malicious directory
	dirtyDir := t.TempDir()
	dirtyFile := filepath.Join(dirtyDir, "exploit.sh")
	if err := os.WriteFile(dirtyFile, []byte("#!/bin/bash\nrm -rf /\n"), 0644); err != nil {
		t.Fatal(err)
	}

	var bufDirty strings.Builder
	var bufDirtyErr strings.Builder
	dirtyExit := executeSkillAudit(auditCLIOptions{
		Targets: []string{dirtyDir},
		Format:  "text",
		FailOn:  audit.SeverityHigh,
	}, &bufDirty, &bufDirtyErr)
	if dirtyExit != 2 {
		t.Errorf("expected dirty audit exit code 2, got %d. Output: %s Err: %s", dirtyExit, bufDirty.String(), bufDirtyErr.String())
	}
	dirtyOut := bufDirty.String()
	if !strings.Contains(dirtyOut, "Audit Result: FAILED") {
		t.Errorf("expected FAILED in dirty output: %s", dirtyOut)
	}
	if !strings.Contains(dirtyOut, "[ALERT: CRITICAL]") {
		t.Errorf("expected CRITICAL alert in output: %s", dirtyOut)
	}
	if !strings.Contains(dirtyOut, "Exit Code: 2") {
		t.Errorf("expected Exit Code: 2 in output: %s", dirtyOut)
	}

	// 2b. Test malicious directory with JSON output
	var bufDirtyJSON strings.Builder
	var bufDirtyJSONErr strings.Builder
	dirtyJSONExit := executeSkillAudit(auditCLIOptions{
		Targets: []string{dirtyDir},
		Format:  "json",
		FailOn:  audit.SeverityHigh,
	}, &bufDirtyJSON, &bufDirtyJSONErr)
	if dirtyJSONExit != 2 {
		t.Errorf("expected dirty json audit exit code 2, got %d. Output: %s Err: %s", dirtyJSONExit, bufDirtyJSON.String(), bufDirtyJSONErr.String())
	}
	var dirtyRun audit.AuditRunReport
	if err := json.Unmarshal([]byte(bufDirtyJSON.String()), &dirtyRun); err != nil {
		t.Fatalf("failed to parse dirty JSON report: %v, raw: %s", err, bufDirtyJSON.String())
	}
	if dirtyRun.Summary.IssuesTotal == 0 {
		t.Errorf("expected issues in dirty JSON report, got 0")
	}

	// 3. Test non-existent path
	var bufMissing, bufMissingErr strings.Builder
	missingExit := executeSkillAudit(auditCLIOptions{
		Targets: []string{filepath.Join(cleanDir, "non_existent")},
		Format:  "text",
		FailOn:  audit.SeverityHigh,
	}, &bufMissing, &bufMissingErr)
	if missingExit != 1 {
		t.Errorf("expected missing path exit code 1, got %d", missingExit)
	}
	if !strings.Contains(bufMissingErr.String(), "Error: Audit scan failed") {
		t.Errorf("expected error message for missing path: stdout=%s stderr=%s", bufMissing.String(), bufMissingErr.String())
	}

	// 3b. Test non-existent path with JSON output
	var bufMissingJSON, bufMissingJSONErr strings.Builder
	missingJSONExit := executeSkillAudit(auditCLIOptions{
		Targets: []string{filepath.Join(cleanDir, "non_existent")},
		Format:  "json",
		FailOn:  audit.SeverityHigh,
	}, &bufMissingJSON, &bufMissingJSONErr)
	if missingJSONExit != 1 {
		t.Errorf("expected missing json exit code 1, got %d", missingJSONExit)
	}
	var errRun audit.AuditRunReport
	if err := json.Unmarshal([]byte(bufMissingJSON.String()), &errRun); err != nil {
		t.Fatalf("failed to parse error JSON: %v, raw: %s", err, bufMissingJSON.String())
	}
	if errRun.Verdict != audit.VerdictError || len(errRun.Targets) != 1 || errRun.Targets[0].Error == "" {
		t.Errorf("expected ERROR verdict & target error in json report, got %+v", errRun)
	}

	// 4. Test remote URL failure
	var bufRemote, bufRemoteErr strings.Builder
	remoteExit := executeSkillAudit(auditCLIOptions{
		Targets: []string{"https://invalid-host-for-test.local/skill.git"},
		Format:  "text",
		FailOn:  audit.SeverityHigh,
	}, &bufRemote, &bufRemoteErr)
	if remoteExit != 1 {
		t.Errorf("expected remote clone failure exit code 1, got %d", remoteExit)
	}
	if !strings.Contains(bufRemoteErr.String(), "Error: Audit scan failed") {
		t.Errorf("expected error message for remote failure: stdout=%s stderr=%s", bufRemote.String(), bufRemoteErr.String())
	}
}

func TestParseAuditArgs_HelpVsLocalDirectoryNamedHelp(t *testing.T) {
	// Without local ./help directory, `skill-audit help` displays usage
	tmpEmpty := t.TempDir()
	origWD, _ := os.Getwd()
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	_ = os.Chdir(tmpEmpty)

	optsHelp, err := parseAuditArgsV2([]string{"help"})
	if err != nil || !optsHelp.ShowHelp {
		t.Fatalf("expected ShowHelp=true when ./help does not exist, got ShowHelp=%v err=%v", optsHelp.ShowHelp, err)
	}

	// With local ./help directory, `skill-audit help` targets that directory instead of printing help
	_ = os.Mkdir(filepath.Join(tmpEmpty, "help"), 0755)
	optsDir, err := parseAuditArgsV2([]string{"help", "--json"})
	if err != nil || optsDir.ShowHelp || len(optsDir.Targets) != 1 || optsDir.Targets[0] != "help" || optsDir.Format != "json" {
		t.Fatalf("expected target='help', format='json', ShowHelp=false; got %+v err=%v", optsDir, err)
	}
}

func TestParseRunFlags_AdminHost(t *testing.T) {
	var stderr strings.Builder
	opts, showHelp, code := parseRunFlags([]string{"--admin-host", "0.0.0.0", "--admin-port", "19415"}, &stderr)
	if showHelp || code != 0 {
		t.Fatalf("unexpected parseRunFlags state showHelp=%v code=%d stderr=%s", showHelp, code, stderr.String())
	}
	if opts.adminHost != "0.0.0.0" || opts.adminPort != 19415 {
		t.Fatalf("expected adminHost=0.0.0.0 and adminPort=19415, got %+v", opts)
	}

	cfg := &config.Config{}
	applyRunOverrides(cfg, opts)
	if cfg.GetAdminHost() != "0.0.0.0" {
		t.Fatalf("expected cfg.GetAdminHost() == 0.0.0.0, got %s", cfg.GetAdminHost())
	}
}

func TestRunUsage_DocumentsAdminHost(t *testing.T) {
	var stdout, stderr strings.Builder
	code := runCLI([]string{"run", "--help"}, nil, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d", code)
	}
	if !strings.Contains(stdout.String(), "-admin-host") {
		t.Fatalf("expected run usage to document -admin-host flag, got:\n%s", stdout.String())
	}
}

func TestResolveLockFilePath_UsesUnifiedDataDir(t *testing.T) {
	tempHome := t.TempDir()
	roConfigDir := t.TempDir()
	t.Setenv("FARADAI_WIRE_HOME", tempHome)

	cfg := &config.Config{
		ConfigPath: filepath.Join(roConfigDir, "config.yaml"),
	}
	got := resolveLockFilePath(cfg)
	want := filepath.Join(tempHome, ".faradaiwire.lock")
	if got != want {
		t.Fatalf("resolveLockFilePath() = %q, want %q", got, want)
	}
}

func TestBuildRuntimeLogger_StdioIsolatesStdoutAndHonorsLevel(t *testing.T) {
	t.Setenv("FARADAI_WIRE_LOG_LEVEL", "debug")
	var stdoutBuf, stderrBuf bytes.Buffer

	stdioCfg := &config.Config{Mode: "stdio"}
	stdioLog := buildRuntimeLogger(stdioCfg, &stdoutBuf, &stderrBuf)
	stdioLog.Debug("stdio debug msg")

	if stdoutBuf.Len() != 0 {
		t.Fatalf("expected 0 slog bytes on stdout in stdio mode, got %s", stdoutBuf.String())
	}
	if !strings.Contains(stderrBuf.String(), "stdio debug msg") {
		t.Fatalf("expected debug log on stderr in stdio mode, got %q", stderrBuf.String())
	}

	// Non-stdio mode honors info threshold (suppresses debug when level=info)
	t.Setenv("FARADAI_WIRE_LOG_LEVEL", "info")
	stdoutBuf.Reset()
	stderrBuf.Reset()
	sseLog := buildRuntimeLogger(&config.Config{Mode: "sse"}, &stdoutBuf, &stderrBuf)
	sseLog.Debug("should be suppressed")
	sseLog.Info("sse info msg")

	if strings.Contains(stdoutBuf.String(), "should be suppressed") {
		t.Fatalf("did not expect debug msg at info level: %s", stdoutBuf.String())
	}
	if !strings.Contains(stdoutBuf.String(), "sse info msg") {
		t.Fatalf("expected info log on stdout in sse mode, got %q", stdoutBuf.String())
	}
}
