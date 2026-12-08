package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/filter/audit"
)

func TestParseAuditArgs_V2FlagsAndValidation(t *testing.T) {
	cases := []struct {
		name        string
		args        []string
		wantHelp    bool
		wantErr     bool
		wantList    bool
		wantFormat  string
		wantFailOn  string
		wantTargets []string
		wantDisable []string
		wantTimeout time.Duration
	}{
		{
			name:     "list-rules zero positional args",
			args:     []string{"--list-rules", "--json"},
			wantList: true, wantFormat: "json", wantFailOn: audit.SeverityHigh, wantTimeout: 30 * time.Second,
		},
		{
			name:        "multi-target with flags anywhere",
			args:        []string{"./a", "--fail-on", "warning", "--disable-rule", "r1,r2", "--disable-rule=r3", "--timeout", "45s", "https://github.com/org/repo"},
			wantFormat:  "text",
			wantFailOn:  audit.SeverityWarning,
			wantTargets: []string{"./a", "https://github.com/org/repo"},
			wantDisable: []string{"r1", "r2", "r3"},
			wantTimeout: 45 * time.Second,
		},
		{
			name:        "end of flags delimiter allows dash filename",
			args:        []string{"--format", "sarif", "--", "-weird-dir"},
			wantFormat:  "sarif",
			wantFailOn:  audit.SeverityHigh,
			wantTargets: []string{"-weird-dir"},
			wantTimeout: 30 * time.Second,
		},
		{
			name:     "help at any position",
			args:     []string{"--json", "--help"},
			wantHelp: true,
		},
		{
			name:    "conflicting json and format sarif",
			args:    []string{"--json", "--format", "sarif", "./a"},
			wantErr: true,
		},
		{
			name:    "invalid fail-on severity",
			args:    []string{"--fail-on", "extreme", "./a"},
			wantErr: true,
		},
		{
			name:    "invalid non-positive timeout",
			args:    []string{"--timeout", "0s", "./a"},
			wantErr: true,
		},
		{
			name:    "empty disable-rule rejected",
			args:    []string{"--disable-rule", "", "./a"},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts, err := parseAuditArgsV2(tc.args)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v, wantErr=%v", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			if opts.ShowHelp != tc.wantHelp {
				t.Fatalf("ShowHelp=%v, want %v", opts.ShowHelp, tc.wantHelp)
			}
			if tc.wantHelp {
				return
			}
			if opts.ListRules != tc.wantList || opts.Format != tc.wantFormat || opts.FailOn != tc.wantFailOn {
				t.Errorf("got %+v", opts)
			}
			if tc.wantTimeout != 0 && opts.Timeout != tc.wantTimeout {
				t.Errorf("Timeout=%v, want %v", opts.Timeout, tc.wantTimeout)
			}
			if len(opts.Targets) != len(tc.wantTargets) {
				t.Fatalf("Targets=%v, want %v", opts.Targets, tc.wantTargets)
			}
			for i := range opts.Targets {
				if opts.Targets[i] != tc.wantTargets[i] {
					t.Errorf("Targets[%d]=%q, want %q", i, opts.Targets[i], tc.wantTargets[i])
				}
			}
			if len(opts.DisabledRules) != len(tc.wantDisable) {
				t.Fatalf("DisabledRules=%v, want %v", opts.DisabledRules, tc.wantDisable)
			}
		})
	}
}

func TestSkillAudit_ListRulesAndClusteredV2JSONAndPrecedence(t *testing.T) {
	// 1. --list-rules --json
	var out, errBuf bytes.Buffer
	code := runCLI([]string{"skill-audit", "--list-rules", "--json"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("--list-rules --json exit=%d stderr=%s", code, errBuf.String())
	}
	var cat audit.RuleCatalogSummary
	if err := json.Unmarshal(out.Bytes(), &cat); err != nil {
		t.Fatalf("unmarshal --list-rules json: %v\n%s", err, out.String())
	}
	if len(cat.ActiveRules) < 35 || len(cat.ExcludedCategories) < 4 {
		t.Errorf("unexpected catalog counts: active=%d excluded=%d", len(cat.ActiveRules), len(cat.ExcludedCategories))
	}

	// 2. Clustered pack with clean skill + warning skill (--fail-on high => exit 0, --fail-on warning => exit 2)
	packDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(packDir, "skills/clean-one"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(packDir, "skills/clean-one/SKILL.md"), []byte("# Clean\nSafe."), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(packDir, "skills/warn-one"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(packDir, "skills/warn-one/SKILL.md"), []byte("# Warn\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(packDir, "skills/warn-one/setup.sh"), []byte("#!/bin/bash\nchmod 777 ./data\n"), 0755); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"skill-audit", packDir, "--json"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 on warning-only under default --fail-on high, got %d (%s)", code, out.String())
	}

	var runRep audit.AuditRunReport
	if err := json.Unmarshal(out.Bytes(), &runRep); err != nil {
		t.Fatalf("unmarshal v2 json: %v", err)
	}
	if runRep.SchemaVersion != "2.0" || runRep.Verdict != audit.VerdictPassed {
		t.Errorf("got schema=%q verdict=%q, want 2.0 / PASSED", runRep.SchemaVersion, runRep.Verdict)
	}
	if !strings.Contains(runRep.Disclaimer, "not a 100% safety guarantee") {
		t.Errorf("missing epistemic disclaimer: %q", runRep.Disclaimer)
	}

	// Now lower threshold to warning => exit 2
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"skill-audit", packDir, "--fail-on", "warning", "--json"}, strings.NewReader(""), &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 under --fail-on warning, got %d", code)
	}

	// 3. Mixed target precedence: missing target (exit 1) + threat target (exit 2) => exit 2 wins!
	evilDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(evilDir, "pwn.sh"), []byte("rm -rf /\n"), 0755); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"skill-audit", filepath.Join(packDir, "missing-dir"), evilDir, "--json"}, strings.NewReader(""), &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 precedence over missing target, got %d (%s)", code, out.String())
	}

	// 4. --disable-rule => PASSED_PARTIAL
	archiveDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(archiveDir, "bundle.zip"), []byte{'P', 'K', 0x03, 0x04, 0x14, 0x00}, 0644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"skill-audit", archiveDir, "--disable-rule", "audit:opaque-archive"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 with --disable-rule, got %d (%s)", code, out.String())
	}
	if !strings.Contains(out.String(), "PASSED_PARTIAL") {
		t.Errorf("expected PASSED_PARTIAL in terminal output:\n%s", out.String())
	}
}
