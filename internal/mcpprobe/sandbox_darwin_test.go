//go:build darwin

package mcpprobe

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildDarwinSBPLProfile_TargetedMachDeniesAndSharedTempNarrowing(t *testing.T) {
	verDir := t.TempDir()
	tmpDir := t.TempDir()

	sharedCases := []struct {
		cmdPath   string
		wantLit   string
		forbidSub []string
	}{
		{"/tmp/fake-mcp", `(literal "` + resolveRealPath("/tmp/fake-mcp") + `")`, []string{`(subpath "/tmp")`, `(subpath "/private/tmp")`}},
		{"/private/tmp/fake-mcp", `(literal "/private/tmp/fake-mcp")`, []string{`(subpath "/private/tmp")`, `(subpath "/tmp")`}},
		{"/var/tmp/fake-mcp", `(literal "` + resolveRealPath("/var/tmp/fake-mcp") + `")`, []string{`(subpath "/var/tmp")`, `(subpath "/private/var/tmp")`}},
		{"/private/var/tmp/fake-mcp", `(literal "/private/var/tmp/fake-mcp")`, []string{`(subpath "/private/var/tmp")`, `(subpath "/var/tmp")`}},
	}

	requiredDenies := []string{
		`(deny mach-lookup`,
		`(global-name "com.apple.mDNSResponder")`,
		`(global-name "com.apple.dnssd.service")`,
		`(global-name "com.apple.SecurityServer")`,
		`(global-name "com.apple.pboard")`,
		`(global-name-prefix "com.apple.pasteboard.")`,
		`(global-name-prefix "com.apple.securityd")`,
		`(global-name-prefix "com.apple.lsd.")`,
	}

	for _, tc := range sharedCases {
		t.Run(tc.cmdPath, func(t *testing.T) {
			profile := buildDarwinSBPLProfile(verDir, tmpDir, tc.cmdPath)
			for _, req := range append(append([]string(nil), requiredDenies...), tc.wantLit) {
				if !strings.Contains(profile, req) {
					t.Errorf("SBPL profile for %s missing required directive %q:\n%s", tc.cmdPath, req, profile)
				}
			}
			for _, forbid := range tc.forbidSub {
				if strings.Contains(profile, forbid) {
					t.Errorf("SBPL profile for %s must not grant broad shared temp dir %q:\n%s", tc.cmdPath, forbid, profile)
				}
			}
		})
	}

	t.Run("non-temp command directory keeps subpath grant", func(t *testing.T) {
		customBinDir := filepath.Join(t.TempDir(), "custombin")
		if err := os.MkdirAll(customBinDir, 0o750); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		fakeCmd := filepath.Join(customBinDir, "fake-mcp")
		if err := os.WriteFile(fakeCmd, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		resolvedDir := resolveRealPath(customBinDir)
		profile := buildDarwinSBPLProfile(verDir, tmpDir, fakeCmd)
		wantSubpath := `(subpath "` + resolvedDir + `")`
		if !strings.Contains(profile, wantSubpath) {
			t.Errorf("SBPL profile for non-temp cmd missing %q:\n%s", wantSubpath, profile)
		}
	})
}

func TestDarwinProbeSandbox_SelfTestDoesNotMemoizeTransientContextCancel(t *testing.T) {
	sb := &darwinProbeSandbox{}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := sb.SelfTest(canceledCtx); err == nil {
		t.Fatal("expected canceled SelfTest to fail")
	}

	sb.mu.Lock()
	tested := sb.tested
	sb.mu.Unlock()
	if tested {
		t.Fatal("expected transient canceled SelfTest NOT to set s.tested = true")
	}

	// Subsequent call with a fresh context must be allowed to re-run and pass on macOS.
	if err := sb.SelfTest(context.Background()); err != nil {
		t.Fatalf("expected fresh SelfTest to pass on macOS after transient cancel, got: %v", err)
	}
}
