//go:build darwin

package mcpprobe

import (
	"context"
	"strings"
	"testing"
)

func TestBuildDarwinSBPLProfile_TargetedMachDeniesAndSharedTempNarrowing(t *testing.T) {
	verDir := t.TempDir()
	tmpDir := t.TempDir()

	profile := buildDarwinSBPLProfile(verDir, tmpDir, "/private/tmp/fake-mcp")

	for _, required := range []string{
		`(deny mach-lookup`,
		`(global-name "com.apple.mDNSResponder")`,
		`(global-name "com.apple.dnssd.service")`,
		`(global-name "com.apple.SecurityServer")`,
		`(global-name "com.apple.pboard")`,
		`(global-name-prefix "com.apple.pasteboard.")`,
		`(global-name-prefix "com.apple.securityd")`,
		`(global-name-prefix "com.apple.lsd.")`,
		`(literal "/private/tmp/fake-mcp")`,
	} {
		if !strings.Contains(profile, required) {
			t.Errorf("SBPL profile missing required hardening directive %q:\n%s", required, profile)
		}
	}

	for _, forbidden := range []string{
		`(subpath "/private/tmp")`,
		`(subpath "/tmp")`,
	} {
		if strings.Contains(profile, forbidden) {
			t.Errorf("SBPL profile must not grant broad shared temp dir %q:\n%s", forbidden, profile)
		}
	}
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
