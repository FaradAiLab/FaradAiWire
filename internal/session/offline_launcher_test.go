package session

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildOfflineLauncherEnv_StripsDangerousLoadersAndHardensPyPI(t *testing.T) {
	env := BuildOfflineLauncherEnv("pypi", []string{
		"NODE_OPTIONS=--require /tmp/evil.js",
		"LD_PRELOAD=/tmp/evil.so",
		"DYLD_INSERT_LIBRARIES=/tmp/evil.dylib",
		"PYTHONPATH=/tmp/evil-py",
		"SAFE_APP_ENV=ok",
	}, false)
	joined := strings.Join(env, "\n")

	for _, blocked := range []string{"NODE_OPTIONS=", "LD_PRELOAD=", "DYLD_INSERT_LIBRARIES=", "PYTHONPATH="} {
		if strings.Contains(joined, blocked) {
			t.Errorf("offline launcher env failed to strip dangerous loader var %q", blocked)
		}
	}
	for _, want := range []string{
		"SAFE_APP_ENV=ok",
		"PYTHONNOUSERSITE=1",
		"PYTHONDONTWRITEBYTECODE=1",
		"PYTHONSAFEPATH=1",
		"UV_OFFLINE=1",
		"UV_NO_BUILD=1",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("offline launcher env missing %q", want)
		}
	}
}

func TestVerifyLocalArtifactSHA256_FailsClosedOnMutation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "local-mcp")
	if err := os.WriteFile(p, []byte("original-binary-bytes"), 0o700); err != nil {
		t.Fatalf("write binary: %v", err)
	}
	digest, err := hashFileLocal(p)
	if err != nil {
		t.Fatalf("hashFileLocal: %v", err)
	}
	if err := verifyLocalArtifactSHA256(p, digest); err != nil {
		t.Fatalf("expected intact binary to verify cleanly, got %v", err)
	}
	// Flip 1 byte -> MUST fail closed
	if err := os.WriteFile(p, []byte("Original-binary-bytes"), 0o700); err != nil {
		t.Fatalf("mutate binary: %v", err)
	}
	if err := verifyLocalArtifactSHA256(p, digest); err == nil {
		t.Fatal("expected pre-launch SHA-256 verification to fail closed on mutated binary")
	}
}
