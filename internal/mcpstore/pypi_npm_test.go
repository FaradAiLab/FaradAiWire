package mcpstore

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveNPMEntrypoint_DeterministicBinSelection(t *testing.T) {
	versionDir := t.TempDir()
	pkgDir := filepath.Join(versionDir, "node_modules", "multi-bin-mcp")
	if err := os.MkdirAll(pkgDir, 0o700); err != nil {
		t.Fatalf("mkdir pkgDir: %v", err)
	}
	pkgJSON := `{"name":"multi-bin-mcp","bin":{"zeta":"z.js","alpha":"a.js"}}`
	if err := os.WriteFile(filepath.Join(pkgDir, "package.json"), []byte(pkgJSON), 0o600); err != nil {
		t.Fatalf("write package.json: %v", err)
	}
	for _, f := range []string{"a.js", "z.js"} {
		if err := os.WriteFile(filepath.Join(pkgDir, f), []byte("console.log('ok');\n"), 0o600); err != nil {
			t.Fatalf("write %s: %v", f, err)
		}
	}

	want := filepath.Join(pkgDir, "a.js")
	for i := 0; i < 50; i++ {
		got, err := ResolveNPMEntrypoint(versionDir, "multi-bin-mcp")
		if err != nil {
			t.Fatalf("iteration %d: ResolveNPMEntrypoint error: %v", i, err)
		}
		if got != want {
			t.Fatalf("iteration %d: expected deterministic entrypoint %q, got %q", i, want, got)
		}
	}
}

func TestValidatePinnedVersions_NPMAndPyPI(t *testing.T) {
	for _, valid := range []string{"1.0.0", "2.3.4-rc.1", "0.1.2+build.9"} {
		if err := ValidatePinnedNPMVersion(valid); err != nil {
			t.Errorf("expected valid npm version %q, got %v", valid, err)
		}
	}
	for _, invalid := range []string{"", "^1.0.0", "~1.2.3", "*", "latest", "git+https://evil/repo", "file:../local", "1.0"} {
		if err := ValidatePinnedNPMVersion(invalid); !errors.Is(err, ErrInvalidVersionSpec) {
			t.Errorf("expected ErrInvalidVersionSpec for npm %q, got %v", invalid, err)
		}
	}

	for _, valid := range []string{"1.2.3", "0.5.0rc1", "2.0.1.post1", "3.1.0.dev2"} {
		if err := ValidatePinnedPyPIVersion(valid); err != nil {
			t.Errorf("expected valid pypi version %q, got %v", valid, err)
		}
	}
	for _, invalid := range []string{"", ">=1.0.0", "==1.0.0", "1.2.*", "git+https://evil/repo", "file:///tmp/x"} {
		if err := ValidatePinnedPyPIVersion(invalid); !errors.Is(err, ErrInvalidVersionSpec) {
			t.Errorf("expected ErrInvalidVersionSpec for pypi %q, got %v", invalid, err)
		}
	}
}

func TestValidatePackageNames_RejectsTraversalAndInjection(t *testing.T) {
	for _, good := range []string{"@modelcontextprotocol/server-filesystem", "mcp-server", "lodash.debounce"} {
		if err := ValidateNPMPackageName(good); err != nil {
			t.Errorf("expected valid npm package name %q, got %v", good, err)
		}
	}
	for _, bad := range []string{"", "../../bin/sh", "foo/bar", "; rm -rf /", "@scope/../evil", "UPPERCASE", "-flag"} {
		if err := ValidateNPMPackageName(bad); !errors.Is(err, ErrInvalidVersionSpec) {
			t.Errorf("expected ErrInvalidVersionSpec for npm package %q, got %v", bad, err)
		}
	}

	for _, good := range []string{"mcp-server_git", "fastmcp", "foo.bar"} {
		if err := ValidatePyPIPackageName(good); err != nil {
			t.Errorf("expected valid pypi package name %q, got %v", good, err)
		}
	}
	for _, bad := range []string{"", "../../bin/sh", "foo/bar", "; rm -rf /", "-flag", "foo..bar"} {
		if err := ValidatePyPIPackageName(bad); !errors.Is(err, ErrInvalidVersionSpec) {
			t.Errorf("expected ErrInvalidVersionSpec for pypi package %q, got %v", bad, err)
		}
	}
}

func TestBuildIsolatedNPMEnv(t *testing.T) {
	env := buildIsolatedNPMEnv("/tmp/home", "/tmp/cache", "http://127.0.0.1:9999", "https://registry.example.org")
	joined := strings.Join(env, "\n")
	for _, want := range []string{
		"HOME=/tmp/home",
		"TMPDIR=/tmp/home",
		"npm_config_ignore_scripts=true",
		"npm_config_userconfig=/dev/null",
		"npm_config_globalconfig=/dev/null",
		"npm_config_cache=/tmp/cache",
		"HTTP_PROXY=http://127.0.0.1:9999",
		"HTTPS_PROXY=http://127.0.0.1:9999",
		"npm_config_registry=https://registry.example.org",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected %q in isolated npm env, got:\n%s", want, joined)
		}
	}
}

func TestVerifyVenvIsolation(t *testing.T) {
	// 1. include-system-site-packages = false -> PASS
	goodDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(goodDir, "pyvenv.cfg"), []byte("home = /usr/bin\ninclude-system-site-packages = false\n"), 0o600)
	if err := VerifyVenvIsolation(goodDir); err != nil {
		t.Fatalf("expected isolated venv to pass, got %v", err)
	}

	// 2. include-system-site-packages = true -> FAIL
	badDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(badDir, "pyvenv.cfg"), []byte("home = /usr/bin\ninclude-system-site-packages = true\n"), 0o600)
	if err := VerifyVenvIsolation(badDir); err == nil {
		t.Fatal("expected error when include-system-site-packages = true")
	}

	// 3. missing setting -> FAIL
	missingDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(missingDir, "pyvenv.cfg"), []byte("home = /usr/bin\n"), 0o600)
	if err := VerifyVenvIsolation(missingDir); err == nil {
		t.Fatal("expected error when include-system-site-packages is missing")
	}
}

func TestVerifyWheelRecord_ValidTamperedEscapeAndUnsupportedHash(t *testing.T) {
	sp := t.TempDir()
	pkgDir := filepath.Join(sp, "demo_mcp")
	distInfo := filepath.Join(sp, "demo_mcp-1.0.0.dist-info")
	_ = os.MkdirAll(pkgDir, 0o700)
	_ = os.MkdirAll(distInfo, 0o700)

	content := []byte("def run(): return 'ok'\n")
	sum := sha256.Sum256(content)
	b64 := base64.RawURLEncoding.EncodeToString(sum[:])

	_ = os.WriteFile(filepath.Join(pkgDir, "server.py"), content, 0o600)
	recordLine := "demo_mcp/server.py,sha256=" + b64 + ",23\n" +
		"demo_mcp-1.0.0.dist-info/RECORD,,\n"
	_ = os.WriteFile(filepath.Join(distInfo, "RECORD"), []byte(recordLine), 0o600)

	// 1. Valid RECORD passes
	if err := VerifyWheelRecord(sp, distInfo); err != nil {
		t.Fatalf("expected valid PEP 427 RECORD to pass, got %v", err)
	}

	// 2. Tampered file fails with ErrArtifactIntegrityMismatch
	_ = os.WriteFile(filepath.Join(pkgDir, "server.py"), []byte("def run(): return 'pwn'\n"), 0o600)
	if err := VerifyWheelRecord(sp, distInfo); !errors.Is(err, ErrArtifactIntegrityMismatch) {
		t.Fatalf("expected ErrArtifactIntegrityMismatch on tampered file, got %v", err)
	}

	// 3. Path traversal entry in RECORD fails with ErrSymlinkEscape
	_ = os.WriteFile(filepath.Join(distInfo, "RECORD"), []byte("../escape.py,sha256="+b64+",10\n"), 0o600)
	if err := VerifyWheelRecord(sp, distInfo); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("expected ErrSymlinkEscape on traversal RECORD entry, got %v", err)
	}

	// 4. Unsupported md5= hash fails with ErrArtifactIntegrityMismatch
	_ = os.WriteFile(filepath.Join(distInfo, "RECORD"), []byte("demo_mcp/server.py,md5=deadbeef,23\n"), 0o600)
	if err := VerifyWheelRecord(sp, distInfo); !errors.Is(err, ErrArtifactIntegrityMismatch) {
		t.Fatalf("expected ErrArtifactIntegrityMismatch on unsupported md5 hash, got %v", err)
	}
}
