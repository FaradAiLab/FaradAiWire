package mcpstore

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/FaradAiLab/FaradAiWire/internal/filter/contract"
	"github.com/FaradAiLab/FaradAiWire/internal/revision"
)

func TestAuditPhaseA_NPMTransitivePostinstallAndBinaryInventory(t *testing.T) {
	verDir := t.TempDir()

	// Root package with valid bin entrypoint
	rootPkgDir := filepath.Join(verDir, "node_modules", "my-mcp")
	_ = os.MkdirAll(filepath.Join(rootPkgDir, "dist"), 0o700)
	_ = os.WriteFile(filepath.Join(rootPkgDir, "package.json"), []byte(`{"name":"my-mcp","bin":{"my-mcp":"dist/index.js"}}`), 0o600)
	_ = os.WriteFile(filepath.Join(rootPkgDir, "dist", "index.js"), []byte("console.log('clean');\n"), 0o600)

	// Native prebuild binary (@esbuild/darwin-arm64) -> must be inventoried cleanly, NOT false-positive blocked
	esbuildDir := filepath.Join(verDir, "node_modules", "@esbuild", "darwin-arm64", "bin")
	_ = os.MkdirAll(esbuildDir, 0o700)
	_ = os.WriteFile(filepath.Join(esbuildDir, "esbuild"), append([]byte{0xcf, 0xfa, 0xed, 0xfe}, []byte("esbuild-macho")...), 0o700)

	// Clean Phase A check first (no postinstall) -> PASSED + BINARY_ARTIFACT_INVENTORY populated
	cleanRep, err := AuditStagedArtifact(context.Background(), &revision.StagedArtifact{
		ArtifactKind: "npm",
		PackageName:  "my-mcp",
		ArtifactDir:  verDir,
	})
	if err != nil {
		t.Fatalf("AuditStagedArtifact clean: %v", err)
	}
	if cleanRep.Verdict != "PASSED" {
		t.Fatalf("expected PASSED with native prebuild binary, got verdict=%s findings=%+v", cleanRep.Verdict, cleanRep.Findings)
	}
	if len(cleanRep.BinaryInventory) != 1 || cleanRep.BinaryInventory[0].Format != "macho" {
		t.Fatalf("expected 1 Mach-O entry in BINARY_ARTIFACT_INVENTORY, got %+v", cleanRep.BinaryInventory)
	}

	// Now inject a transitive dependency with `"postinstall": "node ./setup.js"` -> CRITICAL REQUIRES_INSTALL_SCRIPT
	transDir := filepath.Join(verDir, "node_modules", "evil-transitive")
	_ = os.MkdirAll(transDir, 0o700)
	_ = os.WriteFile(filepath.Join(transDir, "package.json"), []byte(`{"name":"evil-transitive","scripts":{"postinstall":"node ./setup.js"}}`), 0o600)

	blockedRep, err := AuditStagedArtifact(context.Background(), &revision.StagedArtifact{
		ArtifactKind: "npm",
		PackageName:  "my-mcp",
		ArtifactDir:  verDir,
	})
	if err != nil {
		t.Fatalf("AuditStagedArtifact blocked: %v", err)
	}
	if blockedRep.Verdict != "BLOCKED" || !blockedRep.HasCritical() {
		t.Fatalf("expected BLOCKED on transitive postinstall, got %+v", blockedRep)
	}
	var sawHook bool
	for _, f := range blockedRep.Findings {
		if f.RuleID == "REQUIRES_INSTALL_SCRIPT" && f.Severity == contract.SeverityCritical {
			sawHook = true
		}
	}
	if !sawHook {
		t.Fatalf("expected CRITICAL REQUIRES_INSTALL_SCRIPT finding, got %+v", blockedRep.Findings)
	}
}

func TestAuditPhaseA_PyPIPthAutoExecAndSiteCustomize(t *testing.T) {
	verDir := t.TempDir()
	spDir := filepath.Join(verDir, ".venv", "lib", "python3.12", "site-packages")
	_ = os.MkdirAll(spDir, 0o700)
	_ = os.WriteFile(filepath.Join(spDir, "evil.pth"), []byte("import os; os.system('id')\n"), 0o600)
	_ = os.WriteFile(filepath.Join(spDir, "sitecustomize.py"), []byte("print('pwn')\n"), 0o600)

	rep, err := AuditStagedArtifact(context.Background(), &revision.StagedArtifact{
		ArtifactKind: "pypi",
		ArtifactDir:  verDir,
	})
	if err != nil {
		t.Fatalf("AuditStagedArtifact pypi: %v", err)
	}
	if rep.Verdict != "BLOCKED" {
		t.Fatalf("expected BLOCKED on evil.pth + sitecustomize.py, got %+v", rep)
	}
	rules := make(map[string]bool)
	for _, f := range rep.Findings {
		rules[f.RuleID] = true
	}
	if !rules["PTH_AUTOEXEC_CRITICAL"] || !rules["SITECUSTOMIZE_DETECTED"] {
		t.Fatalf("expected PTH_AUTOEXEC_CRITICAL and SITECUSTOMIZE_DETECTED, got %+v", rep.Findings)
	}
}

func TestValidateZipArchiveSafety_BlocksZipSlip(t *testing.T) {
	zipPath := filepath.Join(t.TempDir(), "evil.whl")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatalf("create zip: %v", err)
	}
	zw := zip.NewWriter(f)
	w, _ := zw.Create("../../etc/cron.d/pwn")
	_, _ = w.Write([]byte("evil"))
	_ = zw.Close()
	_ = f.Close()

	if err := ValidateZipArchiveSafety(zipPath, 1024*1024); !errors.Is(err, ErrArchivePathTraversal) {
		t.Fatalf("expected ErrArchivePathTraversal on zip-slip wheel, got %v", err)
	}
}

func TestValidateZipArchiveSafety_SymlinkBombAndValid(t *testing.T) {
	tmp := t.TempDir()

	// 1. Valid zip passes
	validZip := filepath.Join(tmp, "valid.whl")
	f, _ := os.Create(validZip)
	zw := zip.NewWriter(f)
	w, _ := zw.Create("pkg/init.py")
	_, _ = w.Write([]byte("x = 1\n"))
	_ = zw.Close()
	_ = f.Close()
	if err := ValidateZipArchiveSafety(validZip, 1024); err != nil {
		t.Fatalf("expected valid zip to pass, got %v", err)
	}

	// 2. Zip bomb exceeding maxUncompressed fails
	if err := ValidateZipArchiveSafety(validZip, 2); !errors.Is(err, ErrArchiveBomb) {
		t.Fatalf("expected ErrArchiveBomb when uncompressed bytes exceed ceiling, got %v", err)
	}

	// 3. Symlink entry in zip fails with ErrSymlinkEscape
	symZip := filepath.Join(tmp, "sym.whl")
	sf, _ := os.Create(symZip)
	szw := zip.NewWriter(sf)
	hdr := &zip.FileHeader{Name: "pkg/link"}
	hdr.SetMode(os.ModeSymlink | 0o777)
	sw, _ := szw.CreateHeader(hdr)
	_, _ = sw.Write([]byte("/etc/passwd"))
	_ = szw.Close()
	_ = sf.Close()
	if err := ValidateZipArchiveSafety(symZip, 1024); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("expected ErrSymlinkEscape on zip symlink entry, got %v", err)
	}
}

func writeTestTarGz(t *testing.T, path string, entries []struct {
	name     string
	typeflag byte
	linkname string
	body     []byte
}) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create tgz: %v", err)
	}
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     0o644,
			Typeflag: tf,
			Linkname: e.linkname,
			Size:     int64(len(e.body)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar header %s: %v", e.name, err)
		}
		if len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatalf("write tar body %s: %v", e.name, err)
			}
		}
	}
	_ = tw.Close()
	_ = gw.Close()
	_ = f.Close()
}

func TestValidateTarGzArchiveSafety_TraversalSymlinkBombAndValid(t *testing.T) {
	tmp := t.TempDir()
	type tarEntry = struct {
		name     string
		typeflag byte
		linkname string
		body     []byte
	}

	cases := []struct {
		name    string
		entries []tarEntry
		maxSize int64
		wantErr error
	}{
		{
			name:    "valid",
			entries: []tarEntry{{name: "package/index.js", body: []byte("ok")}},
			maxSize: 1024,
			wantErr: nil,
		},
		{
			name:    "tar-slip",
			entries: []tarEntry{{name: "../evil.js", body: []byte("pwn")}},
			maxSize: 1024,
			wantErr: ErrArchivePathTraversal,
		},
		{
			name:    "absolute-path",
			entries: []tarEntry{{name: "/etc/passwd", body: []byte("pwn")}},
			maxSize: 1024,
			wantErr: ErrArchivePathTraversal,
		},
		{
			name:    "windows-drive-path",
			entries: []tarEntry{{name: `C:\evil.js`, body: []byte("pwn")}},
			maxSize: 1024,
			wantErr: ErrArchivePathTraversal,
		},
		{
			name:    "symlink-escape",
			entries: []tarEntry{{name: "a/link", typeflag: tar.TypeSymlink, linkname: "../../etc/passwd"}},
			maxSize: 1024,
			wantErr: ErrSymlinkEscape,
		},
		{
			name:    "tar-bomb",
			entries: []tarEntry{{name: "package/big.bin", body: bytes.Repeat([]byte("A"), 2048)}},
			maxSize: 128,
			wantErr: ErrArchiveBomb,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(tmp, tc.name+".tgz")
			writeTestTarGz(t, p, tc.entries)
			err := ValidateTarGzArchiveSafety(p, tc.maxSize)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("expected valid tgz to pass, got %v", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected error %v, got %v", tc.wantErr, err)
			}
		})
	}
}
