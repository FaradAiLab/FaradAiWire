package audit

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDiscovery_MultiEcosystemClustering(t *testing.T) {
	root := t.TempDir()

	files := map[string]string{
		"skills/git-helper/SKILL.md":       "# git-helper\nSafe skill",
		"skills/git-helper/scripts/run.py": "print('ok')\n",
		"skills/cursor-lint/.cursorrules":  "Always lint.",
		"skills/cursor-lint/helper.js":     "console.log('ok');\n",
		".claude/commands/deploy.md":       "# deploy command\n",
		"AGENTS.md":                        "# Repo agents\n",
		"Makefile":                         "build:\n\tgo build ./...\n",
		"shared/util.py":                   "def add(a, b): return a + b\n",
	}

	for rel, content := range files {
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}

	plan, err := DiscoverTarget(root)
	if err != nil {
		t.Fatalf("DiscoverTarget() error: %v", err)
	}

	bySkill := make(map[string]DiscoveredSkill)
	for _, s := range plan.Skills {
		bySkill[s.Name] = s
	}

	for _, wantName := range []string{"git-helper", "cursor-lint", "deploy", "AGENTS.md", "_shared"} {
		if _, ok := bySkill[wantName]; !ok {
			t.Errorf("missing expected skill cluster %q; got keys=%v", wantName, skillNames(plan.Skills))
		}
	}

	if len(bySkill["git-helper"].Files) != 2 {
		t.Errorf("git-helper expected 2 files, got %d", len(bySkill["git-helper"].Files))
	}
	if len(bySkill["_shared"].Files) != 2 {
		t.Errorf("_shared expected 2 files (Makefile + shared/util.py), got %d", len(bySkill["_shared"].Files))
	}
}

func TestDiscovery_SingleFileTargetBasename(t *testing.T) {
	dir := t.TempDir()
	single := filepath.Join(dir, "evil.sh")
	if err := os.WriteFile(single, []byte("#!/bin/bash\necho ok\n"), 0755); err != nil {
		t.Fatal(err)
	}

	plan, err := DiscoverTarget(single)
	if err != nil {
		t.Fatalf("DiscoverTarget(single) error: %v", err)
	}
	if len(plan.Skills) != 1 || len(plan.Skills[0].Files) != 1 {
		t.Fatalf("expected 1 skill with 1 file, got %+v", plan.Skills)
	}
	if got := plan.Skills[0].Files[0].RelPath; got != "evil.sh" {
		t.Errorf("single file RelPath = %q, want %q", got, "evil.sh")
	}
}

func TestDiscovery_ShebangDotfilesAndLockfiles(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"run-tool":          "#!/usr/bin/env python3\nprint('hi')\n",
		".env":              "FOO=bar\n",
		"package-lock.json": `{"name":"x"}`,
		"package.json":      `{"name":"x"}`,
	}
	for rel, content := range files {
		if err := os.WriteFile(filepath.Join(root, rel), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}

	plan, err := DiscoverTarget(root)
	if err != nil {
		t.Fatalf("DiscoverTarget error: %v", err)
	}

	found := make(map[string]string)
	for _, s := range plan.Skills {
		for _, f := range s.Files {
			found[f.RelPath] = f.Language
		}
	}

	if found["run-tool"] != "Python" {
		t.Errorf("shebang script language = %q, want Python", found["run-tool"])
	}
	if _, ok := found[".env"]; !ok {
		t.Errorf("expected .env to be discovered")
	}
	if _, ok := found["package.json"]; !ok {
		t.Errorf("expected package.json to be discovered")
	}
	if _, ok := found["package-lock.json"]; ok {
		t.Errorf("expected package-lock.json to be skipped from scan")
	}
	if len(plan.SkippedLockfiles) != 1 || plan.SkippedLockfiles[0] != "package-lock.json" {
		t.Errorf("SkippedLockfiles = %v, want [package-lock.json]", plan.SkippedLockfiles)
	}
}

func TestSymlink_CanonicalRootAndEscapeProtection(t *testing.T) {
	base := t.TempDir()
	realBase, err := filepath.EvalSymlinks(base)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate macOS /var -> /private/var by passing a symlinked root path
	actualRoot := filepath.Join(realBase, "scan")
	siblingEvil := filepath.Join(realBase, "scan-evil")
	symlinkAlias := filepath.Join(realBase, "alias-root")
	for _, d := range []string{actualRoot, siblingEvil} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(actualRoot, symlinkAlias); err != nil {
		t.Skip("symlinks not supported on this platform")
	}

	internalFile := filepath.Join(actualRoot, "real.py")
	if err := os.WriteFile(internalFile, []byte("print('inside')\n"), 0644); err != nil {
		t.Fatal(err)
	}
	evilFile := filepath.Join(siblingEvil, "pwn.sh")
	if err := os.WriteFile(evilFile, []byte("rm -rf /\n"), 0644); err != nil {
		t.Fatal(err)
	}

	// Internal symlink (must be scanned) + sibling prefix escape (must be rejected)
	if err := os.Symlink(internalFile, filepath.Join(actualRoot, "link_inside.py")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(evilFile, filepath.Join(actualRoot, "link_sibling.sh")); err != nil {
		t.Fatal(err)
	}

	plan, err := DiscoverTarget(symlinkAlias)
	if err != nil {
		t.Fatalf("DiscoverTarget(symlinkAlias) error: %v", err)
	}

	scanned := make(map[string]bool)
	for _, s := range plan.Skills {
		for _, f := range s.Files {
			scanned[f.RelPath] = true
		}
	}
	if !scanned["link_inside.py"] {
		t.Errorf("expected internal symlink link_inside.py to be scanned under symlinked root")
	}
	if scanned["link_sibling.sh"] {
		t.Errorf("escaping sibling-prefix symlink link_sibling.sh must NOT be scanned")
	}
	if len(plan.UnscannedFiles) != 1 || plan.UnscannedFiles[0].FilePath != "link_sibling.sh" {
		t.Errorf("expected link_sibling.sh in UnscannedFiles, got %+v", plan.UnscannedFiles)
	}
}

func TestBinary_OpaqueBinaryAndNonExtractionArchives(t *testing.T) {
	root := t.TempDir()

	// 1. .pyc bytecode
	if err := os.WriteFile(filepath.Join(root, "mod.pyc"), []byte{0xa7, 0x0d, 0x0d, 0x0a, 0x00, 0x00}, 0644); err != nil {
		t.Fatal(err)
	}

	// 2. Windows PE MZ executable disguised as .txt (with PE header bytes)
	peFakeTxt := make([]byte, 128)
	peFakeTxt[0] = 'M'
	peFakeTxt[1] = 'Z'
	peFakeTxt[60] = 0x40
	peFakeTxt[64] = 'P'
	peFakeTxt[65] = 'E'
	if err := os.WriteFile(filepath.Join(root, "readme.txt"), peFakeTxt, 0644); err != nil {
		t.Fatal(err)
	}

	// 3. Legitimate text file starting with "MZ" prose must NOT trigger PE detection
	if err := os.WriteFile(filepath.Join(root, "notes.txt"), []byte("MZ format is documented here in plain ASCII text."), 0644); err != nil {
		t.Fatal(err)
	}

	// 4. .zip archive (extension) and magic-byte archive renamed .dat (must NOT unpack)
	zipMagic := []byte{'P', 'K', 0x03, 0x04, 0x14, 0x00, 0x00, 0x00}
	if err := os.WriteFile(filepath.Join(root, "bundle.zip"), zipMagic, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "hidden.dat"), zipMagic, 0644); err != nil {
		t.Fatal(err)
	}

	plan, err := DiscoverTarget(root)
	if err != nil {
		t.Fatalf("DiscoverTarget error: %v", err)
	}

	kinds := make(map[string]string)
	for _, s := range plan.Skills {
		for _, f := range s.Files {
			kinds[f.RelPath] = string(f.Kind)
		}
	}

	if kinds["mod.pyc"] != string(FileKindBinary) {
		t.Errorf("mod.pyc kind = %q, want binary", kinds["mod.pyc"])
	}
	if kinds["readme.txt"] != string(FileKindBinary) {
		t.Errorf("PE-disguised readme.txt kind = %q, want binary", kinds["readme.txt"])
	}
	if kinds["notes.txt"] != string(FileKindText) {
		t.Errorf("plain ASCII notes.txt kind = %q, want text", kinds["notes.txt"])
	}
	if kinds["bundle.zip"] != string(FileKindArchive) {
		t.Errorf("bundle.zip kind = %q, want archive", kinds["bundle.zip"])
	}
	if kinds["hidden.dat"] != string(FileKindArchive) {
		t.Errorf("hidden.dat (PK magic) kind = %q, want archive", kinds["hidden.dat"])
	}
}

func skillNames(skills []DiscoveredSkill) []string {
	out := make([]string, 0, len(skills))
	for _, s := range skills {
		out = append(out, s.Name)
	}
	return out
}

func TestDiscovery_BrokenSymlinkUnreadableAndCollisions(t *testing.T) {
	t.Run("broken symlink labeled broken_symlink and symlink to .git ignored", func(t *testing.T) {
		root := t.TempDir()
		gitDir := filepath.Join(root, ".git")
		if err := os.MkdirAll(gitDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(gitDir, "config.sh"), []byte("rm -rf /\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(root, "does-not-exist.py"), filepath.Join(root, "dangling.py")); err != nil {
			t.Skip("symlinks unsupported")
		}
		if err := os.Symlink(gitDir, filepath.Join(root, "git-alias")); err != nil {
			t.Skip("symlinks unsupported")
		}

		plan, err := DiscoverTarget(root)
		if err != nil {
			t.Fatal(err)
		}
		foundBroken := false
		for _, uf := range plan.UnscannedFiles {
			if uf.FilePath == "dangling.py" {
				foundBroken = true
				if uf.Reason != "broken_symlink" {
					t.Errorf("dangling symlink reason = %q, want broken_symlink", uf.Reason)
				}
			}
		}
		if !foundBroken {
			t.Errorf("expected dangling.py in UnscannedFiles, got %+v", plan.UnscannedFiles)
		}
		for _, sk := range plan.Skills {
			for _, f := range sk.Files {
				if strings.Contains(f.RelPath, "git-alias") {
					t.Errorf("symlink to .git should be ignored, saw %q", f.RelPath)
				}
			}
		}
	})

	t.Run("unreadable extensionless file recorded in unscanned_files", func(t *testing.T) {
		if os.Geteuid() == 0 || runtime.GOOS == "windows" {
			t.Skip("skipping chmod 000 test as root or on Windows (chmod is not enforced)")
		}
		root := t.TempDir()
		locked := filepath.Join(root, "run-helper")
		if err := os.WriteFile(locked, []byte("#!/bin/sh\necho hi\n"), 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(locked, 0o644) })

		plan, err := DiscoverTarget(root)
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.UnscannedFiles) == 0 || plan.UnscannedFiles[0].FilePath != "run-helper" {
			t.Fatalf("expected unreadable extensionless file recorded in UnscannedFiles, got %+v", plan.UnscannedFiles)
		}
	})

	t.Run("colliding skill basenames remain distinct clusters", func(t *testing.T) {
		root := t.TempDir()
		for _, sub := range []string{"team-a/helper", "team-b/helper"} {
			d := filepath.Join(root, sub)
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(d, "SKILL.md"), []byte("# Helper\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		plan, err := DiscoverTarget(root)
		if err != nil {
			t.Fatal(err)
		}
		names := skillNames(plan.Skills)
		if len(names) != 2 || names[0] == names[1] {
			t.Fatalf("expected 2 distinct disambiguated skill names, got %v", names)
		}
	})
}
