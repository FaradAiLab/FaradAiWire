package mcpstore

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/FaradAiLab/FaradAiWire/internal/revision"
)

// AuditPhaseA executes the dedicated Phase A Package Supply-Chain Audit over a staged stdio
// artifact directory (completely independent of SkillSecurityAudit v2 under internal/filter/audit).
// It hard-blocks npm lifecycle scripts, binding.gyp, Python .pth auto-exec, sitecustomize.py,
// and emits structured BINARY_ARTIFACT_INVENTORY entries for compiled binaries / native addons.
func (s *Store) AuditPhaseA(ctx context.Context, artifact *revision.StagedArtifact) (*revision.PhaseAReport, error) {
	if artifact == nil || strings.TrimSpace(artifact.ArtifactDir) == "" {
		return &revision.PhaseAReport{Verdict: "N/A_REMOTE"}, nil
	}
	return AuditStagedArtifact(ctx, artifact)
}

// AuditStagedArtifact runs ecosystem-specific Phase A supply-chain checks and collects
// BINARY_ARTIFACT_INVENTORY across the staged artifact directory.
func AuditStagedArtifact(ctx context.Context, artifact *revision.StagedArtifact) (*revision.PhaseAReport, error) {
	report := &revision.PhaseAReport{
		Verdict: "PASSED",
	}

	kind := strings.ToLower(strings.TrimSpace(artifact.ArtifactKind))
	switch kind {
	case "npm":
		npmFindings, err := auditNPMTree(ctx, artifact.ArtifactDir, artifact.PackageName)
		if err != nil {
			return nil, err
		}
		report.Findings = append(report.Findings, npmFindings...)
	case "pypi":
		pypiFindings, err := auditPyPITree(ctx, artifact.ArtifactDir)
		if err != nil {
			return nil, err
		}
		report.Findings = append(report.Findings, pypiFindings...)
	case "local":
		// Local binary/script trees are validated by os.Root staging + binary inventory below.
	}

	// Collect BINARY_ARTIFACT_INVENTORY (ELF, Mach-O, PE, WASM, .node/.so/.dylib/.dll/.pyd)
	// without emitting false-positive CRITICAL opaque-binary errors.
	binaries, err := CollectBinaryInventory(artifact.ArtifactDir)
	if err != nil {
		return nil, fmt.Errorf("collect BINARY_ARTIFACT_INVENTORY: %w", err)
	}
	report.BinaryInventory = binaries

	if report.HasCritical() {
		report.Verdict = "BLOCKED"
	}
	return report, nil
}

// CollectBinaryInventory traverses dir (no 10,000-file SkillSecurityAudit cap!) and catalogs all
// compiled executable binaries and native prebuilt addons with their exact SHA-256 and size.
func CollectBinaryInventory(dir string) ([]revision.BinaryArtifactEntry, error) {
	var entries []revision.BinaryArtifactEntry
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		format, classification, ok := detectBinaryArtifact(p)
		if !ok {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		digest, err := HashFileSHA256(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			rel = filepath.Base(p)
		}
		entries = append(entries, revision.BinaryArtifactEntry{
			RelativePath:   filepath.ToSlash(rel),
			SHA256:         digest,
			SizeBytes:      info.Size(),
			Format:         format,
			Classification: classification,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].RelativePath < entries[j].RelativePath })
	return entries, nil
}

func detectBinaryArtifact(path string) (format string, classification string, isBin bool) {
	ext := strings.ToLower(filepath.Ext(path))
	f, err := os.Open(path)
	if err != nil {
		return "", "", false
	}
	defer f.Close()

	var magic [4]byte
	n, _ := io.ReadFull(f, magic[:])
	head := magic[:n]

	switch {
	case len(head) >= 4 && bytes.Equal(head[:4], []byte{0x7f, 'E', 'L', 'F'}):
		format = "elf"
	case len(head) >= 4 && (bytes.Equal(head[:4], []byte{0xfe, 0xed, 0xfa, 0xce}) ||
		bytes.Equal(head[:4], []byte{0xfe, 0xed, 0xfa, 0xcf}) ||
		bytes.Equal(head[:4], []byte{0xce, 0xfa, 0xed, 0xfe}) ||
		bytes.Equal(head[:4], []byte{0xcf, 0xfa, 0xed, 0xfe}) ||
		bytes.Equal(head[:4], []byte{0xca, 0xfe, 0xba, 0xbe}) ||
		bytes.Equal(head[:4], []byte{0xbe, 0xba, 0xfe, 0xca})):
		format = "macho"
	case len(head) >= 2 && head[0] == 'M' && head[1] == 'Z':
		format = "pe"
	case len(head) >= 4 && bytes.Equal(head[:4], []byte{0x00, 'a', 's', 'm'}):
		format = "wasm"
	}

	switch ext {
	case ".node":
		if format == "" {
			format = "addon"
		}
		return format, "native_addon", true
	case ".so", ".dylib", ".dll", ".pyd":
		if format == "" {
			format = strings.TrimPrefix(ext, ".")
		}
		return format, "shared_library", true
	case ".wasm":
		return "wasm", "native_addon", true
	}

	if format != "" {
		return format, "compiled_mcp_binary", true
	}
	return "", "", false
}
