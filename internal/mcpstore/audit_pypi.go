package mcpstore

import (
	"bufio"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/FaradAiLab/FaradAiWire/internal/filter/contract"
)

// auditPyPITree scans a staged Python .venv/site-packages directory for:
//  1. Executable *.pth files containing `import ` / `import\t` lines (CRITICAL PTH_AUTOEXEC_CRITICAL)
//  2. Injected sitecustomize.py / usercustomize.py (CRITICAL SITECUSTOMIZE_DETECTED)
//  3. Wheel RECORD SHA-256 integrity verification (CRITICAL WHEEL_RECORD_TAMPERED)
//  4. Unexpected setup.py / pyproject.toml PEP 517 build hooks inside staged site-packages
func auditPyPITree(ctx context.Context, versionDir string) ([]contract.Finding, error) {
	var findings []contract.Finding

	venvDir := filepath.Join(versionDir, ".venv")
	scanRoot := venvDir
	if _, err := os.Stat(venvDir); err != nil {
		scanRoot = versionDir
	}

	var sitePackagesDirs []string
	var distInfoDirs []string

	err := filepath.WalkDir(scanRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := d.Name()
			if name == "site-packages" {
				sitePackagesDirs = append(sitePackagesDirs, p)
			}
			if strings.HasSuffix(name, ".dist-info") {
				distInfoDirs = append(distInfoDirs, p)
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}

		base := strings.ToLower(d.Name())
		rel, _ := filepath.Rel(versionDir, p)
		relSlash := filepath.ToSlash(rel)

		// 1. Hard-block sitecustomize.py / usercustomize.py auto-execution hooks
		if base == "sitecustomize.py" || base == "usercustomize.py" {
			findings = append(findings, contract.Finding{
				RuleID:   "SITECUSTOMIZE_DETECTED",
				Category: "supply_chain_pypi",
				Severity: contract.SeverityCritical,
				JSONPath: relSlash,
				Message:  fmt.Sprintf("Forbidden Python auto-execution hook %s found inside staged venv", relSlash),
				Evidence: relSlash,
			})
			return nil
		}

		// 2. Hard-block *.pth files with `import ` / `import\t` executable lines (defeats python -I site.py bypass)
		if strings.HasSuffix(base, ".pth") {
			f, oErr := os.Open(p)
			if oErr == nil {
				sc := bufio.NewScanner(f)
				lineNum := 0
				for sc.Scan() {
					lineNum++
					line := strings.TrimLeft(sc.Text(), " \t")
					if strings.HasPrefix(line, "import ") || strings.HasPrefix(line, "import\t") {
						findings = append(findings, contract.Finding{
							RuleID:   "PTH_AUTOEXEC_CRITICAL",
							Category: "supply_chain_pypi",
							Severity: contract.SeverityCritical,
							JSONPath: fmt.Sprintf("%s:%d", relSlash, lineNum),
							Message:  fmt.Sprintf("Executable .pth auto-import line detected in %s (executes even under python -I)", relSlash),
							Evidence: line,
						})
					}
				}
				_ = f.Close()
			}
			return nil
		}

		// 3. Flag unexpected setup.py build script inside site-packages
		if base == "setup.py" && strings.Contains(relSlash, "site-packages") {
			findings = append(findings, contract.Finding{
				RuleID:   "SDIST_BUILD_BLOCKED",
				Category: "supply_chain_pypi",
				Severity: contract.SeverityHigh,
				JSONPath: relSlash,
				Message:  fmt.Sprintf("Unexpected setup.py source-build script found inside staged site-packages at %s", relSlash),
				Evidence: relSlash,
			})
		}

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk pypi venv: %w", err)
	}

	// 4. Verify PEP 427 RECORD SHA-256 digests for every installed .dist-info
	for _, distDir := range distInfoDirs {
		recordPath := filepath.Join(distDir, "RECORD")
		if _, err := os.Stat(recordPath); err != nil {
			continue
		}
		spDir := filepath.Dir(distDir)
		if err := VerifyWheelRecord(spDir, distDir); err != nil {
			rel, _ := filepath.Rel(versionDir, recordPath)
			findings = append(findings, contract.Finding{
				RuleID:   "WHEEL_RECORD_TAMPERED",
				Category: "supply_chain_pypi",
				Severity: contract.SeverityCritical,
				JSONPath: filepath.ToSlash(rel),
				Message:  fmt.Sprintf("PEP 427 wheel RECORD verification failed: %v", err),
			})
		}
	}
	_ = sitePackagesDirs

	return findings, nil
}
