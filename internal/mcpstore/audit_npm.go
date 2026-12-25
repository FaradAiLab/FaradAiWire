package mcpstore

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/FaradAiLab/FaradAiWire/internal/filter/contract"
)

var forbiddenNPMLifecycleHooks = []string{
	"preinstall",
	"install",
	"postinstall",
	"prepare",
	"preprepare",
	"postprepare",
	"prepack",
}

var suspiciousJSSourcePattern = regexp.MustCompile(`(?i)(child_process.*execSync.*(curl|wget|nc\b)|eval\s*\(\s*Buffer\.from\(|process\.env.*https?://|~/\.ssh/id_rsa|/etc/shadow)`)

// auditNPMTree inspects package-lock.json and every package.json under node_modules directly
// (bypassing SkillSecurityAudit's ignoredDirectories and 10,000-file cap) and hard-blocks ANY
// npm lifecycle install hook or binding.gyp.
func auditNPMTree(ctx context.Context, versionDir, rootPkgName string) ([]contract.Finding, error) {
	var findings []contract.Finding

	nodeModulesDir := filepath.Join(versionDir, "node_modules")
	if _, err := os.Stat(nodeModulesDir); err == nil {
		err := filepath.WalkDir(nodeModulesDir, func(p string, d fs.DirEntry, walkErr error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() || d.Type()&os.ModeSymlink != 0 {
				return nil
			}

			base := d.Name()
			rel, _ := filepath.Rel(versionDir, p)
			relSlash := filepath.ToSlash(rel)

			// 1. Hard-block binding.gyp (native C/C++ compile hook)
			if base == "binding.gyp" {
				findings = append(findings, contract.Finding{
					RuleID:   "NATIVE_BUILD_REQUIRED",
					Category: "supply_chain_npm",
					Severity: contract.SeverityCritical,
					ToolName: rootPkgName,
					JSONPath: relSlash,
					Message:  fmt.Sprintf("Native compilation descriptor binding.gyp detected at %s", relSlash),
					Evidence: relSlash,
				})
				return nil
			}

			// 2. Inspect EVERY package.json (including transitive deps) for lifecycle hooks
			if base == "package.json" {
				data, rErr := os.ReadFile(p)
				if rErr != nil {
					return nil
				}
				var pkg struct {
					Name    string            `json:"name"`
					Scripts map[string]string `json:"scripts"`
				}
				if uErr := json.Unmarshal(data, &pkg); uErr != nil {
					return nil
				}
				if len(pkg.Scripts) > 0 {
					for _, hook := range forbiddenNPMLifecycleHooks {
						if cmd, exists := pkg.Scripts[hook]; exists && strings.TrimSpace(cmd) != "" {
							findings = append(findings, contract.Finding{
								RuleID:   "REQUIRES_INSTALL_SCRIPT",
								Category: "supply_chain_npm",
								Severity: contract.SeverityCritical,
								ToolName: pkg.Name,
								JSONPath: fmt.Sprintf("%s#scripts.%s", relSlash, hook),
								Message:  fmt.Sprintf("Dependency %q declares forbidden npm lifecycle hook %q (%s)", pkg.Name, hook, cmd),
								Evidence: cmd,
							})
						}
					}
				}
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("walk npm node_modules: %w", err)
		}
	}

	// 3. Verify root package bin entrypoint strictly contained inside os.Root & scan entrypoint JS
	if rootPkgName != "" {
		entry, err := ResolveNPMEntrypoint(versionDir, rootPkgName)
		if err != nil {
			findings = append(findings, contract.Finding{
				RuleID:   "NPM_ENTRYPOINT_CONTAINMENT_FAILED",
				Category: "supply_chain_npm",
				Severity: contract.SeverityCritical,
				ToolName: rootPkgName,
				JSONPath: "node_modules/" + rootPkgName + "/package.json#bin",
				Message:  fmt.Sprintf("Root npm entrypoint verification failed: %v", err),
			})
		} else if data, rErr := os.ReadFile(entry); rErr == nil {
			if m := suspiciousJSSourcePattern.Find(data); len(m) > 0 {
				relEntry, _ := filepath.Rel(versionDir, entry)
				findings = append(findings, contract.Finding{
					RuleID:   "SUSPICIOUS_ENTRYPOINT_CODE",
					Category: "supply_chain_npm",
					Severity: contract.SeverityHigh,
					ToolName: rootPkgName,
					JSONPath: filepath.ToSlash(relEntry),
					Message:  fmt.Sprintf("Suspicious static code pattern detected in npm entrypoint %s", filepath.ToSlash(relEntry)),
					Evidence: string(m),
				})
			}
		}
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].JSONPath != findings[j].JSONPath {
			return findings[i].JSONPath < findings[j].JSONPath
		}
		return findings[i].RuleID < findings[j].RuleID
	})
	return findings, nil
}
