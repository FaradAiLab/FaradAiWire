package mcpconfig

import (
	"path/filepath"
	"strings"
)

// UnpinnedStdioInfo describes a discovered dynamic package runner command (npx, uvx, bunx, pnpm dlx).
type UnpinnedStdioInfo struct {
	Ecosystem     string
	PackageName   string
	PinnedVersion string
	IsUnpinned    bool
}

// DetectUnpinnedStdioRunner inspects a stdio command/args pair (e.g. `npx -y @scope/pkg@1.2.3`,
// `uvx mcp-server-git==0.6.1`, `bunx foo`) and extracts ecosystem, package name, optional pinned
// version, and whether the invocation is unpinned.
func DetectUnpinnedStdioRunner(command string, args []string) UnpinnedStdioInfo {
	base := strings.ToLower(strings.TrimSuffix(filepath.Base(strings.TrimSpace(command)), ".exe"))
	switch base {
	case "npx", "bunx":
		spec := firstNonFlagArg(args)
		if spec == "" {
			return UnpinnedStdioInfo{}
		}
		pkg, ver := splitNPMSpec(spec)
		return UnpinnedStdioInfo{
			Ecosystem:     "npm",
			PackageName:   pkg,
			PinnedVersion: ver,
			IsUnpinned:    ver == "" || ver == "latest",
		}
	case "pnpm", "yarn":
		if len(args) >= 2 && strings.EqualFold(args[0], "dlx") {
			spec := firstNonFlagArg(args[1:])
			if spec == "" {
				return UnpinnedStdioInfo{}
			}
			pkg, ver := splitNPMSpec(spec)
			return UnpinnedStdioInfo{
				Ecosystem:     "npm",
				PackageName:   pkg,
				PinnedVersion: ver,
				IsUnpinned:    ver == "" || ver == "latest",
			}
		}
	case "uvx":
		spec := firstNonFlagArg(args)
		if spec == "" {
			return UnpinnedStdioInfo{}
		}
		pkg, ver := splitPyPISpec(spec)
		return UnpinnedStdioInfo{
			Ecosystem:     "pypi",
			PackageName:   pkg,
			PinnedVersion: ver,
			IsUnpinned:    ver == "",
		}
	}
	return UnpinnedStdioInfo{}
}

func firstNonFlagArg(args []string) string {
	for i := 0; i < len(args); i++ {
		a := strings.TrimSpace(args[i])
		if a == "" {
			continue
		}
		if a == "-p" || a == "--package" || a == "--from" {
			if i+1 < len(args) {
				return strings.TrimSpace(args[i+1])
			}
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		return a
	}
	return ""
}

func splitNPMSpec(spec string) (pkg, ver string) {
	if strings.HasPrefix(spec, "@") {
		if idx := strings.LastIndex(spec, "@"); idx > 0 {
			return spec[:idx], spec[idx+1:]
		}
		return spec, ""
	}
	if idx := strings.LastIndex(spec, "@"); idx > 0 {
		return spec[:idx], spec[idx+1:]
	}
	return spec, ""
}

func splitPyPISpec(spec string) (pkg, ver string) {
	if idx := strings.Index(spec, "=="); idx > 0 {
		return spec[:idx], spec[idx+2:]
	}
	return spec, ""
}
