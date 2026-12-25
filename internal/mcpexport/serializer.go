package mcpexport

import (
	"context"
	"fmt"
	"strings"

	"github.com/FaradAiLab/FaradAiWire/internal/agent"
	"github.com/FaradAiLab/FaradAiWire/internal/protocol"
)

// Export serializes a Security Profile into the requested Target Client's native MCP JSON format.
func Export(ctx context.Context, req ExportRequest) (*ExportResult, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("export cancelled: %w", err)
		}
	}
	if req.Route == nil {
		return nil, fmt.Errorf("agent route configuration is required")
	}

	client := strings.ToLower(strings.TrimSpace(req.Client))
	resolvedScope, pathHint, mergeHazard, err := ResolveTargetMeta(client, req.Scope, req.ClientOS)
	if err != nil {
		return nil, err
	}

	clientOS, _ := NormalizeClientOS(req.ClientOS)

	servers := make(map[string]any, len(req.Route.Protocols))
	usedKeys := make(map[string]int, len(req.Route.Protocols))
	indexedManifest := indexManifestByProtocol(req.Route, req.Manifest)
	var claudeDenyPatterns []string
	var warnings []Warning

	for i, proto := range req.Route.Protocols {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, fmt.Errorf("export cancelled: %w", err)
			}
		}

		serverKey := AllocateServerKey(SanitizeServerKey(proto.Name, proto.ID), usedKeys)

		transportMode := ""
		var storedProto *protocol.Protocol
		if req.Lookup != nil && strings.TrimSpace(proto.ID) != "" {
			if stored, ok := req.Lookup(proto.ID); ok && stored != nil {
				storedProto = stored
				transportMode = strings.TrimSpace(stored.TransportMode)
			}
		}

		isStdio := proto.IsStdio()
		if !isStdio && client == ClientClaudeDesktop {
			warnings = append(warnings, Warning{
				Code:     WarnUnsupportedTransportOmitted,
				Severity: SeverityWarning,
				Server:   serverKey,
				Message:  "Claude Desktop claude_desktop_config.json only supports local stdio servers; omitted remote Tool Source. Add it manually via Claude Desktop Settings -> Connectors.",
			})
			continue
		}

		if !isStdio && strings.EqualFold(proto.Type, "sse") && transportMode == "" {
			warnings = append(warnings, Warning{
				Code:     WarnUnverifiedTransportMode,
				Severity: SeverityWarning,
				Server:   serverKey,
				Message:  "Remote transport mode is unverified (persisted as sse without probed transport_mode); verify whether this server requires Streamable HTTP instead of sse.",
			})
		}

		var catalogTools []agent.ToolMetadata
		if indexedManifest != nil {
			catalogTools = indexedManifest[i]
		}
		sel := evaluateSelectedToolsWithCatalog(req.Route, proto, serverKey, catalogTools, client)
		warnings = append(warnings, sel.Warnings...)
		if sel.OmitServer {
			continue
		}
		if len(sel.ClaudeDenyPatterns) > 0 {
			claudeDenyPatterns = append(claudeDenyPatterns, sel.ClaudeDenyPatterns...)
		}

		entry, entryWarnings, err := serializeServerEntry(proto, storedProto, serverKey, transportMode, client, sel)
		if err != nil {
			return nil, fmt.Errorf("serialize server %q: %w", serverKey, err)
		}
		warnings = append(warnings, entryWarnings...)
		servers[serverKey] = entry
	}

	warnings = append(warnings, Warning{
		Code:     WarnSecurityPoliciesExcluded,
		Severity: SeverityInfo,
		Message:  "FaradAiWire DLP rules, Policy Packs, AI Guard, Rate Limits, Loop Protection, and HITL policies are not exported.",
	})

	result := &ExportResult{
		Client:         client,
		Scope:          resolvedScope,
		TargetPathHint: pathHint,
		MergeHazard:    mergeHazard,
		Config: map[string]any{
			"mcpServers": servers,
		},
		Warnings: deduplicateWarnings(warnings),
	}

	if client == ClientClaudeCode && len(claudeDenyPatterns) > 0 {
		companionHint := ".claude/settings.json"
		if resolvedScope == ScopeGlobal {
			if clientOS == OSWindows {
				companionHint = `%USERPROFILE%\.claude\settings.json`
			} else {
				companionHint = "~/.claude/settings.json"
			}
		}
		result.CompanionFiles = []CompanionFile{
			{
				PathHint:    companionHint,
				MergeHazard: true,
				Content: map[string]any{
					"permissions": map[string]any{
						"deny": claudeDenyPatterns,
					},
				},
			},
		}
	}

	return result, nil
}

func serializeServerEntry(proto agent.ProtocolConfig, stored *protocol.Protocol, serverKey, transportMode, client string, sel SelectionOutcome) (map[string]any, []Warning, error) {
	entry := make(map[string]any)
	var warnings []Warning

	if proto.IsStdio() {
		cmd := strings.TrimSpace(proto.GetCommand())
		args := append([]string(nil), proto.Args...)
		if len(args) == 0 && cmd != "" {
			splitCmd, splitArgs, err := SplitStdioCommand(cmd)
			if err != nil {
				return nil, nil, err
			}
			cmd = splitCmd
			args = splitArgs
		}
		if len(proto.ExtraArgs) > 0 {
			args = append(args, proto.ExtraArgs...)
		}

		// ARCH-101: Never emit internal $FARADAI_WIRE_HOME/mcp-store/<id>/versions/<rev>/ paths.
		// Replace versioned stdio launch paths with canonical version-pinned spec and emit warning.
		isVersionedStdio := containsInternalMCPStorePath(cmd, args) ||
			(stored != nil && (stored.ActiveRevisionID != "" || stored.PinnedVersion != "" || stored.ArtifactSource != nil))
		if isVersionedStdio {
			cmd, args = resolveCanonicalVersionedExportCommand(cmd, args, proto.ExtraArgs, stored)
			warnings = append(warnings, Warning{
				Code:     WarnVersionIsolationNotEnforced,
				Severity: SeverityWarning,
				Server:   serverKey,
				Message:  "Exported a canonical version-pinned stdio command instead of FaradAiWire's internal mcp-store/versions path. The native client will execute this server without FaradAiWire's staged artifact isolation, offline launcher pinning, or schema-drift enforcement.",
			})
		}

		redArgs, argWarnings := RedactArgs(args, client, serverKey)
		warnings = append(warnings, argWarnings...)
		redEnv, envWarnings := RedactEnv(proto.Env, client, serverKey)
		warnings = append(warnings, envWarnings...)

		switch client {
		case ClientClaudeCode, ClientCline, ClientRooCode, ClientGeneric:
			entry["type"] = "stdio"
		}
		entry["command"] = cmd
		if len(redArgs) > 0 {
			entry["args"] = redArgs
		} else {
			entry["args"] = []string{}
		}
		if len(redEnv) > 0 {
			entry["env"] = redEnv
		}
	} else {
		isStreamable := proto.IsStreamableHTTP() || strings.EqualFold(transportMode, "streamable_http")
		redURL, urlWarnings := RedactURL(proto.URLOrCommand, client, serverKey)
		warnings = append(warnings, urlWarnings...)
		redHeaders, headerWarnings := RedactHeaders(serverKey, proto.AuthToken, proto.Headers, client)
		warnings = append(warnings, headerWarnings...)

		switch client {
		case ClientClaudeCode, ClientGeneric:
			if isStreamable {
				entry["type"] = "http"
			} else {
				entry["type"] = "sse"
			}
			entry["url"] = redURL
		case ClientCursor, ClientCursorWorkspace:
			entry["url"] = redURL
		case ClientWindsurf:
			entry["serverUrl"] = redURL
		case ClientCline:
			if isStreamable {
				entry["type"] = "streamableHttp"
			} else {
				entry["type"] = "sse"
			}
			entry["url"] = redURL
		case ClientRooCode:
			if isStreamable {
				entry["type"] = "streamable-http"
			} else {
				entry["type"] = "sse"
			}
			entry["url"] = redURL
		case ClientAntigravity:
			// Antigravity rejects explicit "type" fields and uses "serverUrl".
			entry["serverUrl"] = redURL
		}

		if len(redHeaders) > 0 {
			entry["headers"] = redHeaders
		}
	}

	if client == ClientWindsurf || client == ClientRooCode {
		if sel.DisableServer {
			entry["disabled"] = true
		}
		if len(sel.DisabledTools) > 0 {
			entry["disabledTools"] = sel.DisabledTools
		}
	}

	return entry, warnings, nil
}

func deduplicateWarnings(in []Warning) []Warning {
	if len(in) == 0 {
		return []Warning{}
	}
	seen := make(map[string]bool, len(in))
	out := make([]Warning, 0, len(in))
	for _, w := range in {
		key := w.Code + "|" + w.Server + "|" + w.Message
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, w)
	}
	return out
}

func containsInternalMCPStorePath(cmd string, args []string) bool {
	check := func(s string) bool {
		lower := strings.ToLower(s)
		return strings.Contains(lower, "mcp-store") && strings.Contains(lower, "versions")
	}
	if check(cmd) {
		return true
	}
	for _, a := range args {
		if check(a) {
			return true
		}
	}
	return false
}

func resolveCanonicalVersionedExportCommand(cmd string, args, extraArgs []string, stored *protocol.Protocol) (string, []string) {
	if stored != nil && stored.ArtifactSource != nil {
		kind := strings.ToLower(strings.TrimSpace(stored.ArtifactSource.Kind))
		pkg := strings.TrimSpace(stored.ArtifactSource.PackageName)
		ver := strings.TrimSpace(stored.PinnedVersion)
		switch kind {
		case "npm":
			if pkg != "" {
				spec := pkg
				if ver != "" {
					spec = pkg + "@" + ver
				}
				outArgs := append([]string{"-y", spec}, extraArgs...)
				return "npx", outArgs
			}
		case "pypi":
			if pkg != "" {
				spec := pkg
				if ver != "" {
					spec = pkg + "==" + ver
				}
				outArgs := append([]string{spec}, extraArgs...)
				return "uvx", outArgs
			}
		case "local":
			if bp := strings.TrimSpace(stored.ArtifactSource.BinaryPath); bp != "" {
				return bp, append([]string(nil), extraArgs...)
			}
		}
	}

	// Fallback: strip any mcp-store/versions args and fall back to stored.Command/Args if clean
	if stored != nil && stored.Command != "" && !containsInternalMCPStorePath(stored.Command, stored.Args) {
		outArgs := append(append([]string(nil), stored.Args...), extraArgs...)
		return stored.Command, outArgs
	}
	cleanArgs := make([]string, 0, len(args))
	for _, a := range args {
		if !containsInternalMCPStorePath(a, nil) {
			cleanArgs = append(cleanArgs, a)
		}
	}
	return cmd, cleanArgs
}
