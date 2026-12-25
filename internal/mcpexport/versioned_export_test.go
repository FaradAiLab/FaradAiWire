package mcpexport

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/FaradAiLab/FaradAiWire/internal/agent"
	"github.com/FaradAiLab/FaradAiWire/internal/protocol"
)

func TestExport_VersionedStdioNeverLeaksMCPStorePathAndEmitsWarning(t *testing.T) {
	route := &agent.RouteConfig{
		AgentName: "dev",
		Protocols: []agent.ProtocolConfig{
			{
				ID:           "fs_mcp",
				Name:         "filesystem",
				Type:         "stdio",
				Command:      "node",
				Args:         []string{"/Users/alice/.faradaiwire/mcp-store/fs_mcp/versions/rev-2-abcd1234/node_modules/@modelcontextprotocol/server-filesystem/dist/index.js"},
				ExtraArgs:    []string{"/workspace/repo-a"},
				AllowedTools: []string{"read_file"},
			},
		},
		EnabledTools: []string{"filesystem__read_file"},
	}

	stored := &protocol.Protocol{
		ID:               "fs_mcp",
		Name:             "filesystem",
		Type:             "stdio",
		ActiveRevisionID: "rev-2-abcd1234",
		PinnedVersion:    "1.2.3",
		ArtifactSource: &protocol.ArtifactSourceSpec{
			Kind:        "npm",
			PackageName: "@modelcontextprotocol/server-filesystem",
		},
	}

	res, err := Export(context.Background(), ExportRequest{
		Client:   ClientCursor,
		Scope:    ScopeGlobal,
		ClientOS: OSDarwin,
		Route:    route,
		Manifest: []agent.ToolMetadata{
			{ProtocolID: "fs_mcp", ProtocolName: "filesystem", RawName: "read_file", Name: "filesystem__read_file"},
		},
		Lookup: func(id string) (*protocol.Protocol, bool) {
			if id == "fs_mcp" {
				return stored, true
			}
			return nil, false
		},
	})
	if err != nil {
		t.Fatalf("Export failed: %v", err)
	}

	rawJSON, _ := json.Marshal(res.Config)
	if strings.Contains(string(rawJSON), "mcp-store") || strings.Contains(string(rawJSON), "versions/") {
		t.Fatalf("exported config leaked internal mcp-store/versions path: %s", string(rawJSON))
	}
	if !strings.Contains(string(rawJSON), "@modelcontextprotocol/server-filesystem@1.2.3") {
		t.Fatalf("expected canonical pinned npm spec in exported config, got: %s", string(rawJSON))
	}
	if !strings.Contains(string(rawJSON), "/workspace/repo-a") {
		t.Fatalf("expected profile ExtraArgs preserved in export, got: %s", string(rawJSON))
	}

	var sawWarn bool
	for _, w := range res.Warnings {
		if w.Code == WarnVersionIsolationNotEnforced {
			sawWarn = true
			break
		}
	}
	if !sawWarn {
		t.Fatalf("expected %s warning in export warnings, got %+v", WarnVersionIsolationNotEnforced, res.Warnings)
	}
}
