package agent

import (
	"context"
	"testing"
)

type mockAggregatorRepo struct {
	configs   map[string]*RouteConfig
	manifests map[string][]ToolMetadata
}

func (m *mockAggregatorRepo) GetAgentConfig(agentName string) (*RouteConfig, error) {
	if cfg, ok := m.configs[agentName]; ok {
		return cfg, nil
	}
	return nil, NewAgentNotFoundError(agentName)
}

func (m *mockAggregatorRepo) GetAgentManifest(agentName string) ([]ToolMetadata, error) {
	if man, ok := m.manifests[agentName]; ok {
		return man, nil
	}
	return nil, ErrManifestNotFound
}

func (m *mockAggregatorRepo) ResolveToolProtocol(agentName, toolName string) (*ToolTargetInfo, error) {
	return nil, nil
}

func (m *mockAggregatorRepo) ResolveTargetURLFromPath(path string, defaultTargetURL string) (string, error) {
	return defaultTargetURL, nil
}

func (m *mockAggregatorRepo) ListAgents() ([]string, error) {
	var list []string
	for k := range m.configs {
		list = append(list, k)
	}
	return list, nil
}

func (m *mockAggregatorRepo) ListAgentSnapshots() ([]AgentSnapshot, error) { return nil, nil }

func (m *mockAggregatorRepo) GetDefaultAgent() (*RouteConfig, error) {
	if def, ok := m.configs["default"]; ok {
		return def, nil
	}
	for _, cfg := range m.configs {
		return cfg, nil
	}
	return nil, NewAgentNotFoundError("default")
}

func (m *mockAggregatorRepo) ClearCache() {}

func (m *mockAggregatorRepo) SaveAgentConfig(agentName string, cfg *RouteConfig) error    { return nil }
func (m *mockAggregatorRepo) DeleteAgent(agentName string) error                          { return nil }
func (m *mockAggregatorRepo) SaveAgentManifest(agentName string, tools interface{}) error { return nil }
func (m *mockAggregatorRepo) ListAgentArchives(agentName string) ([]string, error)        { return nil, nil }
func (m *mockAggregatorRepo) RollbackAgent(agentName, timestamp string) error             { return nil }
func (m *mockAggregatorRepo) ArchiveAgentCurrent(agentName string) error                  { return nil }

func TestManifestAggregator_CompileToolsList_ExplicitAgent(t *testing.T) {
	repo := &mockAggregatorRepo{
		configs: map[string]*RouteConfig{
			"sec-agent": {
				AgentName:   "sec-agent",
				RoutingMode: "direct",
				Protocols: []ProtocolConfig{
					{ID: "default", Name: "default", AllowedTools: []string{"port_scan", "simple_ping"}},
				},
				EnabledTools: []string{"port_scan", "simple_ping"},
			},
		},
		manifests: map[string][]ToolMetadata{
			"sec-agent": {
				{
					Name:         "port_scan",
					ProtocolID:   "default",
					ProtocolName: "default",
					Description:  "Scans network ports",
					InputSchema: map[string]interface{}{
						"type": "object",
						"properties": map[string]interface{}{
							"target": map[string]interface{}{"type": "string"},
						},
					},
				},
				{
					Name:         "simple_ping",
					ProtocolID:   "default",
					ProtocolName: "default",
					// Nil InputSchema and empty description to test defaults
				},
			},
		},
	}

	aggregator := NewManifestAggregator(repo)
	ctx := context.Background()

	tools, err := aggregator.CompileToolsList(ctx, "sec-agent")
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	if len(tools) != 2 {
		t.Fatalf("expected 2 tools, got %d", len(tools))
	}

	// Tool 1
	if tools[0]["name"] != "port_scan" {
		t.Errorf("expected tool name 'port_scan', got '%v'", tools[0]["name"])
	}
	if tools[0]["description"] != "Scans network ports" {
		t.Errorf("unexpected description: %v", tools[0]["description"])
	}
	if tools[0]["inputSchema"] == nil {
		t.Errorf("expected non-nil inputSchema")
	}

	// Tool 2 - default schema
	if tools[1]["name"] != "simple_ping" {
		t.Errorf("expected tool name 'simple_ping', got '%v'", tools[1]["name"])
	}
	schema, ok := tools[1]["inputSchema"].(map[string]interface{})
	if !ok || schema["type"] != "object" {
		t.Errorf("expected default object schema, got: %+v", tools[1]["inputSchema"])
	}
}

func TestManifestAggregator_CompileToolsList_DefaultFallback(t *testing.T) {
	repo := &mockAggregatorRepo{
		configs: map[string]*RouteConfig{
			"default": {
				AgentName:   "default",
				RoutingMode: "direct",
				Protocols: []ProtocolConfig{
					{ID: "def", Name: "def", AllowedTools: []string{"def_tool"}},
				},
				EnabledTools: []string{"def_tool"},
			},
		},
		manifests: map[string][]ToolMetadata{
			"default": {
				{Name: "def_tool", ProtocolID: "def", ProtocolName: "def"},
			},
		},
	}

	aggregator := NewManifestAggregator(repo)
	ctx := context.Background()

	// Empty agent name should resolve to default agent
	tools, err := aggregator.CompileToolsList(ctx, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(tools) != 1 || tools[0]["name"] != "def_tool" {
		t.Fatalf("expected def_tool, got: %+v", tools)
	}
}

func TestManifestAggregator_CompileToolsList_AgentNotFound(t *testing.T) {
	repo := &mockAggregatorRepo{
		configs:   map[string]*RouteConfig{},
		manifests: map[string][]ToolMetadata{},
	}

	aggregator := NewManifestAggregator(repo)
	ctx := context.Background()

	_, err := aggregator.CompileToolsList(ctx, "non-existent")
	if err == nil {
		t.Fatal("expected error for non-existent agent, got nil")
	}
}

func TestManifestAggregator_NilRepository(t *testing.T) {
	aggregator := NewManifestAggregator(nil)
	ctx := context.Background()

	_, err := aggregator.CompileToolsList(ctx, "any")
	if err == nil {
		t.Fatal("expected error when repo is nil, got nil")
	}
}

func TestManifestAggregator_AllowedToolsWhitelist(t *testing.T) {
	repo := &mockAggregatorRepo{
		configs: map[string]*RouteConfig{
			"agent-whitelisted": {
				AgentName: "agent-whitelisted",
				Protocols: []ProtocolConfig{
					{
						ID:           "github-proto",
						Name:         "github",
						Type:         "stdio",
						Command:      "npx",
						AllowedTools: []string{"create_issue", "read_file"},
					},
					{
						ID:           "slack-proto",
						Name:         "slack",
						Type:         "sse",
						URLOrCommand: "https://mcp.slack.internal",
						// Empty AllowedTools: default-deny (0 tools permitted)
					},
				},
				EnabledTools: []string{"github__create_issue", "github__read_file", "github__delete_repository", "slack__post_message"},
			},
		},
		manifests: map[string][]ToolMetadata{
			"agent-whitelisted": {
				{
					Name:         "github__create_issue",
					ProtocolName: "github",
					Description:  "Create GitHub issue",
				},
				{
					Name:         "github__delete_repository",
					ProtocolName: "github",
					Description:  "Destructive repo delete",
				},
				{
					Name:         "github__read_file",
					ProtocolName: "github",
					Description:  "Read repo file",
				},
				{
					Name:         "slack__post_message",
					ProtocolName: "slack",
					Description:  "Post message to Slack",
				},
			},
		},
	}

	aggregator := NewManifestAggregator(repo)
	ctx := context.Background()

	tools, err := aggregator.CompileToolsList(ctx, "agent-whitelisted")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// github__delete_repository and slack__post_message (empty Layer 1) must be omitted (default-deny)!
	// Expected: github__create_issue, github__read_file
	if len(tools) != 2 {
		t.Fatalf("expected 2 permitted tools under default-deny, got %d: %+v", len(tools), tools)
	}

	for _, tool := range tools {
		name := tool["name"].(string)
		if name == "github__delete_repository" || name == "slack__post_message" {
			t.Errorf("unapproved tool '%s' was NOT filtered out by default-deny whitelist!", name)
		}
	}
}

func TestManifestAggregator_CompileToolsList_AggregatedNamespacing(t *testing.T) {
	repo := &mockAggregatorRepo{
		configs: map[string]*RouteConfig{
			"agent-aggregated": {
				AgentName:   "agent-aggregated",
				RoutingMode: "aggregated",
				Protocols: []ProtocolConfig{
					{
						ID:           "context7",
						Name:         "Context7 Live Docs & Code Context",
						Type:         "http",
						AllowedTools: []string{"resolve-library-id", "query-docs"},
					},
					{
						ID:           "tavily",
						Name:         "Tavily AI Search",
						Type:         "sse",
						AllowedTools: []string{"tavily_search"},
					},
				},
				EnabledTools: []string{"resolve-library-id", "query-docs", "tavily_search"},
			},
		},
		manifests: map[string][]ToolMetadata{
			"agent-aggregated": {
				{
					Name:         "resolve-library-id",
					RawName:      "resolve-library-id",
					ProtocolID:   "context7",
					ProtocolName: "Context7 Live Docs & Code Context",
				},
				{
					Name:         "query-docs",
					RawName:      "query-docs",
					ProtocolID:   "context7",
					ProtocolName: "Context7 Live Docs & Code Context",
				},
				{
					Name:         "tavily_search",
					RawName:      "tavily_search",
					ProtocolID:   "tavily",
					ProtocolName: "Tavily AI Search",
				},
			},
		},
	}

	aggregator := NewManifestAggregator(repo)
	ctx := context.Background()

	tools, err := aggregator.CompileToolsList(ctx, "agent-aggregated")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(tools) != 3 {
		t.Fatalf("expected 3 tools, got %d", len(tools))
	}

	expectedNames := map[string]bool{
		"context7__resolve-library-id": false,
		"context7__query-docs":         false,
		"tavily__tavily_search":        false,
	}

	for _, tool := range tools {
		name := tool["name"].(string)
		if _, exists := expectedNames[name]; exists {
			expectedNames[name] = true
		} else {
			t.Errorf("unexpected tool name in aggregated tools/list: %s", name)
		}
	}

	for expected, found := range expectedNames {
		if !found {
			t.Errorf("expected namespaced tool '%s' was not found in output", expected)
		}
	}
}

func TestManifestAggregator_CompileToolsList_DirectRoutingMode(t *testing.T) {
	repo := &mockAggregatorRepo{
		configs: map[string]*RouteConfig{
			"agent-direct": {
				AgentName:   "agent-direct",
				RoutingMode: "direct",
				Protocols: []ProtocolConfig{
					{
						ID:           "context7",
						Name:         "Context7 Live Docs & Code Context",
						Type:         "http",
						AllowedTools: []string{"resolve-library-id"},
					},
				},
				EnabledTools: []string{"resolve-library-id"},
			},
		},
		manifests: map[string][]ToolMetadata{
			"agent-direct": {
				{
					Name:         "context7__resolve-library-id",
					RawName:      "resolve-library-id",
					ProtocolID:   "context7",
					ProtocolName: "Context7 Live Docs & Code Context",
				},
			},
		},
	}

	aggregator := NewManifestAggregator(repo)
	ctx := context.Background()

	tools, err := aggregator.CompileToolsList(ctx, "agent-direct")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(tools) != 1 {
		t.Fatalf("expected 1 tool, got %d", len(tools))
	}

	if tools[0]["name"] != "resolve-library-id" {
		t.Errorf("expected raw unprefixed name 'resolve-library-id' in direct mode, got '%v'", tools[0]["name"])
	}
}

func TestFormatAggregatedToolName_ToolFirstBudgetAndFindProtocol(t *testing.T) {
	tests := []struct {
		name      string
		protoSlug string
		rawName   string
		want      string
		wantMax   int
	}{
		{
			name:      "compact_slug_normal_tool",
			protoSlug: "codegraph_696c",
			rawName:   "codegraph_explore",
			want:      "codegraph_696c__codegraph_explore",
			wantMax:   MaxWireToolNameLen,
		},
		{
			name:      "legacy_bloated_slug_auto_compacted",
			protoSlug: "antigravity_codegraph_696cf8",
			rawName:   "codegraph_explore",
			want:      "codegraph_696c__codegraph_explore",
			wantMax:   MaxWireToolNameLen,
		},
		{
			name:      "legacy_85_char_sequentialthinking_auto_compacted",
			protoSlug: "cline_github_com_modelcontextprotocol_servers_tree_main_src_sequentialthinking_516fbc",
			rawName:   "sequentialthinking",
			want:      "sequential_516f__sequentialthinking",
			wantMax:   MaxWireToolNameLen,
		},
		{
			name:      "tier2_34_char_tool_preserves_full_tool_name_and_shrinks_prefix",
			protoSlug: "sequential_516f",
			rawName:   "create_pull_request_review_comment",
			want:      "seq_516f__create_pull_request_review_comment",
			wantMax:   MaxWireToolNameLen,
		},
		{
			name:      "tier3_45_char_tool_compacts_within_44_budget",
			protoSlug: "sequential_516f",
			rawName:   "create_or_update_repository_dependabot_secret",
			wantMax:   MaxWireToolNameLen,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := FormatAggregatedToolName(tc.protoSlug, tc.rawName)
			if tc.want != "" && got != tc.want {
				t.Errorf("FormatAggregatedToolName(%q, %q) = %q; want %q", tc.protoSlug, tc.rawName, got, tc.want)
			}
			if len(got) > tc.wantMax {
				t.Errorf("FormatAggregatedToolName(%q, %q) = %q (len=%d); exceeds max %d", tc.protoSlug, tc.rawName, got, len(got), tc.wantMax)
			}
		})
	}

	// Verify FindProtocol, IsToolAllowed, and GetToolGovernanceMode across legacy, compact, and narrowed prefixes
	cfg := &RouteConfig{
		AgentName:   "antigravity",
		RoutingMode: "aggregated",
		Protocols: []ProtocolConfig{
			{
				ID:      "antigravity_codegraph_696cf8",
				Name:    "codegraph (antigravity)",
				Type:    "stdio",
				Command: "codegraph",
			},
			{
				ID:      "sequential_516f",
				Name:    "sequentialthinking (cline)",
				Type:    "stdio",
				Command: "npx",
			},
		},
		EnabledTools: []string{
			"antigravity_codegraph_696cf8__codegraph_explore",
			"sequential_516f__create_pull_request_review_comment",
		},
		ToolGovernance: map[string]ToolGovernanceMode{
			"antigravity_codegraph_696cf8__codegraph_explore": ModeStrictAlwaysHITL,
		},
	}

	if p := cfg.FindProtocol("codegraph_696c"); p == nil || p.ID != "antigravity_codegraph_696cf8" {
		t.Fatalf("FindProtocol(\"codegraph_696c\") failed to resolve legacy protocol: %+v", p)
	}
	if p := cfg.FindProtocol("seq_516f"); p == nil || p.ID != "sequential_516f" {
		t.Fatalf("FindProtocol(\"seq_516f\") failed to resolve narrowed prefix: %+v", p)
	}
	if !cfg.IsToolAllowed("codegraph_696c__codegraph_explore") {
		t.Errorf("IsToolAllowed should permit compact slug matching legacy enabled_tools entry")
	}
	if !cfg.IsToolAllowed("seq_516f__create_pull_request_review_comment") {
		t.Errorf("IsToolAllowed should permit narrowed prefix matching enabled_tools entry")
	}
	if mode, ok := cfg.GetToolGovernanceMode("codegraph_696c__codegraph_explore"); !ok || mode != ModeStrictAlwaysHITL {
		t.Errorf("GetToolGovernanceMode failed to match legacy rule for compact slug: got (%q, %v)", mode, ok)
	}

	// Tier-3 (37+ char tool name): rule configured under uncompacted raw name must still enforce on compacted wire name
	tier3Cfg := &RouteConfig{
		AgentName:   "antigravity",
		RoutingMode: "aggregated",
		Protocols: []ProtocolConfig{
			{ID: "sequential_516f", Name: "sequentialthinking (cline)", Type: "stdio", Command: "npx"},
		},
		EnabledTools: []string{
			"cline_github_com_modelcontextprotocol_servers_tree_main_src_sequentialthinking_516fbc__create_or_update_repository_dependabot_secret",
		},
		ToolGovernance: map[string]ToolGovernanceMode{
			"sequential_516f__create_or_update_repository_dependabot_secret": ModeStrictAlwaysHITL,
		},
	}
	tier3Wire := FormatAggregatedToolName("sequential_516f", "create_or_update_repository_dependabot_secret")
	if !tier3Cfg.IsToolAllowed(tier3Wire) {
		t.Errorf("IsToolAllowed should permit Tier-3 wire name %q matching uncompacted rule", tier3Wire)
	}
	if mode, ok := tier3Cfg.GetToolGovernanceMode(tier3Wire); !ok || mode != ModeStrictAlwaysHITL {
		t.Errorf("GetToolGovernanceMode should match Tier-3 wire name %q against uncompacted rule, got (%q, %v)", tier3Wire, mode, ok)
	}

	// Ambiguity check: two protocols sharing both narrowed stem prefix and 4-hex suffix must fail closed (return nil)
	ambiguousCfg := &RouteConfig{
		AgentName: "ambiguous",
		Protocols: []ProtocolConfig{
			{ID: "github_a_1234", Name: "github-a", Type: "stdio", Command: "echo"},
			{ID: "github_b_1234", Name: "github-b", Type: "stdio", Command: "echo"},
		},
	}
	if p := ambiguousCfg.FindProtocol("git_1234"); p != nil {
		t.Errorf("FindProtocol(\"git_1234\") should return nil on ambiguous hash+prefix collision, got %+v", p)
	}
}
