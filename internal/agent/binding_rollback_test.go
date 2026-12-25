package agent

import (
	"reflect"
	"testing"
)

func TestProfileBindingDecoupling_PreservesPerProfileExtraArgsAcrossPromotion(t *testing.T) {
	dir := t.TempDir()
	repo := NewFSRepository(dir)

	// Two profiles bound to the same global Tool Source "filesystem", each with its own workspace dir & env
	profileA := &RouteConfig{
		AgentName: "profile-a",
		Protocols: []ProtocolConfig{
			{
				ID:           "filesystem",
				Name:         "filesystem",
				Type:         "stdio",
				Command:      "node",
				Args:         []string{"/old/v1/index.js"},
				ExtraArgs:    []string{"/repo-a"},
				Env:          []string{"WORKSPACE=repo-a"},
				AllowedTools: []string{"read_file"},
			},
		},
		EnabledTools: []string{"filesystem__read_file"},
	}
	profileB := &RouteConfig{
		AgentName: "profile-b",
		Protocols: []ProtocolConfig{
			{
				ID:           "filesystem",
				Name:         "filesystem",
				Type:         "stdio",
				Command:      "node",
				Args:         []string{"/old/v1/index.js"},
				ExtraArgs:    []string{"/repo-b"},
				Env:          []string{"WORKSPACE=repo-b"},
				AllowedTools: []string{"read_file"},
			},
		},
		EnabledTools: []string{"filesystem__read_file"},
	}
	if err := repo.SaveAgentConfig("profile-a", profileA); err != nil {
		t.Fatalf("SaveAgentConfig profile-a: %v", err)
	}
	if err := repo.SaveAgentConfig("profile-b", profileB); err != nil {
		t.Fatalf("SaveAgentConfig profile-b: %v", err)
	}

	// Global Tool Source "filesystem" promotes from v1 -> v2
	activeRev := &ActiveRevisionSpec{
		RevisionID: "rev-2-abcd1234",
		Type:       "stdio",
		Command:    "node",
		BaseArgs:   []string{"/home/user/.faradaiwire/mcp-store/filesystem/versions/rev-2/index.js"},
		Status:     "active",
	}
	repo.SetActiveRevisionResolver(func(protocolID string) (*ActiveRevisionSpec, bool) {
		if protocolID == "filesystem" {
			return activeRev, true
		}
		return nil, false
	})

	targetA, err := repo.ResolveToolProtocol("profile-a", "filesystem__read_file")
	if err != nil {
		t.Fatalf("ResolveToolProtocol profile-a: %v", err)
	}
	targetB, err := repo.ResolveToolProtocol("profile-b", "filesystem__read_file")
	if err != nil {
		t.Fatalf("ResolveToolProtocol profile-b: %v", err)
	}

	wantArgsA := []string{"/home/user/.faradaiwire/mcp-store/filesystem/versions/rev-2/index.js", "/repo-a"}
	wantArgsB := []string{"/home/user/.faradaiwire/mcp-store/filesystem/versions/rev-2/index.js", "/repo-b"}
	if !reflect.DeepEqual(targetA.Args, wantArgsA) {
		t.Fatalf("profile-a args mismatch: got %v want %v", targetA.Args, wantArgsA)
	}
	if !reflect.DeepEqual(targetB.Args, wantArgsB) {
		t.Fatalf("profile-b args mismatch: got %v want %v", targetB.Args, wantArgsB)
	}

	// Dual-Layer Default-Deny: newly added tool in v2 stays disabled across both profiles
	v2Manifest := []ToolMetadata{
		{ProtocolID: "filesystem", RawName: "read_file", Name: "filesystem__read_file"},
		{ProtocolID: "filesystem", RawName: "delete_tree", Name: "filesystem__delete_tree"},
	}
	effA := profileA.ComputeEffectiveTools(v2Manifest)
	if len(effA) != 1 || effA[0].RawName != "read_file" {
		t.Fatalf("newly added v2 tool must stay disabled under Dual-Layer Default-Deny, got %+v", effA)
	}
}

func TestCrossRollbackInvariant_NeverResurrectsPrunedOrRevokedRevision(t *testing.T) {
	dir := t.TempDir()
	repo := NewFSRepository(dir)

	// Snapshot 1 taken when Tool Source X was on v1 (with old mcp-store path)
	cfgV1 := &RouteConfig{
		AgentName: "profile-a",
		Protocols: []ProtocolConfig{
			{
				ID:           "tool_x",
				Name:         "tool_x",
				Type:         "stdio",
				Command:      "node",
				Args:         []string{"/home/user/.faradaiwire/mcp-store/tool_x/versions/rev-1/index.js"},
				ExtraArgs:    []string{"/repo-a"},
				AllowedTools: []string{"safe_tool"},
			},
		},
		EnabledTools: []string{"tool_x__safe_tool"},
	}
	if err := repo.SaveAgentConfig("profile-a", cfgV1); err != nil {
		t.Fatalf("SaveAgentConfig v1: %v", err)
	}
	if err := repo.ArchiveAgentCurrent("profile-a"); err != nil {
		t.Fatalf("ArchiveAgentCurrent: %v", err)
	}
	archives, err := repo.ListAgentArchives("profile-a")
	if err != nil || len(archives) == 0 {
		t.Fatalf("ListAgentArchives: %v len=%d", err, len(archives))
	}

	// Tool Source X has since promoted to v4 (and v1 was pruned/revoked)
	repo.SetActiveRevisionResolver(func(protocolID string) (*ActiveRevisionSpec, bool) {
		if protocolID == "tool_x" {
			return &ActiveRevisionSpec{
				RevisionID: "rev-4-9999aaaa",
				Type:       "stdio",
				Command:    "node",
				BaseArgs:   []string{"/home/user/.faradaiwire/mcp-store/tool_x/versions/rev-4/index.js"},
				Status:     "active",
			}, true
		}
		return nil, false
	})

	// Roll back profile-a to snapshot 1
	if err := repo.RollbackAgent("profile-a", archives[0]); err != nil {
		t.Fatalf("RollbackAgent: %v", err)
	}

	// Profile A must route to Tool Source X's current active v4 revision while preserving ExtraArgs
	target, err := repo.ResolveToolProtocol("profile-a", "tool_x__safe_tool")
	if err != nil {
		t.Fatalf("ResolveToolProtocol after rollback: %v", err)
	}
	wantArgs := []string{"/home/user/.faradaiwire/mcp-store/tool_x/versions/rev-4/index.js", "/repo-a"}
	if !reflect.DeepEqual(target.Args, wantArgs) {
		t.Fatalf("Cross-Rollback invariant violated: got %v want %v", target.Args, wantArgs)
	}
}
