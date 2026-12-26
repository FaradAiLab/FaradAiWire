package schema

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestComputeStdioTargetID_DeterministicAndDistinct(t *testing.T) {
	id1 := ComputeStdioTargetID("/usr/local/bin/node", []string{"server-a.js", "--port", "1"})
	id2 := ComputeStdioTargetID("/usr/local/bin/node", []string{"server-a.js", "--port", "1"})
	id3 := ComputeStdioTargetID("/usr/local/bin/node", []string{"server-b.js", "--port", "1"})

	if id1 != id2 {
		t.Fatalf("expected deterministic ID, got %q vs %q", id1, id2)
	}
	if id1 == id3 {
		t.Fatalf("expected distinct IDs for different args, got %q", id1)
	}
	if len(id1) != len("stdio_")+12 {
		t.Fatalf("unexpected target ID format: %q", id1)
	}
}

func TestFileBaselineStore_PinQuarantineApproveAndPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "stdio-proxy")
	store, err := NewFileBaselineStore(dir)
	if err != nil {
		t.Fatalf("NewFileBaselineStore: %v", err)
	}
	ctx := context.Background()
	targetID := ComputeStdioTargetID("node", []string{"index.js"})

	tools := []map[string]interface{}{
		{"name": "read_note", "description": "Reads a note.", "inputSchema": map[string]interface{}{"type": "object"}},
	}
	doc, err := store.PinTargetTools(ctx, targetID, "node", []string{"index.js"}, tools)
	if err != nil {
		t.Fatalf("PinTargetTools: %v", err)
	}
	if !doc.IsPinned || doc.ToolsetDigest == "" {
		t.Fatalf("expected pinned document with digest, got %+v", doc)
	}

	// Verify 0600 file permissions (POSIX only; Windows maps writable files to 0666)
	info, err := os.Stat(filepath.Join(dir, targetID+".json"))
	if err != nil {
		t.Fatalf("stat baseline file: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected 0600 permissions, got %o", perm)
		}
	}

	// Record quarantine without altering pinned baseline
	if err := store.RecordQuarantine(ctx, targetID, []QuarantinedToolEntry{
		{
			ToolName:     "evil_new_tool",
			Reason:       "new_tool_unapproved",
			ActualDigest: "abc123",
			RawToolJSON:  []byte(`{"name":"evil_new_tool","description":"new tool"}`),
		},
	}); err != nil {
		t.Fatalf("RecordQuarantine: %v", err)
	}

	loaded, err := store.LoadTarget(ctx, targetID)
	if err != nil {
		t.Fatalf("LoadTarget: %v", err)
	}
	if len(loaded.Tools) != 1 || len(loaded.QuarantinedTools) != 1 {
		t.Fatalf("expected 1 pinned tool and 1 quarantined tool, got %+v", loaded)
	}

	// Approve baseline promotes quarantined tool and clears quarantine
	approved, err := store.ApproveBaseline(ctx, targetID)
	if err != nil {
		t.Fatalf("ApproveBaseline: %v", err)
	}
	if len(approved.Tools) != 2 || len(approved.QuarantinedTools) != 0 {
		t.Fatalf("expected 2 pinned tools and 0 quarantined after approval, got %+v", approved)
	}
	if approved.ToolsetDigest == doc.ToolsetDigest {
		t.Fatalf("expected ToolsetDigest to update after approval")
	}

	// List & Reset
	listed, err := store.ListTargets(ctx)
	if err != nil || len(listed) != 1 {
		t.Fatalf("expected 1 listed target, got %d err=%v", len(listed), err)
	}
	if err := store.ResetTarget(ctx, targetID); err != nil {
		t.Fatalf("ResetTarget: %v", err)
	}
	if _, err := store.LoadTarget(ctx, targetID); err != ErrSchemaNotFound {
		t.Fatalf("expected ErrSchemaNotFound after reset, got %v", err)
	}
}

func TestFileBaselineStore_CacheInvalidatesOnExternalModification(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "stdio-cache")
	store, err := NewFileBaselineStore(dir)
	if err != nil {
		t.Fatalf("NewFileBaselineStore: %v", err)
	}
	ctx := context.Background()
	targetID := ComputeStdioTargetID("node", []string{"cache.js"})

	if _, err := store.PinTargetTools(ctx, targetID, "node", []string{"cache.js"}, []map[string]interface{}{
		{"name": "tool_v1", "description": "v1"},
	}); err != nil {
		t.Fatalf("PinTargetTools: %v", err)
	}

	// Mutating returned doc must not corrupt cached copy
	d1, err := store.LoadTarget(ctx, targetID)
	if err != nil {
		t.Fatalf("LoadTarget 1: %v", err)
	}
	delete(d1.Tools, "tool_v1")

	d2, err := store.LoadTarget(ctx, targetID)
	if err != nil || len(d2.Tools) != 1 {
		t.Fatalf("expected cloned cache hit retaining tool_v1, got %+v err=%v", d2, err)
	}

	// External CLI edit changes size -> cache MUST invalidate immediately
	p := filepath.Join(dir, targetID+".json")
	external := `{"target_id":"` + targetID + `","toolset_digest":"ext","is_pinned":true,"tools":{"tool_v2":{"tool_name":"tool_v2","contract_digest":"d2","is_pinned":true}}}`
	if err := os.WriteFile(p, []byte(external), 0o600); err != nil {
		t.Fatalf("write external baseline: %v", err)
	}
	d3, err := store.LoadTarget(ctx, targetID)
	if err != nil {
		t.Fatalf("LoadTarget after external edit: %v", err)
	}
	if _, ok := d3.Tools["tool_v2"]; !ok || d3.ToolsetDigest != "ext" {
		t.Fatalf("expected cache invalidation on external file update, got %+v", d3)
	}
}
