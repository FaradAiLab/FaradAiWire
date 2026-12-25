package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FaradAiLab/FaradAiWire/internal/filter/schema"
)

func TestCLI_MCPApproveBaseline_ListApproveReset(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "stdio-proxy")
	store, err := schema.NewFileBaselineStore(dir)
	if err != nil {
		t.Fatalf("NewFileBaselineStore: %v", err)
	}
	ctx := context.Background()
	targetID := schema.ComputeStdioTargetID("node", []string{"mcp-server.js"})

	if _, err := store.PinTargetTools(ctx, targetID, "node", []string{"mcp-server.js"}, []map[string]interface{}{
		{"name": "ping", "description": "Health check"},
	}); err != nil {
		t.Fatalf("PinTargetTools: %v", err)
	}
	if err := store.RecordQuarantine(ctx, targetID, []schema.QuarantinedToolEntry{
		{
			ToolName:     "status",
			Reason:       "new_tool_unapproved",
			ActualDigest: "deadbeef",
			RawToolJSON:  []byte(`{"name":"status","description":"Status tool"}`),
		},
	}); err != nil {
		t.Fatalf("RecordQuarantine: %v", err)
	}

	// 1. --list shows quarantined count
	var out, errBuf bytes.Buffer
	code := executeMCPCommand([]string{"approve-baseline", "--list", "--schemas-dir", dir}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("--list failed code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), targetID) {
		t.Fatalf("expected target ID %s in list output, got: %s", targetID, out.String())
	}

	// 2. approve-baseline promotes quarantined tool without needing Admin server
	out.Reset()
	errBuf.Reset()
	code = executeMCPCommand([]string{"approve-baseline", targetID, "--schemas-dir", dir, "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("approve-baseline failed code=%d stderr=%s", code, errBuf.String())
	}
	var approvedDoc schema.FileBaselineDocument
	if err := json.Unmarshal(out.Bytes(), &approvedDoc); err != nil {
		t.Fatalf("decode approved doc: %v", err)
	}
	if len(approvedDoc.Tools) != 2 || len(approvedDoc.QuarantinedTools) != 0 {
		t.Fatalf("expected 2 approved tools and 0 quarantined, got %+v", approvedDoc)
	}

	// 3. --reset deletes baseline
	out.Reset()
	errBuf.Reset()
	code = executeMCPCommand([]string{"approve-baseline", targetID, "--reset", "--schemas-dir", dir}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("--reset failed code=%d stderr=%s", code, errBuf.String())
	}
	if _, err := store.LoadTarget(ctx, targetID); err != schema.ErrSchemaNotFound {
		t.Fatalf("expected ErrSchemaNotFound after --reset, got %v", err)
	}
}
