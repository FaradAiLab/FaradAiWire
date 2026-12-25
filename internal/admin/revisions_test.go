package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FaradAiLab/FaradAiWire/internal/config"
	"github.com/FaradAiLab/FaradAiWire/internal/db/duckdb"
	"github.com/FaradAiLab/FaradAiWire/internal/filter"
	"github.com/FaradAiLab/FaradAiWire/internal/protocol"
	"github.com/FaradAiLab/FaradAiWire/internal/revision"
)

type spyRevisionSecAudit struct {
	events []*filter.SecurityAuditEvent
}

func (s *spyRevisionSecAudit) LogSecurityEvent(ev *filter.SecurityAuditEvent) {
	s.events = append(s.events, ev)
}

func TestAdminEndpoints_RevisionsLifecycleAndStdioDisabled(t *testing.T) {
	tmp := t.TempDir()
	dbMgr, err := duckdb.NewManager(duckdb.Config{DBPath: filepath.Join(tmp, "wire.duckdb")})
	if err != nil {
		t.Fatalf("duckdb: %v", err)
	}
	defer dbMgr.Close()

	revStore := revision.NewDuckDBStore(dbMgr.DB())
	if err := revStore.Migrate(context.Background()); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	protoStore, err := protocol.NewFSStore(filepath.Join(tmp, "protocols"))
	if err != nil {
		t.Fatalf("protoStore: %v", err)
	}
	_ = protoStore.Save(&protocol.Protocol{
		ID:           "remote_mcp",
		Name:         "Remote MCP",
		Type:         "sse",
		URLOrCommand: "https://mcp.example.com/sse",
	})
	_ = protoStore.Save(&protocol.Protocol{
		ID:      "local_stdio",
		Name:    "Local Stdio",
		Type:    "stdio",
		Command: "node",
	})

	revMgr := revision.NewManager(revision.ManagerConfig{
		Store:         revStore,
		ProtocolStore: protoStore,
		MCPStoreRoot:  filepath.Join(tmp, "mcp-store"),
	})
	gate := revision.NewPromotionGate(revision.GateConfig{Manager: revMgr})
	disc := revision.NewDiscoveryEngine(revision.DiscoveryConfig{
		Enabled:       false,
		AllowStdio:    false,
		Manager:       revMgr,
		Gate:          gate,
		ProtocolStore: protoStore,
	})

	allowStdioFalse := false
	cfg := &config.Config{
		AllowStdio: &allowStdioFalse,
	}
	spy := &spyRevisionSecAudit{}
	srv := NewAdminServer(AdminDependencies{
		Config:               cfg,
		ProtocolStore:        protoStore,
		RevisionManager:      revMgr,
		PromotionGate:        gate,
		DiscoveryEngine:      disc,
		SecurityAuditLoggers: []SecurityAuditEventLogger{spy},
	})
	handler := srv.Handler()

	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. allow_stdio=false MUST return HTTP 400 STDIO_DISABLED on Layer B stage/check
	rec := doReq(http.MethodPost, "/admin/protocols/local_stdio/revisions/stage", `{}`)
	if rec.Code != http.StatusBadRequest || !bytes.Contains(rec.Body.Bytes(), []byte("STDIO_DISABLED")) {
		t.Fatalf("expected 400 STDIO_DISABLED for stdio stage when allow_stdio=false, got %d body=%s", rec.Code, rec.Body.String())
	}
	rec = doReq(http.MethodPost, "/admin/protocols/local_stdio/revisions/check", `{}`)
	if rec.Code != http.StatusBadRequest || !bytes.Contains(rec.Body.Bytes(), []byte("STDIO_DISABLED")) {
		t.Fatalf("expected 400 STDIO_DISABLED for stdio check when allow_stdio=false, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 2. Stage remote v1 revision
	stageBody := `{"tools_json":[{"name":"search","description":"Searches docs"}],"reason":"initial"}`
	rec = doReq(http.MethodPost, "/admin/protocols/remote_mcp/revisions/stage", stageBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("stage remote_mcp failed: %d %s", rec.Code, rec.Body.String())
	}
	var stageResp struct {
		Revision revision.ToolSourceRevision `json:"revision"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &stageResp)
	rev1ID := stageResp.Revision.RevisionID

	// 3. GET diff & report
	if rec := doReq(http.MethodGet, "/admin/protocols/remote_mcp/revisions/"+rev1ID+"/diff", ""); rec.Code != http.StatusOK {
		t.Fatalf("GET diff failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodGet, "/admin/protocols/remote_mcp/revisions/"+rev1ID+"/report", ""); rec.Code != http.StatusOK {
		t.Fatalf("GET report failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Bare promote without acknowledge_partial_scan returns 428 PARTIAL_SCAN_ACK_REQUIRED (Guard offline)
	if rec := doReq(http.MethodPost, "/admin/protocols/remote_mcp/revisions/"+rev1ID+"/promote", `{}`); rec.Code != http.StatusPreconditionRequired {
		t.Fatalf("expected 428 PARTIAL_SCAN_ACK_REQUIRED without ack, got %d %s", rec.Code, rec.Body.String())
	}

	// 5. Promote with explicit acknowledge_partial_scan=true succeeds
	if rec := doReq(http.MethodPost, "/admin/protocols/remote_mcp/revisions/"+rev1ID+"/promote", `{"acknowledge_partial_scan":true}`); rec.Code != http.StatusOK {
		t.Fatalf("promote with ack failed: %d %s", rec.Code, rec.Body.String())
	}

	// 6. Stage & promote v2, then rollback to v1, then revoke v1
	rec = doReq(http.MethodPost, "/admin/protocols/remote_mcp/revisions/stage", `{"tools_json":[{"name":"search","description":"Searches docs v2"}]}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("stage v2 failed: %d %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &stageResp)
	rev2ID := stageResp.Revision.RevisionID
	if rec := doReq(http.MethodPost, "/admin/protocols/remote_mcp/revisions/"+rev2ID+"/promote", `{"acknowledge_partial_scan":true}`); rec.Code != http.StatusOK {
		t.Fatalf("promote v2 failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/admin/protocols/remote_mcp/revisions/"+rev1ID+"/rollback", `{"reason":"regression"}`); rec.Code != http.StatusOK {
		t.Fatalf("rollback to v1 failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/admin/protocols/remote_mcp/revisions/"+rev1ID+"/revoke", `{"reason":"compromised"}`); rec.Code != http.StatusOK {
		t.Fatalf("revoke v1 failed: %d %s", rec.Code, rec.Body.String())
	}

	// Verify Control-Plane Security Audit emitted rows for mutations
	if len(spy.events) < 5 {
		t.Fatalf("expected >= 5 Control-Plane Security Audit events for mutations, got %d", len(spy.events))
	}

	// Verify malformed JSON returns 400 INVALID_JSON instead of being silently ignored
	if rec := doReq(http.MethodPost, "/admin/protocols/remote_mcp/revisions/stage", `{bad-json`); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "INVALID_JSON") {
		t.Fatalf("expected 400 INVALID_JSON on malformed body, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/admin/protocols/remote_mcp/revisions/"+rev2ID+"/reject", `{not-valid`); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "INVALID_JSON") {
		t.Fatalf("expected 400 INVALID_JSON on malformed reject body, got %d %s", rec.Code, rec.Body.String())
	}
	// Empty body still succeeds cleanly
	if rec := doReq(http.MethodPost, "/admin/protocols/remote_mcp/revisions/"+rev2ID+"/reject", ``); rec.Code != http.StatusOK && rec.Code != http.StatusConflict {
		t.Fatalf("expected empty body on reject to be parsed cleanly (200 or 409 state), got %d %s", rec.Code, rec.Body.String())
	}
}
