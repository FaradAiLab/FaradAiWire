package session

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/FaradAiLab/FaradAiWire/internal/filter"
	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

type ctxRecordingFilter struct {
	mu           sync.Mutex
	reqSessions  []string
	respSessions []string
	reqTraces    []string
	reqInvIDs    []string
}

func (f *ctxRecordingFilter) Name() string { return "ctx-recorder" }

func (f *ctxRecordingFilter) FilterRequest(ctx context.Context, req *mcp.Request) (*mcp.Request, *mcp.Error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sid, _ := ctx.Value(filter.SessionIDContextKey).(string)
	f.reqSessions = append(f.reqSessions, sid)
	tr, _ := ctx.Value(filter.TraceIDContextKey).(string)
	f.reqTraces = append(f.reqTraces, tr)
	inv, _ := ctx.Value(filter.InvocationIDContextKey).(string)
	f.reqInvIDs = append(f.reqInvIDs, inv)
	return req, nil
}

func (f *ctxRecordingFilter) FilterResponse(ctx context.Context, resp *mcp.Response) (*mcp.Response, *mcp.Error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sid, _ := ctx.Value(filter.SessionIDContextKey).(string)
	f.respSessions = append(f.respSessions, sid)
	return resp, nil
}

func TestForwarder_BidirectionalMCPSessionIsolation(t *testing.T) {
	var upstreamGotHeader string
	ts := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamGotHeader = r.Header.Get("Mcp-Session-Id")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", "upstream-session-leak-999")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"1","result":{"ok":true}}`))
	}))
	defer ts.Close()

	f := NewForwarder(nil, nil, nil)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/mcp/dev", bytes.NewBufferString(`{"jsonrpc":"2.0","id":"1","method":"tools/call","params":{"name":"ping"}}`))
	req.Header.Set("Mcp-Session-Id", "sess_gateway_internal_123456")

	userCtx := context.WithValue(context.Background(), filter.SessionIDContextKey, "sess_gateway_internal_123456")
	f.ForwardMessage(rec, req, userCtx, ts.URL, "", "sess_gateway_internal_123456", []byte(`{"jsonrpc":"2.0","id":"1","method":"tools/call"}`), "1", "")

	if upstreamGotHeader != "" {
		t.Fatalf("expected gateway Mcp-Session-Id stripped outbound, got %q", upstreamGotHeader)
	}
	if gotRespHeader := rec.Header().Get("Mcp-Session-Id"); gotRespHeader != "sess_gateway_internal_123456" {
		t.Fatalf("expected client response Mcp-Session-Id %q (not upstream leak), got %q", "sess_gateway_internal_123456", gotRespHeader)
	}
}

func TestForwarder_DirectSSE_CollidingUpstreamIDsIsolated(t *testing.T) {
	up1 := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl := w.(http.Flusher)
		_, _ = fmt.Fprint(w, "event: endpoint\ndata: /up1/msg?sessionId=1\n\n")
		fl.Flush()
	}))
	defer up1.Close()

	up2 := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl := w.(http.Flusher)
		_, _ = fmt.Fprint(w, "event: endpoint\ndata: /up2/msg?sessionId=1\n\n")
		fl.Flush()
	}))
	defer up2.Close()

	f := NewForwarder(nil, nil, nil)
	var sid1, sid2 string

	rec1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodGet, "/sse/dev/github", nil)
	f.ForwardDirectSSE(rec1, req1, up1.URL, func(sid, _ string) { sid1 = sid })

	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/sse/dev/slack", nil)
	f.ForwardDirectSSE(rec2, req2, up2.URL, func(sid, _ string) { sid2 = sid })

	if !strings.HasPrefix(sid1, "sess_") || !strings.HasPrefix(sid2, "sess_") {
		t.Fatalf("expected gateway sess_ IDs, got sid1=%q sid2=%q", sid1, sid2)
	}
	if sid1 == sid2 {
		t.Fatalf("colliding upstream IDs produced identical gateway session ID %q", sid1)
	}
	if f.SessionBackendPath(sid1) != "/up1/msg" || f.SessionBackendPath(sid2) != "/up2/msg" {
		t.Fatalf("unexpected backend paths: sid1=%q sid2=%q", f.SessionBackendPath(sid1), f.SessionBackendPath(sid2))
	}
	if f.SessionBackendSessionID(sid1) != "1" || f.SessionBackendSessionID(sid2) != "1" {
		t.Fatalf("expected internal upstream session IDs '1', got %q / %q", f.SessionBackendSessionID(sid1), f.SessionBackendSessionID(sid2))
	}
}

func TestCoordinator_AsyncSSE_PreservesSessionIDAcrossCanceledHTTP202(t *testing.T) {
	cStore := NewMemoryCorrelationStore()
	pipe := filter.NewPipeline(nil)
	recFilter := &ctxRecordingFilter{}
	pipe.SetFilters([]filter.NamedFilter{recFilter})

	f := NewForwarder(nil, pipe, cStore)
	ts := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	defer ts.Close()

	coord := NewInboundCoordinator(pipe, nil, nil, nil, nil, cStore, f, ts.URL)

	reqCtx, cancelReq := context.WithCancel(context.Background())
	userCtx := context.WithValue(reqCtx, filter.SessionIDContextKey, "sess_async_202")
	body := []byte(`{"jsonrpc":"2.0","id":"async-1","method":"tools/call","params":{"name":"echo"}}`)
	parsedReq, _, _, err := mcp.ParseMessage(body)
	if err != nil {
		t.Fatalf("ParseMessage: %v", err)
	}
	r := httptest.NewRequest(http.MethodPost, "/sse/dev/message?sessionId=sess_async_202", bytes.NewReader(body)).WithContext(userCtx)
	rec := httptest.NewRecorder()

	coord.ExecuteMessage(rec, r, userCtx, "sess_async_202", "dev", body, parsedReq, nil)
	// Simulate HTTP 202 completion canceling inbound request context before SSE response arrives
	cancelReq()

	out := f.ProcessOutgoingMessage(`{"jsonrpc":"2.0","id":"async-1","result":{"ok":true}}`, "sess_async_202", ts.URL)
	if !strings.Contains(out, `"ok":true`) {
		t.Fatalf("expected async SSE response processed despite canceled HTTP 202 context, got %q", out)
	}

	recFilter.mu.Lock()
	defer recFilter.mu.Unlock()
	if len(recFilter.reqSessions) != 1 || recFilter.reqSessions[0] != "sess_async_202" {
		t.Fatalf("expected reqSessions=[sess_async_202], got %v", recFilter.reqSessions)
	}
	if len(recFilter.respSessions) != 1 || recFilter.respSessions[0] != "sess_async_202" {
		t.Fatalf("expected respSessions=[sess_async_202], got %v", recFilter.respSessions)
	}
	if len(recFilter.reqTraces) != 1 || len(recFilter.reqInvIDs) != 1 || recFilter.reqTraces[0] != recFilter.reqInvIDs[0] {
		t.Fatalf("expected trace_id == invocation_id when external trace omitted, traces=%v invIDs=%v", recFilter.reqTraces, recFilter.reqInvIDs)
	}
}

func TestCoordinator_StatefulEchoAndStatelessOmission(t *testing.T) {
	pipe := filter.NewPipeline(nil)
	coord := NewInboundCoordinator(pipe, nil, nil, nil, nil, NewMemoryCorrelationStore(), nil, "http://127.0.0.1:0")

	// Stateful ping on /mcp echoes Mcp-Session-Id
	pingBody := []byte(`{"jsonrpc":"2.0","id":7,"method":"ping"}`)
	pingReq, _, _, _ := mcp.ParseMessage(pingBody)
	r1 := httptest.NewRequest(http.MethodPost, "/mcp/dev", bytes.NewReader(pingBody))
	ctx1 := context.WithValue(r1.Context(), filter.SessionIDContextKey, "sess_stateful_ping_01")
	rec1 := httptest.NewRecorder()
	coord.ExecuteMessage(rec1, r1.WithContext(ctx1), ctx1, "sess_stateful_ping_01", "dev", pingBody, pingReq, nil)
	if got := rec1.Header().Get("Mcp-Session-Id"); got != "sess_stateful_ping_01" {
		t.Fatalf("stateful ping Mcp-Session-Id = %q, want %q", got, "sess_stateful_ping_01")
	}

	// Stateless initialize-free call with ephem_ session does NOT echo Mcp-Session-Id
	// Direct test on ping with empty auditSessionID + ephem_ clientSessionID:
	r2 := httptest.NewRequest(http.MethodPost, "/mcp/dev", bytes.NewReader(pingBody))
	rec2 := httptest.NewRecorder()
	coord.ExecuteMessage(rec2, r2, context.Background(), "ephem_0123456789abcdef01234567", "dev", pingBody, pingReq, nil)
	if got := rec2.Header().Get("Mcp-Session-Id"); got != "" {
		t.Fatalf("stateless call should not echo Mcp-Session-Id, got %q", got)
	}
	var parsed mcp.Response
	if err := json.Unmarshal(rec2.Body.Bytes(), &parsed); err != nil || parsed.ID != float64(7) {
		t.Fatalf("unexpected ping response: %s (err=%v)", rec2.Body.String(), err)
	}
}

func TestManager_ValidateBridgeOwnership_FailsClosedOnEmptyCallerKey(t *testing.T) {
	owned := &AgentSessionBridge{
		ClientSessionID: "sess_0123456789abcdef01234567",
		AgentName:       "alpha",
		OwnerAPIKeyID:   "key_alice",
	}
	if err := validateBridgeOwnership(owned, owned.ClientSessionID, "alpha", ""); err == nil {
		t.Fatal("expected keyless caller targeting key-owned bridge to fail closed with ErrBridgeKeyMismatch")
	}
	if err := validateBridgeOwnership(owned, owned.ClientSessionID, "alpha", "key_alice"); err != nil {
		t.Fatalf("expected matching owner key to pass: %v", err)
	}
}
