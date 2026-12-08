package session

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/filter"
	"github.com/FaradAiLab/FaradAiWire/internal/transport"
	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

func newTestServer(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("skipping test requiring loopback socket: %v", err)
	}
	ts := httptest.NewUnstartedServer(h)
	ts.Listener = l
	ts.Start()
	return ts
}

func TestForwarder_ForwardMessage_Success(t *testing.T) {
	ts := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Trace-ID") != "trace-123" {
			t.Errorf("expected X-Trace-ID 'trace-123', got '%s'", r.Header.Get("X-Trace-ID"))
		}
		if r.Header.Get("Authorization") != "Bearer secret-token" {
			t.Errorf("expected Authorization 'Bearer secret-token', got '%s'", r.Header.Get("Authorization"))
		}

		resp := &mcp.Response{
			JSONRPC: "2.0",
			ID:      "req-1",
			Result:  json.RawMessage(`{"status":"ok"}`),
		}
		respBytes, _ := json.Marshal(resp)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write(respBytes)
	}))
	defer ts.Close()

	cStore := NewMemoryCorrelationStore()
	f := NewForwarder(nil, nil, cStore)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/message", bytes.NewBufferString(`{"jsonrpc":"2.0","method":"ping","id":"req-1"}`))
	userCtx := context.WithValue(context.Background(), filter.TraceIDContextKey, "trace-123")

	f.ForwardMessage(rec, req, userCtx, ts.URL, "target-sess", "client-sess", []byte(`{"jsonrpc":"2.0","method":"ping","id":"req-1"}`), "req-1", "secret-token")

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}

	var parsed mcp.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("failed to parse response: %v", err)
	}
	if parsed.ID != "req-1" {
		t.Errorf("expected ID 'req-1', got '%v'", parsed.ID)
	}
}

func TestForwarder_ForwardMessage_PayloadExceeds10MB(t *testing.T) {
	ts := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		// Write 10MB + 1 byte
		w.Write(make([]byte, (10<<20)+1))
	}))
	defer ts.Close()

	f := NewForwarder(nil, nil, nil)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/message", bytes.NewBufferString(`{}`))

	f.ForwardMessage(rec, req, context.Background(), ts.URL, "", "cl-1", []byte(`{}`), "req-huge", "")

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}

	var parsed mcp.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("failed to parse response: %v", err)
	}
	if parsed.Error == nil || parsed.Error.Code != -32603 {
		t.Errorf("expected -32603 error, got %v", parsed.Error)
	}
}

func TestForwarder_ForwardMessage_Unreachable(t *testing.T) {
	f := NewForwarder(nil, nil, nil)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/message", bytes.NewBufferString(`{}`))

	// Forward to non-existent port
	f.ForwardMessage(rec, req, context.Background(), "http://127.0.0.1:54321", "", "cl-1", []byte(`{}`), "req-fail", "")

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}

	var parsed mcp.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("failed to parse response: %v", err)
	}
	if parsed.Error == nil || parsed.Error.Code != mcp.ErrInternalError {
		t.Errorf("expected %d error, got %v", mcp.ErrInternalError, parsed.Error)
	}
}

func TestForwarder_ForwardDirectSSE_AndEndpointCallback(t *testing.T) {
	ts := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)

		fmt.Fprintf(w, "event: endpoint\ndata: /backend/message?sessionId=upstream-sess-999\n\n")
		flusher.Flush()

		fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":\"req-10\",\"result\":{\"val\":42}}\n\n")
		flusher.Flush()
	}))
	defer ts.Close()

	f := NewForwarder(nil, nil, nil)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/sse", nil)

	var recordedSessionID, recordedPath string
	f.ForwardDirectSSE(rec, req, ts.URL, func(sessionID, path string) {
		recordedSessionID = sessionID
		recordedPath = path
	})

	if !strings.HasPrefix(recordedSessionID, "sess_") {
		t.Errorf("expected gateway-owned 'sess_' session ID, got %q", recordedSessionID)
	}
	if gotBackend := f.SessionBackendSessionID(recordedSessionID); gotBackend != "upstream-sess-999" {
		t.Errorf("expected internal upstream session ID 'upstream-sess-999', got %q", gotBackend)
	}
	if recordedPath != "/backend/message" {
		t.Errorf("expected recorded path '/backend/message', got '%s'", recordedPath)
	}

	bodyStr := rec.Body.String()
	if !strings.Contains(bodyStr, "event: endpoint") {
		t.Errorf("expected body to contain endpoint event: %s", bodyStr)
	}
	if !strings.Contains(bodyStr, "/message?sessionId="+recordedSessionID) {
		t.Errorf("expected body to contain rewritten gateway endpoint: %s", bodyStr)
	}
	if strings.Contains(bodyStr, "upstream-sess-999") {
		t.Errorf("upstream session ID leaked into client endpoint event: %s", bodyStr)
	}
}

func TestForwarder_ProcessOutgoingMessage_CorrelationLookup(t *testing.T) {
	cStore := NewMemoryCorrelationStore()
	pipe := filter.NewPipeline(nil)
	f := NewForwarder(nil, pipe, cStore)

	cStore.Put(NewCorrelationKey("cl-1", "req-1"), &PendingRequest{
		ToolName:  "my_tool",
		AgentName: "my_agent",
		Timestamp: time.Now(),
	})

	msg := `{"jsonrpc":"2.0","id":"req-1","result":{"content":[{"type":"text","text":"hello"}]}}`
	processed := f.ProcessOutgoingMessage(msg, "cl-1", "")

	if !strings.Contains(processed, "hello") {
		t.Errorf("expected processed message to contain hello, got: %s", processed)
	}
	if cStore.Count() != 0 {
		t.Errorf("expected correlation store to be cleared, count is %d", cStore.Count())
	}
}

func TestForwarder_ScopedClientInfoResolver_TenantIsolation(t *testing.T) {
	auditLog := &capturingAuditLogger{}
	pipe := filter.NewPipeline(auditLog)
	cStore := NewMemoryCorrelationStore()
	f := NewForwarder(nil, pipe, cStore)

	cs := NewSessionClientStore()
	cs.RecordOnce("sess_victim", "dev", "key-A", "victim-client", "1.0")
	f.SetClientInfoResolver(func(ctx context.Context, sessionID, agentName, ownerAPIKeyID string) (string, string, bool) {
		return cs.Get(ctx, sessionID, agentName, ownerAPIKeyID)
	})

	// 1. Outgoing SSE response for authorized Tenant A resolves client_name cleanly.
	cStore.Put(NewCorrelationKey("sess_victim", "req-ok"), &PendingRequest{
		InvocationID: "inv-ok",
		TraceID:      "tr-ok",
		ToolName:     "my_tool",
		AgentName:    "dev",
		SessionID:    "sess_victim",
		UserCtx:      &filter.UserContext{APIKeyID: "key-A"},
		Timestamp:    time.Now(),
	})
	_ = f.ProcessOutgoingMessage(`{"jsonrpc":"2.0","id":"req-ok","result":{"content":[{"type":"text","text":"ok"}]}}`, "sess_victim", "")

	// 2. Outgoing SSE response for unauthorized Tenant B fails closed (client_name stays empty).
	cStore.Put(NewCorrelationKey("sess_victim", "req-deny"), &PendingRequest{
		InvocationID: "inv-deny",
		TraceID:      "tr-deny",
		ToolName:     "my_tool",
		AgentName:    "dev",
		SessionID:    "sess_victim",
		UserCtx:      &filter.UserContext{APIKeyID: "key-B"},
		Timestamp:    time.Now(),
	})
	_ = f.ProcessOutgoingMessage(`{"jsonrpc":"2.0","id":"req-deny","result":{"content":[{"type":"text","text":"ok2"}]}}`, "sess_victim", "")

	// 3. Upstream failure under unauthorized context must NOT pull Tenant A's client_name via unscoped lookup.
	failCtx := context.WithValue(context.Background(), filter.InvocationIDContextKey, "inv-fail")
	failCtx = context.WithValue(failCtx, filter.AgentNameContextKey, "dev")
	failCtx = context.WithValue(failCtx, filter.UserContextKey, &filter.UserContext{APIKeyID: "key-B"})
	f.logUpstreamFailure(failCtx, "sess_victim", nil, "forwarder", filter.DecisionError, -32603, "boom", nil)

	events := auditLog.Events()
	if len(events) < 3 {
		t.Fatalf("expected at least 3 audit events, got %d", len(events))
	}
	byID := make(map[string]*filter.AuditEvent, len(events))
	for _, ev := range events {
		byID[ev.ID] = ev
	}
	if byID["inv-ok"] == nil || byID["inv-ok"].ClientName != "victim-client" {
		t.Fatalf("expected authorized inv-ok to carry victim-client, got %+v", byID["inv-ok"])
	}
	if byID["inv-deny"] == nil || byID["inv-deny"].ClientName != "" {
		t.Fatalf("expected unauthorized inv-deny to have empty ClientName, got %+v", byID["inv-deny"])
	}
	if byID["inv-fail"] == nil || byID["inv-fail"].ClientName != "" {
		t.Fatalf("expected inv-fail not to leak cross-tenant ClientName, got %+v", byID["inv-fail"])
	}
}

type capturingAuditLogger struct {
	mu     sync.Mutex
	events []*filter.AuditEvent
}

func (l *capturingAuditLogger) LogEvent(event *filter.AuditEvent) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, event)
}

func (l *capturingAuditLogger) Events() []*filter.AuditEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]*filter.AuditEvent, len(l.events))
	copy(out, l.events)
	return out
}

func TestForwarder_SSRF_Schemes_And_Audits(t *testing.T) {
	t.Run("non-HTTP scheme file:// rejected with -32010 and DecisionBlocked audit", func(t *testing.T) {
		auditLog := &capturingAuditLogger{}
		pipe := filter.NewPipeline(auditLog)
		cStore := NewMemoryCorrelationStore()
		cStore.Put(NewCorrelationKey("cl-1", "req-file"), &PendingRequest{
			InvocationID: "inv-file-1",
			TraceID:      "trace-file-1",
			ToolName:     "read_local",
			AgentName:    "test-agent",
			Timestamp:    time.Now(),
		})

		f := NewForwarder(nil, pipe, cStore)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/message", bytes.NewBufferString(`{}`))
		userCtx := context.WithValue(context.Background(), filter.InvocationIDContextKey, "inv-file-1")

		f.ForwardMessage(rec, req, userCtx, "file:///etc/passwd", "", "cl-1", []byte(`{}`), "req-file", "")

		if rec.Code != http.StatusOK {
			t.Fatalf("expected HTTP 200 JSON-RPC envelope, got %d", rec.Code)
		}
		var parsed mcp.Response
		if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
			t.Fatalf("failed to parse response: %v", err)
		}
		if parsed.Error == nil || parsed.Error.Code != -32010 {
			t.Fatalf("expected error code -32010, got %+v", parsed.Error)
		}
		if cStore.Count() != 0 {
			t.Errorf("expected correlation store cleared, count=%d", cStore.Count())
		}
		events := auditLog.Events()
		if len(events) == 0 {
			t.Fatal("expected audit event for SSRF block")
		}
		ev := events[len(events)-1]
		if ev.Decision != filter.DecisionBlocked {
			t.Errorf("expected decision %q, got %q", filter.DecisionBlocked, ev.Decision)
		}
		if ev.ErrorCode != -32010 {
			t.Errorf("expected ErrorCode -32010, got %d", ev.ErrorCode)
		}
	})

	t.Run("SafeTransport SSRF block returns -32010 for request and 403 for notification", func(t *testing.T) {
		safeClient := transport.NewSafeHTTPClient(transport.DefaultSafeOptions(), 2*time.Second)
		auditLog := &capturingAuditLogger{}
		pipe := filter.NewPipeline(auditLog)
		cStore := NewMemoryCorrelationStore()
		cStore.Put(NewCorrelationKey("cl-1", "req-ssrf"), &PendingRequest{
			InvocationID: "inv-ssrf-1",
			TraceID:      "trace-ssrf-1",
			ToolName:     "fetch_meta",
			AgentName:    "test-agent",
			Timestamp:    time.Now(),
		})

		f := NewForwarder(safeClient, pipe, cStore)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/message", bytes.NewBufferString(`{}`))
		userCtx := context.WithValue(context.Background(), filter.InvocationIDContextKey, "inv-ssrf-1")

		f.ForwardMessage(rec, req, userCtx, "http://169.254.169.254/latest/meta-data", "", "cl-1", []byte(`{}`), "req-ssrf", "")

		var parsed mcp.Response
		if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
			t.Fatalf("failed to parse response: %v", err)
		}
		if parsed.Error == nil || parsed.Error.Code != -32010 {
			t.Fatalf("expected error code -32010, got %+v", parsed.Error)
		}
		events := auditLog.Events()
		if len(events) == 0 || events[len(events)-1].Decision != filter.DecisionBlocked || events[len(events)-1].ErrorCode != -32010 {
			t.Fatalf("expected DecisionBlocked with ErrorCode -32010, got %+v", events)
		}

		// Notification (reqID == nil) must return HTTP 403
		notifRec := httptest.NewRecorder()
		notifReq := httptest.NewRequest(http.MethodPost, "/message", bytes.NewBufferString(`{}`))
		f.ForwardMessage(notifRec, notifReq, context.Background(), "http://169.254.169.254/latest/meta-data", "", "cl-1", []byte(`{}`), nil, "")
		if notifRec.Code != http.StatusForbidden {
			t.Fatalf("expected HTTP 403 for SSRF-blocked notification, got %d", notifRec.Code)
		}
	})

	t.Run("ForwardDirectSSE returns 403 on SSRF block or non-HTTP scheme", func(t *testing.T) {
		safeClient := transport.NewSafeHTTPClient(transport.DefaultSafeOptions(), 2*time.Second)
		f := NewForwarder(safeClient, nil, nil)

		recScheme := httptest.NewRecorder()
		reqScheme := httptest.NewRequest(http.MethodGet, "/sse", nil)
		f.ForwardDirectSSE(recScheme, reqScheme, "file:///etc/passwd", nil)
		if recScheme.Code != http.StatusForbidden {
			t.Errorf("expected HTTP 403 for file:// Direct SSE, got %d", recScheme.Code)
		}

		recSSRF := httptest.NewRecorder()
		reqSSRF := httptest.NewRequest(http.MethodGet, "/sse", nil)
		f.ForwardDirectSSE(recSSRF, reqSSRF, "http://169.254.169.254/sse", nil)
		if recSSRF.Code != http.StatusForbidden {
			t.Errorf("expected HTTP 403 for blocked IP Direct SSE, got %d", recSSRF.Code)
		}
	})
}

func TestForwarder_ErrorSanitization_5xxCap_And_CorrelationCleanup(t *testing.T) {
	t.Run("unreachable upstream returns -32603 and redacts query string", func(t *testing.T) {
		f := NewForwarder(nil, nil, nil)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/message?api_key=super-secret-query-token", bytes.NewBufferString(`{}`))

		f.ForwardMessage(rec, req, context.Background(), "http://127.0.0.1:54321", "", "cl-1", []byte(`{}`), "req-redact", "")

		var parsed mcp.Response
		if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
			t.Fatalf("failed to parse response: %v", err)
		}
		if parsed.Error == nil || parsed.Error.Code != mcp.ErrInternalError {
			t.Fatalf("expected code %d, got %+v", mcp.ErrInternalError, parsed.Error)
		}
		if !strings.Contains(parsed.Error.Message, "Upstream MCP server unreachable") {
			t.Errorf("expected 'Upstream MCP server unreachable', got %q", parsed.Error.Message)
		}
		if strings.Contains(parsed.Error.Message, "super-secret-query-token") {
			t.Errorf("expected query parameter secret to be redacted from error message, got %q", parsed.Error.Message)
		}
	})

	t.Run("non-JSON 5xx body is capped at 512 bytes and returns -32603", func(t *testing.T) {
		hugeBody := strings.Repeat("Z", 4096)
		ts := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(hugeBody))
		}))
		defer ts.Close()

		f := NewForwarder(nil, nil, nil)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/message", bytes.NewBufferString(`{}`))

		f.ForwardMessage(rec, req, context.Background(), ts.URL, "", "cl-1", []byte(`{}`), "req-5xx", "")

		var parsed mcp.Response
		if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
			t.Fatalf("failed to parse response: %v", err)
		}
		if parsed.Error == nil || parsed.Error.Code != mcp.ErrInternalError {
			t.Fatalf("expected code %d, got %+v", mcp.ErrInternalError, parsed.Error)
		}
		if len(parsed.Error.Message) > 700 {
			t.Errorf("expected 5xx error message to be capped (~512B body preview), got len=%d", len(parsed.Error.Message))
		}
	})

	t.Run("4xx and 5xx-JSON responses clean up correlationStore", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			statusCode  int
			contentType string
			body        string
		}{
			{"404 text", http.StatusNotFound, "text/plain", "not found"},
			{"429 json", http.StatusTooManyRequests, "application/json", `{"error":"rate limited"}`},
			{"500 json", http.StatusInternalServerError, "application/json", `{"jsonrpc":"2.0","id":"req-c","error":{"code":-32000,"message":"boom"}}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ts := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", tc.contentType)
					w.WriteHeader(tc.statusCode)
					_, _ = w.Write([]byte(tc.body))
				}))
				defer ts.Close()

				cStore := NewMemoryCorrelationStore()
				cStore.Put(NewCorrelationKey("cl-1", "req-c"), &PendingRequest{
					InvocationID: "inv-c",
					TraceID:      "trace-c",
					ToolName:     "tool_c",
					Timestamp:    time.Now(),
				})
				f := NewForwarder(nil, nil, cStore)
				rec := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodPost, "/message", bytes.NewBufferString(`{}`))

				f.ForwardMessage(rec, req, context.Background(), ts.URL, "", "cl-1", []byte(`{}`), "req-c", "")

				if cStore.Count() != 0 {
					t.Errorf("expected correlationStore count=0 after %s, got %d", tc.name, cStore.Count())
				}
			})
		}
	})
}
