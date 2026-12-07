package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/agent"
	"github.com/FaradAiLab/FaradAiWire/internal/auth"
	"github.com/FaradAiLab/FaradAiWire/internal/filter"
	"github.com/FaradAiLab/FaradAiWire/internal/session"
	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

type recordingSecLogger struct {
	mu     sync.Mutex
	events []*filter.SecurityAuditEvent
}

func (l *recordingSecLogger) LogSecurityEvent(ev *filter.SecurityAuditEvent) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, ev)
}

func (l *recordingSecLogger) Events() []*filter.SecurityAuditEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]*filter.SecurityAuditEvent, len(l.events))
	copy(out, l.events)
	return out
}

type sessionCheckFilter struct {
	mu       sync.Mutex
	sessions []string
}

func (f *sessionCheckFilter) Name() string { return "session-check" }

func (f *sessionCheckFilter) FilterRequest(ctx context.Context, req *mcp.Request) (*mcp.Request, *mcp.Error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sid, _ := ctx.Value(filter.SessionIDContextKey).(string)
	f.sessions = append(f.sessions, sid)
	return req, nil
}

func TestSSEProxy_RejectsMalformedAndOversizedSessionIDs(t *testing.T) {
	agentDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(agentDir, "agg-val", "current"), 0755)
	cfgData, _ := json.Marshal(agent.RouteConfig{AgentName: "agg-val", RoutingMode: "aggregated"})
	_ = os.WriteFile(filepath.Join(agentDir, "agg-val", "current", "config.json"), cfgData, 0644)

	repo := agent.NewFSRepository(agentDir, "")
	p := NewSSEProxy(0, "http://127.0.0.1:0", filter.NewPipeline(nil), repo, session.NewManager(repo, nil))
	tok := attachTestBearerAuth(t, p)
	h := p.Handler()

	cases := []struct {
		name  string
		path  string
		hdr   string
		query string
	}{
		{name: "oversized header >128B", path: "/mcp/agg-val", hdr: strings.Repeat("a", 129)},
		{name: "unicode bidi override", path: "/mcp/agg-val", hdr: "sess\u202eevil"},
		{name: "whitespace in header", path: "/mcp/agg-val", hdr: "sess bad"},
		{name: "empty header value", path: "/mcp/agg-val", hdr: ""},
		{name: "oversized query param", path: "/sse/agg-val", query: "?sessionId=" + strings.Repeat("x", 129)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			method := http.MethodPost
			var req *http.Request
			if tc.query != "" {
				method = http.MethodGet
				req = httptest.NewRequest(method, tc.path+tc.query, nil)
			} else {
				req = httptest.NewRequest(method, tc.path, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
				req.Header.Set("Content-Type", "application/json")
				req.Header["Mcp-Session-Id"] = []string{tc.hdr}
			}
			req.Header.Set("Authorization", "Bearer "+tok)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 Bad Request, got %d (%s)", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestSSEProxy_StatelessSingleShotVsStatefulInitialize(t *testing.T) {
	agentDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(agentDir, "agg-stateless", "current"), 0755)
	cfgData, _ := json.Marshal(agent.RouteConfig{AgentName: "agg-stateless", RoutingMode: "aggregated"})
	_ = os.WriteFile(filepath.Join(agentDir, "agg-stateless", "current", "config.json"), cfgData, 0644)

	pipe := filter.NewPipeline(nil)
	sc := &sessionCheckFilter{}
	pipe.SetFilters([]filter.NamedFilter{sc})

	repo := agent.NewFSRepository(agentDir, "")
	mgr := session.NewManager(repo, nil)
	p := NewSSEProxy(0, "http://127.0.0.1:0", pipe, repo, mgr)
	tok := attachTestBearerAuth(t, p)
	h := p.Handler()
	defer func() { _ = p.Shutdown(context.Background()) }()

	// 1. Stateless headerless tools/list -> empty session_id, zero bridge leaked
	reqStateless := httptest.NewRequest(http.MethodPost, "/mcp/agg-stateless", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	reqStateless.Header.Set("Content-Type", "application/json")
	reqStateless.Header.Set("Authorization", "Bearer "+tok)
	recStateless := httptest.NewRecorder()
	h.ServeHTTP(recStateless, reqStateless)
	if recStateless.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", recStateless.Code)
	}
	if got := recStateless.Header().Get("Mcp-Session-Id"); got != "" {
		t.Fatalf("stateless request must not echo Mcp-Session-Id, got %q", got)
	}
	if count := mgr.ActiveBridgesCount(); count != 0 {
		t.Fatalf("stateless request leaked bridge: ActiveBridgesCount()=%d", count)
	}

	// 2. initialize mints sess_<24-hex> and echoes it
	reqInit := httptest.NewRequest(http.MethodPost, "/mcp/agg-stateless", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"initialize","params":{}}`))
	reqInit.Header.Set("Content-Type", "application/json")
	reqInit.Header.Set("Authorization", "Bearer "+tok)
	recInit := httptest.NewRecorder()
	h.ServeHTTP(recInit, reqInit)
	if recInit.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", recInit.Code)
	}
	minted := recInit.Header().Get("Mcp-Session-Id")
	if !strings.HasPrefix(minted, "sess_") || !session.ValidateSessionID(minted) {
		t.Fatalf("expected minted sess_ ID, got %q", minted)
	}

	// 3. Subsequent call using minted ID works and rehydrates seamlessly even after bridge removal
	mgr.RemoveBridge(minted)
	reqNext := httptest.NewRequest(http.MethodPost, "/mcp/agg-stateless", strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`))
	reqNext.Header.Set("Content-Type", "application/json")
	reqNext.Header.Set("Authorization", "Bearer "+tok)
	reqNext.Header.Set("Mcp-Session-Id", minted)
	recNext := httptest.NewRecorder()
	h.ServeHTTP(recNext, reqNext)
	if recNext.Code != http.StatusOK {
		t.Fatalf("IDE-safe rehydrate failed with status %d: %s", recNext.Code, recNext.Body.String())
	}
	if got := recNext.Header().Get("Mcp-Session-Id"); got != minted {
		t.Fatalf("expected echoed Mcp-Session-Id %q, got %q", minted, got)
	}

	sc.mu.Lock()
	defer sc.mu.Unlock()
	if len(sc.sessions) != 3 || sc.sessions[0] != "" || sc.sessions[1] != minted || sc.sessions[2] != minted {
		t.Fatalf("unexpected recorded filter sessions: %v (minted=%q)", sc.sessions, minted)
	}
}

func TestSSEProxy_CrossAPIKeySessionPoisoningRejectedWith403(t *testing.T) {
	agentDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(agentDir, "shared-prof", "current"), 0755)
	cfgData, _ := json.Marshal(agent.RouteConfig{AgentName: "shared-prof", RoutingMode: "aggregated"})
	_ = os.WriteFile(filepath.Join(agentDir, "shared-prof", "current", "config.json"), cfgData, 0644)

	repo := agent.NewFSRepository(agentDir, "")
	mgr := session.NewManager(repo, nil)
	p := NewSSEProxy(0, "http://127.0.0.1:0", filter.NewPipeline(nil), repo, mgr)

	ks := auth.NewMemoryKeyStore()
	tokAlice, _, err := ks.GenerateKey("alice", "Developer", "shared-prof")
	if err != nil {
		t.Fatalf("GenerateKey alice: %v", err)
	}
	tokBob, _, err := ks.GenerateKey("bob", "Developer", "shared-prof")
	if err != nil {
		t.Fatalf("GenerateKey bob: %v", err)
	}
	p.SetKeyValidator(ks)

	secLog := &recordingSecLogger{}
	p.SetSecurityAuditLogger(secLog)
	h := p.Handler()
	defer func() { _ = p.Shutdown(context.Background()) }()

	// Alice initializes session
	reqA := httptest.NewRequest(http.MethodPost, "/mcp/shared-prof", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
	reqA.Header.Set("Content-Type", "application/json")
	reqA.Header.Set("Authorization", "Bearer "+tokAlice)
	recA := httptest.NewRecorder()
	h.ServeHTTP(recA, reqA)
	aliceSID := recA.Header().Get("Mcp-Session-Id")
	if aliceSID == "" {
		t.Fatal("expected Alice to receive Mcp-Session-Id")
	}

	// Bob attempts to hijack Alice's active session ID
	reqB := httptest.NewRequest(http.MethodPost, "/mcp/shared-prof", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	reqB.Header.Set("Content-Type", "application/json")
	reqB.Header.Set("Authorization", "Bearer "+tokBob)
	reqB.Header.Set("Mcp-Session-Id", aliceSID)
	recB := httptest.NewRecorder()
	h.ServeHTTP(recB, reqB)
	if recB.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for cross-API-key session reuse, got %d (%s)", recB.Code, recB.Body.String())
	}

	// Unauthenticated 401 with forged Mcp-Session-Id must not poison SessionID on SecurityAuditEvent
	req401 := httptest.NewRequest(http.MethodPost, "/mcp/shared-prof", strings.NewReader(`{}`))
	req401.Header.Set("Mcp-Session-Id", aliceSID)
	rec401 := httptest.NewRecorder()
	h.ServeHTTP(rec401, req401)
	if rec401.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec401.Code)
	}

	var sawSessionDenied, sawAuthFailed bool
	for _, ev := range secLog.Events() {
		switch ev.EventType {
		case "session_access_denied":
			sawSessionDenied = true
			if ev.SessionID != aliceSID {
				t.Fatalf("expected session_access_denied SessionID=%q, got %q", aliceSID, ev.SessionID)
			}
		case "ingress_auth_failed":
			sawAuthFailed = true
			if ev.SessionID != "" {
				t.Fatalf("expected empty SessionID on pre-auth 401 ingress_auth_failed, got %q", ev.SessionID)
			}
			if ev.ResourceID != "" && ev.TraceID == aliceSID {
				t.Fatalf("unexpected trace/session pollution on 401 event: %+v", ev)
			}
		}
	}
	if !sawSessionDenied {
		t.Fatal("expected session_access_denied security audit event for cross-key session hijack attempt")
	}
	if !sawAuthFailed {
		t.Fatal("expected ingress_auth_failed security audit event for unauthenticated 401 request")
	}
}

func TestSSEProxy_WildcardBareMessageOwnershipAuditAndNoTouch(t *testing.T) {
	agentDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(agentDir, "shared-prof", "current"), 0o755); err != nil {
		t.Fatalf("MkdirAll agent: %v", err)
	}
	cfgData, err := json.Marshal(agent.RouteConfig{AgentName: "shared-prof", RoutingMode: "aggregated"})
	if err != nil {
		t.Fatalf("Marshal agent cfg: %v", err)
	}
	if err := os.WriteFile(filepath.Join(agentDir, "shared-prof", "current", "config.json"), cfgData, 0o644); err != nil {
		t.Fatalf("WriteFile agent: %v", err)
	}

	repo := agent.NewFSRepository(agentDir, "")
	mgr := session.NewManager(repo, nil)
	p := NewSSEProxy(0, "http://127.0.0.1:0", filter.NewPipeline(nil), repo, mgr)

	ks := auth.NewMemoryKeyStore()
	tokAlice, _, err := ks.GenerateKey("alice", "Developer", "*")
	if err != nil {
		t.Fatalf("GenerateKey alice: %v", err)
	}
	tokBob, _, err := ks.GenerateKey("bob", "Developer", "*")
	if err != nil {
		t.Fatalf("GenerateKey bob: %v", err)
	}
	p.SetKeyValidator(ks)

	secLog := &recordingSecLogger{}
	p.SetSecurityAuditLogger(secLog)
	h := p.Handler()
	defer func() { _ = p.Shutdown(context.Background()) }()

	// Alice opens stateful session on shared-prof
	reqA := httptest.NewRequest(http.MethodPost, "/mcp/shared-prof", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
	reqA.Header.Set("Content-Type", "application/json")
	reqA.Header.Set("Authorization", "Bearer "+tokAlice)
	recA := httptest.NewRecorder()
	h.ServeHTTP(recA, reqA)
	aliceSID := recA.Header().Get("Mcp-Session-Id")
	if aliceSID == "" {
		t.Fatal("expected Alice Mcp-Session-Id")
	}

	br, ok := mgr.PeekBridge(aliceSID)
	if !ok || br == nil {
		t.Fatal("expected Alice bridge in manager")
	}
	staleTS := time.Now().Add(-10 * time.Minute)
	br.LastActive = staleTS

	// Bob (also wildcard key) hits bare /message?sessionId=aliceSID (agentName=="" initially)
	reqB := httptest.NewRequest(http.MethodPost, "/message?sessionId="+aliceSID, strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	reqB.Header.Set("Content-Type", "application/json")
	reqB.Header.Set("Authorization", "Bearer "+tokBob)
	recB := httptest.NewRecorder()
	h.ServeHTTP(recB, reqB)
	if recB.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for wildcard bare /message hijack, got %d (%s)", recB.Code, recB.Body.String())
	}

	// Unauthorized probe must NOT touch/extend bridge LastActive
	if !br.LastActive.Equal(staleTS) {
		t.Fatalf("unauthorized probe mutated bridge LastActive: got %v, want %v", br.LastActive, staleTS)
	}

	var loggedDenied bool
	for _, ev := range secLog.Events() {
		if ev.EventType == "session_access_denied" && ev.SessionID == aliceSID {
			loggedDenied = true
		}
	}
	if !loggedDenied {
		t.Fatalf("expected session_access_denied event with SessionID=%q for wildcard bare /message hijack, got %+v", aliceSID, secLog.Events())
	}
}

func TestExtractSessionID_RejectsConflictsAndDuplicates(t *testing.T) {
	tests := []struct {
		name     string
		url      string
		headers  []string
		wantSID  string
		wantExp  bool
		wantOkay bool
	}{
		{
			name:     "no session specified",
			url:      "/mcp/prof",
			wantSID:  "",
			wantExp:  false,
			wantOkay: true,
		},
		{
			name:     "matching query and header accepted",
			url:      "/mcp/prof?sessionId=sess_0123456789abcdef01234567",
			headers:  []string{"sess_0123456789abcdef01234567"},
			wantSID:  "sess_0123456789abcdef01234567",
			wantExp:  true,
			wantOkay: true,
		},
		{
			name:     "conflicting duplicate Mcp-Session-Id headers rejected",
			url:      "/mcp/prof",
			headers:  []string{"sess_aaaaaaaaaaaaaaaaaaaaaaaa", "sess_bbbbbbbbbbbbbbbbbbbbbbbb"},
			wantSID:  "",
			wantExp:  true,
			wantOkay: false,
		},
		{
			name:     "conflicting query and header rejected",
			url:      "/mcp/prof?sessionId=sess_aaaaaaaaaaaaaaaaaaaaaaaa",
			headers:  []string{"sess_bbbbbbbbbbbbbbbbbbbbbbbb"},
			wantSID:  "",
			wantExp:  true,
			wantOkay: false,
		},
		{
			name:     "conflicting sessionId and session_id query params rejected",
			url:      "/message?sessionId=sess_aaaaaaaaaaaaaaaaaaaaaaaa&session_id=sess_bbbbbbbbbbbbbbbbbbbbbbbb",
			wantSID:  "",
			wantExp:  true,
			wantOkay: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.url, nil)
			for _, h := range tc.headers {
				req.Header.Add("Mcp-Session-Id", h)
			}
			sid, exp, ok := extractSessionID(req)
			if sid != tc.wantSID || exp != tc.wantExp || ok != tc.wantOkay {
				t.Fatalf("extractSessionID() = (%q, %v, %v), want (%q, %v, %v)", sid, exp, ok, tc.wantSID, tc.wantExp, tc.wantOkay)
			}
		})
	}
}
