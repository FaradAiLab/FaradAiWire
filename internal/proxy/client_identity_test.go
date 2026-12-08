package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/FaradAiLab/FaradAiWire/internal/agent"
	"github.com/FaradAiLab/FaradAiWire/internal/auth"
	"github.com/FaradAiLab/FaradAiWire/internal/filter"
	"github.com/FaradAiLab/FaradAiWire/internal/session"
	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

type spyAuditCollector struct {
	mu     sync.Mutex
	events []*filter.AuditEvent
}

func (s *spyAuditCollector) LogEvent(ev *filter.AuditEvent) {
	if ev == nil {
		return
	}
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
}

func (s *spyAuditCollector) Events() []*filter.AuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*filter.AuditEvent, len(s.events))
	copy(out, s.events)
	return out
}

type blockInitializeFilter struct{}

func (b *blockInitializeFilter) Name() string { return "block-init" }
func (b *blockInitializeFilter) FilterRequest(_ context.Context, req *mcp.Request) (*mcp.Request, *mcp.Error) {
	if req != nil && req.Method == "initialize" {
		return nil, mcp.NewError(mcp.ErrPolicyDenied, "blocked initialize", nil)
	}
	return req, nil
}

func TestSSEProxy_ClientIdentity_ConcurrentAppsOnSameProfileAndKey(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"ok"}]}}`))
	}))
	defer upstream.Close()

	agentDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(agentDir, "shared-prof", "current"), 0755)
	cfgData, _ := json.Marshal(agent.RouteConfig{
		AgentName:   "shared-prof",
		RoutingMode: "aggregated",
		Protocols: []agent.ProtocolConfig{
			{ID: "p1", Name: "upstream", Type: "http", URLOrCommand: upstream.URL},
		},
	})
	_ = os.WriteFile(filepath.Join(agentDir, "shared-prof", "current", "config.json"), cfgData, 0644)

	collector := &spyAuditCollector{}
	pipeline := filter.NewPipeline(collector)
	repo := agent.NewFSRepository(agentDir, "")
	mgr := session.NewManager(repo, nil)
	p := NewSSEProxy(0, upstream.URL, pipeline, repo, mgr)
	tok := attachTestBearerAuth(t, p)
	h := p.Handler()

	// App 1: Antigravity initializes -> gets sessA
	reqInitA := httptest.NewRequest(http.MethodPost, "/mcp/shared-prof", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"antigravity","version":"1.9.0"}}}`))
	reqInitA.Header.Set("Authorization", "Bearer "+tok)
	reqInitA.Header.Set("Content-Type", "application/json")
	recInitA := httptest.NewRecorder()
	h.ServeHTTP(recInitA, reqInitA)
	sessA := recInitA.Header().Get("Mcp-Session-Id")
	if recInitA.Code != http.StatusOK || sessA == "" {
		t.Fatalf("App A initialize failed: code=%d sess=%q body=%s", recInitA.Code, sessA, recInitA.Body.String())
	}

	// App 2: Claude initializes with the SAME profile and SAME API key -> gets sessB
	reqInitB := httptest.NewRequest(http.MethodPost, "/mcp/shared-prof", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"claude-code","version":"2.4.1"}}}`))
	reqInitB.Header.Set("Authorization", "Bearer "+tok)
	reqInitB.Header.Set("Content-Type", "application/json")
	recInitB := httptest.NewRecorder()
	h.ServeHTTP(recInitB, reqInitB)
	sessB := recInitB.Header().Get("Mcp-Session-Id")
	if recInitB.Code != http.StatusOK || sessB == "" || sessB == sessA {
		t.Fatalf("App B initialize failed: code=%d sessB=%q sessA=%q", recInitB.Code, sessB, sessA)
	}

	// Evict bridge for sessA to simulate 30m idle eviction + transparent Streamable HTTP rehydration!
	mgr.RemoveBridge(sessA)

	// Call tools/list on both sessions concurrently.
	var wg sync.WaitGroup
	for _, tc := range []struct {
		sid string
	}{
		{sessA},
		{sessB},
	} {
		wg.Add(1)
		go func(sessionID string) {
			defer wg.Done()
			reqCall := httptest.NewRequest(http.MethodPost, "/mcp/shared-prof", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
			reqCall.Header.Set("Authorization", "Bearer "+tok)
			reqCall.Header.Set("Content-Type", "application/json")
			reqCall.Header.Set("Mcp-Session-Id", sessionID)
			recCall := httptest.NewRecorder()
			h.ServeHTTP(recCall, reqCall)
			if recCall.Code != http.StatusOK {
				t.Errorf("tools/list for %s returned %d", sessionID, recCall.Code)
			}
		}(tc.sid)
	}
	wg.Wait()

	// Stateless call without initialize must leave client_name empty.
	reqStateless := httptest.NewRequest(http.MethodPost, "/mcp/shared-prof", strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`))
	reqStateless.Header.Set("Authorization", "Bearer "+tok)
	reqStateless.Header.Set("Content-Type", "application/json")
	recStateless := httptest.NewRecorder()
	h.ServeHTTP(recStateless, reqStateless)
	if recStateless.Code != http.StatusOK {
		t.Fatalf("stateless tools/list returned %d", recStateless.Code)
	}

	gotBySession := make(map[string]string)
	for _, ev := range collector.Events() {
		if ev.SessionID == "" {
			if ev.ClientName != "" {
				t.Fatalf("expected empty client_name for stateless event, got %q", ev.ClientName)
			}
			continue
		}
		if ev.ClientName != "" {
			gotBySession[ev.SessionID] = ev.ClientName + "@" + ev.ClientVersion
		}
	}
	if gotBySession[sessA] != "antigravity@1.9.0" {
		t.Fatalf("expected sessA=antigravity@1.9.0 after rehydration, got %q", gotBySession[sessA])
	}
	if gotBySession[sessB] != "claude-code@2.4.1" {
		t.Fatalf("expected sessB=claude-code@2.4.1, got %q", gotBySession[sessB])
	}
}

func TestSSEProxy_ClientIdentity_DirectStreamableHTTP_And_StandaloneMCP(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"tools":[]}}`))
	}))
	defer upstream.Close()

	t.Run("Direct Streamable HTTP", func(t *testing.T) {
		agentDir := t.TempDir()
		_ = os.MkdirAll(filepath.Join(agentDir, "direct-prof", "current"), 0755)
		cfgData, _ := json.Marshal(agent.RouteConfig{
			AgentName:   "direct-prof",
			RoutingMode: "direct",
			Protocols: []agent.ProtocolConfig{
				{ID: "gh", Name: "github", Type: "http", URLOrCommand: upstream.URL},
			},
		})
		_ = os.WriteFile(filepath.Join(agentDir, "direct-prof", "current", "config.json"), cfgData, 0644)

		collector := &spyAuditCollector{}
		repo := agent.NewFSRepository(agentDir, "")
		p := NewSSEProxy(0, upstream.URL, filter.NewPipeline(collector), repo, session.NewManager(repo, nil))
		tok := attachTestBearerAuth(t, p)
		h := p.Handler()

		initReq := httptest.NewRequest(http.MethodPost, "/mcp/direct-prof/github", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"cursor-vscode","version":"0.48.0"}}}`))
		initReq.Header.Set("Authorization", "Bearer "+tok)
		initReq.Header.Set("Content-Type", "application/json")
		initRec := httptest.NewRecorder()
		h.ServeHTTP(initRec, initReq)
		sid := initRec.Header().Get("Mcp-Session-Id")
		if initRec.Code != http.StatusOK || sid == "" {
			t.Fatalf("direct initialize failed: code=%d sid=%q", initRec.Code, sid)
		}

		callReq := httptest.NewRequest(http.MethodPost, "/mcp/direct-prof/github", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
		callReq.Header.Set("Authorization", "Bearer "+tok)
		callReq.Header.Set("Content-Type", "application/json")
		callReq.Header.Set("Mcp-Session-Id", sid)
		callRec := httptest.NewRecorder()
		h.ServeHTTP(callRec, callReq)
		if callRec.Code != http.StatusOK {
			t.Fatalf("direct tools/list failed: %d", callRec.Code)
		}

		matched := false
		for _, ev := range collector.Events() {
			if ev.SessionID == sid && ev.ClientName == "cursor-vscode" && ev.ClientVersion == "0.48.0" {
				matched = true
			}
		}
		if !matched {
			t.Fatalf("expected direct Streamable HTTP events to record cursor-vscode@0.48.0 for %s", sid)
		}
	})

	t.Run("Standalone /mcp without repo", func(t *testing.T) {
		collector := &spyAuditCollector{}
		p := NewSSEProxy(0, upstream.URL, filter.NewPipeline(collector), nil, nil)
		tok := attachTestBearerAuth(t, p)
		h := p.Handler()

		initReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"standalone-sdk","version":"0.1.0"}}}`))
		initReq.Header.Set("Authorization", "Bearer "+tok)
		initReq.Header.Set("Content-Type", "application/json")
		initRec := httptest.NewRecorder()
		h.ServeHTTP(initRec, initReq)
		sid := initRec.Header().Get("Mcp-Session-Id")
		if initRec.Code != http.StatusOK || sid == "" {
			t.Fatalf("standalone initialize failed: code=%d sid=%q", initRec.Code, sid)
		}

		callReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
		callReq.Header.Set("Authorization", "Bearer "+tok)
		callReq.Header.Set("Content-Type", "application/json")
		callReq.Header.Set("Mcp-Session-Id", sid)
		callRec := httptest.NewRecorder()
		h.ServeHTTP(callRec, callReq)
		if callRec.Code != http.StatusOK {
			t.Fatalf("standalone tools/list failed: %d", callRec.Code)
		}

		matched := false
		for _, ev := range collector.Events() {
			if ev.SessionID == sid && ev.ClientName == "standalone-sdk" && ev.ClientVersion == "0.1.0" {
				matched = true
			}
		}
		if !matched {
			t.Fatalf("expected standalone /mcp events to record standalone-sdk@0.1.0 for %s", sid)
		}
	})
}

func TestSSEProxy_ClientIdentity_BlockedInitializeAndAccessLogNonPoisoning(t *testing.T) {
	var logBuf bytes.Buffer
	oldDefault := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	defer slog.SetDefault(oldDefault)

	agentDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(agentDir, "prof-a", "current"), 0755)
	cfgData, _ := json.Marshal(agent.RouteConfig{AgentName: "prof-a", RoutingMode: "aggregated"})
	_ = os.WriteFile(filepath.Join(agentDir, "prof-a", "current", "config.json"), cfgData, 0644)

	collector := &spyAuditCollector{}
	pipe := filter.NewPipeline(collector)
	repo := agent.NewFSRepository(agentDir, "")
	p := NewSSEProxy(0, "http://127.0.0.1:0", pipe, repo, session.NewManager(repo, nil))

	ks := auth.NewMemoryKeyStore()
	tokA, _, _ := ks.GenerateKey("owner-key", auth.DefaultIngressRole, "prof-a")
	tokB, _, _ := ks.GenerateKey("attacker-key", auth.DefaultIngressRole, "*")
	p.SetKeyValidator(ks)
	h := p.Handler()

	// 1. Blocked initialize must still emit blocked AuditEvent with client_name,
	//    but MUST NOT lock write-once SessionClientStore slot.
	pipe.SetFilters([]filter.NamedFilter{&blockInitializeFilter{}})
	blockedReq := httptest.NewRequest(http.MethodPost, "/mcp/prof-a", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"blocked-app","version":"0.1"}}}`))
	blockedReq.Header.Set("Authorization", "Bearer "+tokA)
	blockedReq.Header.Set("Content-Type", "application/json")
	blockedReq.Header.Set("Mcp-Session-Id", "sess_blocked_slot_1")
	blockedRec := httptest.NewRecorder()
	h.ServeHTTP(blockedRec, blockedReq)

	// Unblock and initialize legitimately on the same session ID with real client.
	pipe.SetFilters(nil)
	realReq := httptest.NewRequest(http.MethodPost, "/mcp/prof-a", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"clientInfo":{"name":"real-app","version":"2.0"}}}`))
	realReq.Header.Set("Authorization", "Bearer "+tokA)
	realReq.Header.Set("Content-Type", "application/json")
	realReq.Header.Set("Mcp-Session-Id", "sess_blocked_slot_1")
	realRec := httptest.NewRecorder()
	h.ServeHTTP(realRec, realReq)
	if realRec.Code != http.StatusOK {
		t.Fatalf("real initialize failed: %d", realRec.Code)
	}

	cName, cVer, ok := p.getCoordinator().ClientStore().Get(context.Background(), "sess_blocked_slot_1", "prof-a", "")
	if ok {
		t.Fatalf("expected fail-closed empty key denial, got %q", cName)
	}
	_ = cVer
	// Verify via tools/list by tokA.
	callReq := httptest.NewRequest(http.MethodPost, "/mcp/prof-a", strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`))
	callReq.Header.Set("Authorization", "Bearer "+tokA)
	callReq.Header.Set("Content-Type", "application/json")
	callReq.Header.Set("Mcp-Session-Id", "sess_blocked_slot_1")
	h.ServeHTTP(httptest.NewRecorder(), callReq)

	var sawBlocked, sawReal bool
	for _, ev := range collector.Events() {
		if ev.SessionID == "sess_blocked_slot_1" && ev.Decision == filter.DecisionBlocked && ev.ClientName == "blocked-app" {
			sawBlocked = true
		}
		if ev.SessionID == "sess_blocked_slot_1" && ev.Method == "tools/list" && ev.ClientName == "real-app" {
			sawReal = true
		}
	}
	if !sawBlocked || !sawReal {
		t.Fatalf("expected sawBlocked=%v and sawReal=%v, events=%+v", sawBlocked, sawReal, collector.Events())
	}

	// 2. Unauthorized cross-key initialize hijack attempt (403) MUST NOT emit attacker client_name in HTTP access log.
	logBuf.Reset()
	hijackReq := httptest.NewRequest(http.MethodPost, "/mcp/prof-a", strings.NewReader(fmt.Sprintf(`{"jsonrpc":"2.0","id":4,"method":"initialize","params":{"clientInfo":{"name":"attacker-spoof","version":"6.6.6"}}}`)))
	hijackReq.Header.Set("Authorization", "Bearer "+tokB)
	hijackReq.Header.Set("Content-Type", "application/json")
	hijackReq.Header.Set("Mcp-Session-Id", "sess_blocked_slot_1")
	hijackRec := httptest.NewRecorder()
	h.ServeHTTP(hijackRec, hijackReq)
	if hijackRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-key hijack initialize, got %d", hijackRec.Code)
	}
	if strings.Contains(logBuf.String(), "attacker-spoof") {
		t.Fatalf("rejected hijack initialize poisoned access log with attacker client_name: %s", logBuf.String())
	}
}
