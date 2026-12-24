package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/agent"
	"github.com/FaradAiLab/FaradAiWire/internal/auth"
	"github.com/FaradAiLab/FaradAiWire/internal/filter"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/hitl"
	"github.com/FaradAiLab/FaradAiWire/internal/guard"
	"github.com/FaradAiLab/FaradAiWire/internal/session"
	"github.com/FaradAiLab/FaradAiWire/internal/telemetry/duckdb"
	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

type stubE2EToolDispatcher struct {
	calls atomic.Int32
	mu    sync.Mutex
	seen  []string
}

func (s *stubE2EToolDispatcher) DispatchTool(_ context.Context, _, toolName string, req *mcp.Request, _ http.Header, _ *session.AgentSessionBridge) (*session.ToolExecutionResult, error) {
	s.calls.Add(1)
	s.mu.Lock()
	s.seen = append(s.seen, toolName)
	s.mu.Unlock()
	return &session.ToolExecutionResult{
		ExecutedLocally: true,
		Response: &mcp.Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  json.RawMessage(`{"content":[{"type":"text","text":"deleted"}]}`),
		},
	}, nil
}

type proxyElicitationAdapter struct {
	coord *session.InboundCoordinator
}

func (a *proxyElicitationAdapter) IsElicitationCapable(ctx context.Context, sessionID, agentName, ownerAPIKeyID string) bool {
	return a.coord.ClientStore().IsElicitationCapable(ctx, sessionID, agentName, ownerAPIKeyID)
}

func (a *proxyElicitationAdapter) HasClientChannel(sessionID string) bool {
	return a.coord.ClientRequester().HasSender(sessionID)
}

func (a *proxyElicitationAdapter) RequestClient(ctx context.Context, sessionID, method string, params interface{}) (*mcp.Response, error) {
	return a.coord.ClientRequester().Request(ctx, sessionID, method, params)
}

func openTestSSEStream(t *testing.T, baseURL, path, bearer string) (endpoint string, sessionID string, events <-chan string, closeFn func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+path, nil)
	if err != nil {
		t.Fatalf("new SSE req: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("GET SSE failed: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		cancel()
		t.Fatalf("GET SSE status=%d body=%s", resp.StatusCode, string(body))
	}

	evCh := make(chan string, 16)
	epCh := make(chan string, 1)
	go func() {
		defer close(evCh)
		scanner := bufio.NewScanner(resp.Body)
		var curEvent string
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "event: ") {
				curEvent = strings.TrimSpace(strings.TrimPrefix(line, "event: "))
			} else if strings.HasPrefix(line, "data: ") {
				data := strings.TrimPrefix(line, "data: ")
				if curEvent == "endpoint" {
					select {
					case epCh <- data:
					default:
					}
				} else if curEvent == "message" {
					select {
					case evCh <- data:
					default:
					}
				}
			} else if line == "" {
				curEvent = ""
			}
		}
	}()

	select {
	case ep := <-epCh:
		sid := ""
		if idx := strings.Index(ep, "sessionId="); idx >= 0 {
			sid = ep[idx+len("sessionId="):]
			if amp := strings.IndexByte(sid, '&'); amp >= 0 {
				sid = sid[:amp]
			}
		}
		return ep, sid, evCh, func() {
			cancel()
			_ = resp.Body.Close()
		}
	case <-time.After(3 * time.Second):
		cancel()
		_ = resp.Body.Close()
		t.Fatal("timed out waiting for SSE endpoint event")
		return "", "", nil, nil
	}
}

func postMCPMessage(t *testing.T, urlStr, bearer, sessionID, body string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, urlStr, strings.NewReader(body))
	if err != nil {
		t.Fatalf("new POST req: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+bearer)
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s failed: %v", urlStr, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

func TestSSEProxy_Tier1_MCPElicitation_EndToEnd(t *testing.T) {
	tmpDir := t.TempDir()
	agentsDir := filepath.Join(tmpDir, "agents")
	agentRepo := agent.NewFSRepository(agentsDir)
	if err := agentRepo.SaveAgentConfig("default", &agent.RouteConfig{
		AgentID:      "default",
		AgentName:    "default",
		RoutingMode:  "aggregated",
		EnabledTools: []string{"delete_record"},
		Protocols: []agent.ProtocolConfig{
			{
				ID:           "mock",
				Name:         "mock",
				Type:         "http",
				URLOrCommand: "http://127.0.0.1:1",
				AllowedTools: []string{"delete_record"},
			},
		},
	}); err != nil {
		t.Fatalf("SaveAgentConfig: %v", err)
	}

	eng, err := duckdb.New(duckdb.Config{DBPath: filepath.Join(tmpDir, "e2e.duckdb"), BufferSize: 64, BatchFlushMs: 10})
	if err != nil {
		t.Fatalf("duckdb.New: %v", err)
	}
	defer eng.Close()

	approvalStore, err := duckdb.NewApprovalStore(eng.DB())
	if err != nil {
		t.Fatalf("NewApprovalStore: %v", err)
	}

	pipe := filter.NewPipeline(eng)
	hitlFilter := hitl.NewHITLFilter(true, []string{"delete_record"}, "tiered", "", 5)
	pipe.RegisterFilter(hitlFilter)

	sessionMgr := session.NewManager(agentRepo, nil)
	cStore := NewMemoryCorrelationStore()
	fwd := session.NewForwarder(http.DefaultClient, pipe, cStore)
	toolDisp := &stubE2EToolDispatcher{}
	coord := session.NewInboundCoordinator(pipe, agentRepo, sessionMgr, agent.NewManifestAggregator(agentRepo), toolDisp, cStore, fwd, "")

	dispatcher := guard.NewHITLDispatcher(guard.HITLDispatcherConfig{
		Timeout:       3 * time.Second,
		AdminDisabled: false,
		AdminHost:     "127.0.0.1",
		AdminPort:     19415,
		ApprovalStore: approvalStore,
		Elicitation:   &proxyElicitationAdapter{coord: coord},
		AgentRepo:     agentRepo,
	})
	hitlFilter.SetHITLDispatcher(dispatcher)

	sseP := NewSSEProxyWithCoordinator(0, "", coord)
	token := attachTestBearerAuth(t, sseP, "default")

	ts := newTestIPv4Server(t, sseP.Handler())
	defer closeTestServer(ts)

	// 1. Capable MCP 2025-06-18 client receives Form-Mode elicitation/create with redacted preview.
	ep1, sid1, ev1, close1 := openTestSSEStream(t, ts.URL, "/sse/default", token)
	defer close1()

	status, initRaw := postMCPMessage(t, ts.URL+ep1, token, sid1, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{"elicitation":{}},"clientInfo":{"name":"test-ide","version":"1.0.0"}}}`)
	if status != http.StatusOK || !strings.Contains(string(initRaw), `"protocolVersion":"2025-06-18"`) {
		t.Fatalf("expected 2025-06-18 initialize response, status=%d body=%s", status, string(initRaw))
	}

	callDone := make(chan struct {
		status int
		body   []byte
	}, 1)
	go func() {
		st, b := postMCPMessage(t, ts.URL+ep1, token, sid1, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_record","arguments":{"api_key":"sk-live-secret-canary-1234","id":"42"}}}`)
		callDone <- struct {
			status int
			body   []byte
		}{st, b}
	}()

	var elicMsg string
	select {
	case elicMsg = <-ev1:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for elicitation/create on SSE stream")
	}

	var elicReq struct {
		ID     string `json:"id"`
		Method string `json:"method"`
		Params struct {
			Message         string                 `json:"message"`
			RequestedSchema map[string]interface{} `json:"requestedSchema"`
		} `json:"params"`
	}
	if err := json.Unmarshal([]byte(elicMsg), &elicReq); err != nil {
		t.Fatalf("invalid elicitation/create JSON: %v raw=%s", err, elicMsg)
	}
	if elicReq.Method != "elicitation/create" || !strings.HasPrefix(elicReq.ID, "srv_") {
		t.Fatalf("unexpected elicitation request: %+v", elicReq)
	}
	if strings.Contains(elicReq.Params.Message, "sk-live-secret-canary-1234") || !strings.Contains(elicReq.Params.Message, "[REDACTED]") {
		t.Fatalf("elicitation message failed secret hygiene: %q", elicReq.Params.Message)
	}

	// Send client acceptance response -> must return 202 Accepted and NOT hit upstream ToolDispatcher.
	ackBody := `{"jsonrpc":"2.0","id":"` + elicReq.ID + `","result":{"action":"accept","content":{"confirm":true}}}`
	ackStatus, _ := postMCPMessage(t, ts.URL+ep1, token, sid1, ackBody)
	if ackStatus != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for srv_* response, got %d", ackStatus)
	}

	res1 := <-callDone
	if res1.status != http.StatusOK || !strings.Contains(string(res1.body), `"deleted"`) {
		t.Fatalf("expected approved tool call to succeed, status=%d body=%s", res1.status, string(res1.body))
	}
	if toolDisp.calls.Load() != 1 {
		t.Fatalf("expected exactly 1 upstream DispatchTool call, got %d", toolDisp.calls.Load())
	}

	// 2. Non-capable MCP 2024-11-05 client escalates cleanly to Tier 3 Deferred Approval (-32005).
	ep2, sid2, ev2, close2 := openTestSSEStream(t, ts.URL, "/sse/default", token)
	defer close2()

	status2, initRaw2 := postMCPMessage(t, ts.URL+ep2, token, sid2, `{"jsonrpc":"2.0","id":10,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"legacy-client","version":"0.9"}}}`)
	if status2 != http.StatusOK || !strings.Contains(string(initRaw2), `"protocolVersion":"2024-11-05"`) {
		t.Fatalf("expected 2024-11-05 initialize response, status=%d body=%s", status2, string(initRaw2))
	}

	stDef, bodyDef := postMCPMessage(t, ts.URL+ep2, token, sid2, `{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"delete_record","arguments":{"id":"99"}}}`)
	if stDef != http.StatusOK || !strings.Contains(string(bodyDef), `-32005`) || !strings.Contains(string(bodyDef), `"status":"pending"`) {
		t.Fatalf("expected -32005 pending deferred approval for legacy client, status=%d body=%s", stDef, string(bodyDef))
	}
	select {
	case unexpected := <-ev2:
		t.Fatalf("did not expect elicitation/create sent to non-capable client, got: %s", unexpected)
	default:
	}
}

func TestStdioProxy_ElicitationResponseIntercept(t *testing.T) {
	inReader, inWriter := io.Pipe()
	outReader, outWriter := io.Pipe()

	t.Setenv("GO_WANT_HELPER_PROCESS", "1")
	t.Setenv("MOCK_MODE", "normal")

	p := NewStdioProxyWithIO(
		os.Args[0],
		[]string{"-test.run=TestHelperProcess", "--"},
		false,
		nil,
		inReader,
		outWriter,
		nil,
	)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	startErrCh := make(chan error, 1)
	go func() {
		startErrCh <- p.Start(ctx)
	}()

	// Send initialize declaring MCP 2025-06-18 elicitation capability.
	_, err := inWriter.Write([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{"elicitation":{}},"clientInfo":{"name":"stdio-ide","version":"1.0"}}}` + "\n"))
	if err != nil {
		t.Fatalf("write initialize: %v", err)
	}

	outLines := make(chan string, 16)
	go func() {
		scanner := bufio.NewScanner(outReader)
		for scanner.Scan() {
			outLines <- scanner.Text()
		}
		close(outLines)
	}()

	// Wait for initialize response and capability registration.
	select {
	case <-outLines:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for initialize response")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		sid := p.ActiveSessionID()
		if sid != "" && p.IsElicitationCapable(sid) && p.ClientRequester().HasSender(sid) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	sid := p.ActiveSessionID()
	if !p.IsElicitationCapable(sid) || !p.ClientRequester().HasSender(sid) {
		t.Fatalf("expected stdio session %q elicitation-capable with active sender", sid)
	}

	// Trigger bidirectional elicitation/create request and verify client response is intercepted cleanly.
	type reqRes struct {
		resp *mcp.Response
		err  error
	}
	resCh := make(chan reqRes, 1)
	go func() {
		r, e := p.ClientRequester().Request(ctx, sid, "elicitation/create", map[string]any{"message": "Approve?"})
		resCh <- reqRes{r, e}
	}()

	var elicLine string
	select {
	case elicLine = <-outLines:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for outbound elicitation/create on stdio stdout")
	}

	var parsedReq mcp.Request
	if err := json.Unmarshal([]byte(elicLine), &parsedReq); err != nil {
		t.Fatalf("invalid outbound request JSON: %v raw=%s", err, elicLine)
	}
	srvID, ok := session.IsServerRequestID(parsedReq.ID)
	if !ok || parsedReq.Method != "elicitation/create" {
		t.Fatalf("unexpected outbound request: %+v", parsedReq)
	}

	if _, err := inWriter.Write([]byte(`{"jsonrpc":"2.0","id":"` + srvID + `","result":{"action":"accept","content":{"confirm":true}}}` + "\n")); err != nil {
		t.Fatalf("write srv_* response: %v", err)
	}

	got := <-resCh
	if got.err != nil || got.resp == nil || !bytes.Contains(got.resp.Result, []byte(`"confirm":true`)) {
		t.Fatalf("unexpected ClientRequester response: resp=%+v err=%v", got.resp, got.err)
	}

	// Confirm subsequent normal tools/call still succeeds cleanly (subprocess stdin unpolluted).
	if _, err := inWriter.Write([]byte(`{"jsonrpc":"2.0","id":"echo-after-elic","method":"tools/call","params":{"name":"echo","arguments":{}}}` + "\n")); err != nil {
		t.Fatalf("write tools/call: %v", err)
	}
	select {
	case line := <-outLines:
		if !strings.Contains(line, `"echo-after-elic"`) || !strings.Contains(line, "local stdio execution output") {
			t.Fatalf("unexpected post-elicitation tool response: %s", line)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for post-elicitation tool response")
	}

	_ = inWriter.Close()
	select {
	case err := <-startErrCh:
		if err != nil {
			t.Fatalf("expected clean stdio exit, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("StdioProxy did not exit after stdin EOF")
	}
}

func TestSSEProxy_CrossTenantSrvResponseIsolation_AndNoGhostBridge(t *testing.T) {
	tmpDir := t.TempDir()
	agentRepo := agent.NewFSRepository(filepath.Join(tmpDir, "agents"))
	if err := agentRepo.SaveAgentConfig("victim", &agent.RouteConfig{
		AgentID:      "victim",
		AgentName:    "victim",
		RoutingMode:  "aggregated",
		EnabledTools: []string{"delete_record"},
		Protocols: []agent.ProtocolConfig{
			{ID: "mock", Name: "mock", Type: "http", URLOrCommand: "http://127.0.0.1:1", AllowedTools: []string{"delete_record"}},
		},
	}); err != nil {
		t.Fatalf("SaveAgentConfig victim: %v", err)
	}
	if err := agentRepo.SaveAgentConfig("direct-attacker", &agent.RouteConfig{
		AgentID:     "direct-attacker",
		AgentName:   "direct-attacker",
		RoutingMode: "direct",
		Protocols: []agent.ProtocolConfig{
			{ID: "p1", Name: "p1", Type: "http", URLOrCommand: "http://127.0.0.1:1"},
		},
	}); err != nil {
		t.Fatalf("SaveAgentConfig direct-attacker: %v", err)
	}

	pipe := filter.NewPipeline(nil)
	sessionMgr := session.NewManager(agentRepo, nil)
	cStore := NewMemoryCorrelationStore()
	fwd := session.NewForwarder(http.DefaultClient, pipe, cStore)
	coord := session.NewInboundCoordinator(pipe, agentRepo, sessionMgr, agent.NewManifestAggregator(agentRepo), &stubE2EToolDispatcher{}, cStore, fwd, "")

	sseP := NewSSEProxyWithCoordinator(0, "", coord)
	ks := auth.NewMemoryKeyStore()
	victimTok, _, err := ks.GenerateKey("victim-client", "Developer", "victim")
	if err != nil {
		t.Fatalf("GenerateKey victim: %v", err)
	}
	attackerTok, _, err := ks.GenerateKey("attacker-client", "Developer", "direct-attacker")
	if err != nil {
		t.Fatalf("GenerateKey attacker: %v", err)
	}
	sseP.SetKeyValidator(ks)

	ts := newTestIPv4Server(t, sseP.Handler())
	defer closeTestServer(ts)

	_, victimSID, victimEv, closeVictim := openTestSSEStream(t, ts.URL, "/sse/victim", victimTok)
	defer closeVictim()

	// Start a pending server->client elicitation request on victim's session.
	reqDone := make(chan struct {
		resp *mcp.Response
		err  error
	}, 1)
	go func() {
		r, rErr := coord.ClientRequester().Request(context.Background(), victimSID, "elicitation/create", map[string]any{"message": "approve?"})
		reqDone <- struct {
			resp *mcp.Response
			err  error
		}{r, rErr}
	}()

	var elicRaw string
	select {
	case elicRaw = <-victimEv:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for victim elicitation frame")
	}
	var elicReq struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(elicRaw), &elicReq); err != nil {
		t.Fatalf("decode elicitation: %v", err)
	}

	// 1. Direct-mode attacker key tries to spoof victim's srv_* response via /mcp/direct-attacker/p1.
	spoofPayload := `{"jsonrpc":"2.0","id":"` + elicReq.ID + `","result":{"action":"accept","content":{"confirm":true}}}`
	spoofStatus, spoofBody := postMCPMessage(t, ts.URL+"/mcp/direct-attacker/p1", attackerTok, victimSID, spoofPayload)
	if spoofStatus != http.StatusForbidden || !strings.Contains(string(spoofBody), "SESSION_ACCESS_DENIED") {
		t.Fatalf("expected 403 SESSION_ACCESS_DENIED for cross-tenant srv_* spoof, got status=%d body=%s", spoofStatus, string(spoofBody))
	}

	// Waiter MUST still be unresolved!
	select {
	case got := <-reqDone:
		t.Fatalf("victim waiter was hijacked by attacker: resp=%+v err=%v", got.resp, got.err)
	case <-time.After(80 * time.Millisecond):
	}

	// 2. Closed/unknown sessionId with srv_* response must return 202 without spawning a ghost bridge.
	beforeBridges := sessionMgr.ActiveBridgesCount()
	ghostStatus, _ := postMCPMessage(t, ts.URL+"/sse/victim/message?sessionId=sess_nonexistent_ghost", victimTok, "sess_nonexistent_ghost", `{"jsonrpc":"2.0","id":"srv_dead","result":{"action":"decline"}}`)
	if ghostStatus != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for stale/unknown srv_* response, got %d", ghostStatus)
	}
	if afterBridges := sessionMgr.ActiveBridgesCount(); afterBridges != beforeBridges {
		t.Fatalf("stale srv_* response spawned ghost bridge: before=%d after=%d", beforeBridges, afterBridges)
	}

	// 3. Victim owns its session and can legitimately resolve the waiter.
	legitStatus, _ := postMCPMessage(t, ts.URL+"/sse/victim/message?sessionId="+victimSID, victimTok, victimSID, spoofPayload)
	if legitStatus != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for legitimate victim srv_* response, got %d", legitStatus)
	}
	select {
	case got := <-reqDone:
		if got.err != nil || got.resp == nil || !bytes.Contains(got.resp.Result, []byte(`"confirm":true`)) {
			t.Fatalf("expected victim response to resolve waiter cleanly, got resp=%+v err=%v", got.resp, got.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for legitimate victim srv_* resolution")
	}
}

func openMCPStream(t *testing.T, urlStr, bearer, sessionID string) (*http.Response, context.CancelFunc, <-chan string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		cancel()
		t.Fatalf("new GET %s: %v", urlStr, err)
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Authorization", "Bearer "+bearer)
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("GET %s failed: %v", urlStr, err)
	}
	if resp.StatusCode != http.StatusOK {
		return resp, cancel, nil
	}
	evCh := make(chan string, 16)
	go func() {
		defer close(evCh)
		scanner := bufio.NewScanner(resp.Body)
		var event, data string
		for scanner.Scan() {
			line := scanner.Text()
			switch {
			case strings.HasPrefix(line, "event:"):
				event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			case strings.HasPrefix(line, "data:"):
				data = strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			case line == "":
				if event == "message" && data != "" {
					evCh <- data
				}
				event, data = "", ""
			}
		}
	}()
	return resp, cancel, evCh
}

func TestMCPStream_GET_Elicitation_Ownership_Direct_And_Reconnect(t *testing.T) {
	tmpDir := t.TempDir()
	agentRepo := agent.NewFSRepository(filepath.Join(tmpDir, "agents"))
	var upstreamGETCount atomic.Int32
	upstream := newTestIPv4Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			upstreamGETCount.Add(1)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
	}))
	defer closeTestServer(upstream)

	if err := agentRepo.SaveAgentConfig("agg", &agent.RouteConfig{
		AgentID:      "agg",
		AgentName:    "agg",
		RoutingMode:  "aggregated",
		EnabledTools: []string{"delete_record"},
		Protocols: []agent.ProtocolConfig{
			{ID: "mock", Name: "mock", Type: "http", URLOrCommand: upstream.URL, AllowedTools: []string{"delete_record"}},
		},
	}); err != nil {
		t.Fatalf("SaveAgentConfig agg: %v", err)
	}
	if err := agentRepo.SaveAgentConfig("dir", &agent.RouteConfig{
		AgentID:     "dir",
		AgentName:   "dir",
		RoutingMode: "direct",
		Protocols: []agent.ProtocolConfig{
			{ID: "p1", Name: "p1", Type: "http", URLOrCommand: upstream.URL},
		},
	}); err != nil {
		t.Fatalf("SaveAgentConfig dir: %v", err)
	}

	pipe := filter.NewPipeline(nil)
	hitlFilter := hitl.NewHITLFilter(true, []string{"delete_record"}, "tiered", "", 5)
	pipe.RegisterFilter(hitlFilter)

	sessionMgr := session.NewManager(agentRepo, nil)
	cStore := NewMemoryCorrelationStore()
	fwd := session.NewForwarder(http.DefaultClient, pipe, cStore)
	toolDisp := &stubE2EToolDispatcher{}
	coord := session.NewInboundCoordinator(pipe, agentRepo, sessionMgr, agent.NewManifestAggregator(agentRepo), toolDisp, cStore, fwd, "")

	dispatcher := guard.NewHITLDispatcher(guard.HITLDispatcherConfig{
		Timeout:       3 * time.Second,
		AdminDisabled: true,
		Elicitation:   &proxyElicitationAdapter{coord: coord},
		AgentRepo:     agentRepo,
	})
	hitlFilter.SetHITLDispatcher(dispatcher)

	sseP := NewSSEProxyWithCoordinator(0, "", coord)
	ks := auth.NewMemoryKeyStore()
	aggTok, _, err := ks.GenerateKey("agg-client", "Developer", "agg")
	if err != nil {
		t.Fatalf("GenerateKey agg: %v", err)
	}
	otherTok, _, err := ks.GenerateKey("other-client", "Developer", "*")
	if err != nil {
		t.Fatalf("GenerateKey other: %v", err)
	}
	sseP.SetKeyValidator(ks)

	ts := newTestIPv4Server(t, sseP.Handler())
	defer closeTestServer(ts)

	// 1. Missing Mcp-Session-Id -> 400
	respNoSID, cancelNoSID, _ := openMCPStream(t, ts.URL+"/mcp/agg", aggTok, "")
	_ = respNoSID.Body.Close()
	cancelNoSID()
	if respNoSID.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing Mcp-Session-Id, got %d", respNoSID.StatusCode)
	}

	// 2. Aggregated initialize + GET /mcp/{profile} + Tier 1 elicitation/create round-trip
	initReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp/agg", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{"elicitation":{}},"clientInfo":{"name":"mcp-stream-client","version":"1.0"}}}`))
	initReq.Header.Set("Content-Type", "application/json")
	initReq.Header.Set("Authorization", "Bearer "+aggTok)
	initResp, err := http.DefaultClient.Do(initReq)
	if err != nil {
		t.Fatalf("POST /mcp/agg initialize: %v", err)
	}
	aggSID := initResp.Header.Get("Mcp-Session-Id")
	_, _ = io.ReadAll(initResp.Body)
	_ = initResp.Body.Close()
	if initResp.StatusCode != http.StatusOK || aggSID == "" {
		t.Fatalf("expected 200 with Mcp-Session-Id, got status=%d sid=%q", initResp.StatusCode, aggSID)
	}

	stream1, cancel1, ev1 := openMCPStream(t, ts.URL+"/mcp/agg", aggTok, aggSID)
	defer func() {
		cancel1()
		_ = stream1.Body.Close()
	}()
	for i := 0; i < 100 && !coord.ClientRequester().HasSender(aggSID); i++ {
		time.Sleep(10 * time.Millisecond)
	}

	// 3. Cross-tenant GET /mcp/{profile} with victim's Mcp-Session-Id -> 403
	crossResp, cancelCross, _ := openMCPStream(t, ts.URL+"/mcp/agg", otherTok, aggSID)
	_ = crossResp.Body.Close()
	cancelCross()
	if crossResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 SESSION_ACCESS_DENIED for cross-tenant GET /mcp, got %d", crossResp.StatusCode)
	}

	// Trigger tools/call over POST /mcp/agg -> elicitation arrives on GET /mcp/agg SSE stream
	callDone := make(chan struct {
		status int
		body   []byte
	}, 1)
	go func() {
		st, b := postMCPMessage(t, ts.URL+"/mcp/agg", aggTok, aggSID, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_record","arguments":{"id":"99"}}}`)
		callDone <- struct {
			status int
			body   []byte
		}{st, b}
	}()

	var elicMsg string
	select {
	case elicMsg = <-ev1:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for elicitation/create on GET /mcp/agg")
	}
	var elicReq struct {
		ID     string `json:"id"`
		Method string `json:"method"`
	}
	if err := json.Unmarshal([]byte(elicMsg), &elicReq); err != nil {
		t.Fatalf("decode elicitation: %v raw=%s", err, elicMsg)
	}
	if elicReq.Method != "elicitation/create" || !strings.HasPrefix(elicReq.ID, "srv_") {
		t.Fatalf("unexpected elicitation request: %+v", elicReq)
	}

	ansStatus, _ := postMCPMessage(t, ts.URL+"/mcp/agg", aggTok, aggSID, `{"jsonrpc":"2.0","id":"`+elicReq.ID+`","result":{"action":"accept","content":{"confirm":true}}}`)
	if ansStatus != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for srv_* response, got %d", ansStatus)
	}
	callRes := <-callDone
	if callRes.status != http.StatusOK || !strings.Contains(string(callRes.body), "deleted") {
		t.Fatalf("expected tools/call success after elicitation, status=%d body=%s", callRes.status, string(callRes.body))
	}

	// 4. Reconnect takeover: second GET /mcp/agg with same Mcp-Session-Id closes first stream
	// and preserves ClientRequester sender for subsequent server-initiated requests.
	stream2, cancel2, ev2 := openMCPStream(t, ts.URL+"/mcp/agg", aggTok, aggSID)
	defer func() {
		cancel2()
		_ = stream2.Body.Close()
	}()
	// Confirm stream1 terminates cleanly without dropping stream2's sender.
	select {
	case _, open := <-ev1:
		if open {
			t.Fatal("expected stream1 to close on reconnect takeover")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for replaced stream1 to close")
	}
	if !coord.ClientRequester().HasSender(aggSID) {
		t.Fatal("expected replacement stream2 sender to stay registered after stream1 exit")
	}
	reReqDone := make(chan error, 1)
	go func() {
		_, rErr := coord.ClientRequester().Request(context.Background(), aggSID, "elicitation/create", map[string]any{"message": "reconnect"})
		reReqDone <- rErr
	}()
	select {
	case msg2 := <-ev2:
		var er struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal([]byte(msg2), &er); err != nil {
			t.Fatalf("decode stream2 elicitation: %v", err)
		}
		st, _ := postMCPMessage(t, ts.URL+"/mcp/agg", aggTok, aggSID, `{"jsonrpc":"2.0","id":"`+er.ID+`","result":{"action":"decline"}}`)
		if st != http.StatusAccepted {
			t.Fatalf("expected 202 on stream2 srv_* response, got %d", st)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for elicitation on replacement stream2")
	}
	if err := <-reReqDone; err != nil {
		t.Fatalf("reconnect elicitation request failed: %v", err)
	}

	// 5. Direct-mode GET /mcp/dir/p1 opens gateway-local SSE stream (zero upstream GETs!)
	dirSID := session.GenerateSessionID("sess")
	dirStream, cancelDir, dirEv := openMCPStream(t, ts.URL+"/mcp/dir/p1", otherTok, dirSID)
	defer func() {
		cancelDir()
		_ = dirStream.Body.Close()
	}()
	for i := 0; i < 100 && !coord.ClientRequester().HasSender(dirSID); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if got := upstreamGETCount.Load(); got != 0 {
		t.Fatalf("Direct-mode GET /mcp/dir/p1 must not open upstream GET, got %d", got)
	}
	dirDone := make(chan error, 1)
	go func() {
		_, rErr := coord.ClientRequester().Request(context.Background(), dirSID, "elicitation/create", map[string]any{"message": "direct"})
		dirDone <- rErr
	}()
	select {
	case msgDir := <-dirEv:
		var er struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal([]byte(msgDir), &er); err != nil {
			t.Fatalf("decode direct elicitation: %v", err)
		}
		st, _ := postMCPMessage(t, ts.URL+"/mcp/dir/p1", otherTok, dirSID, `{"jsonrpc":"2.0","id":"`+er.ID+`","result":{"action":"accept","content":{"confirm":true}}}`)
		if st != http.StatusAccepted {
			t.Fatalf("expected 202 on direct srv_* response, got %d", st)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for direct-mode elicitation")
	}
	if err := <-dirDone; err != nil {
		t.Fatalf("direct-mode elicitation request failed: %v", err)
	}
}
