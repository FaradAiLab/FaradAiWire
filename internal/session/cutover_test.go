package session

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/agent"
	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

type fakeCutoverDialer struct {
	mu       sync.Mutex
	dialed   []*UpstreamSession
	delay    time.Duration
	initSeen atomic.Int32
}

func (f *fakeCutoverDialer) Dial(ctx context.Context, proto agent.ProtocolConfig, eventCh chan<- SSEEvent, clientSessionID string, headers http.Header) *UpstreamSession {
	pr, pw := io.Pipe()
	procCtx, procCancel := context.WithCancel(ctx)
	up := &UpstreamSession{
		ProtocolID:   proto.ID,
		ProtocolName: proto.Name,
		URLOrCommand: proto.Command,
		Type:         "stdio",
		Status:       "READY",
		Cancel:       procCancel,
		stdin:        pw,
		pendingCalls: make(map[string]chan *mcp.Response),
		procExitCh:   make(chan struct{}),
	}

	// Simulate child MCP subprocess reading stdin lines and answering initialize + tools/call
	go func() {
		defer func() {
			_ = pr.Close()
			up.procExitOnce.Do(func() { close(up.procExitCh) })
		}()
		dec := json.NewDecoder(pr)
		for {
			var req mcp.Request
			if err := dec.Decode(&req); err != nil {
				return
			}
			if req.Method == "notifications/initialized" {
				continue
			}
			if req.Method == "initialize" {
				f.initSeen.Add(1)
				up.deliverFakeResp(req.ID, json.RawMessage(`{"protocolVersion":"2025-06-18","capabilities":{}}`))
				continue
			}
			// Handle tool call asynchronously so 20 concurrent calls run in parallel
			reqCopy := req
			go func() {
				if f.delay > 0 {
					time.Sleep(f.delay)
				}
				res, _ := json.Marshal(map[string]interface{}{
					"version": proto.Command,
					"id":      reqCopy.ID,
				})
				up.deliverFakeResp(reqCopy.ID, res)
			}()
		}
	}()

	go func() {
		<-procCtx.Done()
		_ = pw.Close()
	}()

	f.mu.Lock()
	f.dialed = append(f.dialed, up)
	f.mu.Unlock()
	return up
}

func (u *UpstreamSession) deliverFakeResp(id interface{}, result json.RawMessage) {
	idStr := jsonIDStr(id)
	u.pendingCallsMu.Lock()
	ch := u.pendingCalls[idStr]
	u.pendingCallsMu.Unlock()
	if ch != nil {
		select {
		case ch <- &mcp.Response{JSONRPC: "2.0", ID: id, Result: result}:
		default:
		}
	}
}

func jsonIDStr(id interface{}) string {
	switch v := id.(type) {
	case float64:
		return strings.TrimSuffix(strings.TrimSuffix(json.Number(string(mustJSON(v))).String(), ".0"), ".")
	case string:
		return v
	default:
		return string(mustJSON(id))
	}
}

func mustJSON(v interface{}) []byte {
	b, _ := json.Marshal(v)
	return b
}

func TestCutoverToolSource_ConcurrentInFlightDrainAndZeroLeaks(t *testing.T) {
	dialer := &fakeCutoverDialer{delay: 30 * time.Millisecond}
	mgr := NewManager(nil, nil)
	mgr.SetDialer(dialer)
	mgr.SetDrainTimeout(2 * time.Second)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	bridge := &AgentSessionBridge{
		ClientSessionID: "sess-cutover-1",
		AgentName:       "dev",
		Upstreams:       make(map[string]*UpstreamSession),
		NameToID:        make(map[string]string),
		EventCh:         make(chan SSEEvent, 16),
		BridgeCtx:       ctx,
	}
	v1Up := dialer.Dial(ctx, agent.ProtocolConfig{ID: "fs_mcp", Name: "filesystem", Type: "stdio", Command: "v1-bin"}, bridge.EventCh, bridge.ClientSessionID, nil)
	bridge.SetUpstreamWithAlias("fs_mcp", "filesystem", v1Up)

	mgr.bridgesMu.Lock()
	mgr.bridges[bridge.ClientSessionID] = bridge
	mgr.bridgesMu.Unlock()

	// Fire 20 concurrent in-flight v1 calls
	var wg sync.WaitGroup
	var succeeded atomic.Int32
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req := &mcp.Request{
				JSONRPC: "2.0",
				ID:      "call-" + string(rune('a'+idx)),
				Method:  "tools/call",
				Params:  json.RawMessage(`{"name":"read_file"}`),
			}
			resp, err := v1Up.CallTool(ctx, req)
			if err != nil || resp == nil {
				t.Errorf("in-flight v1 call %d failed: err=%v resp=%v", idx, err, resp)
				return
			}
			if !strings.Contains(string(resp.Result), "v1-bin") {
				t.Errorf("expected v1-bin response, got %s", string(resp.Result))
				return
			}
			succeeded.Add(1)
		}(i)
	}

	// Wait briefly until calls are in flight, then cut over v1 -> v2
	time.Sleep(10 * time.Millisecond)
	cutRes, err := mgr.CutoverToolSource(ctx, CutoverRequest{
		ToolSourceID:      "fs_mcp",
		ProtocolName:      "filesystem",
		RevisionID:        "rev-2",
		NewProtocol:       &agent.ProtocolConfig{ID: "fs_mcp", Name: "filesystem", Type: "stdio", Command: "v2-bin"},
		AllowedToolNames:  []string{"read_file"},
		RequireInitialize: true,
	})
	if err != nil {
		t.Fatalf("CutoverToolSource failed: %v", err)
	}
	if cutRes.BridgesUpdated != 1 || cutRes.NotificationsSent != 1 {
		t.Fatalf("unexpected cutover result: %+v", cutRes)
	}
	if dialer.initSeen.Load() != 1 {
		t.Fatalf("expected mandatory v2 initialize handshake (1), got %d", dialer.initSeen.Load())
	}

	wg.Wait()
	if succeeded.Load() != 20 {
		t.Fatalf("expected all 20 in-flight v1 calls to finish cleanly, got %d", succeeded.Load())
	}

	// Wait for background drain to finish and assert v1 is CLOSED
	mgr.cleanupWg.Wait()
	if v1Up.GetStatus() != "CLOSED" {
		t.Fatalf("expected drained v1 upstream to be CLOSED, got %s", v1Up.GetStatus())
	}

	// Subsequent call executes on v2
	v2Up := bridge.GetUpstream("fs_mcp")
	if v2Up == nil || v2Up.URLOrCommand != "v2-bin" {
		t.Fatalf("expected bridge upstream swapped to v2-bin, got %+v", v2Up)
	}
	respV2, err := v2Up.CallTool(ctx, &mcp.Request{
		JSONRPC: "2.0",
		ID:      "call-v2-1",
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"read_file"}`),
	})
	if err != nil || !strings.Contains(string(respV2.Result), "v2-bin") {
		t.Fatalf("expected v2-bin execution, got resp=%v err=%v", respV2, err)
	}

	// Verify exactly one notifications/tools/list_changed event was sent
	select {
	case ev := <-bridge.EventCh:
		if !strings.Contains(ev.Data, "notifications/tools/list_changed") {
			t.Fatalf("expected notifications/tools/list_changed, got %+v", ev)
		}
	default:
		t.Fatal("expected list_changed notification on bridge EventCh")
	}

	// Rapid back-to-back Promote + Rollback serialization with zero leaks
	var raceWg sync.WaitGroup
	raceWg.Add(2)
	go func() {
		defer raceWg.Done()
		_, _ = mgr.CutoverToolSource(ctx, CutoverRequest{
			ToolSourceID: "fs_mcp",
			RevisionID:   "rev-3",
			NewProtocol:  &agent.ProtocolConfig{ID: "fs_mcp", Name: "filesystem", Type: "stdio", Command: "v3-bin"},
		})
	}()
	go func() {
		defer raceWg.Done()
		_, _ = mgr.CutoverToolSource(ctx, CutoverRequest{
			ToolSourceID: "fs_mcp",
			RevisionID:   "rev-1",
			NewProtocol:  &agent.ProtocolConfig{ID: "fs_mcp", Name: "filesystem", Type: "stdio", Command: "v1-rollback"},
		})
	}()
	raceWg.Wait()
	mgr.cleanupWg.Wait()

	// Exactly 1 active upstream remains open; all displaced upstreams are CLOSED
	active := bridge.GetUpstream("fs_mcp")
	openCount := 0
	dialer.mu.Lock()
	for _, up := range dialer.dialed {
		if up.GetStatus() != "CLOSED" {
			openCount++
		}
	}
	dialer.mu.Unlock()
	if openCount != 1 || active == nil || active.GetStatus() != "READY" {
		t.Fatalf("expected exactly 1 open upstream after rapid promote+rollback, openCount=%d active=%v", openCount, active)
	}
	active.Close()
}

func TestListChangedSuppressionAndRemovedToolEnforcement(t *testing.T) {
	if _, suppressed := detectSuppressedListChangedNotification(`{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}`); !suppressed {
		t.Fatal("expected notifications/tools/list_changed to be suppressed")
	}
	if _, suppressed := detectSuppressedListChangedNotification(`{"jsonrpc":"2.0","method":"notifications/prompts/list_changed"}`); !suppressed {
		t.Fatal("expected notifications/prompts/list_changed to be suppressed")
	}
	if _, suppressed := detectSuppressedListChangedNotification(`{"jsonrpc":"2.0","method":"notifications/message","params":{}}`); suppressed {
		t.Fatal("normal notifications/message must not be suppressed")
	}

	mgr := NewManager(nil, nil)
	mgr.SetActiveRevisionTools("fs_mcp", "rev-2-abcd", []string{"read_file"})

	if _, removed := mgr.ValidateToolAvailableInActiveRevision("fs_mcp", "read_file"); removed {
		t.Fatal("expected read_file to remain available in rev-2-abcd")
	}
	revID, removed := mgr.ValidateToolAvailableInActiveRevision("fs_mcp", "legacy_write_file")
	if !removed || revID != "rev-2-abcd" {
		t.Fatalf("expected legacy_write_file to be rejected as removed in rev-2-abcd, got revID=%q removed=%v", revID, removed)
	}
}
