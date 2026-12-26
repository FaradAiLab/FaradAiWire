package session

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/agent"
	"github.com/FaradAiLab/FaradAiWire/internal/settings"
	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

type stubAgentResolver struct {
	mu  sync.RWMutex
	cfg *agent.RouteConfig
}

func (r *stubAgentResolver) GetAgentConfig(name string) (*agent.RouteConfig, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.cfg == nil {
		return nil, fmt.Errorf("agent not found: %s", name)
	}
	return r.cfg.Clone(), nil
}
func (r *stubAgentResolver) GetAgentManifest(string) ([]agent.ToolMetadata, error) {
	return nil, nil
}
func (r *stubAgentResolver) GetDefaultAgent() (*agent.RouteConfig, error) {
	return r.GetAgentConfig("test-agent")
}
func (r *stubAgentResolver) ListAgents() ([]string, error) {
	return []string{"test-agent"}, nil
}
func (r *stubAgentResolver) ListAgentSnapshots() ([]agent.AgentSnapshot, error) {
	return nil, nil
}
func (r *stubAgentResolver) ResolveToolProtocol(string, string) (*agent.ToolTargetInfo, error) {
	return nil, nil
}
func (r *stubAgentResolver) ResolveTargetURLFromPath(string, string) (string, error) {
	return "", nil
}

// strictInitDialer wraps StdioDialer to count Dial invocations and optionally gate entry.
type strictInitDialer struct {
	inner     Dialer
	dialCount atomic.Int32
	onDial    func(proto agent.ProtocolConfig)
}

func (d *strictInitDialer) Dial(ctx context.Context, proto agent.ProtocolConfig, eventCh chan<- SSEEvent, clientSessionID string, headers http.Header) *UpstreamSession {
	d.dialCount.Add(1)
	if d.onDial != nil {
		d.onDial(proto)
	}
	return d.inner.Dial(ctx, proto, eventCh, clientSessionID, headers)
}

// TestARCH108HelperProcess acts as a strict stdio MCP child requiring initialize + notifications/initialized.
func TestARCH108HelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_ARCH108_HELPER") != "1" {
		return
	}
	defer os.Exit(0)

	mode := os.Getenv("ARCH108_MODE")
	if mode == "fail_init" {
		var line string
		for {
			if _, err := fmt.Scanln(&line); err != nil {
				return
			}
			var req mcp.Request
			if json.Unmarshal([]byte(line), &req) == nil && req.Method == "initialize" {
				fmt.Printf(`{"jsonrpc":"2.0","id":%q,"error":{"code":-32000,"message":"init denied"}}`+"\n", fmt.Sprint(req.ID))
				return
			}
		}
	}

	initialized := false
	gotNotif := false
	dec := json.NewDecoder(os.Stdin)
	for {
		var req mcp.Request
		if err := dec.Decode(&req); err != nil {
			return
		}
		switch req.Method {
		case "initialize":
			initialized = true
			idBytes, _ := json.Marshal(req.ID)
			fmt.Printf(`{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"strict","version":"1.0"}}}`+"\n", idBytes)
		case "notifications/initialized":
			if initialized {
				gotNotif = true
			}
		case "tools/call":
			idBytes, _ := json.Marshal(req.ID)
			if !initialized || !gotNotif {
				fmt.Printf(`{"jsonrpc":"2.0","id":%s,"error":{"code":-32002,"message":"not initialized"}}`+"\n", idBytes)
				continue
			}
			fmt.Printf(`{"jsonrpc":"2.0","id":%s,"result":{"ok":true}}`+"\n", idBytes)
		}
	}
}

func TestManager_DialBridge_FailClosedInitializePerProtocol(t *testing.T) {
	t.Setenv("GO_WANT_ARCH108_HELPER", "1")
	t.Setenv("ARCH108_MODE", "strict")

	repo := &stubAgentResolver{
		cfg: &agent.RouteConfig{
			AgentName: "test-agent",
			Protocols: []agent.ProtocolConfig{
				{
					ID:           "good_mcp",
					Name:         "good",
					Type:         "stdio",
					Command:      os.Args[0],
					URLOrCommand: os.Args[0],
					Args:         []string{"-test.run=TestARCH108HelperProcess", "--"},
					Env:          []string{"GO_WANT_ARCH108_HELPER=1", "ARCH108_MODE=strict"},
				},
				{
					ID:           "bad_mcp",
					Name:         "bad",
					Type:         "stdio",
					Command:      os.Args[0],
					URLOrCommand: os.Args[0],
					Args:         []string{"-test.run=TestARCH108HelperProcess", "--"},
					Env:          []string{"GO_WANT_ARCH108_HELPER=1", "ARCH108_MODE=fail_init"},
				},
			},
		},
	}

	mgr := NewManager(repo, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	bridge, err := mgr.CreateBridge(ctx, "test-agent", "sess-init-1", nil)
	if err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	defer mgr.RemoveBridge(bridge.ClientSessionID)

	good := bridge.GetUpstream("good_mcp")
	if good == nil || !good.IsHealthy() {
		t.Fatalf("expected good_mcp to be READY, got %v", good)
	}
	resp, callErr := good.CallTool(ctx, &mcp.Request{JSONRPC: "2.0", ID: 1, Method: "tools/call", Params: json.RawMessage(`{"name":"ping"}`)})
	if callErr != nil || resp == nil || resp.Error != nil {
		t.Fatalf("expected strict good_mcp CallTool to succeed after dialBridge init, got resp=%+v err=%v", resp, callErr)
	}

	bad := bridge.GetUpstream("bad_mcp")
	if bad == nil || bad.IsHealthy() || bad.GetStatus() != "DEGRADED" {
		t.Fatalf("expected bad_mcp to fail closed as DEGRADED, got status=%v err=%v", bad.GetStatus(), bad.LastDialError())
	}
}

func TestManager_GetOrDialUpstream_SingleflightAndCancelIsolation(t *testing.T) {
	t.Setenv("GO_WANT_ARCH108_HELPER", "1")
	t.Setenv("ARCH108_MODE", "strict")

	repo := &stubAgentResolver{cfg: &agent.RouteConfig{AgentName: "test-agent"}}
	mgr := NewManager(repo, nil)
	sc := settings.NewCache(nil)
	s := settings.DefaultOperationalSettings()
	s.Timeouts.ToolExecutionTimeoutSec = 17
	sc.Update(s)
	mgr.SetSettingsCache(sc)

	spy := &strictInitDialer{
		inner: NewStdioDialer(),
		onDial: func(proto agent.ProtocolConfig) {
			time.Sleep(80 * time.Millisecond)
		},
	}
	mgr.SetDialer(spy)

	bridgeCtx, bridgeCancel := context.WithCancel(context.Background())
	defer bridgeCancel()
	bridge := &AgentSessionBridge{
		ClientSessionID: "sess-sf-1",
		AgentName:       "test-agent",
		Upstreams:       make(map[string]*UpstreamSession),
		NameToID:        make(map[string]string),
		EventCh:         make(chan SSEEvent, 16),
		Cancel:          bridgeCancel,
		BridgeCtx:       bridgeCtx,
	}
	defer bridge.Close()

	proto := agent.ProtocolConfig{
		ID:           "sf_mcp",
		Name:         "sf",
		Type:         "stdio",
		Command:      os.Args[0],
		URLOrCommand: os.Args[0],
		Args:         []string{"-test.run=TestARCH108HelperProcess", "--"},
		Env:          []string{"GO_WANT_ARCH108_HELPER=1", "ARCH108_MODE=strict"},
	}

	const n = 10
	var wg sync.WaitGroup
	results := make([]*UpstreamSession, n)
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			reqCtx, reqCancel := context.WithCancel(context.Background())
			if idx == 0 {
				// Cancel first caller immediately; bridge init must not abort for siblings.
				go func() {
					time.Sleep(15 * time.Millisecond)
					reqCancel()
				}()
			} else {
				defer reqCancel()
			}
			results[idx], errs[idx] = mgr.GetOrDialUpstream(reqCtx, bridge, proto, nil)
		}(i)
	}
	wg.Wait()

	if got := spy.dialCount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 Dial call under concurrent singleflight, got %d", got)
	}

	var healthy *UpstreamSession
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("caller %d failed unexpectedly: %v", i, errs[i])
		}
		if results[i] == nil || !results[i].IsHealthy() {
			t.Fatalf("caller %d got unhealthy session: %v", i, results[i])
		}
		healthy = results[i]
	}

	if got := healthy.getToolExecutionTimeout(); got != 17*time.Second {
		t.Fatalf("expected settingsCache timeout 17s on redialed session, got %v", got)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, err := healthy.CallTool(ctx, &mcp.Request{JSONRPC: "2.0", ID: 10, Method: "tools/call"})
	if err != nil || resp == nil || resp.Error != nil {
		t.Fatalf("expected initialized redialed session CallTool success, got resp=%+v err=%v", resp, err)
	}
}

func TestManager_GetOrDialUpstream_FailedInitClosesAndNeverStoresReady(t *testing.T) {
	t.Setenv("GO_WANT_ARCH108_HELPER", "1")
	t.Setenv("ARCH108_MODE", "fail_init")

	repo := &stubAgentResolver{cfg: &agent.RouteConfig{AgentName: "test-agent"}}
	mgr := NewManager(repo, nil)
	spy := &strictInitDialer{inner: NewStdioDialer()}
	mgr.SetDialer(spy)

	bridgeCtx, bridgeCancel := context.WithCancel(context.Background())
	defer bridgeCancel()
	bridge := &AgentSessionBridge{
		ClientSessionID: "sess-fail-init-1",
		AgentName:       "test-agent",
		Upstreams:       make(map[string]*UpstreamSession),
		NameToID:        make(map[string]string),
		EventCh:         make(chan SSEEvent, 16),
		Cancel:          bridgeCancel,
		BridgeCtx:       bridgeCtx,
	}
	defer bridge.Close()

	proto := agent.ProtocolConfig{
		ID:           "bad_sf_mcp",
		Name:         "bad_sf",
		Type:         "stdio",
		Command:      os.Args[0],
		URLOrCommand: os.Args[0],
		Args:         []string{"-test.run=TestARCH108HelperProcess", "--"},
		Env:          []string{"GO_WANT_ARCH108_HELPER=1", "ARCH108_MODE=fail_init"},
	}

	upSess, err := mgr.GetOrDialUpstream(context.Background(), bridge, proto, nil)
	if err == nil {
		t.Fatal("expected GetOrDialUpstream to return error when initialize handshake fails")
	}
	if got := spy.dialCount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 Dial attempt, got %d", got)
	}
	if upSess == nil || upSess.IsHealthy() || upSess.GetStatus() != "DEGRADED" {
		status := "<nil>"
		if upSess != nil {
			status = upSess.GetStatus()
		}
		t.Fatalf("expected failed session to fail closed as DEGRADED, got status=%s", status)
	}
	if stored := bridge.GetUpstream(proto.ID); stored != nil && stored.IsHealthy() {
		t.Fatalf("expected bridge never to store failed session as READY, got status=%s", stored.GetStatus())
	}
}

func TestUpstreamSession_MarkClosedOnExit_PreservesDegraded(t *testing.T) {
	cases := []struct {
		name string
		from string
		want string
	}{
		{name: "preserves DEGRADED", from: "DEGRADED", want: "DEGRADED"},
		{name: "closes READY", from: "READY", want: "CLOSED"},
		{name: "closes CONNECTING", from: "CONNECTING", want: "CLOSED"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u := &UpstreamSession{Status: tc.from}
			u.markClosedOnExit()
			if got := u.GetStatus(); got != tc.want {
				t.Fatalf("markClosedOnExit() from %s: got %s, want %s", tc.from, got, tc.want)
			}
		})
	}
}
