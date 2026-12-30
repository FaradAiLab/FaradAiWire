package guard

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/guard/hitltypes"
	"github.com/FaradAiLab/FaradAiWire/internal/settings"
)

type mockWSHub struct {
	mu          sync.Mutex
	clientCount int
	events      []interface{}
}

func (m *mockWSHub) Broadcast(event interface{}) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, event)
}

func (m *mockWSHub) ClientCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.clientCount
}

func (m *mockWSHub) Events() []interface{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	copied := make([]interface{}, len(m.events))
	copy(copied, m.events)
	return copied
}

func TestHITLDispatcher_HeadlessFailClosed(t *testing.T) {
	// Headless environment: TTY disabled, zero WebSocket clients
	hub := &mockWSHub{clientCount: 0}
	dispatcher := NewHITLDispatcher(HITLDispatcherConfig{
		Timeout: 1 * time.Second,
		WSHub:   hub,
	})

	req := &HITLRequest{
		ToolName:  "delete_file",
		Arguments: map[string]interface{}{"path": "/data/test.txt"},
		RiskScore: 0.85,
	}

	approved, err := dispatcher.RequestApproval(context.Background(), req)
	if approved {
		t.Fatal("expected approval to be denied in headless environment")
	}
	if !errors.Is(err, ErrHeadlessFailClosed) {
		t.Fatalf("expected ErrHeadlessFailClosed, got: %v", err)
	}
}

func TestHITLDispatcher_REST_Resolve(t *testing.T) {
	hub := &mockWSHub{clientCount: 1}
	dispatcher := NewHITLDispatcher(HITLDispatcherConfig{
		Timeout: 2 * time.Second,
		WSHub:   hub,
	})

	req := &HITLRequest{
		CallID:    "test-call-42",
		ToolName:  "custom_api_call",
		Arguments: map[string]interface{}{"endpoint": "https://api.internal/data"},
		RiskScore: 0.65,
	}

	// Resolve asynchronously via REST simulated call
	go func() {
		time.Sleep(30 * time.Millisecond)
		// Verify pending presence
		pending := dispatcher.ListPending()
		if len(pending) != 1 || pending[0].CallID != "test-call-42" {
			t.Errorf("expected 1 pending item, got %d", len(pending))
		}
		// Resolve approval
		resolved := dispatcher.Resolve("test-call-42", true)
		if !resolved {
			t.Errorf("expected Resolve to return true")
		}
	}()

	approved, err := dispatcher.RequestApproval(context.Background(), req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !approved {
		t.Fatal("expected request to be approved via REST")
	}

	// Verify WebSocket events
	events := hub.Events()
	if len(events) < 2 {
		t.Fatalf("expected at least 2 WS events (REQUIRED and RESOLVED), got %d", len(events))
	}
}

func TestHITLDispatcher_TimeoutFailClosed(t *testing.T) {
	hub := &mockWSHub{clientCount: 1}
	dispatcher := NewHITLDispatcher(HITLDispatcherConfig{
		Timeout: 50 * time.Millisecond,
		WSHub:   hub,
	})

	req := &HITLRequest{
		ToolName:  "read_private_key",
		Arguments: map[string]interface{}{"key": "cert.pem"},
		RiskScore: 0.99,
	}

	start := time.Now()
	approved, err := dispatcher.RequestApproval(context.Background(), req)
	duration := time.Since(start)

	if approved {
		t.Fatal("expected request to fail-closed on timeout")
	}
	if !errors.Is(err, ErrHITLTimeout) {
		t.Fatalf("expected ErrHITLTimeout, got: %v", err)
	}
	if duration < 40*time.Millisecond {
		t.Fatalf("expected timeout to wait for configured duration, took: %v", duration)
	}

	// Verify pending request was cleanly removed
	if len(dispatcher.ListPending()) != 0 {
		t.Fatalf("expected 0 pending requests after timeout, got %d", len(dispatcher.ListPending()))
	}
}

func TestHITLDispatcher_ConcurrentResolution_RaceFree(t *testing.T) {
	hub := &mockWSHub{clientCount: 2}
	dispatcher := NewHITLDispatcher(HITLDispatcherConfig{
		Timeout: 1 * time.Second,
		WSHub:   hub,
	})

	req := &HITLRequest{
		CallID:    "race-call-1",
		ToolName:  "update_config",
		Arguments: map[string]interface{}{"k": "v"},
		RiskScore: 0.8,
	}

	var wg sync.WaitGroup
	// 5 concurrent attempts to resolve
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			time.Sleep(10 * time.Millisecond)
			dispatcher.Resolve("race-call-1", idx%2 == 0)
		}(i)
	}

	approved, err := dispatcher.RequestApproval(context.Background(), req)
	if err != nil && !errors.Is(err, ErrHITLDenied) {
		t.Fatalf("unexpected error: %v", err)
	}
	_ = approved
	wg.Wait()
}

func TestHITLDispatcher_SettingsCacheTimeout(t *testing.T) {
	wsHub := &mockWSHub{clientCount: 1}
	sCache := settings.NewCache(nil)
	updated := sCache.Get().Clone()
	updated.Guard.HITLTimeoutSec = 120
	sCache.Update(updated)

	d := NewHITLDispatcher(HITLDispatcherConfig{
		Timeout:       60 * time.Second,
		WSHub:         wsHub,
		SettingsCache: sCache,
	})

	var expiresAt time.Time
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = d.RequestApproval(context.Background(), &HITLRequest{
			CallID:   "hitl-cache-120",
			ToolName: "delete_file",
		})
	}()

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if req, ok := d.GetPending("hitl-cache-120"); ok {
			expiresAt = req.ExpiresAt
			d.Resolve("hitl-cache-120", true)
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	<-done

	if expiresAt.IsZero() {
		t.Fatal("expected pending request to register before deadline")
	}
	if ttl := time.Until(expiresAt); ttl < 110*time.Second {
		t.Fatalf("expected ExpiresAt to reflect live 120s settingsCache timeout, got remaining %v", ttl)
	}
}

type memoryApprovalStore struct {
	mu          sync.Mutex
	byID        map[string]*hitltypes.ApprovalRecord
	byKey       map[hitltypes.GrantKey]*hitltypes.ApprovalRecord
	forceErr    error
	createCount int
}

func newMemoryApprovalStore() *memoryApprovalStore {
	return &memoryApprovalStore{
		byID:  make(map[string]*hitltypes.ApprovalRecord),
		byKey: make(map[hitltypes.GrantKey]*hitltypes.ApprovalRecord),
	}
}

func (m *memoryApprovalStore) GetOrCreatePending(_ context.Context, req *hitltypes.ApprovalRecord, ttl time.Duration) (*hitltypes.ApprovalRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.forceErr != nil {
		return nil, false, m.forceErr
	}
	key := req.GrantKey()
	if existing, ok := m.byKey[key]; ok && existing.Status == hitltypes.ApprovalStatusPending && time.Now().UTC().Before(existing.ExpiresAt) {
		return existing.Clone(), true, nil
	}
	m.createCount++
	rec := req.Clone()
	rec.ApprovalID = hitltypes.GenerateApprovalID()
	rec.Status = hitltypes.ApprovalStatusPending
	rec.CreatedAt = time.Now().UTC()
	rec.ExpiresAt = rec.CreatedAt.Add(ttl)
	m.byID[rec.ApprovalID] = rec
	m.byKey[key] = rec
	return rec.Clone(), false, nil
}

func (m *memoryApprovalStore) ConsumeGrant(_ context.Context, key hitltypes.GrantKey) (*hitltypes.ApprovalRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.forceErr != nil {
		return nil, false, m.forceErr
	}
	rec, ok := m.byKey[key]
	if !ok || rec.Status != hitltypes.ApprovalStatusApproved || !time.Now().UTC().Before(rec.ExpiresAt) {
		return nil, false, nil
	}
	rec.Status = hitltypes.ApprovalStatusConsumed
	delete(m.byKey, key)
	return rec.Clone(), true, nil
}

func (m *memoryApprovalStore) CheckDenied(_ context.Context, key hitltypes.GrantKey) (*hitltypes.ApprovalRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.forceErr != nil {
		return nil, false, m.forceErr
	}
	rec, ok := m.byKey[key]
	if !ok || rec.Status != hitltypes.ApprovalStatusDenied || !time.Now().UTC().Before(rec.ExpiresAt) {
		return nil, false, nil
	}
	return rec.Clone(), true, nil
}

func (m *memoryApprovalStore) ListPending(_ context.Context) ([]*hitltypes.ApprovalRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []*hitltypes.ApprovalRecord{}
	for _, rec := range m.byID {
		if rec.Status == hitltypes.ApprovalStatusPending {
			out = append(out, rec.Clone())
		}
	}
	return out, nil
}

func (m *memoryApprovalStore) Resolve(_ context.Context, approvalID string, approved bool, actorID, channel string) (*hitltypes.ApprovalRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.byID[approvalID]
	if !ok {
		return nil, hitltypes.ErrApprovalNotFound
	}
	if rec.Status != hitltypes.ApprovalStatusPending {
		return nil, hitltypes.ErrApprovalAlreadyResolved
	}
	if approved {
		rec.Status = hitltypes.ApprovalStatusApproved
	} else {
		rec.Status = hitltypes.ApprovalStatusDenied
	}
	rec.ResolvedBy = actorID
	rec.ResolutionChannel = channel
	now := time.Now().UTC()
	rec.ResolvedAt = &now
	return rec.Clone(), nil
}

func (m *memoryApprovalStore) Close() error { return nil }

func TestHITLDispatcher_DeferredLifecycleAndGrantBinding(t *testing.T) {
	store := newMemoryApprovalStore()
	d := NewHITLDispatcher(HITLDispatcherConfig{
		Timeout:       50 * time.Millisecond,
		AdminDisabled: false,
		AdminHost:     "127.0.0.1",
		AdminPort:     19415,
		ApprovalStore: store,
		DeferredTTL:   5 * time.Minute,
	})

	req := &HITLRequest{
		SessionID: "sess_1",
		AgentName: "agent_1",
		ToolName:  "delete_record",
		Arguments: map[string]interface{}{"id": "42"},
	}

	// 1. Headless + Admin enabled -> DeferredApprovalError (-32005) with loopback approval_url
	approved, err := d.RequestApproval(context.Background(), req)
	var defErr *hitltypes.DeferredApprovalError
	if approved || !errors.As(err, &defErr) {
		t.Fatalf("expected DeferredApprovalError, got approved=%v err=%v", approved, err)
	}
	if defErr.ApprovalURL != "http://127.0.0.1:19415/admin/dashboard#audit" {
		t.Fatalf("unexpected loopback approval_url: %q", defErr.ApprovalURL)
	}

	// 2. Identical retry while pending reuses same approval_id
	reqRetry := &HITLRequest{
		SessionID: "sess_1",
		AgentName: "agent_1",
		ToolName:  "delete_record",
		Arguments: map[string]interface{}{"id": "42"},
	}
	_, err2 := d.RequestApproval(context.Background(), reqRetry)
	var defErr2 *hitltypes.DeferredApprovalError
	if !errors.As(err2, &defErr2) || defErr2.ApprovalID != defErr.ApprovalID {
		t.Fatalf("expected reused approval_id %s, got %v", defErr.ApprovalID, err2)
	}

	// 3. Operator approves -> next identical retry consumes grant once with web_rest_deferred
	if _, err := d.ResolveDeferred(context.Background(), defErr.ApprovalID, true, "admin-op", "127.0.0.1"); err != nil {
		t.Fatalf("ResolveDeferred approve: %v", err)
	}
	reqApprove := &HITLRequest{
		SessionID: "sess_1",
		AgentName: "agent_1",
		ToolName:  "delete_record",
		Arguments: map[string]interface{}{"id": "42"},
	}
	approved, err = d.RequestApproval(context.Background(), reqApprove)
	if err != nil || !approved || reqApprove.ApprovalChannel != hitltypes.ChannelWebRestDeferred || reqApprove.ApprovedBy != "admin-op" {
		t.Fatalf("expected single-use grant approval, got approved=%v channel=%q by=%q err=%v", approved, reqApprove.ApprovalChannel, reqApprove.ApprovedBy, err)
	}

	// 4. Replay after consume yields a NEW DeferredApprovalError
	_, errReplay := d.RequestApproval(context.Background(), &HITLRequest{
		SessionID: "sess_1", AgentName: "agent_1", ToolName: "delete_record", Arguments: map[string]interface{}{"id": "42"},
	})
	var defReplay *hitltypes.DeferredApprovalError
	if !errors.As(errReplay, &defReplay) || defReplay.ApprovalID == defErr.ApprovalID {
		t.Fatalf("expected new approval_id on replay, got %v", errReplay)
	}

	// 5. Changed arg or different session produces a NEW DeferredApprovalError
	_, errArg := d.RequestApproval(context.Background(), &HITLRequest{
		SessionID: "sess_1", AgentName: "agent_1", ToolName: "delete_record", Arguments: map[string]interface{}{"id": "99"},
	})
	var defArg *hitltypes.DeferredApprovalError
	if !errors.As(errArg, &defArg) || defArg.ApprovalID == defReplay.ApprovalID {
		t.Fatalf("expected distinct approval_id for changed arg, got %v", errArg)
	}
	_, errSess := d.RequestApproval(context.Background(), &HITLRequest{
		SessionID: "sess_2", AgentName: "agent_1", ToolName: "delete_record", Arguments: map[string]interface{}{"id": "42"},
	})
	var defSess *hitltypes.DeferredApprovalError
	if !errors.As(errSess, &defSess) || defSess.ApprovalID == defReplay.ApprovalID {
		t.Fatalf("expected distinct approval_id for different session, got %v", errSess)
	}

	// 6. Operator denies -> next identical retry returns ErrHITLDenied
	if _, err := d.ResolveDeferred(context.Background(), defReplay.ApprovalID, false, "admin-op", "127.0.0.1"); err != nil {
		t.Fatalf("ResolveDeferred deny: %v", err)
	}
	approved, errDeny := d.RequestApproval(context.Background(), &HITLRequest{
		SessionID: "sess_1", AgentName: "agent_1", ToolName: "delete_record", Arguments: map[string]interface{}{"id": "42"},
	})
	if approved || !errors.Is(errDeny, ErrHITLDenied) {
		t.Fatalf("expected ErrHITLDenied after operator denial, got approved=%v err=%v", approved, errDeny)
	}

	// 7. Store error fails closed (never allows)
	store.mu.Lock()
	store.forceErr = errors.New("db unavailable")
	store.mu.Unlock()
	approved, errStore := d.RequestApproval(context.Background(), &HITLRequest{
		SessionID: "sess_err", AgentName: "agent_1", ToolName: "delete_record", Arguments: map[string]interface{}{"id": "1"},
	})
	if approved || errStore == nil {
		t.Fatalf("expected fail-closed error on store failure, got approved=%v err=%v", approved, errStore)
	}
}

func TestHITLDispatcher_AdminDisabledAndTier2Timeout(t *testing.T) {
	store := newMemoryApprovalStore()

	// AdminDisabled: true must fail closed with ErrHeadlessFailClosed even with an ApprovalStore attached.
	dDisabled := NewHITLDispatcher(HITLDispatcherConfig{
		Timeout:       40 * time.Millisecond,
		AdminDisabled: true,
		ApprovalStore: store,
	})
	approved, err := dDisabled.RequestApproval(context.Background(), &HITLRequest{ToolName: "delete_record"})
	if approved || !errors.Is(err, ErrHeadlessFailClosed) {
		t.Fatalf("expected ErrHeadlessFailClosed when AdminDisabled=true, got approved=%v err=%v", approved, err)
	}

	// Tier 2 WS timeout escalates to DeferredApprovalError (-32005) when Admin is enabled.
	wsHub := &mockWSHub{clientCount: 1}
	dTier2 := NewHITLDispatcher(HITLDispatcherConfig{
		Timeout:       30 * time.Millisecond,
		AdminDisabled: false,
		AdminHost:     "0.0.0.0",
		AdminPort:     19415,
		WSHub:         wsHub,
		ApprovalStore: store,
	})
	approved, err = dTier2.RequestApproval(context.Background(), &HITLRequest{
		SessionID: "sess_ws_to",
		AgentName: "agent_ws",
		ToolName:  "exec_cmd",
		Arguments: map[string]interface{}{"cmd": "ls"},
	})
	var defErr *hitltypes.DeferredApprovalError
	if approved || !errors.As(err, &defErr) {
		t.Fatalf("expected Tier 2 timeout to escalate to DeferredApprovalError, got approved=%v err=%v", approved, err)
	}
	if defErr.ApprovalURL != "" {
		t.Fatalf("expected empty approval_url for 0.0.0.0 without admin_public_url, got %q", defErr.ApprovalURL)
	}
}

func TestHITLDispatcher_SafeApprovalURLDisclosure(t *testing.T) {
	cases := []struct {
		name      string
		publicURL string
		host      string
		port      int
		tls       bool
		want      string
	}{
		{"explicit public url overrides host", "https://console.example.com/", "0.0.0.0", 19415, false, "https://console.example.com/admin/dashboard#audit"},
		{"loopback ipv4", "", "127.0.0.1", 19415, false, "http://127.0.0.1:19415/admin/dashboard#audit"},
		{"loopback localhost tls", "", "localhost", 19415, true, "https://localhost:19415/admin/dashboard#audit"},
		{"loopback ipv6", "", "::1", 19415, false, "http://[::1]:19415/admin/dashboard#audit"},
		{"wildcard 0.0.0.0 omitted", "", "0.0.0.0", 19415, false, ""},
		{"rfc1918 omitted", "", "10.0.0.5", 19415, false, ""},
		{"rfc1918 192.168 omitted", "", "192.168.1.20", 19415, false, ""},
		{"container hostname omitted", "", "faradaiwire-admin", 19415, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := NewHITLDispatcher(HITLDispatcherConfig{
				AdminPublicURL:  tc.publicURL,
				AdminHost:       tc.host,
				AdminPort:       tc.port,
				AdminTLSEnabled: tc.tls,
			})
			if got := d.resolveSafeApprovalURL(); got != tc.want {
				t.Fatalf("resolveSafeApprovalURL() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestHITLDispatcher_MatchedRulesAndCWEs_CloneAndBroadcast(t *testing.T) {
	hub := &mockWSHub{clientCount: 1}
	dispatcher := NewHITLDispatcher(HITLDispatcherConfig{
		Timeout: 2 * time.Second,
		WSHub:   hub,
	})

	req := &HITLRequest{
		CallID:       "multi-hitl-call-1",
		ToolName:     "deploy_prod",
		Arguments:    map[string]interface{}{"env": "prod"},
		RiskScore:    1.0,
		ThreatDomain: "DLP_POLICY",
		CWE:          "CWE-200",
		MatchedRules: []string{"rule:a", "rule:b"},
		MatchedCWEs:  []string{"CWE-200", "CWE-359"},
	}

	errCh := make(chan error, 1)
	go func() {
		_, err := dispatcher.RequestApproval(context.Background(), req)
		errCh <- err
	}()

	deadline := time.Now().Add(1 * time.Second)
	var snap []*HITLRequest
	for time.Now().Before(deadline) {
		snap = dispatcher.ListPending()
		if len(snap) == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(snap) != 1 {
		t.Fatalf("expected 1 pending request, got %d", len(snap))
	}

	// Mutate returned snapshot slices and confirm internal pending state is unaffected.
	snap[0].MatchedRules[0] = "MUTATED"
	snap[0].MatchedCWEs[0] = "MUTATED"

	snap2 := dispatcher.ListPending()
	if snap2[0].MatchedRules[0] != "rule:a" || snap2[0].MatchedCWEs[0] != "CWE-200" {
		t.Fatalf("ListPending did not deep-clone slices: rules=%v cwes=%v", snap2[0].MatchedRules, snap2[0].MatchedCWEs)
	}

	// Verify WS broadcast carries matched_rules and matched_cwes.
	var foundBroadcast bool
	for _, ev := range hub.Events() {
		m, ok := ev.(map[string]interface{})
		if !ok || m["type"] != "HITL_APPROVAL_REQUIRED" {
			continue
		}
		foundBroadcast = true
		rules, _ := m["matched_rules"].([]string)
		cwes, _ := m["matched_cwes"].([]string)
		if len(rules) != 2 || rules[0] != "rule:a" || rules[1] != "rule:b" {
			t.Fatalf("unexpected broadcast matched_rules: %#v", m["matched_rules"])
		}
		if len(cwes) != 2 || cwes[0] != "CWE-200" || cwes[1] != "CWE-359" {
			t.Fatalf("unexpected broadcast matched_cwes: %#v", m["matched_cwes"])
		}
	}
	if !foundBroadcast {
		t.Fatal("expected HITL_APPROVAL_REQUIRED broadcast event")
	}

	if !dispatcher.Resolve("multi-hitl-call-1", true) {
		t.Fatal("expected Resolve to return true")
	}
	if err := <-errCh; err != nil {
		t.Fatalf("unexpected RequestApproval error: %v", err)
	}
}
