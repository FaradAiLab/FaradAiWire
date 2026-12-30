package filter_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/filter/dlp"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/types"
	"github.com/FaradAiLab/FaradAiWire/internal/guard"
	"github.com/FaradAiLab/FaradAiWire/internal/guard/hitltypes"
	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

type memApprovalStore struct {
	mu          sync.Mutex
	byID        map[string]*hitltypes.ApprovalRecord
	byKey       map[hitltypes.GrantKey]*hitltypes.ApprovalRecord
	createCount int
}

func newMemApprovalStore() *memApprovalStore {
	return &memApprovalStore{
		byID:  make(map[string]*hitltypes.ApprovalRecord),
		byKey: make(map[hitltypes.GrantKey]*hitltypes.ApprovalRecord),
	}
}

func (m *memApprovalStore) GetOrCreatePending(_ context.Context, req *hitltypes.ApprovalRecord, ttl time.Duration) (*hitltypes.ApprovalRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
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

func (m *memApprovalStore) ConsumeGrant(_ context.Context, key hitltypes.GrantKey) (*hitltypes.ApprovalRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.byKey[key]
	if !ok || rec.Status != hitltypes.ApprovalStatusApproved || !time.Now().UTC().Before(rec.ExpiresAt) {
		return nil, false, nil
	}
	rec.Status = hitltypes.ApprovalStatusConsumed
	delete(m.byKey, key)
	return rec.Clone(), true, nil
}

func (m *memApprovalStore) CheckDenied(_ context.Context, key hitltypes.GrantKey) (*hitltypes.ApprovalRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.byKey[key]
	if !ok || rec.Status != hitltypes.ApprovalStatusDenied || !time.Now().UTC().Before(rec.ExpiresAt) {
		return nil, false, nil
	}
	return rec.Clone(), true, nil
}

func (m *memApprovalStore) ListPending(_ context.Context) ([]*hitltypes.ApprovalRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*hitltypes.ApprovalRecord, 0)
	for _, rec := range m.byID {
		if rec.Status == hitltypes.ApprovalStatusPending {
			out = append(out, rec.Clone())
		}
	}
	return out, nil
}

func (m *memApprovalStore) Resolve(_ context.Context, approvalID string, approved bool, actorID, channel string) (*hitltypes.ApprovalRecord, error) {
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

func (m *memApprovalStore) Close() error { return nil }

func TestConsolidatedMultiHITL_RealTier3DeferredGrantRetry(t *testing.T) {
	store := newMemApprovalStore()
	dispatcher := guard.NewHITLDispatcher(guard.HITLDispatcherConfig{
		Timeout:       50 * time.Millisecond,
		AdminDisabled: false,
		AdminHost:     "127.0.0.1",
		AdminPort:     19415,
		ApprovalStore: store,
		DeferredTTL:   5 * time.Minute,
	})

	// Configure 3 ActionHITL rules + 1 ActionMask rule via a real agent dlp.json.
	agentsDir := t.TempDir()
	agentDir := filepath.Join(agentsDir, "multi-hitl-agent", "current")
	if err := os.MkdirAll(agentDir, 0755); err != nil {
		t.Fatalf("mkdir failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(agentDir, "dlp.json"), []byte(`{
		"enabled": true,
		"patterns": [
			{"rule_id": "rule:hitl-1", "name": "HITL One", "regex": "TRIGGER_ONE", "action": "hitl", "direction": "request"},
			{"rule_id": "rule:hitl-2", "name": "HITL Two", "regex": "TRIGGER_TWO", "action": "hitl", "direction": "request"},
			{"rule_id": "rule:hitl-3", "name": "HITL Three", "regex": "TRIGGER_THREE", "action": "hitl", "direction": "request"},
			{"rule_id": "rule:mask-1", "name": "Mask Secret", "regex": "SECRET_TOKEN", "action": "mask", "direction": "request"}
		]
	}`), 0644); err != nil {
		t.Fatalf("write dlp.json failed: %v", err)
	}
	f := dlp.NewDLPFilterWithProvider(dlp.NewAgentFileProvider(true, nil, nil, agentsDir))
	f.SetHITLDispatcher(dispatcher)

	makeCtx := func() context.Context {
		ctx := types.WithSessionID(context.Background(), "sess_multi_hitl_1")
		ctx = context.WithValue(ctx, types.AgentNameContextKey, "multi-hitl-agent")
		return ctx
	}
	makeReq := func() *mcp.Request {
		return &mcp.Request{
			Method: "tools/call",
			Params: json.RawMessage(`{"name":"deploy","arguments":{"note":"TRIGGER_ONE TRIGGER_TWO TRIGGER_THREE SECRET_TOKEN"}}`),
		}
	}

	// Step 1: First call defers with single approval_id and exactly 1 pending record in store.
	_, mcpErr := f.FilterRequest(makeCtx(), makeReq())
	if mcpErr == nil || mcpErr.Code != mcp.ErrHITLApprovalRequired {
		t.Fatalf("expected ErrHITLApprovalRequired (-32005), got %+v", mcpErr)
	}
	var errData struct {
		ApprovalID string `json:"approval_id"`
	}
	if err := json.Unmarshal(mcpErr.Data, &errData); err != nil {
		t.Fatalf("unmarshal error data failed: %v (raw=%s)", err, string(mcpErr.Data))
	}
	approvalID := errData.ApprovalID
	if approvalID == "" {
		t.Fatalf("expected non-empty approval_id, got %s", string(mcpErr.Data))
	}
	pending, err := store.ListPending(context.Background())
	if err != nil || len(pending) != 1 || store.createCount != 1 {
		t.Fatalf("expected exactly 1 consolidated pending approval record, got len=%d createCount=%d err=%v", len(pending), store.createCount, err)
	}

	// Step 2: Operator approves that single approval_id.
	if _, err := dispatcher.ResolveDeferred(context.Background(), approvalID, true, "admin-op", "127.0.0.1"); err != nil {
		t.Fatalf("ResolveDeferred approve failed: %v", err)
	}

	// Step 3: Exact retry succeeds in one shot (no second HITL prompt, no deadlock) and applies post-HITL masking.
	out, retryErr := f.FilterRequest(makeCtx(), makeReq())
	if retryErr != nil {
		t.Fatalf("expected approved retry to succeed without deadlock, got %+v", retryErr)
	}
	if strings.Contains(string(out.Params), "SECRET_TOKEN") {
		t.Fatalf("expected post-HITL masking of SECRET_TOKEN, got %s", string(out.Params))
	}
	if store.createCount != 1 {
		t.Fatalf("expected single GrantKey created and consumed, got createCount=%d", store.createCount)
	}
}
