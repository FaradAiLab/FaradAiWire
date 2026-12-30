package duckdb

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/guard/hitltypes"
)

func openTestApprovalDB(t *testing.T, dbPath string) *sql.DB {
	t.Helper()
	db, err := sql.Open("duckdb", dbPath)
	if err != nil {
		t.Fatalf("open duckdb: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestApprovalStore_IdempotentPendingReuse(t *testing.T) {
	db := openTestApprovalDB(t, ":memory:")
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	store, err := NewApprovalStore(db, WithApprovalClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewApprovalStore: %v", err)
	}

	hash, _ := hitltypes.CanonicalArgsHash(map[string]interface{}{"id": 7})
	rec1, reused1, err := store.GetOrCreatePending(context.Background(), &hitltypes.ApprovalRecord{
		SessionID: "sess_1",
		AgentName: "agent_a",
		ToolName:  "delete_record",
		ArgsHash:  hash,
		Arguments: map[string]interface{}{"id": 7},
	}, 5*time.Minute)
	if err != nil || reused1 {
		t.Fatalf("first GetOrCreatePending: reused=%v err=%v", reused1, err)
	}

	// Repeating within TTL must reuse the exact same approval_id and remaining TTL.
	now = now.Add(30 * time.Second)
	rec2, reused2, err := store.GetOrCreatePending(context.Background(), &hitltypes.ApprovalRecord{
		SessionID: "sess_1",
		AgentName: "agent_a",
		ToolName:  "delete_record",
		ArgsHash:  hash,
	}, 5*time.Minute)
	if err != nil || !reused2 {
		t.Fatalf("second GetOrCreatePending: reused=%v err=%v", reused2, err)
	}
	if rec2.ApprovalID != rec1.ApprovalID || !rec2.ExpiresAt.Equal(rec1.ExpiresAt) {
		t.Fatalf("expected identical reused record, got (%s, %v) vs (%s, %v)", rec2.ApprovalID, rec2.ExpiresAt, rec1.ApprovalID, rec1.ExpiresAt)
	}
}

func TestApprovalStore_ConcurrentConsumeGrantSingleUse(t *testing.T) {
	db := openTestApprovalDB(t, ":memory:")
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	store, err := NewApprovalStore(db, WithApprovalClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewApprovalStore: %v", err)
	}

	hash, _ := hitltypes.CanonicalArgsHash(map[string]interface{}{"sql": "DELETE FROM tmp"})
	rec, _, err := store.GetOrCreatePending(context.Background(), &hitltypes.ApprovalRecord{
		SessionID: "sess_race",
		AgentName: "default",
		ToolName:  "exec_sql",
		ArgsHash:  hash,
	}, 5*time.Minute)
	if err != nil {
		t.Fatalf("GetOrCreatePending: %v", err)
	}
	if _, err := store.Resolve(context.Background(), rec.ApprovalID, true, "admin-1", hitltypes.ChannelWebRestDeferred); err != nil {
		t.Fatalf("Resolve approve: %v", err)
	}

	key := rec.GrantKey()
	var winners atomic.Int32
	var errCount atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, consumed, cErr := store.ConsumeGrant(context.Background(), key)
			if cErr != nil {
				errCount.Add(1)
				return
			}
			if consumed {
				winners.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if errCount.Load() != 0 {
		t.Fatalf("expected 0 errors during concurrent ConsumeGrant, got %d", errCount.Load())
	}
	if winners.Load() != 1 {
		t.Fatalf("expected exactly 1 grant winner out of 50 goroutines, got %d", winners.Load())
	}
}

func TestApprovalStore_PersistsAcrossRestartAndExpires(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "approvals.duckdb")
	var clockMu sync.Mutex
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	db1, err := sql.Open("duckdb", dbPath)
	if err != nil {
		t.Fatalf("open db1: %v", err)
	}
	store1, err := NewApprovalStore(db1, WithApprovalClock(clock))
	if err != nil {
		t.Fatalf("store1: %v", err)
	}

	hashPending, _ := hitltypes.CanonicalArgsHash(map[string]interface{}{"op": "pending"})
	hashApproved, _ := hitltypes.CanonicalArgsHash(map[string]interface{}{"op": "approved"})
	hashDenied, _ := hitltypes.CanonicalArgsHash(map[string]interface{}{"op": "denied"})

	pRec, _, err := store1.GetOrCreatePending(context.Background(), &hitltypes.ApprovalRecord{
		SessionID: "sess_p", AgentName: "a", ToolName: "t", ArgsHash: hashPending,
	}, 5*time.Minute)
	if err != nil {
		t.Fatalf("pending insert: %v", err)
	}
	aRec, _, err := store1.GetOrCreatePending(context.Background(), &hitltypes.ApprovalRecord{
		SessionID: "sess_a", AgentName: "a", ToolName: "t", ArgsHash: hashApproved,
	}, 5*time.Minute)
	if err != nil {
		t.Fatalf("approved insert: %v", err)
	}
	if _, err := store1.Resolve(context.Background(), aRec.ApprovalID, true, "op", hitltypes.ChannelWebRestDeferred); err != nil {
		t.Fatalf("approve: %v", err)
	}
	dRec, _, err := store1.GetOrCreatePending(context.Background(), &hitltypes.ApprovalRecord{
		SessionID: "sess_d", AgentName: "a", ToolName: "t", ArgsHash: hashDenied,
	}, 5*time.Minute)
	if err != nil {
		t.Fatalf("denied insert: %v", err)
	}
	if _, err := store1.Resolve(context.Background(), dRec.ApprovalID, false, "op", hitltypes.ChannelWebRestDeferred); err != nil {
		t.Fatalf("deny: %v", err)
	}
	_ = db1.Close()

	// Reopen DuckDB and confirm hydration preserves pending, approved, and denied records.
	db2, err := sql.Open("duckdb", dbPath)
	if err != nil {
		t.Fatalf("open db2: %v", err)
	}
	defer db2.Close()
	store2, err := NewApprovalStore(db2, WithApprovalClock(clock))
	if err != nil {
		t.Fatalf("store2: %v", err)
	}

	pending, err := store2.ListPending(context.Background())
	if err != nil || len(pending) != 1 || pending[0].ApprovalID != pRec.ApprovalID {
		t.Fatalf("expected surviving pending record %s, got %+v (err=%v)", pRec.ApprovalID, pending, err)
	}
	if _, denied, err := store2.CheckDenied(context.Background(), dRec.GrantKey()); err != nil || !denied {
		t.Fatalf("expected surviving denied record, got denied=%v err=%v", denied, err)
	}
	if _, consumed, err := store2.ConsumeGrant(context.Background(), dRec.GrantKey()); err != nil || consumed {
		t.Fatalf("denied record must never be consumable: consumed=%v err=%v", consumed, err)
	}
	if _, consumed, err := store2.ConsumeGrant(context.Background(), aRec.GrantKey()); err != nil || !consumed {
		t.Fatalf("expected surviving approved grant to consume once: consumed=%v err=%v", consumed, err)
	}
	// Already resolved returns ErrApprovalAlreadyResolved.
	if _, err := store2.Resolve(context.Background(), aRec.ApprovalID, true, "op", hitltypes.ChannelWebRestDeferred); !errors.Is(err, hitltypes.ErrApprovalAlreadyResolved) {
		t.Fatalf("expected ErrApprovalAlreadyResolved, got %v", err)
	}

	// Advance past TTL: pending record expires and cannot be resolved.
	clockMu.Lock()
	now = now.Add(6 * time.Minute)
	clockMu.Unlock()
	if _, err := store2.Resolve(context.Background(), pRec.ApprovalID, true, "op", hitltypes.ChannelWebRestDeferred); !errors.Is(err, hitltypes.ErrApprovalExpired) {
		t.Fatalf("expected ErrApprovalExpired, got %v", err)
	}

	// RetentionCleaner preserves recently expired rows for 24h (409 EXPIRED) and purges >24h expired rows.
	_, _ = db2.Exec(`
		CREATE TABLE IF NOT EXISTS tool_audit_logs (id VARCHAR, timestamp TIMESTAMP);
		CREATE TABLE IF NOT EXISTS tool_audit_responses (invocation_id VARCHAR, timestamp TIMESTAMP);
		CREATE TABLE IF NOT EXISTS security_audit_logs (id VARCHAR, timestamp TIMESTAMP);
		CREATE TABLE IF NOT EXISTS mcp_session_clients (session_id VARCHAR, last_seen TIMESTAMP);
	`)
	oldExpiredAt := time.Now().UTC().Add(-48 * time.Hour)
	_, err = db2.Exec(`
		INSERT INTO hitl_approvals (
			approval_id, session_id, owner_api_key_id, agent_name, tool_name, args_hash,
			status, created_at, expires_at
		) VALUES ('apr_old_expired', 'sess_old', '', 'a', 't', 'h', 'expired', ?, ?)
	`, oldExpiredAt.Add(-5*time.Minute), oldExpiredAt)
	if err != nil {
		t.Fatalf("insert old expired row: %v", err)
	}
	var prunedCalled bool
	cleaner := NewRetentionCleaner(db2, dbPath, 30, 1024*1024*1024, time.Hour)
	cleaner.SetOnRetentionPrune(func(ctx context.Context) {
		prunedCalled = true
		store2.PruneExpired(ctx)
	})
	if err := cleaner.EnforceRetention(context.Background()); err != nil {
		t.Fatalf("EnforceRetention: %v", err)
	}
	if !prunedCalled {
		t.Fatal("expected onRetentionPrune callback to run")
	}
	var remaining int
	if err := db2.QueryRow(`SELECT COUNT(*) FROM hitl_approvals WHERE approval_id = 'apr_old_expired'`).Scan(&remaining); err != nil {
		t.Fatalf("count old expired: %v", err)
	}
	if remaining != 0 {
		t.Fatalf("expected 0 >24h expired rows after retention purge, got %d", remaining)
	}
}

func TestApprovalStore_OwnerBinding_TTLRefresh_TOCTOU_AndCap(t *testing.T) {
	db := openTestApprovalDB(t, ":memory:")
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	store, err := NewApprovalStore(db,
		WithApprovalClock(clock),
		WithMaxPendingApprovals(2),
		WithApprovalGrantTTL(5*time.Minute),
	)
	if err != nil {
		t.Fatalf("NewApprovalStore: %v", err)
	}

	hash, _ := hitltypes.CanonicalArgsHash(map[string]any{"id": 1})
	// 1. OwnerAPIKeyID isolation: stateless empty SessionID with different keys must NOT collide.
	r1, _, err := store.GetOrCreatePending(context.Background(), &hitltypes.ApprovalRecord{
		SessionID:     "",
		OwnerAPIKeyID: "key_A",
		AgentName:     "profile",
		ToolName:      "delete_record",
		ArgsHash:      hash,
		Arguments:     map[string]any{"big": string(make([]byte, 70*1024))},
	}, 5*time.Minute)
	if err != nil {
		t.Fatalf("create key_A: %v", err)
	}
	// Large arguments must be truncated in memory.
	if r1.Arguments["_truncated"] != true {
		t.Fatalf("expected >64KiB args to be truncated, got %+v", r1.Arguments)
	}

	// 2. Grant TTL refreshes on approval near pending expiry.
	mu.Lock()
	now = now.Add(4*time.Minute + 55*time.Second)
	mu.Unlock()
	approved, err := store.Resolve(context.Background(), r1.ApprovalID, true, "admin", hitltypes.ChannelWebRestDeferred)
	if err != nil {
		t.Fatalf("Resolve approve near expiry: %v", err)
	}
	wantExp := time.Date(2026, 12, 24, 12, 9, 55, 0, time.UTC)
	if !approved.ExpiresAt.Equal(wantExp) {
		t.Fatalf("expected refreshed grant expiry %v, got %v", wantExp, approved.ExpiresAt)
	}

	// Different owner API key cannot consume key_A's grant.
	otherKey := r1.GrantKey()
	otherKey.OwnerAPIKeyID = "key_B"
	if _, consumed, err := store.ConsumeGrant(context.Background(), otherKey); err != nil || consumed {
		t.Fatalf("cross-owner grant hijack succeeded: consumed=%v err=%v", consumed, err)
	}

	// 3. TOCTOU protection: GetOrCreatePending must NOT overwrite active approved grant.
	if _, _, err := store.GetOrCreatePending(context.Background(), &hitltypes.ApprovalRecord{
		SessionID:     "",
		OwnerAPIKeyID: "key_A",
		AgentName:     "profile",
		ToolName:      "delete_record",
		ArgsHash:      hash,
	}, 5*time.Minute); !errors.Is(err, hitltypes.ErrApprovalAlreadyResolved) {
		t.Fatalf("expected ErrApprovalAlreadyResolved on active approved grant, got %v", err)
	}

	// 4. Denied record must NOT be overwritten by GetOrCreatePending.
	dRec, _, err := store.GetOrCreatePending(context.Background(), &hitltypes.ApprovalRecord{
		SessionID:     "sess_deny",
		OwnerAPIKeyID: "key_B",
		AgentName:     "profile",
		ToolName:      "drop_table",
		ArgsHash:      hash,
	}, 5*time.Minute)
	if err != nil {
		t.Fatalf("create deny rec: %v", err)
	}
	if _, err := store.Resolve(context.Background(), dRec.ApprovalID, false, "admin", hitltypes.ChannelWebRestDeferred); err != nil {
		t.Fatalf("Resolve deny: %v", err)
	}
	if _, _, err := store.GetOrCreatePending(context.Background(), &hitltypes.ApprovalRecord{
		SessionID:     "sess_deny",
		OwnerAPIKeyID: "key_B",
		AgentName:     "profile",
		ToolName:      "drop_table",
		ArgsHash:      hash,
	}, 5*time.Minute); !errors.Is(err, hitltypes.ErrHITLDenied) {
		t.Fatalf("expected ErrHITLDenied preserving operator denial, got %v", err)
	}

	// 5. Capacity cap fails closed with ErrApprovalStoreFull.
	if _, _, err := store.GetOrCreatePending(context.Background(), &hitltypes.ApprovalRecord{
		SessionID:     "sess_overflow",
		OwnerAPIKeyID: "key_C",
		AgentName:     "profile",
		ToolName:      "exec_sql",
		ArgsHash:      hash,
	}, 5*time.Minute); !errors.Is(err, hitltypes.ErrApprovalStoreFull) {
		t.Fatalf("expected ErrApprovalStoreFull at cap=2, got %v", err)
	}
}

func TestDuckDBApprovalStore_MatchedRulesAndCWEs_HydrateAfterReopen(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "hitl_multi.duckdb")
	db1, err := sql.Open("duckdb", dbPath)
	if err != nil {
		t.Fatalf("open db1: %v", err)
	}
	store1, err := NewApprovalStore(db1)
	if err != nil {
		_ = db1.Close()
		t.Fatalf("store1: %v", err)
	}
	hash, _ := hitltypes.CanonicalArgsHash(map[string]any{"x": 1})
	created, _, err := store1.GetOrCreatePending(context.Background(), &hitltypes.ApprovalRecord{
		SessionID:    "sess_multi",
		AgentName:    "agent_multi",
		ToolName:     "deploy",
		ArgsHash:     hash,
		ThreatDomain: "DLP_POLICY",
		CWE:          "CWE-200",
		MatchedRules: []string{"rule:h1", "rule:h2", "rule:h3"},
		MatchedCWEs:  []string{"CWE-200", "CWE-359"},
	}, 5*time.Minute)
	if err != nil {
		_ = db1.Close()
		t.Fatalf("GetOrCreatePending failed: %v", err)
	}
	_ = db1.Close()

	db2, err := sql.Open("duckdb", dbPath)
	if err != nil {
		t.Fatalf("open db2: %v", err)
	}
	defer db2.Close()
	store2, err := NewApprovalStore(db2)
	if err != nil {
		t.Fatalf("store2: %v", err)
	}
	pending, err := store2.ListPending(context.Background())
	if err != nil || len(pending) != 1 {
		t.Fatalf("expected 1 hydrated pending approval, got len=%d err=%v", len(pending), err)
	}
	got := pending[0]
	if got.ApprovalID != created.ApprovalID || got.CWE != "CWE-200" {
		t.Fatalf("unexpected hydrated record: %+v", got)
	}
	if len(got.MatchedRules) != 3 || got.MatchedRules[2] != "rule:h3" {
		t.Fatalf("expected MatchedRules hydrated, got %v", got.MatchedRules)
	}
	if len(got.MatchedCWEs) != 2 || got.MatchedCWEs[1] != "CWE-359" {
		t.Fatalf("expected MatchedCWEs hydrated, got %v", got.MatchedCWEs)
	}
}
