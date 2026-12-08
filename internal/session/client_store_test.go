package session

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type spyClientBackingStore struct {
	mu      sync.Mutex
	records map[string]SessionClientRecord
	lookups atomic.Int32
	saves   atomic.Int32
	err     error
}

func newSpyClientBackingStore() *spyClientBackingStore {
	return &spyClientBackingStore{
		records: make(map[string]SessionClientRecord),
	}
}

func (s *spyClientBackingStore) SaveSessionClientInfo(rec SessionClientRecord) {
	s.saves.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records[rec.SessionID] = rec
}

func (s *spyClientBackingStore) LookupSessionClientInfo(_ context.Context, sessionID string) (SessionClientRecord, bool, error) {
	s.lookups.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return SessionClientRecord{}, false, s.err
	}
	rec, ok := s.records[sessionID]
	return rec, ok, nil
}

func TestSessionClientStore_WriteOnceAndFailClosedOwnership(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	store := NewSessionClientStore(WithClientStoreClock(func() time.Time { return now }))

	if ok := store.RecordOnce("", "dev", "key-1", "antigravity", "1.0"); ok {
		t.Fatal("expected empty sessionID RecordOnce to return false")
	}
	if ok := store.RecordOnce("sess_1", "dev", "key-1", "", "1.0"); ok {
		t.Fatal("expected empty clientName RecordOnce to return false")
	}

	if ok := store.RecordOnce("sess_1", "dev", "key-1", "antigravity", "1.2.3"); !ok {
		t.Fatal("expected initial RecordOnce to succeed")
	}

	// Second RecordOnce for same session must NOT overwrite existing clientName/version.
	if ok := store.RecordOnce("sess_1", "dev", "key-1", "claude-code", "9.9.9"); ok {
		t.Fatal("expected second RecordOnce to be write-once no-op")
	}
	name, ver, ok := store.Get(context.Background(), "sess_1", "dev", "key-1")
	if !ok || name != "antigravity" || ver != "1.2.3" {
		t.Fatalf("expected (antigravity, 1.2.3, true), got (%q, %q, %v)", name, ver, ok)
	}

	// Fail-closed ownership: wrong key, empty caller key, or wrong agent must fail.
	cases := []struct {
		name  string
		agent string
		key   string
	}{
		{"wrong api key", "dev", "key-2"},
		{"empty caller api key", "dev", ""},
		{"wrong agent profile", "prod", "key-1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if n, v, gotOK := store.Get(context.Background(), "sess_1", tc.agent, tc.key); gotOK || n != "" || v != "" {
				t.Fatalf("expected Get denial, got (%q, %q, %v)", n, v, gotOK)
			}
			// Unauthorized RecordOnce must also fail closed and not touch LastSeen.
			if ok := store.RecordOnce("sess_1", tc.agent, tc.key, "hijack", "0.1"); ok {
				t.Fatal("expected unauthorized RecordOnce to fail")
			}
		})
	}

	// Case-insensitive agent match succeeds.
	name, ver, ok = store.Get(context.Background(), "sess_1", "DEV", "key-1")
	if !ok || name != "antigravity" || ver != "1.2.3" {
		t.Fatalf("expected case-insensitive agent match, got (%q, %q, %v)", name, ver, ok)
	}
}

func TestSessionClientStore_ExpiryNonResurrectionAndEviction(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	store := NewSessionClientStore(
		WithClientStoreMaxEntries(2),
		WithClientStoreIdleTTL(1*time.Hour),
		WithClientStoreClock(func() time.Time { return now }),
	)

	store.RecordOnce("sess_a", "dev", "k1", "antigravity", "1.0")
	now = now.Add(10 * time.Minute)
	store.RecordOnce("sess_b", "dev", "k1", "claude-code", "2.0")

	// Refresh sess_a so sess_b becomes oldest-LastSeen.
	now = now.Add(5 * time.Minute)
	if _, _, ok := store.Get(context.Background(), "sess_a", "dev", "k1"); !ok {
		t.Fatal("expected sess_a hit")
	}

	// Insert sess_c -> evicts sess_b (oldest).
	store.RecordOnce("sess_c", "dev", "k1", "cursor", "0.45")
	if _, _, ok := store.Get(context.Background(), "sess_b", "dev", "k1"); ok {
		t.Fatal("expected sess_b to have been evicted")
	}

	// Advance past idleTTL -> expired entries must not be returned or resurrected.
	now = now.Add(2 * time.Hour)
	if _, _, ok := store.Get(context.Background(), "sess_a", "dev", "k1"); ok {
		t.Fatal("expected sess_a to expire past idleTTL")
	}
	if ok := store.RecordOnce("sess_c", "dev", "k2", "windsurf", "3.0"); !ok {
		t.Fatal("expected expired sess_c slot to accept fresh RecordOnce cleanly")
	}
	name, ver, ok := store.Get(context.Background(), "sess_c", "dev", "k2")
	if !ok || name != "windsurf" || ver != "3.0" {
		t.Fatalf("expected fresh post-expiry entry, got (%q, %q, %v)", name, ver, ok)
	}
}

func TestSessionClientStore_ColdMissRehydrationAndNegativeCache(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	backing := newSpyClientBackingStore()

	// Writer store records session -> persisted in backing store.
	writer := NewSessionClientStore(WithClientStoreClock(func() time.Time { return now }))
	writer.SetBackingStore(backing)
	if !writer.RecordOnce("sess_persist", "dev", "key-1", "claude-code", "1.5.0") {
		t.Fatal("expected RecordOnce to commit")
	}
	if backing.saves.Load() != 1 {
		t.Fatalf("expected 1 backing save, got %d", backing.saves.Load())
	}

	// Simulate daemon restart with fresh empty in-memory store sharing the backing store.
	reader := NewSessionClientStore(WithClientStoreClock(func() time.Time { return now }))
	reader.SetBackingStore(backing)

	// Unauthorized cold-miss lookup must fail closed and NOT extend LastSeen.
	if _, _, ok := reader.Get(context.Background(), "sess_persist", "dev", "wrong-key"); ok {
		t.Fatal("expected cold-miss ownership denial")
	}

	// Authorized lookup succeeds and caches in memory (no second DB lookup).
	name, ver, ok := reader.Get(context.Background(), "sess_persist", "dev", "key-1")
	if !ok || name != "claude-code" || ver != "1.5.0" {
		t.Fatalf("expected cold-miss rehydration, got (%q, %q, %v)", name, ver, ok)
	}
	name, ver, ok = reader.Get(context.Background(), "sess_persist", "dev", "key-1")
	if !ok || name != "claude-code" || ver != "1.5.0" {
		t.Fatalf("expected cached hit, got (%q, %q, %v)", name, ver, ok)
	}
	if backing.lookups.Load() != 1 {
		t.Fatalf("expected exactly 1 backing lookup after caching, got %d", backing.lookups.Load())
	}

	// Unknown session hits backing store once and is negative-cached for repeated calls.
	for i := 0; i < 3; i++ {
		if _, _, ok := reader.Get(context.Background(), "sess_missing", "dev", "key-1"); ok {
			t.Fatal("expected missing session miss")
		}
	}
	if backing.lookups.Load() != 2 {
		t.Fatalf("expected negative cache to bound backing lookups to 2, got %d", backing.lookups.Load())
	}

	// Recording sess_missing clears negative cache immediately.
	reader.RecordOnce("sess_missing", "dev", "key-1", "antigravity", "2.0")
	name, _, ok = reader.Get(context.Background(), "sess_missing", "dev", "key-1")
	if !ok || name != "antigravity" {
		t.Fatalf("expected RecordOnce to clear negative cache, got (%q, %v)", name, ok)
	}
}

func TestSessionClientStore_ConcurrentRace(t *testing.T) {
	store := NewSessionClientStore()
	store.SetBackingStore(newSpyClientBackingStore())

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sid := fmt.Sprintf("sess_%d", idx%4)
			store.RecordOnce(sid, "dev", "key-1", "antigravity", "1.0")
			store.Get(context.Background(), sid, "dev", "key-1")
			store.LookupBySessionID(context.Background(), sid)
			store.Cleanup(24 * time.Hour)
		}(i)
	}
	wg.Wait()
}

func TestSessionClientStore_ColdMissSingleflightAndTenantSymmetricIsolation(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	backing := newSpyClientBackingStore()
	backing.mu.Lock()
	backing.records["sess_sf_1"] = SessionClientRecord{
		SessionID:     "sess_sf_1",
		AgentName:     "dev",
		OwnerAPIKeyID: "key-1",
		ClientName:    "claude-code",
		ClientVersion: "1.2.3",
		LastSeen:      now,
	}
	backing.records["sess_unowned"] = SessionClientRecord{
		SessionID:     "sess_unowned",
		AgentName:     "dev",
		OwnerAPIKeyID: "",
		ClientName:    "anon-client",
		ClientVersion: "0.1",
		LastSeen:      now,
	}
	backing.mu.Unlock()

	store := NewSessionClientStore(
		WithClientStoreMaxEntries(1),
		WithClientStoreClock(func() time.Time { return now }),
	)
	store.SetBackingStore(backing)

	// Concurrency stampede: 24 simultaneous callers for cold sess_sf_1 must trigger only 1 backing lookup.
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			name, ver, ok := store.Get(context.Background(), "sess_sf_1", "dev", "key-1")
			if !ok || name != "claude-code" || ver != "1.2.3" {
				t.Errorf("unexpected singleflight Get result: (%q, %q, %v)", name, ver, ok)
			}
		}()
	}
	wg.Wait()
	if got := backing.lookups.Load(); got != 1 {
		t.Fatalf("expected singleflight to collapse 24 concurrent lookups into 1, got %d", got)
	}

	// Empty-owner persisted entry must reject callers asserting a non-empty key (symmetric check).
	// Also, maxEntries=1 holds sess_sf_1: unauthorized cold-miss must NOT evict sess_sf_1.
	if name, _, ok := store.Get(context.Background(), "sess_unowned", "dev", "key-1"); ok || name != "" {
		t.Fatalf("expected symmetric rejection for empty entry OwnerAPIKeyID vs key-1, got (%q, %v)", name, ok)
	}
	if name, _, ok := store.Get(context.Background(), "sess_sf_1", "dev", "key-1"); !ok || name != "claude-code" {
		t.Fatalf("expected legitimate entry sess_sf_1 not evicted by unauthorized cold probe, got (%q, %v)", name, ok)
	}
}
