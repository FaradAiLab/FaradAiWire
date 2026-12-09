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

// scriptedClientBackingStore is a controllable ClientInfoBackingStore: individual sessions can block on a
// gate (to hold a lookup in flight) or panic, and every lookup announces itself on started.
type scriptedClientBackingStore struct {
	mu       sync.Mutex
	records  map[string]SessionClientRecord
	calls    map[string]int
	gates    map[string]chan struct{}
	panicFor map[string]bool
	started  chan string
}

func newScriptedClientBackingStore() *scriptedClientBackingStore {
	return &scriptedClientBackingStore{
		records:  make(map[string]SessionClientRecord),
		calls:    make(map[string]int),
		gates:    make(map[string]chan struct{}),
		panicFor: make(map[string]bool),
		started:  make(chan string, 64),
	}
}

func (s *scriptedClientBackingStore) SaveSessionClientInfo(SessionClientRecord) {}

func (s *scriptedClientBackingStore) LookupSessionClientInfo(_ context.Context, sessionID string) (SessionClientRecord, bool, error) {
	s.mu.Lock()
	s.calls[sessionID]++
	gate := s.gates[sessionID]
	shouldPanic := s.panicFor[sessionID]
	rec, ok := s.records[sessionID]
	s.mu.Unlock()

	s.started <- sessionID
	if gate != nil {
		<-gate
	}
	if shouldPanic {
		panic("scripted backing store failure")
	}
	return rec, ok, nil
}

func (s *scriptedClientBackingStore) callCount(sessionID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[sessionID]
}

func (s *scriptedClientBackingStore) setPanic(sessionID string, v bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.panicFor[sessionID] = v
}

func (s *scriptedClientBackingStore) addGate(sessionID string) (release func()) {
	gate := make(chan struct{})
	s.mu.Lock()
	s.gates[sessionID] = gate
	s.mu.Unlock()
	var once sync.Once
	return func() { once.Do(func() { close(gate) }) }
}

func TestSessionClientStore_ColdMissPanicDoesNotWedgeSession(t *testing.T) {
	backing := newScriptedClientBackingStore()
	backing.records["sess_panic"] = SessionClientRecord{
		SessionID: "sess_panic", AgentName: "dev", OwnerAPIKeyID: "key-1",
		ClientName: "claude-code", ClientVersion: "1.0", LastSeen: time.Now(),
	}
	backing.setPanic("sess_panic", true)

	store := NewSessionClientStore()
	store.SetBackingStore(backing)

	// The leader's lookup panics; the panic itself is expected to propagate to the caller.
	func() {
		defer func() { _ = recover() }()
		store.Get(context.Background(), "sess_panic", "dev", "key-1")
	}()

	// The in-flight marker must have been released: a later Get must neither hang nor be poisoned
	// into a negative-cached miss by the earlier panic.
	backing.setPanic("sess_panic", false)
	type result struct {
		name string
		ok   bool
	}
	done := make(chan result, 1)
	go func() {
		name, _, ok := store.Get(context.Background(), "sess_panic", "dev", "key-1")
		done <- result{name, ok}
	}()
	select {
	case res := <-done:
		if !res.ok || res.name != "claude-code" {
			t.Fatalf("expected recovery after backing-store panic, got (%q, %v)", res.name, res.ok)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("session wedged: in-flight lookup marker leaked after backing-store panic")
	}
}

func TestSessionClientStore_ColdMissWaiterHonorsContext(t *testing.T) {
	backing := newScriptedClientBackingStore()
	backing.records["sess_slow"] = SessionClientRecord{
		SessionID: "sess_slow", AgentName: "dev", OwnerAPIKeyID: "key-1",
		ClientName: "claude-code", ClientVersion: "1.0", LastSeen: time.Now(),
	}
	release := backing.addGate("sess_slow")
	t.Cleanup(release)

	store := NewSessionClientStore()
	store.SetBackingStore(backing)

	leaderDone := make(chan struct{})
	go func() {
		defer close(leaderDone)
		store.Get(context.Background(), "sess_slow", "dev", "key-1")
	}()
	select {
	case <-backing.started: // leader now owns the in-flight lookup
	case <-time.After(2 * time.Second):
		t.Fatal("leader never reached the backing store")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	waiterDone := make(chan bool, 1)
	go func() {
		_, _, ok := store.Get(ctx, "sess_slow", "dev", "key-1")
		waiterDone <- ok
	}()
	select {
	case ok := <-waiterDone:
		if ok {
			t.Fatal("expected a miss when the waiter's own context expires before the leader finishes")
		}
	case <-time.After(1 * time.Second):
		t.Fatal("waiter ignored its own context deadline while the leader lookup was in flight")
	}

	release()
	select {
	case <-leaderDone:
	case <-time.After(2 * time.Second):
		t.Fatal("leader did not finish after release")
	}
	if name, _, ok := store.Get(context.Background(), "sess_slow", "dev", "key-1"); !ok || name != "claude-code" {
		t.Fatalf("expected leader to have populated the cache, got (%q, %v)", name, ok)
	}
}

func TestSessionClientStore_ColdMissConcurrencyIsBoundedAndSaturationIsNotNegativeCached(t *testing.T) {
	backing := newScriptedClientBackingStore()
	for _, sid := range []string{"sess_a", "sess_b"} {
		backing.records[sid] = SessionClientRecord{
			SessionID: sid, AgentName: "dev", OwnerAPIKeyID: "key-1",
			ClientName: "claude-code", ClientVersion: "1.0", LastSeen: time.Now(),
		}
	}
	release := backing.addGate("sess_a")
	t.Cleanup(release)

	store := NewSessionClientStore(WithClientStoreLookupConcurrency(1))
	store.SetBackingStore(backing)

	leaderDone := make(chan struct{})
	go func() {
		defer close(leaderDone)
		store.Get(context.Background(), "sess_a", "dev", "key-1")
	}()
	select {
	case <-backing.started:
	case <-time.After(2 * time.Second):
		t.Fatal("first lookup never reached the backing store")
	}

	// The only lookup slot is held by sess_a: a different session must fail closed immediately,
	// without touching the backing store (no unbounded fan-out onto the DB pool in the request path).
	missDone := make(chan bool, 1)
	go func() {
		_, _, ok := store.Get(context.Background(), "sess_b", "dev", "key-1")
		missDone <- ok
	}()
	select {
	case ok := <-missDone:
		if ok {
			t.Fatal("expected a fail-closed miss while the lookup slot is saturated")
		}
	case <-time.After(1 * time.Second):
		t.Fatal("saturated cold-miss lookup blocked instead of failing closed immediately")
	}
	if got := backing.callCount("sess_b"); got != 0 {
		t.Fatalf("expected no backing lookup for sess_b while saturated, got %d", got)
	}

	// Saturation is not evidence that the session is unknown: it must not be negative-cached.
	release()
	<-leaderDone
	if name, _, ok := store.Get(context.Background(), "sess_b", "dev", "key-1"); !ok || name != "claude-code" {
		t.Fatalf("saturation miss was negative-cached; expected rehydration after slot freed, got (%q, %v)", name, ok)
	}
}
