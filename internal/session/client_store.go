package session

import (
	"container/list"
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultClientStoreMaxEntries   = 8192
	defaultClientStoreIdleTTL      = 24 * time.Hour
	defaultClientStoreNegativeTTL  = 5 * time.Minute
	defaultClientLastSeenThreshold = time.Minute
	defaultBackingLookupTimeout    = 2 * time.Second

	// defaultBackingLookupConcurrency caps simultaneous cold-miss backing-store reads across ALL sessions.
	// Singleflight only dedupes per session ID; without this cap N distinct unknown session IDs would fan out
	// into N concurrent database reads on the request path and starve the small shared DuckDB pool.
	defaultBackingLookupConcurrency = 2
)

var (
	// errBackingLookupSaturated is returned (fail-closed, never negative-cached) when every cold-miss
	// lookup slot is busy: saturation says nothing about whether the session exists.
	errBackingLookupSaturated = errors.New("session client backing lookup saturated")

	// errBackingLookupAborted is delivered to singleflight waiters when the leading lookup panicked.
	errBackingLookupAborted = errors.New("session client backing lookup aborted")
)

// SessionClientRecord stores the self-asserted MCP Client Identity and negotiated capabilities
// bound to one canonical MCP Session.
type SessionClientRecord struct {
	SessionID          string
	AgentName          string
	OwnerAPIKeyID      string
	ClientName         string
	ClientVersion      string
	ElicitationCapable bool
	LastSeen           time.Time
}

// ClientInfoBackingStore provides optional durable persistence and cold-miss lookup for SessionClientStore
// without coupling internal/session to any database package.
type ClientInfoBackingStore interface {
	SaveSessionClientInfo(rec SessionClientRecord)
	LookupSessionClientInfo(ctx context.Context, sessionID string) (SessionClientRecord, bool, error)
}

type clientStoreEntry struct {
	record       SessionClientRecord
	elem         *list.Element
	lastSeenNano atomic.Int64
}

func (e *clientStoreEntry) lastSeen() time.Time {
	if ns := e.lastSeenNano.Load(); ns != 0 {
		return time.Unix(0, ns).UTC()
	}
	return e.record.LastSeen
}

type negCacheEntry struct {
	ts   time.Time
	elem *list.Element
}

type clientLookupCall struct {
	done  chan struct{}
	rec   SessionClientRecord
	found bool
	err   error
}

// ClientStoreOption configures optional SessionClientStore behavior.
type ClientStoreOption func(*SessionClientStore)

// WithClientStoreMaxEntries overrides the maximum in-memory session capacity (default 8192).
func WithClientStoreMaxEntries(maxEntries int) ClientStoreOption {
	return func(s *SessionClientStore) {
		if maxEntries > 0 {
			s.maxEntries = maxEntries
		}
	}
}

// WithClientStoreIdleTTL overrides the idle expiration window (default 24h).
func WithClientStoreIdleTTL(ttl time.Duration) ClientStoreOption {
	return func(s *SessionClientStore) {
		if ttl > 0 {
			s.idleTTL = ttl
		}
	}
}

// WithClientStoreLookupConcurrency overrides the maximum number of simultaneous cold-miss backing-store
// lookups (default 2). Lookups beyond the limit fail closed immediately instead of queueing.
func WithClientStoreLookupConcurrency(n int) ClientStoreOption {
	return func(s *SessionClientStore) {
		if n > 0 {
			s.lookupSem = make(chan struct{}, n)
		}
	}
}

// WithClientStoreClock overrides the time source (intended for deterministic tests).
func WithClientStoreClock(now func() time.Time) ClientStoreOption {
	return func(s *SessionClientStore) {
		if now != nil {
			s.now = now
		}
	}
}

// SessionClientStore maintains a bounded, fail-closed, write-once mapping from canonical session_id
// to MCP Client Identity (client_name, client_version), optionally backed by async write-behind storage.
type SessionClientStore struct {
	mu           sync.RWMutex
	entries      map[string]*clientStoreEntry
	entryList    *list.List
	negCache     map[string]*negCacheEntry
	negList      *list.List
	inFlight     map[string]*clientLookupCall
	lookupSem    chan struct{}
	backingStore ClientInfoBackingStore
	maxEntries   int
	idleTTL      time.Duration
	negativeTTL  time.Duration
	now          func() time.Time
}

// NewSessionClientStore constructs a bounded SessionClientStore with safe production defaults.
func NewSessionClientStore(opts ...ClientStoreOption) *SessionClientStore {
	s := &SessionClientStore{
		entries:     make(map[string]*clientStoreEntry),
		entryList:   list.New(),
		negCache:    make(map[string]*negCacheEntry),
		negList:     list.New(),
		inFlight:    make(map[string]*clientLookupCall),
		lookupSem:   make(chan struct{}, defaultBackingLookupConcurrency),
		maxEntries:  defaultClientStoreMaxEntries,
		idleTTL:     defaultClientStoreIdleTTL,
		negativeTTL: defaultClientStoreNegativeTTL,
		now:         time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// SetBackingStore attaches or replaces the optional async persistence and cold-miss lookup store.
func (s *SessionClientStore) SetBackingStore(bs ClientInfoBackingStore) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.backingStore = bs
	s.mu.Unlock()
}

func clientOwnershipMatches(entry *SessionClientRecord, agentName, ownerAPIKeyID string) bool {
	if entry == nil {
		return false
	}
	if (entry.OwnerAPIKeyID != "" || ownerAPIKeyID != "") && entry.OwnerAPIKeyID != ownerAPIKeyID {
		return false
	}
	if entry.AgentName != "" && agentName != "" && !strings.EqualFold(entry.AgentName, agentName) {
		return false
	}
	return true
}

func (s *SessionClientStore) isExpiredLocked(ts, now time.Time) bool {
	return !ts.IsZero() && now.Sub(ts) > s.idleTTL
}

func (s *SessionClientStore) removeEntryLocked(sessionID string) {
	entry, ok := s.entries[sessionID]
	if !ok {
		return
	}
	if entry.elem != nil {
		s.entryList.Remove(entry.elem)
	}
	delete(s.entries, sessionID)
}

func (s *SessionClientStore) evictOldestEntryLocked() {
	back := s.entryList.Back()
	if back == nil {
		return
	}
	if sid, ok := back.Value.(string); ok {
		s.removeEntryLocked(sid)
	}
}

func (s *SessionClientStore) deleteNegLocked(sessionID string) {
	neg, ok := s.negCache[sessionID]
	if !ok {
		return
	}
	if neg.elem != nil {
		s.negList.Remove(neg.elem)
	}
	delete(s.negCache, sessionID)
}

func (s *SessionClientStore) putEntryLocked(rec SessionClientRecord, lastSeen time.Time) {
	if existing, ok := s.entries[rec.SessionID]; ok {
		existing.record = rec
		existing.record.LastSeen = lastSeen
		existing.lastSeenNano.Store(lastSeen.UnixNano())
		if existing.elem != nil {
			s.entryList.MoveToFront(existing.elem)
		}
		s.deleteNegLocked(rec.SessionID)
		return
	}
	if len(s.entries) >= s.maxEntries {
		s.evictOldestEntryLocked()
	}
	s.deleteNegLocked(rec.SessionID)
	entry := &clientStoreEntry{
		record: rec,
		elem:   s.entryList.PushFront(rec.SessionID),
	}
	entry.record.LastSeen = lastSeen
	entry.lastSeenNano.Store(lastSeen.UnixNano())
	s.entries[rec.SessionID] = entry
}

func (s *SessionClientStore) recordNegativeLocked(sessionID string, now time.Time) {
	if existing, ok := s.negCache[sessionID]; ok {
		existing.ts = now
		if existing.elem != nil {
			s.negList.MoveToFront(existing.elem)
		}
		return
	}
	if len(s.negCache) >= s.maxEntries {
		if back := s.negList.Back(); back != nil {
			if sid, ok := back.Value.(string); ok {
				s.deleteNegLocked(sid)
			}
		}
	}
	s.negCache[sessionID] = &negCacheEntry{
		ts:   now,
		elem: s.negList.PushFront(sessionID),
	}
}

func (s *SessionClientStore) touchEntry(sessionID string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[sessionID]
	if !ok || s.isExpiredLocked(entry.lastSeen(), now) {
		return
	}
	entry.lastSeenNano.Store(now.UnixNano())
	entry.record.LastSeen = now
	if entry.elem != nil {
		s.entryList.MoveToFront(entry.elem)
	}
}

// commitColdMissLocked stores the backing-store lookup result in s.entries or s.negCache.
// Caller must hold s.mu.
func (s *SessionClientStore) commitColdMissLocked(sessionID, agentName, ownerAPIKeyID string, enforceOwnership bool, rec SessionClientRecord, found bool) {
	now := s.now()
	if entry, ok := s.entries[sessionID]; ok && !s.isExpiredLocked(entry.lastSeen(), now) {
		return
	}
	if !found || (rec.ClientName == "" && !rec.ElicitationCapable) || s.isExpiredLocked(rec.LastSeen, now) {
		s.recordNegativeLocked(sessionID, now)
		return
	}

	recCopy := rec
	if recCopy.SessionID == "" {
		recCopy.SessionID = sessionID
	}
	if enforceOwnership && !clientOwnershipMatches(&recCopy, agentName, ownerAPIKeyID) {
		// Cache without refreshing LastSeen and never evict legitimate entries for unauthorized probes.
		if len(s.entries) < s.maxEntries {
			s.putEntryLocked(recCopy, recCopy.LastSeen)
		}
		return
	}
	s.putEntryLocked(recCopy, now)
}

// runColdMissLookup performs the leader's backing-store read and unconditionally publishes the outcome:
// on success, the cache entry is committed under the same lock that clears inFlight so concurrent callers
// never see an empty-cache + empty-inFlight gap; the deferred cleanup also releases waiters on panics.
//
// Guarantees:
//   - Waiters honor their own ctx: a waiter whose deadline expires returns ctx.Err() without waiting for the leader.
//   - The in-flight marker is always released, even if the backing store panics (the panic still propagates to
//     the leader's caller; waiters receive errBackingLookupAborted and treat it as a non-cached miss).
//   - At most defaultBackingLookupConcurrency lookups run at once across all sessions; extra ones fail closed
//     immediately (errBackingLookupSaturated) so the request path never queues behind the database.
func (s *SessionClientStore) runColdMissLookup(ctx context.Context, bs ClientInfoBackingStore, sessionID, agentName, ownerAPIKeyID string, enforceOwnership bool, call *clientLookupCall) {
	completed := false
	defer func() {
		if !completed {
			call.err = errBackingLookupAborted
		}
		s.mu.Lock()
		if completed && call.err == nil {
			s.commitColdMissLocked(sessionID, agentName, ownerAPIKeyID, enforceOwnership, call.rec, call.found)
		}
		delete(s.inFlight, sessionID)
		s.mu.Unlock()
		close(call.done)
	}()

	select {
	case s.lookupSem <- struct{}{}:
		defer func() { <-s.lookupSem }()
	default:
		call.err = errBackingLookupSaturated
		completed = true
		return
	}

	lookupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultBackingLookupTimeout)
	defer cancel()
	call.rec, call.found, call.err = bs.LookupSessionClientInfo(lookupCtx, sessionID)
	completed = true
}

// RecordOnce binds (clientName, clientVersion) to sessionID if no non-expired entry exists.
// Returns true only when a new attribution record was committed.
// Existing non-expired entries are never overwritten; authorized callers refresh LastSeen.
func (s *SessionClientStore) RecordOnce(sessionID, agentName, ownerAPIKeyID, clientName, clientVersion string) bool {
	return s.RecordOnceWithCapabilities(sessionID, agentName, ownerAPIKeyID, clientName, clientVersion, false)
}

// RecordOnceWithCapabilities binds client identity and negotiated MCP elicitation capability
// to sessionID once under (OwnerAPIKeyID, AgentName) ownership isolation.
func (s *SessionClientStore) RecordOnceWithCapabilities(sessionID, agentName, ownerAPIKeyID, clientName, clientVersion string, elicitationCapable bool) bool {
	if s == nil || sessionID == "" || (clientName == "" && !elicitationCapable) {
		return false
	}

	s.mu.Lock()
	now := s.now()
	if existing, ok := s.entries[sessionID]; ok {
		if s.isExpiredLocked(existing.lastSeen(), now) {
			s.removeEntryLocked(sessionID)
		} else {
			if !clientOwnershipMatches(&existing.record, agentName, ownerAPIKeyID) {
				s.mu.Unlock()
				return false
			}
			existing.lastSeenNano.Store(now.UnixNano())
			existing.record.LastSeen = now
			if existing.elem != nil {
				s.entryList.MoveToFront(existing.elem)
			}
			s.mu.Unlock()
			return false
		}
	}

	rec := SessionClientRecord{
		SessionID:          sessionID,
		AgentName:          agentName,
		OwnerAPIKeyID:      ownerAPIKeyID,
		ClientName:         clientName,
		ClientVersion:      clientVersion,
		ElicitationCapable: elicitationCapable,
		LastSeen:           now,
	}
	s.putEntryLocked(rec, now)
	bs := s.backingStore
	s.mu.Unlock()

	if bs != nil {
		bs.SaveSessionClientInfo(rec)
	}
	return true
}

// IsElicitationCapable reports whether the session negotiated capabilities.elicitation during initialize.
// Obeys (OwnerAPIKeyID, AgentName) isolation and cold-miss backing-store rehydration; never inspects clientInfo.name.
func (s *SessionClientStore) IsElicitationCapable(ctx context.Context, sessionID, agentName, ownerAPIKeyID string) bool {
	if s == nil || sessionID == "" || strings.HasPrefix(sessionID, "ephem_") {
		return false
	}
	rec, ok := s.getRecord(ctx, sessionID, agentName, ownerAPIKeyID, true)
	return ok && rec.ElicitationCapable
}

// Get retrieves the attributed (clientName, clientVersion) for sessionID, verifying fail-closed
// ownership and idle TTL. On cold cache miss, deduplicates backing-store queries via singleflight.
func (s *SessionClientStore) Get(ctx context.Context, sessionID, agentName, ownerAPIKeyID string) (string, string, bool) {
	rec, ok := s.getRecord(ctx, sessionID, agentName, ownerAPIKeyID, true)
	if !ok {
		return "", "", false
	}
	return rec.ClientName, rec.ClientVersion, true
}

// LookupBySessionID returns client attribution for an already-authorized internal session
// stream without tenant scoping; prefer Get whenever agent and API key identity are available.
func (s *SessionClientStore) LookupBySessionID(ctx context.Context, sessionID string) (string, string, bool) {
	rec, ok := s.getRecord(ctx, sessionID, "", "", false)
	if !ok {
		return "", "", false
	}
	return rec.ClientName, rec.ClientVersion, true
}

func (s *SessionClientStore) getRecord(ctx context.Context, sessionID, agentName, ownerAPIKeyID string, enforceOwnership bool) (SessionClientRecord, bool) {
	if s == nil || sessionID == "" {
		return SessionClientRecord{}, false
	}

	// Fast read path under RLock: avoids exclusive lock and atomic writes when recently seen.
	s.mu.RLock()
	now := s.now()
	if entry, ok := s.entries[sessionID]; ok {
		lastSeen := entry.lastSeen()
		if !s.isExpiredLocked(lastSeen, now) {
			if enforceOwnership && !clientOwnershipMatches(&entry.record, agentName, ownerAPIKeyID) {
				s.mu.RUnlock()
				return SessionClientRecord{}, false
			}
			rec := entry.record
			needsTouch := lastSeen.IsZero() || now.Sub(lastSeen) >= defaultClientLastSeenThreshold
			s.mu.RUnlock()
			if needsTouch {
				s.touchEntry(sessionID, now)
			}
			return rec, true
		}
	}
	if neg, negOK := s.negCache[sessionID]; negOK && now.Sub(neg.ts) <= s.negativeTTL {
		s.mu.RUnlock()
		return SessionClientRecord{}, false
	}
	s.mu.RUnlock()

	// Slow write path: evict expired markers and prepare backing-store cold miss.
	s.mu.Lock()
	now = s.now()
	if entry, ok := s.entries[sessionID]; ok {
		lastSeen := entry.lastSeen()
		if s.isExpiredLocked(lastSeen, now) {
			s.removeEntryLocked(sessionID)
		} else {
			if enforceOwnership && !clientOwnershipMatches(&entry.record, agentName, ownerAPIKeyID) {
				s.mu.Unlock()
				return SessionClientRecord{}, false
			}
			entry.lastSeenNano.Store(now.UnixNano())
			entry.record.LastSeen = now
			if entry.elem != nil {
				s.entryList.MoveToFront(entry.elem)
			}
			rec := entry.record
			s.mu.Unlock()
			return rec, true
		}
	}
	if neg, negOK := s.negCache[sessionID]; negOK {
		if now.Sub(neg.ts) <= s.negativeTTL {
			s.mu.Unlock()
			return SessionClientRecord{}, false
		}
		s.deleteNegLocked(sessionID)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	bs := s.backingStore
	if bs == nil {
		s.mu.Unlock()
		return SessionClientRecord{}, false
	}

	call, inflight := s.inFlight[sessionID]
	if inflight {
		s.mu.Unlock()
		select {
		case <-call.done:
		case <-ctx.Done():
			return SessionClientRecord{}, false
		}
		if call.err != nil {
			return SessionClientRecord{}, false
		}
	} else {
		call = &clientLookupCall{done: make(chan struct{})}
		s.inFlight[sessionID] = call
		s.mu.Unlock()

		s.runColdMissLookup(ctx, bs, sessionID, agentName, ownerAPIKeyID, enforceOwnership, call)
		if call.err != nil {
			return SessionClientRecord{}, false
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now = s.now()

	if entry, ok := s.entries[sessionID]; !ok || s.isExpiredLocked(entry.lastSeen(), now) {
		// Re-attempt commit if an authorized waiter arrives after an uncached unauthorized leader probe.
		s.commitColdMissLocked(sessionID, agentName, ownerAPIKeyID, enforceOwnership, call.rec, call.found)
	}
	if entry, ok := s.entries[sessionID]; ok && !s.isExpiredLocked(entry.lastSeen(), now) {
		if enforceOwnership && !clientOwnershipMatches(&entry.record, agentName, ownerAPIKeyID) {
			return SessionClientRecord{}, false
		}
		entry.lastSeenNano.Store(now.UnixNano())
		entry.record.LastSeen = now
		if entry.elem != nil {
			s.entryList.MoveToFront(entry.elem)
		}
		return entry.record, true
	}
	return SessionClientRecord{}, false
}

// Cleanup evicts expired session client entries and expired negative-cache markers.
func (s *SessionClientStore) Cleanup(maxAge time.Duration) int {
	if s == nil {
		return 0
	}
	if maxAge <= 0 {
		maxAge = s.idleTTL
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	removed := 0
	for sid, entry := range s.entries {
		lastSeen := entry.lastSeen()
		if !lastSeen.IsZero() && now.Sub(lastSeen) > maxAge {
			s.removeEntryLocked(sid)
			removed++
		}
	}
	for sid, neg := range s.negCache {
		if now.Sub(neg.ts) > s.negativeTTL {
			s.deleteNegLocked(sid)
		}
	}
	return removed
}

// Len returns the current number of active in-memory session client entries.
func (s *SessionClientStore) Len() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.entries)
}
