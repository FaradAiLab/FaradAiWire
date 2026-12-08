package session

import (
	"container/list"
	"context"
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
)

// SessionClientRecord stores the self-asserted MCP Client Identity bound to one canonical MCP Session.
type SessionClientRecord struct {
	SessionID     string
	AgentName     string
	OwnerAPIKeyID string
	ClientName    string
	ClientVersion string
	LastSeen      time.Time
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

// lookupColdMiss executes at most one concurrent backing-store query per sessionID using singleflight
// deduplication and a bounded detached context so one caller cancellation does not abort waiters.
func (s *SessionClientStore) lookupColdMiss(ctx context.Context, bs ClientInfoBackingStore, sessionID string) (SessionClientRecord, bool, error) {
	s.mu.Lock()
	if call, inflight := s.inFlight[sessionID]; inflight {
		s.mu.Unlock()
		<-call.done
		return call.rec, call.found, call.err
	}
	call := &clientLookupCall{done: make(chan struct{})}
	s.inFlight[sessionID] = call
	s.mu.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}
	lookupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultBackingLookupTimeout)
	call.rec, call.found, call.err = bs.LookupSessionClientInfo(lookupCtx, sessionID)
	cancel()

	s.mu.Lock()
	delete(s.inFlight, sessionID)
	s.mu.Unlock()
	close(call.done)

	return call.rec, call.found, call.err
}

// RecordOnce binds (clientName, clientVersion) to sessionID if no non-expired entry exists.
// Returns true only when a new attribution record was committed.
// Existing non-expired entries are never overwritten; authorized callers refresh LastSeen.
func (s *SessionClientStore) RecordOnce(sessionID, agentName, ownerAPIKeyID, clientName, clientVersion string) bool {
	if s == nil || sessionID == "" || clientName == "" {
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
		SessionID:     sessionID,
		AgentName:     agentName,
		OwnerAPIKeyID: ownerAPIKeyID,
		ClientName:    clientName,
		ClientVersion: clientVersion,
		LastSeen:      now,
	}
	s.putEntryLocked(rec, now)
	bs := s.backingStore
	s.mu.Unlock()

	if bs != nil {
		bs.SaveSessionClientInfo(rec)
	}
	return true
}

// Get retrieves the attributed (clientName, clientVersion) for sessionID, verifying fail-closed
// ownership and idle TTL. On cold cache miss, deduplicates backing-store queries via singleflight.
func (s *SessionClientStore) Get(ctx context.Context, sessionID, agentName, ownerAPIKeyID string) (string, string, bool) {
	return s.get(ctx, sessionID, agentName, ownerAPIKeyID, true)
}

// LookupBySessionID returns client attribution for an already-authorized internal session
// stream without tenant scoping; prefer Get whenever agent and API key identity are available.
func (s *SessionClientStore) LookupBySessionID(ctx context.Context, sessionID string) (string, string, bool) {
	return s.get(ctx, sessionID, "", "", false)
}

func (s *SessionClientStore) get(ctx context.Context, sessionID, agentName, ownerAPIKeyID string, enforceOwnership bool) (string, string, bool) {
	if s == nil || sessionID == "" {
		return "", "", false
	}

	// Fast read path under RLock: avoids exclusive lock and atomic writes when recently seen.
	s.mu.RLock()
	now := s.now()
	if entry, ok := s.entries[sessionID]; ok {
		lastSeen := entry.lastSeen()
		if !s.isExpiredLocked(lastSeen, now) {
			if enforceOwnership && !clientOwnershipMatches(&entry.record, agentName, ownerAPIKeyID) {
				s.mu.RUnlock()
				return "", "", false
			}
			name, ver := entry.record.ClientName, entry.record.ClientVersion
			needsTouch := lastSeen.IsZero() || now.Sub(lastSeen) >= defaultClientLastSeenThreshold
			s.mu.RUnlock()
			if needsTouch {
				s.touchEntry(sessionID, now)
			}
			return name, ver, true
		}
	}
	if neg, negOK := s.negCache[sessionID]; negOK && now.Sub(neg.ts) <= s.negativeTTL {
		s.mu.RUnlock()
		return "", "", false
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
				return "", "", false
			}
			entry.lastSeenNano.Store(now.UnixNano())
			entry.record.LastSeen = now
			if entry.elem != nil {
				s.entryList.MoveToFront(entry.elem)
			}
			name, ver := entry.record.ClientName, entry.record.ClientVersion
			s.mu.Unlock()
			return name, ver, true
		}
	}
	if neg, negOK := s.negCache[sessionID]; negOK {
		if now.Sub(neg.ts) <= s.negativeTTL {
			s.mu.Unlock()
			return "", "", false
		}
		s.deleteNegLocked(sessionID)
	}
	bs := s.backingStore
	s.mu.Unlock()

	if bs == nil {
		return "", "", false
	}

	rec, found, err := s.lookupColdMiss(ctx, bs, sessionID)
	if err != nil {
		return "", "", false
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now = s.now()

	// Re-check in case another goroutine populated or recorded the entry while unlocked.
	if entry, ok := s.entries[sessionID]; ok && !s.isExpiredLocked(entry.lastSeen(), now) {
		if enforceOwnership && !clientOwnershipMatches(&entry.record, agentName, ownerAPIKeyID) {
			return "", "", false
		}
		entry.lastSeenNano.Store(now.UnixNano())
		entry.record.LastSeen = now
		if entry.elem != nil {
			s.entryList.MoveToFront(entry.elem)
		}
		return entry.record.ClientName, entry.record.ClientVersion, true
	}

	if !found || rec.ClientName == "" || s.isExpiredLocked(rec.LastSeen, now) {
		s.recordNegativeLocked(sessionID, now)
		return "", "", false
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
		return "", "", false
	}

	s.putEntryLocked(recCopy, now)
	return recCopy.ClientName, recCopy.ClientVersion, true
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
