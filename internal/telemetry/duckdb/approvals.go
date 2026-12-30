package duckdb

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/guard/hitltypes"
)

const (
	defaultMaxPendingApprovals = 4096
	maxStoredArgsBytes         = 64 * 1024
)

// ApprovalStoreOption customizes DuckDBApprovalStore behavior.
type ApprovalStoreOption func(*DuckDBApprovalStore)

// WithApprovalClock overrides the clock used for TTL and expiry evaluation (useful for tests).
func WithApprovalClock(fn func() time.Time) ApprovalStoreOption {
	return func(s *DuckDBApprovalStore) {
		if fn != nil {
			s.nowFn = fn
		}
	}
}

// WithMaxPendingApprovals caps the number of active cached approval records (fail-closed DoS guard).
func WithMaxPendingApprovals(limit int) ApprovalStoreOption {
	return func(s *DuckDBApprovalStore) {
		if limit > 0 {
			s.maxPending = limit
		}
	}
}

// WithApprovalGrantTTL overrides the TTL granted when an operator approves a pending request.
func WithApprovalGrantTTL(ttl time.Duration) ApprovalStoreOption {
	return func(s *DuckDBApprovalStore) {
		if ttl > 0 {
			s.grantTTL = ttl
		}
	}
}

// DuckDBApprovalStore persists deferred HITL approvals and single-use, payload-bound grants in DuckDB
// while maintaining an in-memory hot cache for zero-I/O checks on the common no-pending path.
// All DuckDB SQL calls execute outside s.mu so slow DB operations never stall concurrent sessions.
type DuckDBApprovalStore struct {
	db         *sql.DB
	nowFn      func() time.Time
	maxPending int
	grantTTL   time.Duration

	mu    sync.RWMutex
	byID  map[string]*hitltypes.ApprovalRecord
	byKey map[hitltypes.GrantKey]*hitltypes.ApprovalRecord
}

var _ hitltypes.ApprovalStore = (*DuckDBApprovalStore)(nil)

// NewApprovalStore creates and migrates a DuckDBApprovalStore sharing the provided *sql.DB pool,
// hydrating unexpired pending/approved/denied records into memory so grants survive restarts.
func NewApprovalStore(db *sql.DB, opts ...ApprovalStoreOption) (*DuckDBApprovalStore, error) {
	if db == nil {
		return nil, fmt.Errorf("duckdb approval store: db cannot be nil")
	}
	s := &DuckDBApprovalStore{
		db:         db,
		nowFn:      func() time.Time { return time.Now().UTC() },
		maxPending: defaultMaxPendingApprovals,
		grantTTL:   hitltypes.DefaultApprovalTTL,
		byID:       make(map[string]*hitltypes.ApprovalRecord),
		byKey:      make(map[hitltypes.GrantKey]*hitltypes.ApprovalRecord),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.Migrate(ctx); err != nil {
		return nil, err
	}
	if err := s.hydrate(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// Migrate creates the hitl_approvals table and applies additive schema upgrades if needed.
// Intentionally keeps only approval_id PRIMARY KEY because DuckDB ART raises duplicate-PK errors
// on UPDATE when a secondary index covers a mutated column.
func (s *DuckDBApprovalStore) Migrate(ctx context.Context) error {
	ddl := `
		CREATE TABLE IF NOT EXISTS hitl_approvals (
			approval_id VARCHAR PRIMARY KEY,
			session_id VARCHAR NOT NULL,
			owner_api_key_id VARCHAR DEFAULT '',
			agent_name VARCHAR NOT NULL,
			tool_name VARCHAR NOT NULL,
			args_hash VARCHAR NOT NULL,
			client_name VARCHAR,
			threat_domain VARCHAR,
			cwe VARCHAR DEFAULT '',
			matched_rules_json VARCHAR DEFAULT '[]',
			matched_cwes_json VARCHAR DEFAULT '[]',
			risk_score DOUBLE DEFAULT 0,
			decision_engine VARCHAR,
			status VARCHAR NOT NULL,
			created_at TIMESTAMP NOT NULL,
			expires_at TIMESTAMP NOT NULL,
			resolved_at TIMESTAMP,
			resolved_by VARCHAR,
			resolution_channel VARCHAR
		);
	`
	if _, err := s.db.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("migrate hitl_approvals table: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, `ALTER TABLE hitl_approvals ADD COLUMN IF NOT EXISTS owner_api_key_id VARCHAR DEFAULT ''`); err != nil {
		return fmt.Errorf("migrate hitl_approvals owner_api_key_id column: %w", err)
	}
	for _, stmt := range []struct {
		col string
		sql string
	}{
		{"cwe", `ALTER TABLE hitl_approvals ADD COLUMN IF NOT EXISTS cwe VARCHAR DEFAULT ''`},
		{"matched_rules_json", `ALTER TABLE hitl_approvals ADD COLUMN IF NOT EXISTS matched_rules_json VARCHAR DEFAULT '[]'`},
		{"matched_cwes_json", `ALTER TABLE hitl_approvals ADD COLUMN IF NOT EXISTS matched_cwes_json VARCHAR DEFAULT '[]'`},
	} {
		if _, err := s.db.ExecContext(ctx, stmt.sql); err != nil {
			return fmt.Errorf("migrate hitl_approvals %s column: %w", stmt.col, err)
		}
	}
	return nil
}

func (s *DuckDBApprovalStore) now() time.Time {
	return s.nowFn().UTC().Truncate(time.Microsecond)
}

func (s *DuckDBApprovalStore) hydrate(ctx context.Context) error {
	now := s.now()
	rows, err := s.db.QueryContext(ctx, `
		SELECT
			approval_id, session_id, COALESCE(owner_api_key_id, ''), agent_name, tool_name, args_hash,
			COALESCE(client_name, ''), COALESCE(threat_domain, ''),
			COALESCE(cwe, ''), COALESCE(matched_rules_json, '[]'), COALESCE(matched_cwes_json, '[]'),
			COALESCE(risk_score, 0), COALESCE(decision_engine, ''),
			status, created_at, expires_at, resolved_at,
			COALESCE(resolved_by, ''), COALESCE(resolution_channel, '')
		FROM hitl_approvals
		WHERE status IN ('pending', 'approved', 'denied') AND expires_at > ?
		ORDER BY created_at ASC
	`, now)
	if err != nil {
		return fmt.Errorf("hydrate hitl_approvals: %w", err)
	}
	defer rows.Close()

	hydrated := make([]*hitltypes.ApprovalRecord, 0)
	for rows.Next() {
		rec, scanErr := scanApprovalRow(rows)
		if scanErr != nil {
			return fmt.Errorf("scan hitl_approvals row: %w", scanErr)
		}
		hydrated = append(hydrated, rec)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate hitl_approvals rows: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rec := range hydrated {
		s.byID[rec.ApprovalID] = rec
		s.byKey[rec.GrantKey()] = rec
	}
	return nil
}

func scanApprovalRow(scanner interface{ Scan(dest ...any) error }) (*hitltypes.ApprovalRecord, error) {
	var (
		rec              hitltypes.ApprovalRecord
		matchedRulesJSON string
		matchedCWEsJSON  string
		statusStr        string
		resolvedAt       sql.NullTime
	)
	if err := scanner.Scan(
		&rec.ApprovalID,
		&rec.SessionID,
		&rec.OwnerAPIKeyID,
		&rec.AgentName,
		&rec.ToolName,
		&rec.ArgsHash,
		&rec.ClientName,
		&rec.ThreatDomain,
		&rec.CWE,
		&matchedRulesJSON,
		&matchedCWEsJSON,
		&rec.RiskScore,
		&rec.DecisionEngine,
		&statusStr,
		&rec.CreatedAt,
		&rec.ExpiresAt,
		&resolvedAt,
		&rec.ResolvedBy,
		&rec.ResolutionChannel,
	); err != nil {
		return nil, err
	}
	rec.MatchedRules = unmarshalStringSlice(matchedRulesJSON)
	rec.MatchedCWEs = unmarshalStringSlice(matchedCWEsJSON)
	rec.Status = hitltypes.ApprovalStatus(statusStr)
	rec.CreatedAt = rec.CreatedAt.UTC()
	rec.ExpiresAt = rec.ExpiresAt.UTC()
	if resolvedAt.Valid {
		t := resolvedAt.Time.UTC()
		rec.ResolvedAt = &t
	}
	return &rec, nil
}

func marshalStringSlice(items []string) string {
	if len(items) == 0 {
		return "[]"
	}
	b, err := json.Marshal(items)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func unmarshalStringSlice(raw string) []string {
	if raw == "" || raw == "[]" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil || len(out) == 0 {
		return nil
	}
	return out
}

func boundStoredArguments(args map[string]any) map[string]any {
	if len(args) == 0 {
		return nil
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return map[string]any{"_truncated": true, "_reason": "unserializable"}
	}
	if len(raw) > maxStoredArgsBytes {
		return map[string]any{
			"_truncated":  true,
			"_size_bytes": len(raw),
		}
	}
	return args
}

func (s *DuckDBApprovalStore) evictExpiredLocked(rec *hitltypes.ApprovalRecord, now time.Time) bool {
	if rec == nil || now.Before(rec.ExpiresAt) {
		return false
	}
	key := rec.GrantKey()
	if cur, ok := s.byKey[key]; ok && cur.ApprovalID == rec.ApprovalID {
		delete(s.byKey, key)
	}
	rec.Status = hitltypes.ApprovalStatusExpired
	delete(s.byID, rec.ApprovalID)
	return true
}

func (s *DuckDBApprovalStore) sweepExpiredLocked(now time.Time) []string {
	var expiredIDs []string
	for id, rec := range s.byID {
		if s.evictExpiredLocked(rec, now) {
			expiredIDs = append(expiredIDs, id)
		}
	}
	return expiredIDs
}

func (s *DuckDBApprovalStore) markExpiredDB(ctx context.Context, ids []string) {
	if len(ids) == 0 || s.db == nil {
		return
	}
	const chunkSize = 100
	for i := 0; i < len(ids); i += chunkSize {
		end := min(i+chunkSize, len(ids))
		chunk := ids[i:end]
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(chunk)), ",")
		args := make([]any, len(chunk))
		for j, id := range chunk {
			args[j] = id
		}
		query := fmt.Sprintf(`UPDATE hitl_approvals SET status = 'expired' WHERE approval_id IN (%s) AND status IN ('pending', 'approved', 'denied')`, placeholders)
		_, _ = s.db.ExecContext(ctx, query, args...)
	}
}

// PruneExpired removes all expired records from the in-memory cache and marks them expired in DuckDB.
func (s *DuckDBApprovalStore) PruneExpired(ctx context.Context) int {
	now := s.now()
	s.mu.Lock()
	expiredIDs := s.sweepExpiredLocked(now)
	s.mu.Unlock()
	if len(expiredIDs) > 0 {
		s.markExpiredDB(ctx, expiredIDs)
	}
	return len(expiredIDs)
}

// PendingCount returns the number of unexpired pending records currently held in memory.
func (s *DuckDBApprovalStore) PendingCount() int {
	now := s.now()
	s.mu.RLock()
	defer s.mu.RUnlock()
	count := 0
	for _, rec := range s.byID {
		if rec.Status == hitltypes.ApprovalStatusPending && now.Before(rec.ExpiresAt) {
			count++
		}
	}
	return count
}

// GetOrCreatePending reuses an active unexpired pending approval for the same GrantKey,
// preserves unexpired denied/approved decisions (preventing TOCTOU overwrites), enforces the
// capacity cap, and inserts a new pending record with the given TTL (defaulting to 5 minutes).
func (s *DuckDBApprovalStore) GetOrCreatePending(ctx context.Context, req *hitltypes.ApprovalRecord, ttl time.Duration) (*hitltypes.ApprovalRecord, bool, error) {
	if req == nil {
		return nil, false, errors.New("nil approval record")
	}
	if ttl <= 0 {
		ttl = hitltypes.DefaultApprovalTTL
	}
	now := s.now()
	agentName := cmp.Or(req.AgentName, "default")
	key := hitltypes.GrantKey{
		SessionID:     req.SessionID,
		OwnerAPIKeyID: req.OwnerAPIKeyID,
		AgentName:     agentName,
		ToolName:      req.ToolName,
		ArgsHash:      req.ArgsHash,
	}

	rec := req.Clone()
	rec.ApprovalID = cmp.Or(rec.ApprovalID, hitltypes.GenerateApprovalID())
	rec.AgentName = agentName
	rec.Arguments = boundStoredArguments(rec.Arguments)
	rec.Status = hitltypes.ApprovalStatusPending
	rec.CreatedAt = now
	rec.ExpiresAt = now.Add(ttl).UTC().Truncate(time.Microsecond)
	rec.ResolvedAt = nil
	rec.ResolvedBy = ""
	rec.ResolutionChannel = ""

	var expiredIDs []string

	s.mu.Lock()
	if existing, ok := s.byKey[key]; ok {
		if s.evictExpiredLocked(existing, now) {
			expiredIDs = append(expiredIDs, existing.ApprovalID)
		} else {
			switch existing.Status {
			case hitltypes.ApprovalStatusPending:
				cloned := existing.Clone()
				s.mu.Unlock()
				return cloned, true, nil
			case hitltypes.ApprovalStatusDenied:
				cloned := existing.Clone()
				s.mu.Unlock()
				return cloned, false, hitltypes.ErrHITLDenied
			case hitltypes.ApprovalStatusApproved:
				cloned := existing.Clone()
				s.mu.Unlock()
				return cloned, true, hitltypes.ErrApprovalAlreadyResolved
			default:
				// Replace terminal non-pending record cleanly without orphaning byID.
				delete(s.byID, existing.ApprovalID)
			}
		}
	}

	if s.maxPending > 0 && len(s.byID) >= s.maxPending {
		swept := s.sweepExpiredLocked(now)
		expiredIDs = append(expiredIDs, swept...)
		if len(s.byID) >= s.maxPending {
			s.mu.Unlock()
			s.markExpiredDB(ctx, expiredIDs)
			return nil, false, hitltypes.ErrApprovalStoreFull
		}
	}

	s.byID[rec.ApprovalID] = rec
	s.byKey[key] = rec
	s.mu.Unlock()

	if len(expiredIDs) > 0 {
		s.markExpiredDB(ctx, expiredIDs)
	}

	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO hitl_approvals (
			approval_id, session_id, owner_api_key_id, agent_name, tool_name, args_hash,
			client_name, threat_domain, cwe, matched_rules_json, matched_cwes_json,
			risk_score, decision_engine,
			status, created_at, expires_at, resolved_at, resolved_by, resolution_channel
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL)
	`,
		rec.ApprovalID,
		rec.SessionID,
		rec.OwnerAPIKeyID,
		rec.AgentName,
		rec.ToolName,
		rec.ArgsHash,
		nullableText(rec.ClientName),
		nullableText(rec.ThreatDomain),
		nullableText(rec.CWE),
		marshalStringSlice(rec.MatchedRules),
		marshalStringSlice(rec.MatchedCWEs),
		rec.RiskScore,
		nullableText(rec.DecisionEngine),
		string(rec.Status),
		rec.CreatedAt,
		rec.ExpiresAt,
	); err != nil {
		s.mu.Lock()
		if cur, ok := s.byID[rec.ApprovalID]; ok && cur == rec {
			delete(s.byID, rec.ApprovalID)
		}
		if cur, ok := s.byKey[key]; ok && cur == rec {
			delete(s.byKey, key)
		}
		s.mu.Unlock()
		return nil, false, fmt.Errorf("insert pending approval: %w", err)
	}

	return rec.Clone(), false, nil
}

// ConsumeGrant atomically transitions an unexpired approved grant for key to consumed.
// Returns (nil, false, nil) immediately under RLock when no grant is cached (Zero-I/O hot path).
func (s *DuckDBApprovalStore) ConsumeGrant(ctx context.Context, key hitltypes.GrantKey) (*hitltypes.ApprovalRecord, bool, error) {
	if key.AgentName == "" {
		key.AgentName = "default"
	}
	now := s.now()

	s.mu.RLock()
	rec, ok := s.byKey[key]
	if !ok || rec == nil {
		s.mu.RUnlock()
		return nil, false, nil
	}
	expired := !now.Before(rec.ExpiresAt)
	status := rec.Status
	s.mu.RUnlock()

	if !expired && status != hitltypes.ApprovalStatusApproved {
		return nil, false, nil
	}

	s.mu.Lock()
	rec, ok = s.byKey[key]
	if !ok || rec == nil {
		s.mu.Unlock()
		return nil, false, nil
	}
	if s.evictExpiredLocked(rec, now) {
		expiredID := rec.ApprovalID
		s.mu.Unlock()
		s.markExpiredDB(ctx, []string{expiredID})
		return nil, false, nil
	}
	if rec.Status != hitltypes.ApprovalStatusApproved {
		s.mu.Unlock()
		return nil, false, nil
	}

	approvalID := rec.ApprovalID
	claimed := rec.Clone()
	rec.Status = hitltypes.ApprovalStatusConsumed
	delete(s.byKey, key)
	delete(s.byID, approvalID)
	s.mu.Unlock()

	res, err := s.db.ExecContext(ctx, `
		UPDATE hitl_approvals
		SET status = 'consumed'
		WHERE approval_id = ? AND status = 'approved' AND expires_at > ?
	`, approvalID, now)
	if err != nil {
		return nil, false, fmt.Errorf("consume approval grant: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return nil, false, fmt.Errorf("consume approval grant rows affected: %w", err)
	}
	if affected != 1 {
		return nil, false, nil
	}

	claimed.Status = hitltypes.ApprovalStatusConsumed
	return claimed, true, nil
}

// CheckDenied checks whether an unexpired operator denial exists for key.
// Served strictly under RLock from memory on the common no-denial path.
func (s *DuckDBApprovalStore) CheckDenied(ctx context.Context, key hitltypes.GrantKey) (*hitltypes.ApprovalRecord, bool, error) {
	if key.AgentName == "" {
		key.AgentName = "default"
	}
	now := s.now()

	s.mu.RLock()
	rec, ok := s.byKey[key]
	if !ok || rec == nil {
		s.mu.RUnlock()
		return nil, false, nil
	}
	if now.Before(rec.ExpiresAt) {
		if rec.Status != hitltypes.ApprovalStatusDenied {
			s.mu.RUnlock()
			return nil, false, nil
		}
		cloned := rec.Clone()
		s.mu.RUnlock()
		return cloned, true, nil
	}
	s.mu.RUnlock()

	s.mu.Lock()
	rec, ok = s.byKey[key]
	if !ok || rec == nil {
		s.mu.Unlock()
		return nil, false, nil
	}
	if s.evictExpiredLocked(rec, now) {
		expiredID := rec.ApprovalID
		s.mu.Unlock()
		s.markExpiredDB(ctx, []string{expiredID})
		return nil, false, nil
	}
	if rec.Status != hitltypes.ApprovalStatusDenied {
		s.mu.Unlock()
		return nil, false, nil
	}
	cloned := rec.Clone()
	s.mu.Unlock()
	return cloned, true, nil
}

// ListPending returns all unexpired pending deferred approval requests ordered newest first.
func (s *DuckDBApprovalStore) ListPending(ctx context.Context) ([]*hitltypes.ApprovalRecord, error) {
	now := s.now()

	s.mu.Lock()
	expiredIDs := s.sweepExpiredLocked(now)
	out := make([]*hitltypes.ApprovalRecord, 0, len(s.byID))
	for _, rec := range s.byID {
		if rec.Status == hitltypes.ApprovalStatusPending {
			out = append(out, rec.Clone())
		}
	}
	s.mu.Unlock()

	if len(expiredIDs) > 0 {
		s.markExpiredDB(ctx, expiredIDs)
	}

	slices.SortFunc(out, func(a, b *hitltypes.ApprovalRecord) int {
		if a.CreatedAt.After(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.Before(b.CreatedAt) {
			return 1
		}
		return cmp.Compare(a.ApprovalID, b.ApprovalID)
	})
	return out, nil
}

// Resolve transitions a pending deferred approval record to approved or denied atomically.
// When approved, expires_at is refreshed to now + grantTTL so the operator gets a full grant window.
func (s *DuckDBApprovalStore) Resolve(ctx context.Context, approvalID string, approved bool, actorID, channel string) (*hitltypes.ApprovalRecord, error) {
	now := s.now()
	targetStatus := hitltypes.ApprovalStatusDenied
	if approved {
		targetStatus = hitltypes.ApprovalStatusApproved
	}
	actor := cmp.Or(actorID, "local-operator")
	ch := cmp.Or(channel, hitltypes.ChannelWebRestDeferred)

	s.mu.RLock()
	rec, ok := s.byID[approvalID]
	var status hitltypes.ApprovalStatus
	var expiresAt time.Time
	var grantKey hitltypes.GrantKey
	if ok && rec != nil {
		status = rec.Status
		expiresAt = rec.ExpiresAt
		grantKey = rec.GrantKey()
	}
	s.mu.RUnlock()

	if !ok {
		// Cold lookup in DuckDB outside lock so already-resolved/expired records return accurate 409 codes.
		row := s.db.QueryRowContext(ctx, `
			SELECT
				approval_id, session_id, COALESCE(owner_api_key_id, ''), agent_name, tool_name, args_hash,
				COALESCE(client_name, ''), COALESCE(threat_domain, ''),
				COALESCE(cwe, ''), COALESCE(matched_rules_json, '[]'), COALESCE(matched_cwes_json, '[]'),
				COALESCE(risk_score, 0), COALESCE(decision_engine, ''),
				status, created_at, expires_at, resolved_at,
				COALESCE(resolved_by, ''), COALESCE(resolution_channel, '')
			FROM hitl_approvals
			WHERE approval_id = ?
		`, approvalID)
		dbRec, err := scanApprovalRow(row)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, hitltypes.ErrApprovalNotFound
			}
			return nil, fmt.Errorf("lookup approval %q: %w", approvalID, err)
		}
		if dbRec.Status == hitltypes.ApprovalStatusExpired || !now.Before(dbRec.ExpiresAt) {
			if dbRec.Status == hitltypes.ApprovalStatusPending {
				s.markExpiredDB(ctx, []string{approvalID})
			}
			return nil, hitltypes.ErrApprovalExpired
		}
		if dbRec.Status != hitltypes.ApprovalStatusPending {
			return nil, hitltypes.ErrApprovalAlreadyResolved
		}
		rec = dbRec
		status = dbRec.Status
		expiresAt = dbRec.ExpiresAt
		grantKey = dbRec.GrantKey()

		s.mu.Lock()
		if existing, exists := s.byID[rec.ApprovalID]; exists {
			rec = existing
			status = existing.Status
			expiresAt = existing.ExpiresAt
		} else {
			s.byID[rec.ApprovalID] = rec
			s.byKey[grantKey] = rec
		}
		s.mu.Unlock()
	}

	if status != hitltypes.ApprovalStatusPending {
		return nil, hitltypes.ErrApprovalAlreadyResolved
	}
	if !now.Before(expiresAt) {
		s.mu.Lock()
		if cur, exists := s.byID[approvalID]; exists {
			s.evictExpiredLocked(cur, now)
		}
		s.mu.Unlock()
		s.markExpiredDB(ctx, []string{approvalID})
		return nil, hitltypes.ErrApprovalExpired
	}

	newExpiresAt := expiresAt
	if approved {
		grantTTL := s.grantTTL
		if grantTTL <= 0 {
			grantTTL = hitltypes.DefaultApprovalTTL
		}
		newExpiresAt = now.Add(grantTTL).UTC().Truncate(time.Microsecond)
	}

	res, err := s.db.ExecContext(ctx, `
		UPDATE hitl_approvals
		SET status = ?, resolved_at = ?, resolved_by = ?, resolution_channel = ?, expires_at = ?
		WHERE approval_id = ? AND status = 'pending' AND expires_at > ?
	`, string(targetStatus), now, actor, ch, newExpiresAt, approvalID, now)
	if err != nil {
		return nil, fmt.Errorf("resolve approval %q: %w", approvalID, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return nil, fmt.Errorf("resolve approval rows affected: %w", err)
	}
	if affected != 1 {
		return nil, hitltypes.ErrApprovalAlreadyResolved
	}

	resolvedCopy := now
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, exists := s.byID[approvalID]; exists && cur != nil {
		rec = cur
	}
	rec.Status = targetStatus
	rec.ResolvedAt = &resolvedCopy
	rec.ResolvedBy = actor
	rec.ResolutionChannel = ch
	rec.ExpiresAt = newExpiresAt
	s.byID[approvalID] = rec
	s.byKey[rec.GrantKey()] = rec
	return rec.Clone(), nil
}

// Close is a no-op because DuckDBApprovalStore shares the caller's *sql.DB pool.
func (s *DuckDBApprovalStore) Close() error {
	return nil
}
