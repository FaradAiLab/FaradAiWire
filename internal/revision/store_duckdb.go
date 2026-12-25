package revision

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Store defines the persistence contract for Tool Source Revisions, scan reports, and revoked digests.
type Store interface {
	Migrate(ctx context.Context) error
	NextSeqNum(ctx context.Context, toolSourceID string) (int, error)
	CreateRevision(ctx context.Context, rev *ToolSourceRevision) error
	GetRevision(ctx context.Context, toolSourceID, revisionID string) (*ToolSourceRevision, error)
	GetActiveRevision(ctx context.Context, toolSourceID string) (*ToolSourceRevision, error)
	ListRevisions(ctx context.Context, toolSourceID string) ([]*ToolSourceRevision, error)
	ListAllActiveRevisions(ctx context.Context) ([]*ToolSourceRevision, error)
	UpdateRevisionState(ctx context.Context, toolSourceID, revisionID string, state RevisionState, actorID, reason string) error
	UpdateRevisionContract(ctx context.Context, toolSourceID, revisionID, contractDigest, toolsetDigest, protocolVersion string, toolsJSON []json.RawMessage) error
	ActivateRevision(ctx context.Context, toolSourceID, revisionID, actorID, reason string) (prevActiveID string, err error)
	SaveScanReport(ctx context.Context, report *ScanReport) error
	ListScanReports(ctx context.Context, toolSourceID, revisionID string) ([]ScanReport, error)
	InsertRevokedDigest(ctx context.Context, rec RevokedDigest) error
	IsDigestRevoked(ctx context.Context, toolSourceID, digest string) (bool, error)
	ListRevokedDigests(ctx context.Context, toolSourceID string) ([]RevokedDigest, error)
}

// DuckDBStore implements Store backed by the shared wire.duckdb *sql.DB connection pool.
type DuckDBStore struct {
	db *sql.DB
	mu sync.Mutex
}

var _ Store = (*DuckDBStore)(nil)

// NewDuckDBStore wraps an existing *sql.DB pool for revision persistence.
func NewDuckDBStore(db *sql.DB) *DuckDBStore {
	return &DuckDBStore{db: db}
}

// Migrate idempotently creates the Phase 2 revision tables in DuckDB.
func (s *DuckDBStore) Migrate(ctx context.Context) error {
	if s == nil || s.db == nil {
		return errors.New("duckdb connection is nil")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	stmts := []string{
		`CREATE TABLE IF NOT EXISTS tool_source_revisions (
			tool_source_id VARCHAR NOT NULL,
			revision_id VARCHAR NOT NULL,
			seq_num INTEGER NOT NULL,
			state VARCHAR NOT NULL,
			contract_digest VARCHAR NOT NULL DEFAULT '',
			toolset_digest VARCHAR NOT NULL DEFAULT '',
			protocol_version VARCHAR NOT NULL DEFAULT '',
			artifact_kind VARCHAR NOT NULL DEFAULT 'remote',
			package_name VARCHAR NOT NULL DEFAULT '',
			pinned_version VARCHAR NOT NULL DEFAULT '',
			artifact_digest VARCHAR NOT NULL DEFAULT '',
			artifact_dir VARCHAR NOT NULL DEFAULT '',
			resolved_entrypoint VARCHAR NOT NULL DEFAULT '',
			launch_spec_json VARCHAR NOT NULL DEFAULT '',
			raw_tools_json VARCHAR NOT NULL DEFAULT '[]',
			binary_inventory_json VARCHAR NOT NULL DEFAULT '[]',
			created_at TIMESTAMP NOT NULL,
			promoted_at TIMESTAMP,
			archived_at TIMESTAMP,
			revoked_at TIMESTAMP,
			actor_id VARCHAR NOT NULL DEFAULT '',
			reason VARCHAR NOT NULL DEFAULT '',
			PRIMARY KEY (tool_source_id, revision_id)
		)`,
		`CREATE TABLE IF NOT EXISTS tool_source_scan_reports (
			id VARCHAR PRIMARY KEY,
			tool_source_id VARCHAR NOT NULL,
			revision_id VARCHAR NOT NULL,
			phase VARCHAR NOT NULL,
			verdict VARCHAR NOT NULL,
			l2_status VARCHAR NOT NULL DEFAULT '',
			findings_json VARCHAR NOT NULL DEFAULT '[]',
			binary_inventory_json VARCHAR NOT NULL DEFAULT '[]',
			diff_json VARCHAR NOT NULL DEFAULT '{}',
			scanned_at TIMESTAMP NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS revoked_revision_digests (
			tool_source_id VARCHAR NOT NULL,
			digest VARCHAR NOT NULL,
			digest_type VARCHAR NOT NULL,
			revoked_at TIMESTAMP NOT NULL,
			revoked_by VARCHAR NOT NULL DEFAULT '',
			reason VARCHAR NOT NULL DEFAULT '',
			PRIMARY KEY (tool_source_id, digest, digest_type)
		)`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("migrate revision tables: %w", err)
		}
	}
	return nil
}

func (s *DuckDBStore) NextSeqNum(ctx context.Context, toolSourceID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var maxSeq sql.NullInt64
	err := s.db.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(seq_num), 0) FROM tool_source_revisions WHERE tool_source_id = ?`,
		toolSourceID,
	).Scan(&maxSeq)
	if err != nil {
		return 0, err
	}
	return int(maxSeq.Int64) + 1, nil
}

func (s *DuckDBStore) CreateRevision(ctx context.Context, rev *ToolSourceRevision) error {
	if rev == nil {
		return errors.New("revision cannot be nil")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if rev.CreatedAt.IsZero() {
		rev.CreatedAt = time.Now().UTC()
	}
	launchJSON := ""
	if rev.LaunchSpec != nil {
		b, err := json.Marshal(rev.LaunchSpec)
		if err != nil {
			return fmt.Errorf("marshal launch spec: %w", err)
		}
		launchJSON = string(b)
	}
	toolsJSON := "[]"
	if len(rev.ToolsJSON) > 0 {
		b, err := json.Marshal(rev.ToolsJSON)
		if err != nil {
			return fmt.Errorf("marshal tools_json: %w", err)
		}
		toolsJSON = string(b)
	}
	binJSON := "[]"
	if len(rev.BinaryInventory) > 0 {
		b, err := json.Marshal(rev.BinaryInventory)
		if err != nil {
			return fmt.Errorf("marshal binary_inventory: %w", err)
		}
		binJSON = string(b)
	}

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO tool_source_revisions (
			tool_source_id, revision_id, seq_num, state,
			contract_digest, toolset_digest, protocol_version,
			artifact_kind, package_name, pinned_version,
			artifact_digest, artifact_dir, resolved_entrypoint,
			launch_spec_json, raw_tools_json, binary_inventory_json,
			created_at, promoted_at, archived_at, revoked_at, actor_id, reason
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		rev.ToolSourceID, rev.RevisionID, rev.SeqNum, string(rev.State),
		rev.ContractDigest, rev.ToolsetDigest, rev.ProtocolVersion,
		rev.ArtifactKind, rev.PackageName, rev.PinnedVersion,
		rev.ArtifactDigest, rev.ArtifactDir, rev.ResolvedEntrypoint,
		launchJSON, toolsJSON, binJSON,
		rev.CreatedAt.UTC(), rev.PromotedAt, rev.ArchivedAt, rev.RevokedAt,
		rev.ActorID, rev.Reason,
	)
	if err != nil {
		return fmt.Errorf("insert tool_source_revision: %w", err)
	}
	return nil
}

const selectRevisionCols = `
	tool_source_id, revision_id, seq_num, state,
	contract_digest, toolset_digest, protocol_version,
	artifact_kind, package_name, pinned_version,
	artifact_digest, artifact_dir, resolved_entrypoint,
	launch_spec_json, raw_tools_json, binary_inventory_json,
	created_at, promoted_at, archived_at, revoked_at, actor_id, reason
`

func scanRevisionRow(scanner interface{ Scan(dest ...any) error }) (*ToolSourceRevision, error) {
	var (
		rev        ToolSourceRevision
		stateStr   string
		launchJSON string
		toolsJSON  string
		binJSON    string
		promotedAt sql.NullTime
		archivedAt sql.NullTime
		revokedAt  sql.NullTime
	)
	err := scanner.Scan(
		&rev.ToolSourceID, &rev.RevisionID, &rev.SeqNum, &stateStr,
		&rev.ContractDigest, &rev.ToolsetDigest, &rev.ProtocolVersion,
		&rev.ArtifactKind, &rev.PackageName, &rev.PinnedVersion,
		&rev.ArtifactDigest, &rev.ArtifactDir, &rev.ResolvedEntrypoint,
		&launchJSON, &toolsJSON, &binJSON,
		&rev.CreatedAt, &promotedAt, &archivedAt, &revokedAt,
		&rev.ActorID, &rev.Reason,
	)
	if err != nil {
		return nil, err
	}
	rev.State = RevisionState(stateStr)
	if promotedAt.Valid {
		t := promotedAt.Time.UTC()
		rev.PromotedAt = &t
	}
	if archivedAt.Valid {
		t := archivedAt.Time.UTC()
		rev.ArchivedAt = &t
	}
	if revokedAt.Valid {
		t := revokedAt.Time.UTC()
		rev.RevokedAt = &t
	}
	if strings.TrimSpace(launchJSON) != "" {
		var ls LaunchSpec
		if err := json.Unmarshal([]byte(launchJSON), &ls); err == nil {
			rev.LaunchSpec = &ls
		}
	}
	if strings.TrimSpace(toolsJSON) != "" {
		_ = json.Unmarshal([]byte(toolsJSON), &rev.ToolsJSON)
	}
	if strings.TrimSpace(binJSON) != "" {
		_ = json.Unmarshal([]byte(binJSON), &rev.BinaryInventory)
	}
	return &rev, nil
}

func (s *DuckDBStore) GetRevision(ctx context.Context, toolSourceID, revisionID string) (*ToolSourceRevision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row := s.db.QueryRowContext(ctx,
		`SELECT `+selectRevisionCols+` FROM tool_source_revisions WHERE tool_source_id = ? AND revision_id = ?`,
		toolSourceID, revisionID,
	)
	rev, err := scanRevisionRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRevisionNotFound
	}
	return rev, err
}

func (s *DuckDBStore) GetActiveRevision(ctx context.Context, toolSourceID string) (*ToolSourceRevision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row := s.db.QueryRowContext(ctx,
		`SELECT `+selectRevisionCols+` FROM tool_source_revisions WHERE tool_source_id = ? AND state = 'active' ORDER BY seq_num DESC LIMIT 1`,
		toolSourceID,
	)
	rev, err := scanRevisionRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRevisionNotFound
	}
	return rev, err
}

func (s *DuckDBStore) ListRevisions(ctx context.Context, toolSourceID string) ([]*ToolSourceRevision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+selectRevisionCols+` FROM tool_source_revisions WHERE tool_source_id = ? ORDER BY seq_num DESC`,
		toolSourceID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []*ToolSourceRevision
	for rows.Next() {
		rev, err := scanRevisionRow(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, rev)
	}
	return list, rows.Err()
}

func (s *DuckDBStore) ListAllActiveRevisions(ctx context.Context) ([]*ToolSourceRevision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+selectRevisionCols+` FROM tool_source_revisions WHERE state = 'active' ORDER BY tool_source_id ASC, seq_num DESC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []*ToolSourceRevision
	for rows.Next() {
		rev, err := scanRevisionRow(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, rev)
	}
	return list, rows.Err()
}

func (s *DuckDBStore) UpdateRevisionState(ctx context.Context, toolSourceID, revisionID string, state RevisionState, actorID, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	var (
		res sql.Result
		err error
	)
	switch state {
	case StateActive:
		res, err = s.db.ExecContext(ctx,
			`UPDATE tool_source_revisions SET state = ?, promoted_at = ?, actor_id = ?, reason = ? WHERE tool_source_id = ? AND revision_id = ?`,
			string(state), now, actorID, reason, toolSourceID, revisionID,
		)
	case StateArchived:
		res, err = s.db.ExecContext(ctx,
			`UPDATE tool_source_revisions SET state = ?, archived_at = ?, actor_id = ?, reason = ? WHERE tool_source_id = ? AND revision_id = ?`,
			string(state), now, actorID, reason, toolSourceID, revisionID,
		)
	case StateRevoked:
		res, err = s.db.ExecContext(ctx,
			`UPDATE tool_source_revisions SET state = ?, revoked_at = ?, actor_id = ?, reason = ? WHERE tool_source_id = ? AND revision_id = ?`,
			string(state), now, actorID, reason, toolSourceID, revisionID,
		)
	default:
		res, err = s.db.ExecContext(ctx,
			`UPDATE tool_source_revisions SET state = ?, actor_id = ?, reason = ? WHERE tool_source_id = ? AND revision_id = ?`,
			string(state), actorID, reason, toolSourceID, revisionID,
		)
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrRevisionNotFound
	}
	return nil
}

func (s *DuckDBStore) UpdateRevisionContract(ctx context.Context, toolSourceID, revisionID, contractDigest, toolsetDigest, protocolVersion string, toolsJSON []json.RawMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rawStr := "[]"
	if len(toolsJSON) > 0 {
		b, err := json.Marshal(toolsJSON)
		if err != nil {
			return err
		}
		rawStr = string(b)
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE tool_source_revisions SET contract_digest = ?, toolset_digest = ?, protocol_version = ?, raw_tools_json = ? WHERE tool_source_id = ? AND revision_id = ?`,
		contractDigest, toolsetDigest, protocolVersion, rawStr, toolSourceID, revisionID,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrRevisionNotFound
	}
	return nil
}

// ActivateRevision atomically demotes any currently active revision for toolSourceID to archived
// and promotes revisionID to active within a single DuckDB transaction.
func (s *DuckDBStore) ActivateRevision(ctx context.Context, toolSourceID, revisionID, actorID, reason string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("begin activate transaction: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	var prevActiveID string
	_ = tx.QueryRowContext(ctx,
		`SELECT revision_id FROM tool_source_revisions WHERE tool_source_id = ? AND state = 'active' LIMIT 1`,
		toolSourceID,
	).Scan(&prevActiveID)

	now := time.Now().UTC()
	if prevActiveID != "" && prevActiveID != revisionID {
		if _, err = tx.ExecContext(ctx,
			`UPDATE tool_source_revisions SET state = 'archived', archived_at = ? WHERE tool_source_id = ? AND revision_id = ?`,
			now, toolSourceID, prevActiveID,
		); err != nil {
			return "", fmt.Errorf("demote active revision: %w", err)
		}
	}

	res, execErr := tx.ExecContext(ctx,
		`UPDATE tool_source_revisions SET state = 'active', promoted_at = ?, actor_id = ?, reason = ? WHERE tool_source_id = ? AND revision_id = ?`,
		now, actorID, reason, toolSourceID, revisionID,
	)
	if execErr != nil {
		err = execErr
		return "", fmt.Errorf("activate target revision: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		err = ErrRevisionNotFound
		return "", ErrRevisionNotFound
	}

	if err = tx.Commit(); err != nil {
		return "", fmt.Errorf("commit activate transaction: %w", err)
	}
	return prevActiveID, nil
}

func (s *DuckDBStore) SaveScanReport(ctx context.Context, report *ScanReport) error {
	if report == nil {
		return errors.New("scan report cannot be nil")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if report.ScannedAt.IsZero() {
		report.ScannedAt = time.Now().UTC()
	}
	if report.ID == "" {
		report.ID = fmt.Sprintf("scan-%s-%d", report.RevisionID, report.ScannedAt.UnixNano())
	}
	findings := string(report.FindingsJSON)
	if findings == "" {
		findings = "[]"
	}
	bins := string(report.BinaryInventoryJSON)
	if bins == "" {
		bins = "[]"
	}
	diff := string(report.DiffJSON)
	if diff == "" {
		diff = "{}"
	}

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO tool_source_scan_reports (
			id, tool_source_id, revision_id, phase, verdict, l2_status,
			findings_json, binary_inventory_json, diff_json, scanned_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		report.ID, report.ToolSourceID, report.RevisionID, report.Phase, report.Verdict,
		report.L2Status, findings, bins, diff, report.ScannedAt.UTC(),
	)
	return err
}

func (s *DuckDBStore) ListScanReports(ctx context.Context, toolSourceID, revisionID string) ([]ScanReport, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rows, err := s.db.QueryContext(ctx, `
		SELECT id, tool_source_id, revision_id, phase, verdict, l2_status,
		       findings_json, binary_inventory_json, diff_json, scanned_at
		FROM tool_source_scan_reports
		WHERE tool_source_id = ? AND revision_id = ?
		ORDER BY scanned_at DESC
	`, toolSourceID, revisionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var reports []ScanReport
	for rows.Next() {
		var (
			r           ScanReport
			findingsStr string
			binStr      string
			diffStr     string
		)
		if err := rows.Scan(
			&r.ID, &r.ToolSourceID, &r.RevisionID, &r.Phase, &r.Verdict, &r.L2Status,
			&findingsStr, &binStr, &diffStr, &r.ScannedAt,
		); err != nil {
			return nil, err
		}
		r.FindingsJSON = json.RawMessage(findingsStr)
		r.BinaryInventoryJSON = json.RawMessage(binStr)
		r.DiffJSON = json.RawMessage(diffStr)
		reports = append(reports, r)
	}
	return reports, rows.Err()
}

func (s *DuckDBStore) InsertRevokedDigest(ctx context.Context, rec RevokedDigest) error {
	if strings.TrimSpace(rec.Digest) == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec.RevokedAt.IsZero() {
		rec.RevokedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO revoked_revision_digests (tool_source_id, digest, digest_type, revoked_at, revoked_by, reason)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (tool_source_id, digest, digest_type) DO NOTHING
	`, rec.ToolSourceID, rec.Digest, rec.DigestType, rec.RevokedAt.UTC(), rec.RevokedBy, rec.Reason)
	return err
}

func (s *DuckDBStore) IsDigestRevoked(ctx context.Context, toolSourceID, digest string) (bool, error) {
	if strings.TrimSpace(digest) == "" {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var count int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(1) FROM revoked_revision_digests WHERE tool_source_id = ? AND digest = ?`,
		toolSourceID, digest,
	).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func (s *DuckDBStore) ListRevokedDigests(ctx context.Context, toolSourceID string) ([]RevokedDigest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.QueryContext(ctx, `
		SELECT tool_source_id, digest, digest_type, revoked_at, revoked_by, reason
		FROM revoked_revision_digests
		WHERE tool_source_id = ?
		ORDER BY revoked_at DESC
	`, toolSourceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []RevokedDigest
	for rows.Next() {
		var r RevokedDigest
		if err := rows.Scan(&r.ToolSourceID, &r.Digest, &r.DigestType, &r.RevokedAt, &r.RevokedBy, &r.Reason); err != nil {
			return nil, err
		}
		list = append(list, r)
	}
	return list, rows.Err()
}
