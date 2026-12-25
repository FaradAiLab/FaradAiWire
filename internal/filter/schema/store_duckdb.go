package schema

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/db/duckdb"
)

// ErrSchemaNotFound indicates that a requested tool schema record is missing in DuckDB.
var ErrSchemaNotFound = errors.New("tool schema not found")

// DefaultRevisionID is the fallback revision key for pre-revision or runtime-captured baselines.
const DefaultRevisionID = "active"

// ToolSchemaRecord represents an observable and pinned tool schema stored in DuckDB.
type ToolSchemaRecord struct {
	ToolName       string          `json:"tool_name"`
	ProtocolID     string          `json:"protocol_id"`
	ToolSourceID   string          `json:"tool_source_id,omitempty"`
	RevisionID     string          `json:"revision_id,omitempty"`
	SchemaJSON     json.RawMessage `json:"schema_json"`
	RawToolJSON    json.RawMessage `json:"raw_tool_json,omitempty"`
	SHA256Hash     string          `json:"sha256_hash"`
	ContractDigest string          `json:"contract_digest,omitempty"`
	FirstSeenAt    time.Time       `json:"first_seen_at"`
	LastSeenAt     time.Time       `json:"last_seen_at"`
	IsPinned       bool            `json:"is_pinned"`
}

// ToolsetBaselineRecord represents a pinned toolset membership digest for a Tool Source.
type ToolsetBaselineRecord struct {
	ToolSourceID  string    `json:"tool_source_id"`
	RevisionID    string    `json:"revision_id"`
	ToolsetDigest string    `json:"toolset_digest"`
	ToolNames     []string  `json:"tool_names"`
	IsPinned      bool      `json:"is_pinned"`
	FirstSeenAt   time.Time `json:"first_seen_at"`
	LastSeenAt    time.Time `json:"last_seen_at"`
}

// Store defines the persistence contract for MCP tool schemas and baseline hashes.
type Store interface {
	Migrate(ctx context.Context) error
	GetSchema(ctx context.Context, toolName string) (*ToolSchemaRecord, error)
	ListSchemas(ctx context.Context) ([]ToolSchemaRecord, error)
	SaveSchema(ctx context.Context, record *ToolSchemaRecord) error
	PinSchema(ctx context.Context, toolName string, pinned bool) error
	Close() error
}

// ScopedStore extends Store with (tool_source_id, revision_id, tool_name) scoping
// and toolset-level baseline pinning (SEC-063).
type ScopedStore interface {
	Store
	GetScopedSchema(ctx context.Context, toolSourceID, revisionID, toolName string) (*ToolSchemaRecord, error)
	PinScopedSchema(ctx context.Context, toolSourceID, revisionID, toolName string, pinned bool) error
	SaveToolsetBaseline(ctx context.Context, record *ToolsetBaselineRecord) error
	GetToolsetBaseline(ctx context.Context, toolSourceID, revisionID string) (*ToolsetBaselineRecord, error)
	ListToolsetBaselines(ctx context.Context) ([]ToolsetBaselineRecord, error)
	PinToolsetBaseline(ctx context.Context, toolSourceID, revisionID string, pinned bool) error
}

// DuckDBSchemaStore implements Store and ScopedStore using embedded DuckDB.
type DuckDBSchemaStore struct {
	db     *sql.DB
	ownsDB bool
	mu     sync.RWMutex
}

// Ensure DuckDBSchemaStore satisfies Store and ScopedStore.
var (
	_ Store       = (*DuckDBSchemaStore)(nil)
	_ ScopedStore = (*DuckDBSchemaStore)(nil)
)

// NewDuckDBSchemaStore creates a Store sharing an existing *sql.DB pool.
// This prevents DuckDB single-process file-lock conflicts when sharing wire.duckdb.
func NewDuckDBSchemaStore(db *sql.DB) *DuckDBSchemaStore {
	return &DuckDBSchemaStore{
		db:     db,
		ownsDB: false,
	}
}

// OpenDuckDBSchemaStore opens a standalone DuckDB connection at dbPath.
func OpenDuckDBSchemaStore(dbPath string) (*DuckDBSchemaStore, error) {
	mgr, err := duckdb.NewManager(duckdb.Config{DBPath: dbPath})
	if err != nil {
		return nil, fmt.Errorf("failed to open duckdb at %s: %w", dbPath, err)
	}

	return &DuckDBSchemaStore{
		db:     mgr.DB(),
		ownsDB: true,
	}, nil
}

// Close closes the underlying DuckDB connection if owned.
func (s *DuckDBSchemaStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ownsDB && s.db != nil {
		err := s.db.Close()
		s.db = nil
		return err
	}
	return nil
}

func normalizeRecordScope(rec *ToolSchemaRecord) (toolSourceID, revisionID, contractDigest string) {
	toolSourceID = strings.TrimSpace(rec.ToolSourceID)
	if toolSourceID == "" {
		toolSourceID = strings.TrimSpace(rec.ProtocolID)
	}
	revisionID = strings.TrimSpace(rec.RevisionID)
	if revisionID == "" {
		revisionID = DefaultRevisionID
	}
	contractDigest = strings.TrimSpace(rec.ContractDigest)
	if contractDigest == "" {
		contractDigest = strings.TrimSpace(rec.SHA256Hash)
	}
	return toolSourceID, revisionID, contractDigest
}

// Migrate creates or upgrades the mcp_tool_schemas and mcp_toolset_baselines tables in DuckDB.
func (s *DuckDBSchemaStore) Migrate(ctx context.Context) error {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	if db == nil {
		return errors.New("duckdb connection is closed")
	}

	// Check whether mcp_tool_schemas already exists and whether it is the legacy single-column PK schema.
	var tableCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.tables WHERE table_name = 'mcp_tool_schemas'`).Scan(&tableCount); err != nil {
		return fmt.Errorf("inspect mcp_tool_schemas table: %w", err)
	}

	if tableCount == 0 {
		createQuery := `
		CREATE TABLE IF NOT EXISTS mcp_tool_schemas (
			tool_source_id VARCHAR NOT NULL DEFAULT '',
			revision_id VARCHAR NOT NULL DEFAULT 'active',
			tool_name VARCHAR NOT NULL,
			protocol_id VARCHAR,
			schema_json TEXT NOT NULL,
			raw_tool_json TEXT,
			sha256_hash VARCHAR(64) NOT NULL,
			contract_digest VARCHAR(64) NOT NULL DEFAULT '',
			first_seen_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			last_seen_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			is_pinned BOOLEAN DEFAULT FALSE,
			PRIMARY KEY (tool_source_id, revision_id, tool_name)
		);`
		if _, err := db.ExecContext(ctx, createQuery); err != nil {
			return fmt.Errorf("failed to create mcp_tool_schemas table: %w", err)
		}
	} else {
		var hasRevCol int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.columns WHERE table_name = 'mcp_tool_schemas' AND column_name = 'revision_id'`).Scan(&hasRevCol); err != nil {
			return fmt.Errorf("inspect mcp_tool_schemas columns: %w", err)
		}
		if hasRevCol == 0 {
			// Idempotently migrate legacy single-PK table to composite (tool_source_id, revision_id, tool_name) PK.
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				return fmt.Errorf("begin schema migration tx: %w", err)
			}
			defer func() { _ = tx.Rollback() }()

			if _, err := tx.ExecContext(ctx, `
				CREATE TABLE mcp_tool_schemas_v2 (
					tool_source_id VARCHAR NOT NULL DEFAULT '',
					revision_id VARCHAR NOT NULL DEFAULT 'active',
					tool_name VARCHAR NOT NULL,
					protocol_id VARCHAR,
					schema_json TEXT NOT NULL,
					raw_tool_json TEXT,
					sha256_hash VARCHAR(64) NOT NULL,
					contract_digest VARCHAR(64) NOT NULL DEFAULT '',
					first_seen_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
					last_seen_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
					is_pinned BOOLEAN DEFAULT FALSE,
					PRIMARY KEY (tool_source_id, revision_id, tool_name)
				);
			`); err != nil {
				return fmt.Errorf("create mcp_tool_schemas_v2: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO mcp_tool_schemas_v2 (
					tool_source_id, revision_id, tool_name, protocol_id, schema_json,
					raw_tool_json, sha256_hash, contract_digest, first_seen_at, last_seen_at, is_pinned
				)
				SELECT
					COALESCE(protocol_id, ''), 'active', tool_name, protocol_id, schema_json,
					'', sha256_hash, sha256_hash, first_seen_at, last_seen_at, is_pinned
				FROM mcp_tool_schemas;
			`); err != nil {
				return fmt.Errorf("copy legacy mcp_tool_schemas rows: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `DROP TABLE mcp_tool_schemas;`); err != nil {
				return fmt.Errorf("drop legacy mcp_tool_schemas: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `ALTER TABLE mcp_tool_schemas_v2 RENAME TO mcp_tool_schemas;`); err != nil {
				return fmt.Errorf("rename mcp_tool_schemas_v2: %w", err)
			}
			if err := tx.Commit(); err != nil {
				return fmt.Errorf("commit mcp_tool_schemas migration: %w", err)
			}
		}
	}

	toolsetQuery := `
	CREATE TABLE IF NOT EXISTS mcp_toolset_baselines (
		tool_source_id VARCHAR NOT NULL DEFAULT '',
		revision_id VARCHAR NOT NULL DEFAULT 'active',
		toolset_digest VARCHAR(64) NOT NULL,
		tool_names_json TEXT NOT NULL,
		is_pinned BOOLEAN DEFAULT FALSE,
		first_seen_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		last_seen_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY (tool_source_id, revision_id)
	);`
	if _, err := db.ExecContext(ctx, toolsetQuery); err != nil {
		return fmt.Errorf("failed to create mcp_toolset_baselines table: %w", err)
	}

	return nil
}

func scanToolSchemaRow(scanner interface{ Scan(dest ...any) error }) (ToolSchemaRecord, error) {
	var (
		rec            ToolSchemaRecord
		schemaText     string
		rawToolText    sql.NullString
		protoID        sql.NullString
		toolSourceID   sql.NullString
		revisionID     sql.NullString
		contractDigest sql.NullString
	)
	if err := scanner.Scan(
		&toolSourceID,
		&revisionID,
		&rec.ToolName,
		&protoID,
		&schemaText,
		&rawToolText,
		&rec.SHA256Hash,
		&contractDigest,
		&rec.FirstSeenAt,
		&rec.LastSeenAt,
		&rec.IsPinned,
	); err != nil {
		return rec, err
	}
	if toolSourceID.Valid {
		rec.ToolSourceID = toolSourceID.String
	}
	if revisionID.Valid {
		rec.RevisionID = revisionID.String
	}
	if protoID.Valid {
		rec.ProtocolID = protoID.String
	}
	if rec.ProtocolID == "" {
		rec.ProtocolID = rec.ToolSourceID
	}
	if rec.ToolSourceID == "" {
		rec.ToolSourceID = rec.ProtocolID
	}
	rec.SchemaJSON = json.RawMessage(schemaText)
	if rawToolText.Valid && rawToolText.String != "" {
		rec.RawToolJSON = json.RawMessage(rawToolText.String)
	}
	if contractDigest.Valid && contractDigest.String != "" {
		rec.ContractDigest = contractDigest.String
	} else {
		rec.ContractDigest = rec.SHA256Hash
	}
	return rec, nil
}

// GetSchema retrieves a tool schema record by tool name (backward-compatible lookup).
func (s *DuckDBSchemaStore) GetSchema(ctx context.Context, toolName string) (*ToolSchemaRecord, error) {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	if db == nil {
		return nil, errors.New("duckdb connection is closed")
	}

	cleanName := strings.TrimSpace(toolName)
	if cleanName == "" {
		return nil, ErrSchemaNotFound
	}

	query := `
		SELECT tool_source_id, revision_id, tool_name, protocol_id, schema_json,
		       raw_tool_json, sha256_hash, contract_digest, first_seen_at, last_seen_at, is_pinned
		FROM mcp_tool_schemas
		WHERE tool_name = ?
		ORDER BY is_pinned DESC, last_seen_at DESC
		LIMIT 1
	`
	rec, err := scanToolSchemaRow(db.QueryRowContext(ctx, query, cleanName))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrSchemaNotFound
		}
		return nil, fmt.Errorf("failed to query schema for tool '%s': %w", cleanName, err)
	}
	return &rec, nil
}

// GetScopedSchema retrieves a tool schema record scoped by (tool_source_id, revision_id, tool_name).
func (s *DuckDBSchemaStore) GetScopedSchema(ctx context.Context, toolSourceID, revisionID, toolName string) (*ToolSchemaRecord, error) {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	if db == nil {
		return nil, errors.New("duckdb connection is closed")
	}

	cleanName := strings.TrimSpace(toolName)
	if cleanName == "" {
		return nil, ErrSchemaNotFound
	}
	cleanSource := strings.TrimSpace(toolSourceID)
	cleanRev := strings.TrimSpace(revisionID)
	if cleanRev == "" {
		cleanRev = DefaultRevisionID
	}

	query := `
		SELECT tool_source_id, revision_id, tool_name, protocol_id, schema_json,
		       raw_tool_json, sha256_hash, contract_digest, first_seen_at, last_seen_at, is_pinned
		FROM mcp_tool_schemas
		WHERE tool_source_id = ? AND revision_id = ? AND tool_name = ?
	`
	rec, err := scanToolSchemaRow(db.QueryRowContext(ctx, query, cleanSource, cleanRev, cleanName))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrSchemaNotFound
		}
		return nil, fmt.Errorf("failed to query scoped schema (%s, %s, %s): %w", cleanSource, cleanRev, cleanName, err)
	}
	return &rec, nil
}

// ListSchemas returns all persisted tool schemas sorted alphabetically by tool name and source.
func (s *DuckDBSchemaStore) ListSchemas(ctx context.Context) ([]ToolSchemaRecord, error) {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	if db == nil {
		return nil, errors.New("duckdb connection is closed")
	}

	query := `
		SELECT tool_source_id, revision_id, tool_name, protocol_id, schema_json,
		       raw_tool_json, sha256_hash, contract_digest, first_seen_at, last_seen_at, is_pinned
		FROM mcp_tool_schemas
		ORDER BY tool_name ASC, tool_source_id ASC, revision_id ASC
	`
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("failed to list schemas: %w", err)
	}
	defer rows.Close()

	records := make([]ToolSchemaRecord, 0, 32)
	for rows.Next() {
		rec, err := scanToolSchemaRow(rows)
		if err != nil {
			return nil, fmt.Errorf("failed to scan schema row: %w", err)
		}
		records = append(records, rec)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows error listing schemas: %w", err)
	}
	return records, nil
}

// SaveSchema persists or updates a tool schema record.
// If the scoped tool record is pinned, its baseline schema and digests are preserved against drift.
func (s *DuckDBSchemaStore) SaveSchema(ctx context.Context, record *ToolSchemaRecord) error {
	if record == nil {
		return errors.New("cannot save nil schema record")
	}
	toolName := strings.TrimSpace(record.ToolName)
	if toolName == "" {
		return errors.New("tool_name cannot be empty")
	}

	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	if db == nil {
		return errors.New("duckdb connection is closed")
	}

	now := time.Now().UTC()
	firstSeen := record.FirstSeenAt
	if firstSeen.IsZero() {
		firstSeen = now
	}
	lastSeen := record.LastSeenAt
	if lastSeen.IsZero() {
		lastSeen = now
	}

	toolSourceID, revisionID, contractDigest := normalizeRecordScope(record)
	protoID := strings.TrimSpace(record.ProtocolID)
	if protoID == "" {
		protoID = toolSourceID
	}

	existing, err := s.GetScopedSchema(ctx, toolSourceID, revisionID, toolName)
	if err != nil && !errors.Is(err, ErrSchemaNotFound) {
		return fmt.Errorf("failed to check existing schema: %w", err)
	}

	if existing == nil {
		insertQuery := `
			INSERT INTO mcp_tool_schemas (
				tool_source_id, revision_id, tool_name, protocol_id, schema_json,
				raw_tool_json, sha256_hash, contract_digest, first_seen_at, last_seen_at, is_pinned
			)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`
		if _, err := db.ExecContext(ctx, insertQuery,
			toolSourceID, revisionID, toolName, protoID, string(record.SchemaJSON),
			string(record.RawToolJSON), record.SHA256Hash, contractDigest, firstSeen, lastSeen, record.IsPinned,
		); err != nil {
			return fmt.Errorf("failed to insert schema for tool '%s': %w", toolName, err)
		}
		return nil
	}

	// If pinned, protect baseline: only update last_seen_at (OWASP LLM05 Baseline Pinning)
	if existing.IsPinned {
		updateQuery := `UPDATE mcp_tool_schemas SET last_seen_at = ? WHERE tool_source_id = ? AND revision_id = ? AND tool_name = ?`
		if _, err := db.ExecContext(ctx, updateQuery, lastSeen, toolSourceID, revisionID, toolName); err != nil {
			return fmt.Errorf("failed to update last_seen_at for pinned tool '%s': %w", toolName, err)
		}
		return nil
	}

	updateQuery := `
		UPDATE mcp_tool_schemas
		SET protocol_id = ?, schema_json = ?, raw_tool_json = ?, sha256_hash = ?, contract_digest = ?, last_seen_at = ?
		WHERE tool_source_id = ? AND revision_id = ? AND tool_name = ?
	`
	if _, err := db.ExecContext(ctx, updateQuery,
		protoID, string(record.SchemaJSON), string(record.RawToolJSON), record.SHA256Hash, contractDigest, lastSeen,
		toolSourceID, revisionID, toolName,
	); err != nil {
		return fmt.Errorf("failed to update schema for tool '%s': %w", toolName, err)
	}
	return nil
}

// PinSchema updates the pinning status of a tool schema by tool name across matching rows.
func (s *DuckDBSchemaStore) PinSchema(ctx context.Context, toolName string, pinned bool) error {
	cleanName := strings.TrimSpace(toolName)
	if cleanName == "" {
		return ErrSchemaNotFound
	}

	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	if db == nil {
		return errors.New("duckdb connection is closed")
	}

	query := `UPDATE mcp_tool_schemas SET is_pinned = ? WHERE tool_name = ?`
	res, err := db.ExecContext(ctx, query, pinned, cleanName)
	if err != nil {
		return fmt.Errorf("failed to pin schema for tool '%s': %w", cleanName, err)
	}
	rowsAffected, _ := res.RowsAffected()
	if rowsAffected == 0 {
		return ErrSchemaNotFound
	}
	return nil
}

// PinScopedSchema updates the pinning status of a tool schema scoped by (tool_source_id, revision_id, tool_name).
func (s *DuckDBSchemaStore) PinScopedSchema(ctx context.Context, toolSourceID, revisionID, toolName string, pinned bool) error {
	cleanName := strings.TrimSpace(toolName)
	if cleanName == "" {
		return ErrSchemaNotFound
	}
	cleanSource := strings.TrimSpace(toolSourceID)
	cleanRev := strings.TrimSpace(revisionID)
	if cleanRev == "" {
		cleanRev = DefaultRevisionID
	}

	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	if db == nil {
		return errors.New("duckdb connection is closed")
	}

	query := `UPDATE mcp_tool_schemas SET is_pinned = ? WHERE tool_source_id = ? AND revision_id = ? AND tool_name = ?`
	res, err := db.ExecContext(ctx, query, pinned, cleanSource, cleanRev, cleanName)
	if err != nil {
		return fmt.Errorf("failed to pin scoped schema (%s, %s, %s): %w", cleanSource, cleanRev, cleanName, err)
	}
	rowsAffected, _ := res.RowsAffected()
	if rowsAffected == 0 {
		return ErrSchemaNotFound
	}
	return nil
}

// SaveToolsetBaseline persists or updates a toolset membership baseline unless pinned.
func (s *DuckDBSchemaStore) SaveToolsetBaseline(ctx context.Context, record *ToolsetBaselineRecord) error {
	if record == nil {
		return errors.New("cannot save nil toolset baseline")
	}

	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()
	if db == nil {
		return errors.New("duckdb connection is closed")
	}

	cleanSource := strings.TrimSpace(record.ToolSourceID)
	cleanRev := strings.TrimSpace(record.RevisionID)
	if cleanRev == "" {
		cleanRev = DefaultRevisionID
	}
	now := time.Now().UTC()
	firstSeen := record.FirstSeenAt
	if firstSeen.IsZero() {
		firstSeen = now
	}
	lastSeen := record.LastSeenAt
	if lastSeen.IsZero() {
		lastSeen = now
	}

	namesCopy := slices.Clone(record.ToolNames)
	slices.Sort(namesCopy)
	namesJSON, err := json.Marshal(namesCopy)
	if err != nil {
		return fmt.Errorf("marshal toolset names: %w", err)
	}

	existing, err := s.GetToolsetBaseline(ctx, cleanSource, cleanRev)
	if err != nil && !errors.Is(err, ErrSchemaNotFound) {
		return err
	}

	if existing == nil {
		_, err = db.ExecContext(ctx, `
			INSERT INTO mcp_toolset_baselines (tool_source_id, revision_id, toolset_digest, tool_names_json, is_pinned, first_seen_at, last_seen_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)
		`, cleanSource, cleanRev, record.ToolsetDigest, string(namesJSON), record.IsPinned, firstSeen, lastSeen)
		return err
	}
	if existing.IsPinned {
		_, err = db.ExecContext(ctx, `
			UPDATE mcp_toolset_baselines SET last_seen_at = ? WHERE tool_source_id = ? AND revision_id = ?
		`, lastSeen, cleanSource, cleanRev)
		return err
	}
	_, err = db.ExecContext(ctx, `
		UPDATE mcp_toolset_baselines SET toolset_digest = ?, tool_names_json = ?, last_seen_at = ?
		WHERE tool_source_id = ? AND revision_id = ?
	`, record.ToolsetDigest, string(namesJSON), lastSeen, cleanSource, cleanRev)
	return err
}

// GetToolsetBaseline retrieves a persisted toolset baseline for (tool_source_id, revision_id).
func (s *DuckDBSchemaStore) GetToolsetBaseline(ctx context.Context, toolSourceID, revisionID string) (*ToolsetBaselineRecord, error) {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()
	if db == nil {
		return nil, errors.New("duckdb connection is closed")
	}

	cleanSource := strings.TrimSpace(toolSourceID)
	cleanRev := strings.TrimSpace(revisionID)
	if cleanRev == "" {
		cleanRev = DefaultRevisionID
	}

	var (
		rec       ToolsetBaselineRecord
		namesText string
	)
	err := db.QueryRowContext(ctx, `
		SELECT tool_source_id, revision_id, toolset_digest, tool_names_json, is_pinned, first_seen_at, last_seen_at
		FROM mcp_toolset_baselines
		WHERE tool_source_id = ? AND revision_id = ?
	`, cleanSource, cleanRev).Scan(
		&rec.ToolSourceID, &rec.RevisionID, &rec.ToolsetDigest, &namesText,
		&rec.IsPinned, &rec.FirstSeenAt, &rec.LastSeenAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrSchemaNotFound
		}
		return nil, err
	}
	_ = json.Unmarshal([]byte(namesText), &rec.ToolNames)
	return &rec, nil
}

// ListToolsetBaselines returns all stored toolset baselines.
func (s *DuckDBSchemaStore) ListToolsetBaselines(ctx context.Context) ([]ToolsetBaselineRecord, error) {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()
	if db == nil {
		return nil, errors.New("duckdb connection is closed")
	}

	rows, err := db.QueryContext(ctx, `
		SELECT tool_source_id, revision_id, toolset_digest, tool_names_json, is_pinned, first_seen_at, last_seen_at
		FROM mcp_toolset_baselines
		ORDER BY tool_source_id ASC, revision_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ToolsetBaselineRecord
	for rows.Next() {
		var (
			rec       ToolsetBaselineRecord
			namesText string
		)
		if err := rows.Scan(
			&rec.ToolSourceID, &rec.RevisionID, &rec.ToolsetDigest, &namesText,
			&rec.IsPinned, &rec.FirstSeenAt, &rec.LastSeenAt,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(namesText), &rec.ToolNames)
		out = append(out, rec)
	}
	return out, rows.Err()
}

// PinToolsetBaseline toggles pinning on a toolset baseline.
func (s *DuckDBSchemaStore) PinToolsetBaseline(ctx context.Context, toolSourceID, revisionID string, pinned bool) error {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()
	if db == nil {
		return errors.New("duckdb connection is closed")
	}

	cleanSource := strings.TrimSpace(toolSourceID)
	cleanRev := strings.TrimSpace(revisionID)
	if cleanRev == "" {
		cleanRev = DefaultRevisionID
	}

	res, err := db.ExecContext(ctx, `
		UPDATE mcp_toolset_baselines SET is_pinned = ? WHERE tool_source_id = ? AND revision_id = ?
	`, pinned, cleanSource, cleanRev)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrSchemaNotFound
	}
	return nil
}

// MigrateProtocolSchemas renames all schema records belonging to oldProtoID to newProtoID,
// using formatToolName (or `<newProtoID>__<rawTool>` if nil) while preserving `is_pinned`,
// `schema_json`, `sha256_hash`, `contract_digest`, and `first_seen_at`.
func (s *DuckDBSchemaStore) MigrateProtocolSchemas(ctx context.Context, oldProtoID, newProtoID string, formatToolName func(protoID, rawTool string) string) error {
	if s == nil {
		return nil
	}
	oldProtoID = strings.TrimSpace(oldProtoID)
	newProtoID = strings.TrimSpace(newProtoID)
	if oldProtoID == "" || newProtoID == "" || strings.EqualFold(oldProtoID, newProtoID) {
		return nil
	}

	if err := s.Migrate(ctx); err != nil {
		return err
	}

	records, err := s.ListSchemas(ctx)
	if err != nil {
		return err
	}

	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()
	if db == nil {
		return errors.New("duckdb connection is closed")
	}

	oldPrefixLower := strings.ToLower(oldProtoID) + "__"
	for _, rec := range records {
		toolLower := strings.ToLower(rec.ToolName)
		if !strings.EqualFold(rec.ProtocolID, oldProtoID) && !strings.EqualFold(rec.ToolSourceID, oldProtoID) && !strings.HasPrefix(toolLower, oldPrefixLower) {
			continue
		}
		rawTool := rec.ToolName
		if strings.Contains(rec.ToolName, "__") {
			parts := strings.SplitN(rec.ToolName, "__", 2)
			rawTool = parts[1]
		}
		newToolName := newProtoID + "__" + rawTool
		if formatToolName != nil {
			newToolName = formatToolName(newProtoID, rawTool)
		}
		revID := rec.RevisionID
		if revID == "" {
			revID = DefaultRevisionID
		}
		if newToolName == rec.ToolName && rec.ProtocolID == newProtoID && rec.ToolSourceID == newProtoID {
			continue
		}

		existingTarget, gErr := s.GetScopedSchema(ctx, newProtoID, revID, newToolName)
		if gErr != nil && !errors.Is(gErr, ErrSchemaNotFound) {
			return gErr
		}

		if existingTarget == nil {
			insertQuery := `
				INSERT INTO mcp_tool_schemas (
					tool_source_id, revision_id, tool_name, protocol_id, schema_json,
					raw_tool_json, sha256_hash, contract_digest, first_seen_at, last_seen_at, is_pinned
				)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			`
			if _, err := db.ExecContext(ctx, insertQuery,
				newProtoID, revID, newToolName, newProtoID, string(rec.SchemaJSON),
				string(rec.RawToolJSON), rec.SHA256Hash, rec.ContractDigest, rec.FirstSeenAt, rec.LastSeenAt, rec.IsPinned,
			); err != nil {
				return fmt.Errorf("failed to insert migrated schema '%s': %w", newToolName, err)
			}
		} else if rec.IsPinned && !existingTarget.IsPinned {
			updateQuery := `
				UPDATE mcp_tool_schemas
				SET protocol_id = ?, schema_json = ?, raw_tool_json = ?, sha256_hash = ?, contract_digest = ?, first_seen_at = ?, is_pinned = TRUE
				WHERE tool_source_id = ? AND revision_id = ? AND tool_name = ?
			`
			if _, err := db.ExecContext(ctx, updateQuery,
				newProtoID, string(rec.SchemaJSON), string(rec.RawToolJSON), rec.SHA256Hash, rec.ContractDigest, rec.FirstSeenAt,
				newProtoID, revID, newToolName,
			); err != nil {
				return fmt.Errorf("failed to preserve pinned baseline for '%s': %w", newToolName, err)
			}
		}

		if newToolName != rec.ToolName || rec.ToolSourceID != newProtoID {
			if _, err := db.ExecContext(ctx, `DELETE FROM mcp_tool_schemas WHERE tool_source_id = ? AND revision_id = ? AND tool_name = ?`, rec.ToolSourceID, revID, rec.ToolName); err != nil {
				return fmt.Errorf("failed to remove legacy schema row '%s': %w", rec.ToolName, err)
			}
		}
	}
	return nil
}
