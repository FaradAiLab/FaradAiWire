package duckdb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"
)

// SaveSessionClientInfo enqueues a verified MCP session client identity record for asynchronous
// write-behind persistence in mcp_session_clients. Non-blocking; drops on saturated buffer.
func (e *Engine) SaveSessionClientInfo(rec SessionClientRecord) {
	if e == nil || e.isClosed.Load() {
		return
	}
	rec.SessionID = strings.TrimSpace(rec.SessionID)
	rec.ClientName = strings.TrimSpace(rec.ClientName)
	if rec.SessionID == "" || (rec.ClientName == "" && !rec.ElicitationCapable) {
		return
	}
	if len(e.eventChan) >= (cap(e.eventChan)*3)/4 {
		dropped := atomic.AddUint64(&e.droppedEvents, 1)
		if dropped == 1 || dropped == 100 || dropped%1000 == 0 {
			slog.Warn("DuckDB telemetry channel above 75% capacity, dropped session client info record to protect audit logs",
				slog.Uint64("dropped_total", dropped),
			)
		}
		return
	}
	if rec.LastSeen.IsZero() {
		rec.LastSeen = time.Now().UTC()
	}
	cp := rec
	select {
	case e.eventChan <- eventOrBarrier{sessionClient: &cp}:
	default:
		dropped := atomic.AddUint64(&e.droppedEvents, 1)
		if dropped == 1 || dropped == 100 || dropped%1000 == 0 {
			slog.Warn("DuckDB telemetry channel buffer saturated, dropped session client info record",
				slog.Uint64("dropped_total", dropped),
			)
		}
	}
}

func (e *Engine) flushSessionClientsBatch(batch []*SessionClientRecord) error {
	if len(batch) == 0 {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	tx, err := e.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin session clients transaction: %w", err)
	}
	defer tx.Rollback()

	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO mcp_session_clients (session_id, agent_name, api_key_id, client_name, client_version, elicitation_capable, last_seen)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (session_id) DO UPDATE SET
			last_seen = CASE
				WHEN excluded.last_seen > mcp_session_clients.last_seen THEN excluded.last_seen
				ELSE mcp_session_clients.last_seen
			END
	`)
	if err != nil {
		return fmt.Errorf("prepare session clients upsert: %w", err)
	}
	defer stmt.Close()

	for _, rec := range batch {
		if rec == nil || rec.SessionID == "" || (rec.ClientName == "" && !rec.ElicitationCapable) {
			continue
		}
		lastSeen := rec.LastSeen
		if lastSeen.IsZero() {
			lastSeen = time.Now().UTC()
		}
		lastSeen = lastSeen.UTC().Truncate(time.Microsecond)
		if _, execErr := stmt.ExecContext(ctx,
			rec.SessionID,
			nullableText(rec.AgentName),
			nullableText(rec.APIKeyID),
			rec.ClientName,
			nullableText(rec.ClientVersion),
			rec.ElicitationCapable,
			lastSeen,
		); execErr != nil {
			slog.WarnContext(ctx, "Failed to upsert mcp_session_clients row", slog.String("error", execErr.Error()))
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit session clients batch: %w", err)
	}
	return nil
}

// LookupSessionClientInfo retrieves persisted client identity metadata for a stateful MCP session.
// Missing rows return (SessionClientRecord{}, false, nil).
func (e *Engine) LookupSessionClientInfo(ctx context.Context, sessionID string) (SessionClientRecord, bool, error) {
	if e == nil || e.db == nil {
		return SessionClientRecord{}, false, fmt.Errorf("telemetry engine not initialized")
	}
	cleanID := strings.TrimSpace(sessionID)
	if cleanID == "" {
		return SessionClientRecord{}, false, nil
	}

	var (
		rec           SessionClientRecord
		agentName     sql.NullString
		apiKeyID      sql.NullString
		clientVersion sql.NullString
	)
	err := e.db.QueryRowContext(ctx, `
		SELECT session_id, agent_name, api_key_id, client_name, client_version, COALESCE(elicitation_capable, FALSE), last_seen
		FROM mcp_session_clients
		WHERE session_id = ?
	`, cleanID).Scan(
		&rec.SessionID,
		&agentName,
		&apiKeyID,
		&rec.ClientName,
		&clientVersion,
		&rec.ElicitationCapable,
		&rec.LastSeen,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return SessionClientRecord{}, false, nil
		}
		return SessionClientRecord{}, false, fmt.Errorf("lookup session client info: %w", err)
	}
	if agentName.Valid {
		rec.AgentName = agentName.String
	}
	if apiKeyID.Valid {
		rec.APIKeyID = apiKeyID.String
	}
	if clientVersion.Valid {
		rec.ClientVersion = clientVersion.String
	}
	return rec, true, nil
}
