package duckdb

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestSessionClients_PersistLookupWriteOnceAndRetention(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "session_clients.duckdb")
	eng, err := New(Config{
		DBPath:        dbPath,
		BufferSize:    64,
		BatchFlushMs:  10,
		RetentionDays: 7,
	})
	if err != nil {
		t.Fatalf("duckdb.New: %v", err)
	}
	defer eng.Close()

	ctx := context.Background()

	// Missing session returns found=false, err=nil
	if _, found, lErr := eng.LookupSessionClientInfo(ctx, "sess_missing"); lErr != nil || found {
		t.Fatalf("expected (found=false, err=nil) for missing session, got found=%v err=%v", found, lErr)
	}

	t1 := time.Now().UTC().Add(-1 * time.Hour).Truncate(time.Microsecond)
	eng.SaveSessionClientInfo(SessionClientRecord{
		SessionID:     "sess_abc123",
		AgentName:     "alpha",
		APIKeyID:      "key_1",
		ClientName:    "claude-code",
		ClientVersion: "1.0.0",
		LastSeen:      t1,
	})
	if err := eng.Flush(ctx); err != nil {
		t.Fatalf("Flush initial: %v", err)
	}

	got, found, err := eng.LookupSessionClientInfo(ctx, "sess_abc123")
	if err != nil || !found {
		t.Fatalf("LookupSessionClientInfo failed: found=%v err=%v", found, err)
	}
	if got.ClientName != "claude-code" || got.ClientVersion != "1.0.0" || got.AgentName != "alpha" || got.APIKeyID != "key_1" {
		t.Fatalf("unexpected persisted record: %+v", got)
	}

	// Write-once conflict: second SaveSessionClientInfo with different client identity must preserve
	// the original client_name/client_version/agent_name/api_key_id and only advance last_seen.
	t2 := time.Now().UTC().Truncate(time.Microsecond)
	eng.SaveSessionClientInfo(SessionClientRecord{
		SessionID:     "sess_abc123",
		AgentName:     "hijacked-agent",
		APIKeyID:      "key_2",
		ClientName:    "spoofed-client",
		ClientVersion: "9.9.9",
		LastSeen:      t2,
	})
	// Also test an older last_seen does not regress last_seen, and insert an expired row for retention pruning.
	eng.SaveSessionClientInfo(SessionClientRecord{
		SessionID:  "sess_expired",
		AgentName:  "alpha",
		ClientName: "cursor",
		LastSeen:   time.Now().UTC().AddDate(0, 0, -30),
	})
	if err := eng.Flush(ctx); err != nil {
		t.Fatalf("Flush update: %v", err)
	}

	afterConflict, found, err := eng.LookupSessionClientInfo(ctx, "sess_abc123")
	if err != nil || !found {
		t.Fatalf("LookupSessionClientInfo after conflict failed: found=%v err=%v", found, err)
	}
	if afterConflict.ClientName != "claude-code" || afterConflict.ClientVersion != "1.0.0" ||
		afterConflict.AgentName != "alpha" || afterConflict.APIKeyID != "key_1" {
		t.Fatalf("expected write-once fields preserved, got %+v", afterConflict)
	}
	if !afterConflict.LastSeen.Equal(t2) {
		t.Fatalf("expected last_seen updated to %v, got %v", t2, afterConflict.LastSeen)
	}

	// Retention pruning deletes sess_expired while keeping sess_abc123
	if err := eng.RetentionCleaner().EnforceRetention(ctx); err != nil {
		t.Fatalf("EnforceRetention: %v", err)
	}
	if _, foundExpired, lErr := eng.LookupSessionClientInfo(ctx, "sess_expired"); lErr != nil || foundExpired {
		t.Fatalf("expected expired session client record pruned, got found=%v err=%v", foundExpired, lErr)
	}
	if _, foundActive, lErr := eng.LookupSessionClientInfo(ctx, "sess_abc123"); lErr != nil || !foundActive {
		t.Fatalf("expected active session client record retained, got found=%v err=%v", foundActive, lErr)
	}
}
