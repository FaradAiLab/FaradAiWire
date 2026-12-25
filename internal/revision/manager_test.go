package revision

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/FaradAiLab/FaradAiWire/internal/db/duckdb"
	"github.com/FaradAiLab/FaradAiWire/internal/protocol"
)

func setupTestRevisionEnv(t *testing.T) (*Manager, *DuckDBStore, *protocol.FSStore, string) {
	t.Helper()
	tmp := t.TempDir()
	dbMgr, err := duckdb.NewManager(duckdb.Config{DBPath: filepath.Join(tmp, "wire.duckdb")})
	if err != nil {
		t.Fatalf("NewManager duckdb: %v", err)
	}
	t.Cleanup(func() { _ = dbMgr.Close() })

	store := NewDuckDBStore(dbMgr.DB())
	if err := store.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	protoStore, err := protocol.NewFSStore(filepath.Join(tmp, "protocols"))
	if err != nil {
		t.Fatalf("NewFSStore: %v", err)
	}
	if err := protoStore.Save(&protocol.Protocol{
		ID:      "fs_mcp",
		Name:    "Filesystem MCP",
		Type:    "stdio",
		Command: "node",
		Args:    []string{"index.js"},
		Status:  "active",
	}); err != nil {
		t.Fatalf("Save protocol: %v", err)
	}

	mcpStoreRoot := filepath.Join(tmp, "mcp-store")
	mgr := NewManager(ManagerConfig{
		Store:                store,
		ProtocolStore:        protoStore,
		MCPStoreRoot:         mcpStoreRoot,
		MaxArchivedRevisions: 2,
	})
	return mgr, store, protoStore, mcpStoreRoot
}

func makeArtifactDir(t *testing.T, root, sourceID, ver string) string {
	t.Helper()
	dir := filepath.Join(root, sourceID, "versions", ver)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir artifact dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.js"), []byte("console.log('hi')"), 0o600); err != nil {
		t.Fatalf("write artifact file: %v", err)
	}
	return dir
}

func TestManager_InvalidStateTransitionsFailClosed(t *testing.T) {
	mgr, _, _, _ := setupTestRevisionEnv(t)
	ctx := context.Background()

	rev, err := mgr.StageRevision(ctx, StageRevisionInput{
		ToolSourceID: "fs_mcp",
		ToolsJSON:    []json.RawMessage{json.RawMessage(`{"name":"read_file","description":"v1"}`)},
		ActorID:      "tester",
	})
	if err != nil {
		t.Fatalf("StageRevision: %v", err)
	}

	// staged -> active skipping review MUST fail closed
	if _, err := mgr.Promote(ctx, "fs_mcp", rev.RevisionID, "tester", "skip"); !errors.Is(err, ErrInvalidStateTransition) {
		t.Fatalf("expected ErrInvalidStateTransition on staged->active, got %v", err)
	}

	// Reject revision -> cannot promote rejected -> active
	if _, err := mgr.Reject(ctx, "fs_mcp", rev.RevisionID, "tester", "bad"); err != nil {
		t.Fatalf("Reject: %v", err)
	}
	if _, err := mgr.TransitionState(ctx, "fs_mcp", rev.RevisionID, StateActive, "tester", "retry"); !errors.Is(err, ErrInvalidStateTransition) {
		t.Fatalf("expected ErrInvalidStateTransition on rejected->active, got %v", err)
	}

	// Revoke revision -> terminal state cannot transition to active
	if _, err := mgr.Revoke(ctx, "fs_mcp", rev.RevisionID, "tester", "compromised"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if _, err := mgr.TransitionState(ctx, "fs_mcp", rev.RevisionID, StateActive, "tester", "retry"); !errors.Is(err, ErrInvalidStateTransition) {
		t.Fatalf("expected ErrInvalidStateTransition on revoked->active, got %v", err)
	}
}

func TestManager_RetentionAndRevokeAutoRollbackAndDenylist(t *testing.T) {
	mgr, store, protoStore, mcpStoreRoot := setupTestRevisionEnv(t)
	ctx := context.Background()

	var promoted []*ToolSourceRevision
	for i, desc := range []string{"v1", "v2", "v3", "v4"} {
		dir := makeArtifactDir(t, mcpStoreRoot, "fs_mcp", desc)
		rev, err := mgr.StageRevision(ctx, StageRevisionInput{
			ToolSourceID:   "fs_mcp",
			ToolsJSON:      []json.RawMessage{json.RawMessage(`{"name":"read_file","description":"` + desc + `"}`)},
			ArtifactKind:   "npm",
			PinnedVersion:  "1.0." + string(rune('0'+i+1)),
			ArtifactDigest: "sha256-art-" + desc,
			ArtifactDir:    dir,
			ActorID:        "op",
		})
		if err != nil {
			t.Fatalf("StageRevision %s: %v", desc, err)
		}
		if _, err := mgr.TransitionState(ctx, "fs_mcp", rev.RevisionID, StateReadyForReview, "op", "scanned"); err != nil {
			t.Fatalf("Transition %s: %v", desc, err)
		}
		act, err := mgr.Promote(ctx, "fs_mcp", rev.RevisionID, "op", "promote "+desc)
		if err != nil {
			t.Fatalf("Promote %s: %v", desc, err)
		}
		promoted = append(promoted, act)
	}

	// N=2 retention: v4 active, v3 archived (kept), v2 archived (kept), v1 disk PURGED, DuckDB record preserved
	if _, err := os.Stat(promoted[0].ArtifactDir); !os.IsNotExist(err) {
		t.Fatalf("expected v1 artifact dir to be purged under N=2 retention, got stat err=%v", err)
	}
	for _, idx := range []int{1, 2, 3} {
		if _, err := os.Stat(promoted[idx].ArtifactDir); err != nil {
			t.Fatalf("expected v%d artifact dir to remain on disk, got err=%v", idx+1, err)
		}
	}
	if rec, err := store.GetRevision(ctx, "fs_mcp", promoted[0].RevisionID); err != nil || rec.State != StateArchived {
		t.Fatalf("expected v1 DuckDB audit record preserved, got rec=%+v err=%v", rec, err)
	}

	// Revoke active v4 -> auto-rollbacks to newest healthy archived (v3), deletes v4 disk, blocks re-staging v4 digest
	revokeRes, err := mgr.Revoke(ctx, "fs_mcp", promoted[3].RevisionID, "sec-op", "supply chain incident")
	if err != nil {
		t.Fatalf("Revoke v4: %v", err)
	}
	if revokeRes.RolledBackToID != promoted[2].RevisionID || revokeRes.ToolSourceSuspended {
		t.Fatalf("expected auto-rollback to v3 (%s), got %+v", promoted[2].RevisionID, revokeRes)
	}
	if _, err := os.Stat(promoted[3].ArtifactDir); !os.IsNotExist(err) {
		t.Fatalf("expected revoked v4 artifact dir deleted, err=%v", err)
	}
	p, _ := protoStore.Get("fs_mcp")
	if p.ActiveRevisionID != promoted[2].RevisionID {
		t.Fatalf("expected protocol active_revision_id=%s after revoke auto-rollback, got %s", promoted[2].RevisionID, p.ActiveRevisionID)
	}

	// Re-staging the revoked contract OR artifact digest MUST fail closed permanently
	_, restageErr := mgr.StageRevision(ctx, StageRevisionInput{
		ToolSourceID:   "fs_mcp",
		ToolsJSON:      []json.RawMessage{json.RawMessage(`{"name":"read_file","description":"v4"}`)},
		ArtifactDigest: "sha256-art-new",
	})
	if !errors.Is(restageErr, ErrDigestRevoked) {
		t.Fatalf("expected ErrDigestRevoked when re-staging revoked contract digest, got %v", restageErr)
	}
	_, restageArtErr := mgr.StageRevision(ctx, StageRevisionInput{
		ToolSourceID:   "fs_mcp",
		ToolsJSON:      []json.RawMessage{json.RawMessage(`{"name":"read_file","description":"brand_new"}`)},
		ArtifactDigest: "sha256-art-v4",
	})
	if !errors.Is(restageArtErr, ErrDigestRevoked) {
		t.Fatalf("expected ErrDigestRevoked when re-staging revoked artifact digest, got %v", restageArtErr)
	}

	// Revoke remaining v3 and v2 -> Tool Source suspends fail-closed when zero healthy archived revisions remain
	if _, err := mgr.Revoke(ctx, "fs_mcp", promoted[2].RevisionID, "sec-op", "revoke v3"); err != nil {
		t.Fatalf("Revoke v3: %v", err)
	}
	finalRevoke, err := mgr.Revoke(ctx, "fs_mcp", promoted[1].RevisionID, "sec-op", "revoke v2")
	if err != nil {
		t.Fatalf("Revoke v2: %v", err)
	}
	if !finalRevoke.ToolSourceSuspended {
		t.Fatalf("expected ToolSourceSuspended=true when no healthy archived revision exists, got %+v", finalRevoke)
	}
	p, _ = protoStore.Get("fs_mcp")
	if p.Status != "suspended" || p.ActiveRevisionID != "" {
		t.Fatalf("expected suspended protocol with empty ActiveRevisionID, got status=%q rev=%q", p.Status, p.ActiveRevisionID)
	}
}

func TestManager_ReconcileStartup_HealsCrashAndOrphans(t *testing.T) {
	mgr, _, protoStore, mcpStoreRoot := setupTestRevisionEnv(t)
	ctx := context.Background()

	validDir := makeArtifactDir(t, mcpStoreRoot, "fs_mcp", "rev-1-good")
	rev, err := mgr.StageRevision(ctx, StageRevisionInput{
		ToolSourceID:  "fs_mcp",
		ToolsJSON:     []json.RawMessage{json.RawMessage(`{"name":"ping","description":"ok"}`)},
		ArtifactKind:  "npm",
		PinnedVersion: "2.0.0",
		ArtifactDir:   validDir,
	})
	if err != nil {
		t.Fatalf("StageRevision: %v", err)
	}
	if _, err := mgr.TransitionState(ctx, "fs_mcp", rev.RevisionID, StateReadyForReview, "op", "ready"); err != nil {
		t.Fatalf("Transition: %v", err)
	}
	if _, err := mgr.Promote(ctx, "fs_mcp", rev.RevisionID, "op", "promote"); err != nil {
		t.Fatalf("Promote: %v", err)
	}

	// Simulate crash mid-promotion: stale protocol pointer + orphaned partial staging directory
	p, _ := protoStore.Get("fs_mcp")
	p.ActiveRevisionID = "stale-rev-0"
	_ = protoStore.Save(p)

	orphanDir := makeArtifactDir(t, mcpStoreRoot, "fs_mcp", "rev-99-orphan")

	if err := mgr.ReconcileStartup(ctx); err != nil {
		t.Fatalf("ReconcileStartup: %v", err)
	}

	pAfter, _ := protoStore.Get("fs_mcp")
	if pAfter.ActiveRevisionID != rev.RevisionID {
		t.Fatalf("expected ReconcileStartup to restore ActiveRevisionID=%s, got %s", rev.RevisionID, pAfter.ActiveRevisionID)
	}
	if _, err := os.Stat(orphanDir); !os.IsNotExist(err) {
		t.Fatalf("expected orphan staging dir cleaned up, stat err=%v", err)
	}
	if _, err := os.Stat(validDir); err != nil {
		t.Fatalf("expected active artifact dir preserved, stat err=%v", err)
	}
}

func TestDuckDBStore_UpdateContractScanReportsAndRevokedDigestsRoundTrip(t *testing.T) {
	mgr, store, _, _ := setupTestRevisionEnv(t)
	ctx := context.Background()

	rev, err := mgr.StageRevision(ctx, StageRevisionInput{
		ToolSourceID: "fs_mcp",
		ToolsJSON:    []json.RawMessage{json.RawMessage(`{"name":"ping","description":"v1"}`)},
		ActorID:      "op",
	})
	if err != nil {
		t.Fatalf("StageRevision: %v", err)
	}

	// UpdateRevisionContract round-trip
	updatedTools := []json.RawMessage{json.RawMessage(`{"name":"ping","description":"v2"}`)}
	if err := store.UpdateRevisionContract(ctx, "fs_mcp", rev.RevisionID, "cd-v2", "td-v2", "2025-06-18", updatedTools); err != nil {
		t.Fatalf("UpdateRevisionContract: %v", err)
	}
	gotRev, err := store.GetRevision(ctx, "fs_mcp", rev.RevisionID)
	if err != nil {
		t.Fatalf("GetRevision after update: %v", err)
	}
	if gotRev.ContractDigest != "cd-v2" || gotRev.ToolsetDigest != "td-v2" || gotRev.ProtocolVersion != "2025-06-18" {
		t.Fatalf("unexpected updated revision contract fields: %+v", gotRev)
	}
	if err := store.UpdateRevisionContract(ctx, "fs_mcp", "missing-rev", "x", "y", "z", nil); !errors.Is(err, ErrRevisionNotFound) {
		t.Fatalf("expected ErrRevisionNotFound for missing revision, got %v", err)
	}

	// SaveScanReport / ListScanReports round-trip
	if err := store.SaveScanReport(ctx, &ScanReport{
		ToolSourceID:        "fs_mcp",
		RevisionID:          rev.RevisionID,
		Phase:               "phase_a",
		Verdict:             "PASSED",
		L2Status:            "SKIPPED",
		FindingsJSON:        json.RawMessage(`[{"rule":"info"}]`),
		BinaryInventoryJSON: json.RawMessage(`[{"path":"bin/mcp"}]`),
		DiffJSON:            json.RawMessage(`{"added":1}`),
	}); err != nil {
		t.Fatalf("SaveScanReport: %v", err)
	}
	reports, err := store.ListScanReports(ctx, "fs_mcp", rev.RevisionID)
	if err != nil || len(reports) != 1 || reports[0].Verdict != "PASSED" || reports[0].L2Status != "SKIPPED" {
		t.Fatalf("unexpected ListScanReports result: %+v err=%v", reports, err)
	}

	// InsertRevokedDigest / ListRevokedDigests round-trip
	if err := store.InsertRevokedDigest(ctx, RevokedDigest{
		ToolSourceID: "fs_mcp",
		Digest:       "sha256-bad-digest",
		DigestType:   "artifact",
		RevokedBy:    "sec-op",
		Reason:       "compromised",
	}); err != nil {
		t.Fatalf("InsertRevokedDigest: %v", err)
	}
	revoked, err := store.ListRevokedDigests(ctx, "fs_mcp")
	if err != nil || len(revoked) != 1 || revoked[0].Digest != "sha256-bad-digest" || revoked[0].DigestType != "artifact" {
		t.Fatalf("unexpected ListRevokedDigests result: %+v err=%v", revoked, err)
	}
}

type fakeArtifactStager struct {
	stageFn  func(context.Context, StageArtifactRequest) (*StagedArtifact, error)
	auditFn  func(context.Context, *StagedArtifact) (*PhaseAReport, error)
	probeFn  func(context.Context, *StagedArtifact, ProbePhaseBOptions) (*PhaseBResult, error)
	purged   []string
}

func (f *fakeArtifactStager) Stage(ctx context.Context, req StageArtifactRequest) (*StagedArtifact, error) {
	return f.stageFn(ctx, req)
}
func (f *fakeArtifactStager) AuditPhaseA(ctx context.Context, a *StagedArtifact) (*PhaseAReport, error) {
	return f.auditFn(ctx, a)
}
func (f *fakeArtifactStager) ProbePhaseB(ctx context.Context, a *StagedArtifact, opts ProbePhaseBOptions) (*PhaseBResult, error) {
	return f.probeFn(ctx, a, opts)
}
func (f *fakeArtifactStager) PurgeArtifact(_ context.Context, _, _, dir string) error {
	f.purged = append(f.purged, dir)
	return os.RemoveAll(dir)
}

func TestManager_RevokeLastActiveTriggersOnSuspend(t *testing.T) {
	mgr, _, _, mcpStoreRoot := setupTestRevisionEnv(t)
	ctx := context.Background()

	var activatedIDs []string
	var suspended []string
	mgr.SetOnActivate(func(_ context.Context, rev *ToolSourceRevision) error {
		activatedIDs = append(activatedIDs, rev.RevisionID)
		return nil
	})
	mgr.SetOnSuspend(func(_ context.Context, srcID, revID string) error {
		suspended = append(suspended, srcID+"/"+revID)
		return nil
	})

	dir := makeArtifactDir(t, mcpStoreRoot, "fs_mcp", "only-v1")
	rev, err := mgr.StageRevision(ctx, StageRevisionInput{
		ToolSourceID: "fs_mcp",
		ToolsJSON:    []json.RawMessage{json.RawMessage(`{"name":"read","description":"v1"}`)},
		ArtifactDir:  dir,
	})
	if err != nil {
		t.Fatalf("StageRevision: %v", err)
	}
	if _, err := mgr.TransitionState(ctx, "fs_mcp", rev.RevisionID, StateReadyForReview, "op", "ok"); err != nil {
		t.Fatalf("Transition: %v", err)
	}
	if _, err := mgr.Promote(ctx, "fs_mcp", rev.RevisionID, "op", "go live"); err != nil {
		t.Fatalf("Promote: %v", err)
	}
	if len(activatedIDs) != 1 || activatedIDs[0] != rev.RevisionID {
		t.Fatalf("expected OnActivate for v1, got %v", activatedIDs)
	}

	res, err := mgr.Revoke(ctx, "fs_mcp", rev.RevisionID, "sec-op", "compromised")
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if !res.ToolSourceSuspended {
		t.Fatalf("expected ToolSourceSuspended=true, got %+v", res)
	}
	wantSuspended := "fs_mcp/" + rev.RevisionID
	if len(suspended) != 1 || suspended[0] != wantSuspended {
		t.Fatalf("expected OnSuspend(%q), got %v", wantSuspended, suspended)
	}
}

func TestManager_StageStdioArtifactAndAuthorizeAndProbe(t *testing.T) {
	mgr, store, _, mcpStoreRoot := setupTestRevisionEnv(t)
	ctx := context.Background()

	stager := &fakeArtifactStager{
		stageFn: func(_ context.Context, req StageArtifactRequest) (*StagedArtifact, error) {
			dir := makeArtifactDir(t, mcpStoreRoot, req.ToolSourceID, req.RevisionID)
			return &StagedArtifact{
				ArtifactKind:       "npm",
				PackageName:        req.PackageName,
				PinnedVersion:      req.PinnedVersion,
				ArtifactDigest:     "sha256-pkg-v1",
				ArtifactDir:        dir,
				ResolvedEntrypoint: filepath.Join(dir, "index.js"),
				LaunchSpec: &LaunchSpec{
					Type:     "stdio",
					Command:  "node",
					BaseArgs: []string{filepath.Join(dir, "index.js")},
				},
			}, nil
		},
		auditFn: func(_ context.Context, _ *StagedArtifact) (*PhaseAReport, error) {
			return &PhaseAReport{Verdict: "PASSED"}, nil
		},
		probeFn: func(_ context.Context, _ *StagedArtifact, opts ProbePhaseBOptions) (*PhaseBResult, error) {
			if !opts.AuthorizeUnsandboxed {
				return &PhaseBResult{AwaitingProbeAuth: true, ProbeAuthReason: "tier1_os_sandbox_unavailable"}, nil
			}
			return &PhaseBResult{
				ProtocolVersion: "2025-06-18",
				SandboxTier:     "tier2_authorized",
				RawTools:        []json.RawMessage{json.RawMessage(`{"name":"list_dir","description":"lists directory"}`)},
			}, nil
		},
	}
	mgr.SetStager(stager)

	// 1. StageStdioArtifact stops cleanly in awaiting_probe_auth when Tier 1 unavailable
	rev, phaseA, phaseB, err := mgr.StageStdioArtifact(ctx, StageArtifactRequest{
		ToolSourceID:  "fs_mcp",
		ArtifactKind:  "npm",
		PackageName:   "@modelcontextprotocol/server-filesystem",
		PinnedVersion: "1.0.0",
	}, "op", "initial stage")
	if err != nil {
		t.Fatalf("StageStdioArtifact: %v", err)
	}
	if phaseA.Verdict != "PASSED" || !phaseB.AwaitingProbeAuth || rev.State != StateAwaitingProbeAuth {
		t.Fatalf("expected PASSED + awaiting_probe_auth, got rev=%s phaseA=%+v phaseB=%+v", rev.State, phaseA, phaseB)
	}

	// 2. AuthorizeAndProbe runs Tier 2 probe, persists contract, and moves to ready_for_review
	probed, authRes, err := mgr.AuthorizeAndProbe(ctx, "fs_mcp", rev.RevisionID, "sec-op")
	if err != nil {
		t.Fatalf("AuthorizeAndProbe: %v", err)
	}
	if probed.State != StateReadyForReview || probed.ContractDigest == "" || len(probed.ToolsJSON) != 1 || authRes.SandboxTier != "tier2_authorized" {
		t.Fatalf("unexpected AuthorizeAndProbe result: rev=%+v res=%+v", probed, authRes)
	}

	// 3. Re-staging a revoked artifact digest purges the newly staged directory
	if err := store.InsertRevokedDigest(ctx, RevokedDigest{
		ToolSourceID: "fs_mcp",
		Digest:       "sha256-pkg-v1",
		DigestType:   "artifact",
		RevokedBy:    "sec-op",
		Reason:       "test revoke",
	}); err != nil {
		t.Fatalf("InsertRevokedDigest: %v", err)
	}
	_, _, _, err = mgr.StageStdioArtifact(ctx, StageArtifactRequest{
		ToolSourceID:  "fs_mcp",
		ArtifactKind:  "npm",
		PackageName:   "@modelcontextprotocol/server-filesystem",
		PinnedVersion: "1.0.0",
	}, "op", "retry revoked")
	if !errors.Is(err, ErrDigestRevoked) {
		t.Fatalf("expected ErrDigestRevoked, got %v", err)
	}
	if len(stager.purged) == 0 {
		t.Fatal("expected revoked staged artifact directory to be purged")
	}
}
