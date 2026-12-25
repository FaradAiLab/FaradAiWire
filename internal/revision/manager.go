package revision

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/filter/schema"
	"github.com/FaradAiLab/FaradAiWire/internal/metrics"
	"github.com/FaradAiLab/FaradAiWire/internal/pathguard"
	"github.com/FaradAiLab/FaradAiWire/internal/protocol"
)

const (
	// DefaultMaxArchivedRevisions retains N=2 archived revisions alongside 1 active and <=1 staged.
	DefaultMaxArchivedRevisions = 2
)

// ActivationCallback is invoked after a revision becomes active (used by ARCH-102 graceful cutover).
type ActivationCallback func(ctx context.Context, rev *ToolSourceRevision) error

// SuspendCallback is invoked when revoking the last healthy active revision suspends a Tool Source
// fail-closed so active sessions terminate upstream connections immediately.
type SuspendCallback func(ctx context.Context, toolSourceID, revokedRevisionID string) error

// ManagerConfig configures the Tool Source Revision lifecycle orchestrator.
type ManagerConfig struct {
	Store                Store
	ProtocolStore        protocol.Store
	Stager               ArtifactStager
	MCPStoreRoot         string // $FARADAI_WIRE_HOME/mcp-store
	MaxArchivedRevisions int
	OnActivate           ActivationCallback
	OnSuspend            SuspendCallback
}

// Manager coordinates immutable Tool Source Revisions, state transitions, retention pruning,
// revoked digest denylisting, multi-store atomic commit ordering, and crash reconciliation.
type Manager struct {
	store         Store
	protocolStore protocol.Store
	stager        ArtifactStager
	mcpStoreRoot  string
	maxArchived   int
	onActivate    ActivationCallback
	onSuspend     SuspendCallback
	mu            sync.Mutex // guards callbacks, stager, and sourceLocks map only
	sourceLocks   map[string]*sync.Mutex
}

// NewManager creates a Tool Source Revision Manager.
func NewManager(cfg ManagerConfig) *Manager {
	maxArch := cfg.MaxArchivedRevisions
	if maxArch <= 0 {
		maxArch = DefaultMaxArchivedRevisions
	}
	return &Manager{
		store:         cfg.Store,
		protocolStore: cfg.ProtocolStore,
		stager:        cfg.Stager,
		mcpStoreRoot:  strings.TrimSpace(cfg.MCPStoreRoot),
		maxArchived:   maxArch,
		onActivate:    cfg.OnActivate,
		onSuspend:     cfg.OnSuspend,
		sourceLocks:   make(map[string]*sync.Mutex),
	}
}

// SetOnActivate binds or updates the post-promotion live cutover callback.
func (m *Manager) SetOnActivate(cb ActivationCallback) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onActivate = cb
}

// SetOnSuspend binds or updates the callback fired when a Tool Source is suspended fail-closed.
func (m *Manager) SetOnSuspend(cb SuspendCallback) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onSuspend = cb
}

// SetStager binds a Phase 3 ArtifactStager implementation.
func (m *Manager) SetStager(stager ArtifactStager) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stager = stager
}

// HasStager reports whether a Layer B ArtifactStager is configured.
func (m *Manager) HasStager() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stager != nil
}

func (m *Manager) getCallbacks() (ActivationCallback, SuspendCallback, ArtifactStager) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.onActivate, m.onSuspend, m.stager
}

func (m *Manager) lockSource(toolSourceID string) func() {
	key := strings.ToLower(strings.TrimSpace(toolSourceID))
	m.mu.Lock()
	if m.sourceLocks == nil {
		m.sourceLocks = make(map[string]*sync.Mutex)
	}
	srcMu, ok := m.sourceLocks[key]
	if !ok {
		srcMu = &sync.Mutex{}
		m.sourceLocks[key] = srcMu
	}
	m.mu.Unlock()
	srcMu.Lock()
	return srcMu.Unlock
}

// Store returns the underlying revision Store.
func (m *Manager) Store() Store {
	return m.store
}

// StageRevisionInput defines parameters for staging a new immutable Tool Source Revision.
type StageRevisionInput struct {
	ToolSourceID       string
	ProtocolVersion    string
	ToolsJSON          []json.RawMessage
	ArtifactKind       string // "remote", "npm", "pypi", "local"
	PackageName        string
	PinnedVersion      string
	ArtifactDigest     string
	ArtifactDir        string
	ResolvedEntrypoint string
	LaunchSpec         *LaunchSpec
	BinaryInventory    []BinaryArtifactEntry
	ActorID            string
	Reason             string
}

// StageRevision creates a new immutable revision in StateStaged after verifying neither its
// contract_digest nor artifact_digest is permanently revoked. Enforces at most 1 active staged
// revision per Tool Source by rejecting/purging any prior unpromoted staged candidate.
func (m *Manager) StageRevision(ctx context.Context, in StageRevisionInput) (*ToolSourceRevision, error) {
	if err := pathguard.ValidateSafeIdentifier(strings.TrimSpace(in.ToolSourceID)); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidIdentifier, err)
	}

	unlock := m.lockSource(in.ToolSourceID)

	contractDigest, toolsetDigest, err := computeRevisionDigests(in.ToolsJSON)
	if err != nil {
		unlock()
		return nil, fmt.Errorf("compute revision digests: %w", err)
	}

	// Permanently block re-staging any revoked contract or artifact digest.
	if err := m.assertDigestsNotRevokedLocked(ctx, in.ToolSourceID, contractDigest, in.ArtifactDigest); err != nil {
		unlock()
		metrics.Default().ObserveRevisionOperation("stage", "blocked")
		return nil, err
	}

	// Enforce <= 1 staged candidate per Tool Source by superseding prior unpromoted staged revisions.
	existing, err := m.store.ListRevisions(ctx, in.ToolSourceID)
	if err != nil {
		unlock()
		return nil, err
	}
	var toPurge []*ToolSourceRevision
	for _, old := range existing {
		switch old.State {
		case StateStaged, StatePhaseAAudited, StateAwaitingProbeAuth, StateReadyForReview:
			if updErr := m.store.UpdateRevisionState(ctx, in.ToolSourceID, old.RevisionID, StateRejected, in.ActorID, "superseded by newer staged revision"); updErr != nil {
				slog.WarnContext(ctx, "Failed to mark superseded revision rejected",
					slog.String("tool_source_id", in.ToolSourceID),
					slog.String("revision_id", old.RevisionID),
					slog.String("error", updErr.Error()),
				)
			}
			toPurge = append(toPurge, old)
		}
	}

	seq, err := m.store.NextSeqNum(ctx, in.ToolSourceID)
	if err != nil {
		unlock()
		m.purgeRevisionsUnlocked(ctx, toPurge)
		return nil, err
	}
	shortHash := contractDigest
	if shortHash == "" {
		shortHash = in.ArtifactDigest
	}
	if len(shortHash) > 8 {
		shortHash = shortHash[:8]
	}
	if shortHash == "" {
		shortHash = "00000000"
	}
	revID := fmt.Sprintf("rev-%d-%s", seq, shortHash)
	artifactKind := in.ArtifactKind
	if artifactKind == "" {
		artifactKind = "remote"
	}

	rev := &ToolSourceRevision{
		ToolSourceID:       in.ToolSourceID,
		RevisionID:         revID,
		SeqNum:             seq,
		State:              StateStaged,
		ContractDigest:     contractDigest,
		ToolsetDigest:      toolsetDigest,
		ProtocolVersion:    in.ProtocolVersion,
		ToolsJSON:          in.ToolsJSON,
		ArtifactKind:       artifactKind,
		PackageName:        in.PackageName,
		PinnedVersion:      in.PinnedVersion,
		ArtifactDigest:     in.ArtifactDigest,
		ArtifactDir:        in.ArtifactDir,
		ResolvedEntrypoint: in.ResolvedEntrypoint,
		LaunchSpec:         in.LaunchSpec,
		BinaryInventory:    in.BinaryInventory,
		CreatedAt:          time.Now().UTC(),
		ActorID:            in.ActorID,
		Reason:             in.Reason,
	}
	if err := m.store.CreateRevision(ctx, rev); err != nil {
		unlock()
		m.purgeRevisionsUnlocked(ctx, toPurge)
		metrics.Default().ObserveRevisionOperation("stage", "error")
		return nil, err
	}
	unlock()
	m.purgeRevisionsUnlocked(ctx, toPurge)
	metrics.Default().ObserveRevisionOperation("stage", "ok")
	return rev, nil
}

// StageStdioArtifact executes the full Layer B stdio staging pipeline:
// Stage (zero-exec) -> AuditPhaseA -> DuckDB record -> ProbePhaseB (Tier 1 sandbox).
// If Phase B requires Tier 2 human authorization, the revision stops cleanly in StateAwaitingProbeAuth.
func (m *Manager) StageStdioArtifact(ctx context.Context, req StageArtifactRequest, actorID, reason string) (*ToolSourceRevision, *PhaseAReport, *PhaseBResult, error) {
	_, _, stager := m.getCallbacks()
	if stager == nil {
		return nil, nil, nil, fmt.Errorf("artifact stager is not configured for stdio Tool Source %q", req.ToolSourceID)
	}
	if err := pathguard.ValidateSafeIdentifier(strings.TrimSpace(req.ToolSourceID)); err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %v", ErrInvalidIdentifier, err)
	}

	if strings.TrimSpace(req.RevisionID) == "" {
		seq, err := m.store.NextSeqNum(ctx, req.ToolSourceID)
		if err != nil {
			return nil, nil, nil, err
		}
		req.RevisionID = fmt.Sprintf("stage-%d-%d", seq, time.Now().UTC().Unix())
	}

	staged, err := stager.Stage(ctx, req)
	if err != nil {
		metrics.Default().ObserveRevisionOperation("stage_stdio", "error")
		return nil, nil, nil, fmt.Errorf("stage stdio artifact: %w", err)
	}

	phaseA, err := stager.AuditPhaseA(ctx, staged)
	if err != nil {
		_ = stager.PurgeArtifact(ctx, req.ToolSourceID, req.RevisionID, staged.ArtifactDir)
		metrics.Default().ObserveRevisionOperation("stage_stdio", "error")
		return nil, nil, nil, fmt.Errorf("phase A audit failed: %w", err)
	}

	rev, err := m.StageRevision(ctx, StageRevisionInput{
		ToolSourceID:       req.ToolSourceID,
		ArtifactKind:       staged.ArtifactKind,
		PackageName:        staged.PackageName,
		PinnedVersion:      staged.PinnedVersion,
		ArtifactDigest:     staged.ArtifactDigest,
		ArtifactDir:        staged.ArtifactDir,
		ResolvedEntrypoint: staged.ResolvedEntrypoint,
		LaunchSpec:         staged.LaunchSpec,
		BinaryInventory:    phaseA.BinaryInventory,
		ActorID:            actorID,
		Reason:             reason,
	})
	if err != nil {
		_ = stager.PurgeArtifact(ctx, req.ToolSourceID, req.RevisionID, staged.ArtifactDir)
		metrics.Default().ObserveRevisionOperation("stage_stdio", "blocked")
		return nil, phaseA, nil, err
	}

	findingsBytes, _ := json.Marshal(phaseA.Findings)
	binBytes, _ := json.Marshal(phaseA.BinaryInventory)
	if err := m.store.SaveScanReport(ctx, &ScanReport{
		ToolSourceID:        req.ToolSourceID,
		RevisionID:          rev.RevisionID,
		Phase:               "phase_a",
		Verdict:             phaseA.Verdict,
		L2Status:            "N/A",
		FindingsJSON:        findingsBytes,
		BinaryInventoryJSON: binBytes,
		DiffJSON:            json.RawMessage(`{}`),
		ScannedAt:           time.Now().UTC(),
	}); err != nil {
		slog.WarnContext(ctx, "Failed to persist Phase A scan report",
			slog.String("tool_source_id", req.ToolSourceID),
			slog.String("revision_id", rev.RevisionID),
			slog.String("error", err.Error()),
		)
	}
	if _, err := m.TransitionState(ctx, req.ToolSourceID, rev.RevisionID, StatePhaseAAudited, actorID, phaseA.Verdict); err == nil {
		rev.State = StatePhaseAAudited
	}

	phaseB, err := stager.ProbePhaseB(ctx, staged, ProbePhaseBOptions{
		AuthorizeUnsandboxed: false,
		ActorID:              actorID,
	})
	if err != nil {
		metrics.Default().ObserveRevisionOperation("stage_stdio", "error")
		return rev, phaseA, nil, fmt.Errorf("phase B probe failed: %w", err)
	}

	if phaseB.AwaitingProbeAuth {
		if updated, tErr := m.TransitionState(ctx, req.ToolSourceID, rev.RevisionID, StateAwaitingProbeAuth, actorID, phaseB.ProbeAuthReason); tErr == nil {
			rev = updated
		}
		metrics.Default().ObserveRevisionOperation("stage_stdio", "awaiting_probe_auth")
		return rev, phaseA, phaseB, nil
	}

	contractDigest, toolsetDigest, err := computeRevisionDigests(phaseB.RawTools)
	if err != nil {
		return rev, phaseA, phaseB, fmt.Errorf("compute phase B contract digests: %w", err)
	}
	if err := m.assertDigestsNotRevokedLocked(ctx, req.ToolSourceID, contractDigest, ""); err != nil {
		_, _ = m.Reject(ctx, req.ToolSourceID, rev.RevisionID, actorID, "revoked contract digest detected in Phase B")
		metrics.Default().ObserveRevisionOperation("stage_stdio", "blocked")
		return rev, phaseA, phaseB, err
	}
	if err := m.store.UpdateRevisionContract(ctx, req.ToolSourceID, rev.RevisionID, contractDigest, toolsetDigest, phaseB.ProtocolVersion, phaseB.RawTools); err != nil {
		return rev, phaseA, phaseB, fmt.Errorf("update revision contract after phase B: %w", err)
	}
	rev.ContractDigest = contractDigest
	rev.ToolsetDigest = toolsetDigest
	rev.ProtocolVersion = phaseB.ProtocolVersion
	rev.ToolsJSON = phaseB.RawTools
	metrics.Default().ObserveRevisionOperation("stage_stdio", "ok")
	return rev, phaseA, phaseB, nil
}

// AuthorizeAndProbe executes an operator-authorized Tier 2 Phase B probe on an awaiting_probe_auth
// revision, persists its discovered contract, and transitions it to StateReadyForReview.
func (m *Manager) AuthorizeAndProbe(ctx context.Context, toolSourceID, revisionID, actorID string) (*ToolSourceRevision, *PhaseBResult, error) {
	_, _, stager := m.getCallbacks()
	rev, err := m.store.GetRevision(ctx, toolSourceID, revisionID)
	if err != nil {
		return nil, nil, err
	}
	if rev.State != StateAwaitingProbeAuth {
		return nil, nil, fmt.Errorf("%w: expected awaiting_probe_auth, got %q", ErrInvalidStateTransition, rev.State)
	}

	var phaseB *PhaseBResult
	if stager != nil && rev.LaunchSpec != nil {
		staged := &StagedArtifact{
			ArtifactKind:       rev.ArtifactKind,
			PackageName:        rev.PackageName,
			PinnedVersion:      rev.PinnedVersion,
			ArtifactDigest:     rev.ArtifactDigest,
			ArtifactDir:        rev.ArtifactDir,
			ResolvedEntrypoint: rev.ResolvedEntrypoint,
			LaunchSpec:         rev.LaunchSpec,
		}
		phaseB, err = stager.ProbePhaseB(ctx, staged, ProbePhaseBOptions{
			AuthorizeUnsandboxed: true,
			ActorID:              actorID,
		})
		if err != nil {
			metrics.Default().ObserveRevisionOperation("authorize_probe", "error")
			return nil, nil, fmt.Errorf("authorized tier 2 probe failed: %w", err)
		}
		contractDigest, toolsetDigest, err := computeRevisionDigests(phaseB.RawTools)
		if err != nil {
			return nil, phaseB, fmt.Errorf("compute authorized probe digests: %w", err)
		}
		if err := m.assertDigestsNotRevokedLocked(ctx, toolSourceID, contractDigest, ""); err != nil {
			_, _ = m.Reject(ctx, toolSourceID, revisionID, actorID, "revoked contract digest detected in authorized probe")
			metrics.Default().ObserveRevisionOperation("authorize_probe", "blocked")
			return nil, phaseB, err
		}
		if err := m.store.UpdateRevisionContract(ctx, toolSourceID, revisionID, contractDigest, toolsetDigest, phaseB.ProtocolVersion, phaseB.RawTools); err != nil {
			return nil, phaseB, fmt.Errorf("persist authorized probe contract: %w", err)
		}
		rev.ContractDigest = contractDigest
		rev.ToolsetDigest = toolsetDigest
		rev.ProtocolVersion = phaseB.ProtocolVersion
		rev.ToolsJSON = phaseB.RawTools
	}

	updated, err := m.TransitionState(ctx, toolSourceID, revisionID, StateReadyForReview, actorID, "tier2 explicit human probe authorization")
	if err != nil {
		return nil, phaseB, err
	}
	updated.ContractDigest = rev.ContractDigest
	updated.ToolsetDigest = rev.ToolsetDigest
	updated.ProtocolVersion = rev.ProtocolVersion
	updated.ToolsJSON = rev.ToolsJSON
	metrics.Default().ObserveRevisionOperation("authorize_probe", "ok")
	return updated, phaseB, nil
}

// TransitionState validates and persists a lifecycle state transition.
func (m *Manager) TransitionState(ctx context.Context, toolSourceID, revisionID string, nextState RevisionState, actorID, reason string) (*ToolSourceRevision, error) {
	unlock := m.lockSource(toolSourceID)
	defer unlock()

	rev, err := m.store.GetRevision(ctx, toolSourceID, revisionID)
	if err != nil {
		return nil, err
	}
	if err := ValidateTransition(rev.State, nextState); err != nil {
		return nil, err
	}
	if err := m.store.UpdateRevisionState(ctx, toolSourceID, revisionID, nextState, actorID, reason); err != nil {
		return nil, err
	}
	rev.State = nextState
	rev.ActorID = actorID
	rev.Reason = reason
	return rev, nil
}

// Promote activates a ready_for_review revision following strict multi-store commit ordering:
// 1. Validate state == ready_for_review & digests not revoked
// 2. Atomic DuckDB transaction (demote current active -> archived, target -> active)
// 3. Atomic protocols/<id>.json update (ActiveRevisionID + PinnedVersion + Status="active")
// 4. Prune archived revisions exceeding retention N (preserving DuckDB audit rows)
// 5. Trigger live cutover callback
func (m *Manager) Promote(ctx context.Context, toolSourceID, revisionID, actorID, reason string) (*ToolSourceRevision, error) {
	unlock := m.lockSource(toolSourceID)
	rev, toPurge, err := m.activateLocked(ctx, toolSourceID, revisionID, StateReadyForReview, actorID, reason)
	unlock()
	m.purgeRevisionsUnlocked(ctx, toPurge)
	if err != nil {
		metrics.Default().ObserveRevisionOperation("promote", "error")
		return nil, err
	}
	cb, _, _ := m.getCallbacks()
	if cb != nil {
		if cbErr := cb(ctx, rev); cbErr != nil {
			slog.WarnContext(ctx, "Live cutover callback returned warning after promotion",
				slog.String("tool_source_id", toolSourceID),
				slog.String("revision_id", revisionID),
				slog.String("error", cbErr.Error()),
			)
		}
	}
	metrics.Default().ObserveRevisionOperation("promote", "ok")
	return rev, nil
}

// Rollback activates an archived revision (or the newest healthy archived revision if targetRevisionID == "").
func (m *Manager) Rollback(ctx context.Context, toolSourceID, targetRevisionID, actorID, reason string) (*ToolSourceRevision, error) {
	unlock := m.lockSource(toolSourceID)
	if strings.TrimSpace(targetRevisionID) == "" {
		cand, err := m.findNewestHealthyArchivedLocked(ctx, toolSourceID)
		if err != nil {
			unlock()
			metrics.Default().ObserveRevisionOperation("rollback", "error")
			return nil, err
		}
		targetRevisionID = cand.RevisionID
	}
	if reason == "" {
		reason = "operator rollback"
	}
	rev, toPurge, err := m.activateLocked(ctx, toolSourceID, targetRevisionID, StateArchived, actorID, reason)
	unlock()
	m.purgeRevisionsUnlocked(ctx, toPurge)
	if err != nil {
		metrics.Default().ObserveRevisionOperation("rollback", "error")
		return nil, err
	}
	cb, _, _ := m.getCallbacks()
	if cb != nil {
		if cbErr := cb(ctx, rev); cbErr != nil {
			slog.WarnContext(ctx, "Live cutover callback returned warning after rollback",
				slog.String("tool_source_id", toolSourceID),
				slog.String("revision_id", rev.RevisionID),
				slog.String("error", cbErr.Error()),
			)
		}
	}
	metrics.Default().ObserveRevisionOperation("rollback", "ok")
	return rev, nil
}

// Reject transitions a non-active candidate revision to rejected and purges its disk artifact
// while retaining its scan/rejection audit trail in DuckDB.
func (m *Manager) Reject(ctx context.Context, toolSourceID, revisionID, actorID, reason string) (*ToolSourceRevision, error) {
	unlock := m.lockSource(toolSourceID)

	rev, err := m.store.GetRevision(ctx, toolSourceID, revisionID)
	if err != nil {
		unlock()
		return nil, err
	}
	if err := ValidateTransition(rev.State, StateRejected); err != nil {
		unlock()
		return nil, err
	}
	if err := m.store.UpdateRevisionState(ctx, toolSourceID, revisionID, StateRejected, actorID, reason); err != nil {
		unlock()
		metrics.Default().ObserveRevisionOperation("reject", "error")
		return nil, err
	}
	unlock()
	m.purgeRevisionsUnlocked(ctx, []*ToolSourceRevision{rev})
	rev.State = StateRejected
	rev.ActorID = actorID
	rev.Reason = reason
	metrics.Default().ObserveRevisionOperation("reject", "ok")
	return rev, nil
}

// RevokeResult summarizes the outcome of revoking a revision (including automatic rollback or suspension).
type RevokeResult struct {
	RevokedRevisionID   string `json:"revoked_revision_id"`
	RolledBackToID      string `json:"rolled_back_to_id,omitempty"`
	ToolSourceSuspended bool   `json:"tool_source_suspended"`
}

// Revoke permanently denylists a revision's digests, deletes its disk artifact, and—if it was
// currently active—atomically rolls back to the newest healthy archived revision (or transitions
// the Tool Source to suspended/fail-closed when no healthy archived revision exists).
func (m *Manager) Revoke(ctx context.Context, toolSourceID, revisionID, actorID, reason string) (*RevokeResult, error) {
	unlock := m.lockSource(toolSourceID)
	rev, err := m.store.GetRevision(ctx, toolSourceID, revisionID)
	if err != nil {
		unlock()
		return nil, err
	}
	wasActive := rev.State == StateActive

	if err := ValidateTransition(rev.State, StateRevoked); err != nil {
		unlock()
		return nil, err
	}

	now := time.Now().UTC()
	if rev.ContractDigest != "" {
		if err := m.store.InsertRevokedDigest(ctx, RevokedDigest{
			ToolSourceID: toolSourceID,
			Digest:       rev.ContractDigest,
			DigestType:   "contract",
			RevokedAt:    now,
			RevokedBy:    actorID,
			Reason:       reason,
		}); err != nil {
			unlock()
			return nil, err
		}
	}
	if rev.ArtifactDigest != "" {
		if err := m.store.InsertRevokedDigest(ctx, RevokedDigest{
			ToolSourceID: toolSourceID,
			Digest:       rev.ArtifactDigest,
			DigestType:   "artifact",
			RevokedAt:    now,
			RevokedBy:    actorID,
			Reason:       reason,
		}); err != nil {
			unlock()
			return nil, err
		}
	}

	if err := m.store.UpdateRevisionState(ctx, toolSourceID, revisionID, StateRevoked, actorID, reason); err != nil {
		unlock()
		return nil, err
	}
	toPurge := []*ToolSourceRevision{rev}

	result := &RevokeResult{RevokedRevisionID: revisionID}
	var rollbackTarget *ToolSourceRevision

	if wasActive {
		cand, findErr := m.findNewestHealthyArchivedLocked(ctx, toolSourceID)
		if findErr == nil && cand != nil {
			activated, extraPurge, actErr := m.activateLocked(ctx, toolSourceID, cand.RevisionID, StateArchived, actorID, "auto-rollback after revoking "+revisionID)
			if actErr != nil {
				unlock()
				m.purgeRevisionsUnlocked(ctx, toPurge)
				return nil, fmt.Errorf("auto-rollback after revoke failed: %w", actErr)
			}
			toPurge = append(toPurge, extraPurge...)
			result.RolledBackToID = activated.RevisionID
			rollbackTarget = activated
		} else {
			// No healthy archived revision exists -> suspend Tool Source fail-closed
			result.ToolSourceSuspended = true
			m.updateProtocolPointerLocked(ctx, toolSourceID, "", "", "suspended")
		}
	}

	unlock()
	m.purgeRevisionsUnlocked(ctx, toPurge)

	cb, suspendCb, _ := m.getCallbacks()
	if rollbackTarget != nil {
		if cb != nil {
			if cbErr := cb(ctx, rollbackTarget); cbErr != nil {
				slog.WarnContext(ctx, "Live cutover callback returned warning after revoke auto-rollback",
					slog.String("tool_source_id", toolSourceID),
					slog.String("revision_id", rollbackTarget.RevisionID),
					slog.String("error", cbErr.Error()),
				)
			}
		}
		metrics.Default().ObserveRevisionOperation("revoke", "auto_rollback")
	} else if result.ToolSourceSuspended {
		if suspendCb != nil {
			if cbErr := suspendCb(ctx, toolSourceID, revisionID); cbErr != nil {
				slog.WarnContext(ctx, "Live suspend cutover callback returned warning after revoke",
					slog.String("tool_source_id", toolSourceID),
					slog.String("revision_id", revisionID),
					slog.String("error", cbErr.Error()),
				)
			}
		}
		metrics.Default().ObserveRevisionOperation("revoke", "suspended")
	} else {
		metrics.Default().ObserveRevisionOperation("revoke", "ok")
	}
	return result, nil
}

// ReconcileStartup heals mid-promotion crashes by syncing protocols/<id>.json ActiveRevisionID
// with DuckDB's authoritative active revision and cleaning up orphaned staging directories.
func (m *Manager) ReconcileStartup(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	// 1. Sync protocols/<id>.json pointers with authoritative DuckDB active revisions
	if m.protocolStore != nil {
		activeRevs, err := m.store.ListAllActiveRevisions(ctx)
		if err != nil {
			return fmt.Errorf("list active revisions during reconcile: %w", err)
		}
		for _, rev := range activeRevs {
			m.updateProtocolPointerLocked(ctx, rev.ToolSourceID, rev.RevisionID, rev.PinnedVersion, "active")
		}
	}

	// 2. Clean orphaned directories under $FARADAI_WIRE_HOME/mcp-store/<id>/versions/<dir>
	if m.mcpStoreRoot == "" {
		return nil
	}
	sourceEntries, err := os.ReadDir(m.mcpStoreRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, srcEntry := range sourceEntries {
		if !srcEntry.IsDir() {
			continue
		}
		srcID := srcEntry.Name()
		if err := pathguard.ValidateSafeIdentifier(srcID); err != nil {
			continue
		}
		versionsDir := filepath.Join(m.mcpStoreRoot, srcID, "versions")
		verEntries, err := os.ReadDir(versionsDir)
		if err != nil {
			continue
		}
		revs, err := m.store.ListRevisions(ctx, srcID)
		if err != nil {
			continue
		}
		keepDirs := make(map[string]bool)
		for _, r := range revs {
			switch r.State {
			case StateActive, StateArchived, StateStaged, StatePhaseAAudited, StateAwaitingProbeAuth, StateReadyForReview:
				keepDirs[r.RevisionID] = true
				if r.ArtifactDir != "" {
					keepDirs[filepath.Base(r.ArtifactDir)] = true
				}
			}
		}
		for _, ve := range verEntries {
			if !ve.IsDir() {
				continue
			}
			if !keepDirs[ve.Name()] {
				orphanPath := filepath.Join(versionsDir, ve.Name())
				_ = makeWritableAndRemoveAll(orphanPath)
			}
		}
	}
	return nil
}

func (m *Manager) activateLocked(ctx context.Context, toolSourceID, revisionID string, expectedFrom RevisionState, actorID, reason string) (*ToolSourceRevision, []*ToolSourceRevision, error) {
	rev, err := m.store.GetRevision(ctx, toolSourceID, revisionID)
	if err != nil {
		return nil, nil, err
	}
	if rev.State != expectedFrom {
		return nil, nil, fmt.Errorf("%w: expected state %q before activation, got %q", ErrInvalidStateTransition, expectedFrom, rev.State)
	}
	if err := ValidateTransition(rev.State, StateActive); err != nil {
		return nil, nil, err
	}
	if err := m.assertNotRevokedLocked(ctx, rev); err != nil {
		return nil, nil, err
	}

	if _, err := m.store.ActivateRevision(ctx, toolSourceID, revisionID, actorID, reason); err != nil {
		return nil, nil, err
	}

	m.updateProtocolPointerLocked(ctx, toolSourceID, rev.RevisionID, rev.PinnedVersion, "active")
	toPurge := m.collectExcessArchivedLocked(ctx, toolSourceID)

	updated, err := m.store.GetRevision(ctx, toolSourceID, revisionID)
	if err != nil {
		rev.State = StateActive
		return rev, toPurge, nil
	}
	return updated, toPurge, nil
}

func (m *Manager) assertNotRevokedLocked(ctx context.Context, rev *ToolSourceRevision) error {
	return m.assertDigestsNotRevokedLocked(ctx, rev.ToolSourceID, rev.ContractDigest, rev.ArtifactDigest)
}

func (m *Manager) assertDigestsNotRevokedLocked(ctx context.Context, toolSourceID, contractDigest, artifactDigest string) error {
	if contractDigest != "" {
		if revoked, err := m.store.IsDigestRevoked(ctx, toolSourceID, contractDigest); err != nil {
			return err
		} else if revoked {
			return fmt.Errorf("%w: contract digest %s was previously revoked", ErrDigestRevoked, contractDigest)
		}
	}
	if artifactDigest != "" {
		if revoked, err := m.store.IsDigestRevoked(ctx, toolSourceID, artifactDigest); err != nil {
			return err
		} else if revoked {
			return fmt.Errorf("%w: artifact digest %s was previously revoked", ErrDigestRevoked, artifactDigest)
		}
	}
	return nil
}

func (m *Manager) findNewestHealthyArchivedLocked(ctx context.Context, toolSourceID string) (*ToolSourceRevision, error) {
	revs, err := m.store.ListRevisions(ctx, toolSourceID)
	if err != nil {
		return nil, err
	}
	for _, r := range revs {
		if r.State != StateArchived {
			continue
		}
		if err := m.assertNotRevokedLocked(ctx, r); err != nil {
			continue
		}
		// If it's a stdio revision with a staged disk dir, ensure the directory still exists.
		if r.ArtifactDir != "" {
			if _, statErr := os.Stat(r.ArtifactDir); statErr != nil {
				continue
			}
		}
		return r, nil
	}
	return nil, ErrNoHealthyRollbackTarget
}

func (m *Manager) updateProtocolPointerLocked(ctx context.Context, toolSourceID, activeRevID, pinnedVersion, status string) {
	if m.protocolStore == nil {
		return
	}
	p, err := m.protocolStore.Get(toolSourceID)
	if err != nil || p == nil {
		return
	}
	p.ActiveRevisionID = activeRevID
	if pinnedVersion != "" {
		p.PinnedVersion = pinnedVersion
	}
	if status != "" {
		p.Status = status
	}
	if err := m.protocolStore.Save(p); err != nil {
		slog.WarnContext(ctx, "Failed to sync protocol active_revision_id pointer",
			slog.String("tool_source_id", toolSourceID),
			slog.String("revision_id", activeRevID),
			slog.String("error", err.Error()),
		)
	}
}

func (m *Manager) resolveMaxArchivedLocked(toolSourceID string) int {
	limit := m.maxArchived
	if m.protocolStore != nil {
		if p, err := m.protocolStore.Get(toolSourceID); err == nil && p != nil && p.UpdatePolicy != nil && p.UpdatePolicy.MaxArchivedRevisions > 0 {
			limit = p.UpdatePolicy.MaxArchivedRevisions
		}
	}
	if limit <= 0 {
		limit = DefaultMaxArchivedRevisions
	}
	return limit
}

// collectExcessArchivedLocked returns archived revisions exceeding retention N so disk cleanup
// runs outside the per-source mutex while DuckDB audit rows remain preserved.
func (m *Manager) collectExcessArchivedLocked(ctx context.Context, toolSourceID string) []*ToolSourceRevision {
	limit := m.resolveMaxArchivedLocked(toolSourceID)
	revs, err := m.store.ListRevisions(ctx, toolSourceID)
	if err != nil {
		return nil
	}
	var archived []*ToolSourceRevision
	for _, r := range revs {
		if r.State == StateArchived {
			archived = append(archived, r)
		}
	}
	sort.Slice(archived, func(i, j int) bool { return archived[i].SeqNum > archived[j].SeqNum })
	if len(archived) <= limit {
		return nil
	}
	return archived[limit:]
}

func (m *Manager) purgeRevisionsUnlocked(ctx context.Context, revs []*ToolSourceRevision) {
	if len(revs) == 0 {
		return
	}
	_, _, stager := m.getCallbacks()
	for _, rev := range revs {
		if rev == nil || rev.ArtifactDir == "" {
			continue
		}
		if stager != nil {
			if err := stager.PurgeArtifact(ctx, rev.ToolSourceID, rev.RevisionID, rev.ArtifactDir); err != nil {
				slog.WarnContext(ctx, "Failed to purge revision artifact via stager",
					slog.String("tool_source_id", rev.ToolSourceID),
					slog.String("revision_id", rev.RevisionID),
					slog.String("error", err.Error()),
				)
			}
			continue
		}
		if m.mcpStoreRoot != "" {
			cleanRoot := filepath.Clean(m.mcpStoreRoot)
			cleanDir := filepath.Clean(rev.ArtifactDir)
			if strings.HasPrefix(cleanDir, cleanRoot+string(filepath.Separator)) {
				if err := makeWritableAndRemoveAll(cleanDir); err != nil {
					slog.WarnContext(ctx, "Failed to remove revision artifact directory",
						slog.String("tool_source_id", rev.ToolSourceID),
						slog.String("revision_id", rev.RevisionID),
						slog.String("error", err.Error()),
					)
				}
			}
		}
	}
}

func makeWritableAndRemoveAll(dir string) error {
	_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil || info == nil {
			return nil
		}
		if info.IsDir() {
			_ = os.Chmod(p, 0o700)
		} else {
			_ = os.Chmod(p, 0o600)
		}
		return nil
	})
	return os.RemoveAll(dir)
}

func computeRevisionDigests(toolsJSON []json.RawMessage) (contractDigest, toolsetDigest string, err error) {
	if len(toolsJSON) == 0 {
		return "", "", nil
	}
	toolDigests := make(map[string]string, len(toolsJSON))
	for i, raw := range toolsJSON {
		d, dErr := schema.ComputeToolDigest(raw)
		if dErr != nil {
			return "", "", fmt.Errorf("tool[%d] digest: %w", i, dErr)
		}
		var meta struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(raw, &meta)
		key := meta.Name
		if key == "" {
			key = fmt.Sprintf("tool_%d", i)
		}
		toolDigests[key] = d
	}
	tsDigest := schema.ComputeToolsetDigest(toolDigests)
	return tsDigest, tsDigest, nil
}
