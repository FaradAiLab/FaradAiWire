package revision

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// RevisionState defines the immutable lifecycle state of a Tool Source Revision.
type RevisionState string

const (
	StateStaged            RevisionState = "staged"
	StatePhaseAAudited     RevisionState = "phase_a_audited"
	StateAwaitingProbeAuth RevisionState = "awaiting_probe_auth"
	StateReadyForReview    RevisionState = "ready_for_review"
	StateActive            RevisionState = "active"
	StateArchived          RevisionState = "archived"
	StateRejected          RevisionState = "rejected"
	StateRevoked           RevisionState = "revoked"
	StateFailed            RevisionState = "failed"
)

var (
	// ErrInvalidStateTransition is returned when an illegal revision lifecycle transition is attempted.
	ErrInvalidStateTransition = errors.New("invalid revision state transition")
	// ErrRevisionNotFound is returned when the requested Tool Source Revision does not exist.
	ErrRevisionNotFound = errors.New("tool source revision not found")
	// ErrDigestRevoked is returned when staging or activating a permanently revoked digest.
	ErrDigestRevoked = errors.New("revision digest is permanently revoked")
	// ErrNoHealthyRollbackTarget is returned when no healthy archived revision exists for rollback.
	ErrNoHealthyRollbackTarget = errors.New("no healthy archived revision available for rollback")
	// ErrPromotionBlocked is returned when CRITICAL findings block promotion fail-closed.
	ErrPromotionBlocked = errors.New("promotion blocked by critical security findings")
	// ErrPartialScanAckRequired is returned when AI Guard was offline and explicit acknowledgment is missing.
	ErrPartialScanAckRequired = errors.New("explicit acknowledge_partial_scan=true is required for L2_SKIPPED_GUARD_OFFLINE")
	// ErrStagerUnavailable is returned when Layer B stdio staging is requested without an ArtifactStager.
	ErrStagerUnavailable = errors.New("stdio artifact stager is not configured")
	// ErrInvalidIdentifier is returned when tool_source_id or revision_id fails pathguard validation.
	ErrInvalidIdentifier = errors.New("invalid revision or tool source identifier")
)

var allowedTransitions = map[RevisionState]map[RevisionState]bool{
	StateStaged: {
		StatePhaseAAudited:  true,
		StateReadyForReview: true, // Remote HTTP/SSE skips Phase A package audit
		StateRejected:       true,
		StateFailed:         true,
		StateRevoked:        true,
	},
	StatePhaseAAudited: {
		StateAwaitingProbeAuth: true,
		StateReadyForReview:    true,
		StateRejected:          true,
		StateFailed:            true,
		StateRevoked:           true,
	},
	StateAwaitingProbeAuth: {
		StateReadyForReview: true,
		StateRejected:       true,
		StateFailed:         true,
		StateRevoked:        true,
	},
	StateReadyForReview: {
		StateActive:   true,
		StateRejected: true,
		StateRevoked:  true,
		StateFailed:   true,
	},
	StateActive: {
		StateArchived: true,
		StateRevoked:  true,
	},
	StateArchived: {
		StateActive:  true, // Explicit operator rollback
		StateRevoked: true,
	},
	// Terminal states: rejected, revoked, failed cannot transition to active or any other live state.
	StateRejected: {
		StateRevoked: true,
	},
	StateFailed: {
		StateRevoked: true,
	},
	StateRevoked: {},
}

// ValidateTransition enforces the strict revision lifecycle state machine fail-closed.
func ValidateTransition(from, to RevisionState) error {
	nexts, ok := allowedTransitions[from]
	if !ok || !nexts[to] {
		return fmt.Errorf("%w: cannot transition from %q to %q", ErrInvalidStateTransition, from, to)
	}
	return nil
}

// LaunchSpec stores the immutable global launch specification owned by a Tool Source Revision
// (separate from per-profile ExtraArgs/Env overrides in Profile Tool Source Binding).
type LaunchSpec struct {
	Type               string   `json:"type"` // "stdio", "sse", "http"
	Command            string   `json:"command,omitempty"`
	BaseArgs           []string `json:"base_args,omitempty"`
	URLOrCommand       string   `json:"url_or_command,omitempty"`
	ArtifactDir        string   `json:"artifact_dir,omitempty"`
	ResolvedEntrypoint string   `json:"resolved_entrypoint,omitempty"`
}

// BinaryArtifactEntry records an inventoried compiled binary or native addon inside a staged package.
type BinaryArtifactEntry struct {
	RelativePath   string `json:"relative_path"`
	SHA256         string `json:"sha256"`
	SizeBytes      int64  `json:"size_bytes"`
	Format         string `json:"format"`         // "elf", "macho", "pe", "wasm", "addon"
	Classification string `json:"classification"` // "compiled_mcp_binary", "native_addon", "shared_library"
}

// ToolSourceRevision is an immutable versioned snapshot of a Tool Source combining Layer A
// (MCP Tool Contract) and optional Layer B (Stdio Runtime Artifact).
type ToolSourceRevision struct {
	ToolSourceID       string                `json:"tool_source_id"`
	RevisionID         string                `json:"revision_id"`
	SeqNum             int                   `json:"seq_num"`
	State              RevisionState         `json:"state"`
	ContractDigest     string                `json:"contract_digest"`
	ToolsetDigest      string                `json:"toolset_digest"`
	ProtocolVersion    string                `json:"protocol_version,omitempty"`
	ToolsJSON          []json.RawMessage     `json:"tools_json,omitempty"`
	ArtifactKind       string                `json:"artifact_kind,omitempty"` // "remote", "npm", "pypi", "local"
	PackageName        string                `json:"package_name,omitempty"`
	PinnedVersion      string                `json:"pinned_version,omitempty"`
	ArtifactDigest     string                `json:"artifact_digest,omitempty"`
	ArtifactDir        string                `json:"artifact_dir,omitempty"`
	ResolvedEntrypoint string                `json:"resolved_entrypoint,omitempty"`
	LaunchSpec         *LaunchSpec           `json:"launch_spec,omitempty"`
	BinaryInventory    []BinaryArtifactEntry `json:"binary_inventory,omitempty"`
	CreatedAt          time.Time             `json:"created_at"`
	PromotedAt         *time.Time            `json:"promoted_at,omitempty"`
	ArchivedAt         *time.Time            `json:"archived_at,omitempty"`
	RevokedAt          *time.Time            `json:"revoked_at,omitempty"`
	ActorID            string                `json:"actor_id,omitempty"`
	Reason             string                `json:"reason,omitempty"`
}

// ScanReport persists an immutable audit record for Phase A, Phase B, or combined promotion scans.
type ScanReport struct {
	ID                  string          `json:"id"`
	ToolSourceID        string          `json:"tool_source_id"`
	RevisionID          string          `json:"revision_id"`
	Phase               string          `json:"phase"`     // "phase_a", "phase_b", "promotion_gate"
	Verdict             string          `json:"verdict"`   // "PASSED", "PARTIAL_SCAN", "BLOCKED_PROMOTION", "FAILED"
	L2Status            string          `json:"l2_status"` // "PASSED", "BLOCKED", "L2_SKIPPED_GUARD_OFFLINE", "N/A_PHASE_A"
	FindingsJSON        json.RawMessage `json:"findings_json,omitempty"`
	BinaryInventoryJSON json.RawMessage `json:"binary_inventory_json,omitempty"`
	DiffJSON            json.RawMessage `json:"diff_json,omitempty"`
	ScannedAt           time.Time       `json:"scanned_at"`
}

// RevokedDigest permanently denylists a contract or artifact digest for a Tool Source.
type RevokedDigest struct {
	ToolSourceID string    `json:"tool_source_id"`
	Digest       string    `json:"digest"`
	DigestType   string    `json:"digest_type"` // "contract" or "artifact"
	RevokedAt    time.Time `json:"revoked_at"`
	RevokedBy    string    `json:"revoked_by"`
	Reason       string    `json:"reason"`
}
