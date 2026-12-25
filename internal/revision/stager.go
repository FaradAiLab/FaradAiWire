package revision

import (
	"context"
	"encoding/json"

	"github.com/FaradAiLab/FaradAiWire/internal/filter/contract"
)

// StageArtifactRequest specifies inputs for zero-exec Layer B stdio artifact staging.
type StageArtifactRequest struct {
	ToolSourceID  string
	RevisionID    string
	ArtifactKind  string // "npm", "pypi", "local"
	PackageName   string
	PinnedVersion string
	RegistryURL   string
	BinaryPath    string
	ExtraArgs     []string
}

// StagedArtifact captures the immutable on-disk output of zero-exec staging.
type StagedArtifact struct {
	ArtifactKind       string
	PackageName        string
	PinnedVersion      string
	ArtifactDigest     string
	ArtifactDir        string
	ResolvedEntrypoint string
	LaunchSpec         *LaunchSpec
}

// PhaseAReport summarizes static Package Supply-Chain Audit findings on a staged artifact.
type PhaseAReport struct {
	Verdict         string                `json:"verdict"` // "PASSED", "BLOCKED", "N/A_REMOTE"
	Findings        []contract.Finding    `json:"findings,omitempty"`
	BinaryInventory []BinaryArtifactEntry `json:"binary_inventory,omitempty"`
}

// HasCritical reports whether Phase A emitted any CRITICAL supply-chain finding.
func (r *PhaseAReport) HasCritical() bool {
	if r == nil {
		return false
	}
	for _, f := range r.Findings {
		if f.Severity == contract.SeverityCritical {
			return true
		}
	}
	return false
}

// ProbePhaseBOptions configures Tier 1 sandboxed or Tier 2 explicitly authorized Phase B probing.
type ProbePhaseBOptions struct {
	AuthorizeUnsandboxed bool
	ActorID              string
}

// PhaseBResult holds the tools discovered during Phase B metadata probing.
type PhaseBResult struct {
	ProtocolVersion    string
	RawTools           []json.RawMessage
	SandboxTier        string // "tier1_os_sandbox" or "tier2_authorized"
	AwaitingProbeAuth  bool
	ProbeAuthReason    string
}

// ArtifactStager abstracts Layer B stdio zero-exec staging, Phase A supply-chain audit,
// Phase B sandboxed probing, and artifact cleanup so Phase 2 stays decoupled from Phase 3.
type ArtifactStager interface {
	Stage(ctx context.Context, req StageArtifactRequest) (*StagedArtifact, error)
	AuditPhaseA(ctx context.Context, artifact *StagedArtifact) (*PhaseAReport, error)
	ProbePhaseB(ctx context.Context, artifact *StagedArtifact, opts ProbePhaseBOptions) (*PhaseBResult, error)
	PurgeArtifact(ctx context.Context, toolSourceID, revisionID, artifactDir string) error
}
