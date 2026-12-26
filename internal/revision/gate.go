package revision

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/agent"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/contract"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/dlp"
	"github.com/FaradAiLab/FaradAiWire/internal/guard"
	"github.com/FaradAiLab/FaradAiWire/internal/metrics"
)

const (
	VerdictPassed           = "PASSED"
	VerdictPartialScan      = "PARTIAL_SCAN"
	VerdictBlockedPromotion = "BLOCKED_PROMOTION"

	L2StatusPassed         = "PASSED"
	L2StatusBlocked        = "BLOCKED"
	L2StatusSkippedOffline = string(guard.ContractStatusL2SkippedOffline)
)

// GateConfig wires the Two-Phase Promotion Gate dependencies.
type GateConfig struct {
	Manager     *Manager
	DLPFilter   *dlp.DLPFilter
	GuardFilter *guard.GuardFilter
	AgentRepo   agent.Resolver
}

// PromotionGate orchestrates Phase A supply-chain results, Phase B Contract Diff, Schema Widening,
// Cross-Server Shadowing, non-mutating DLP EvaluateAll, and delta-cached chunked L2 AI Guard.
type PromotionGate struct {
	manager     *Manager
	dlpFilter   *dlp.DLPFilter
	guardFilter *guard.GuardFilter
	agentRepo   agent.Resolver
	scanner     *contract.Scanner
}

// NewPromotionGate constructs a Two-Phase Promotion Gate orchestrator.
func NewPromotionGate(cfg GateConfig) *PromotionGate {
	return &PromotionGate{
		manager:     cfg.Manager,
		dlpFilter:   cfg.DLPFilter,
		guardFilter: cfg.GuardFilter,
		agentRepo:   cfg.AgentRepo,
		scanner:     contract.NewScanner(),
	}
}

// GateEvaluation captures the complete auditable verdict for a staged revision.
type GateEvaluation struct {
	ToolSourceID       string                `json:"tool_source_id"`
	RevisionID         string                `json:"revision_id"`
	Verdict            string                `json:"verdict"` // PASSED, PARTIAL_SCAN, BLOCKED_PROMOTION
	L2Status           string                `json:"l2_status"`
	PhaseAStatus       string                `json:"phase_a_status"` // PASSED, BLOCKED, N/A_REMOTE
	PromotionAllowed   bool                  `json:"promotion_allowed"`
	RequiresPartialAck bool                  `json:"requires_partial_ack"`
	Findings           []contract.Finding    `json:"findings,omitempty"`
	DLPMatches         []dlp.Match           `json:"dlp_matches,omitempty"`
	BinaryInventory    []BinaryArtifactEntry `json:"binary_inventory,omitempty"`
	Diff               *ContractDiff         `json:"diff,omitempty"`
	ScannedAt          time.Time             `json:"scanned_at"`
}

// PromoteRequest captures operator promotion inputs for Stage 4 confirmation.
type PromoteRequest struct {
	ToolSourceID           string
	RevisionID             string
	ActorID                string
	Reason                 string
	AcknowledgePartialScan bool
	StrictPromotion        bool
	PhaseAReport           *PhaseAReport
}

// EvaluateRevision runs Stages 1–3 of the Two-Phase Promotion Gate against revisionID, persists
// the immutable ScanReport in DuckDB, and transitions non-blocked candidates to ready_for_review.
func (g *PromotionGate) EvaluateRevision(ctx context.Context, toolSourceID, revisionID string, phaseA *PhaseAReport) (*GateEvaluation, error) {
	if g == nil || g.manager == nil {
		return nil, errors.New("promotion gate manager is not configured")
	}
	store := g.manager.Store()
	staged, err := store.GetRevision(ctx, toolSourceID, revisionID)
	if err != nil {
		return nil, err
	}

	var activeTools []json.RawMessage
	if active, err := store.GetActiveRevision(ctx, toolSourceID); err == nil && active != nil {
		activeTools = active.ToolsJSON
	}

	eval := &GateEvaluation{
		ToolSourceID: toolSourceID,
		RevisionID:   revisionID,
		Verdict:      VerdictPassed,
		L2Status:     L2StatusPassed,
		PhaseAStatus: "N/A_REMOTE",
		ScannedAt:    time.Now().UTC(),
	}

	// Stage 1: Phase A Supply-Chain Audit check
	if phaseA != nil {
		eval.PhaseAStatus = phaseA.Verdict
		eval.BinaryInventory = append(eval.BinaryInventory, phaseA.BinaryInventory...)
		eval.Findings = append(eval.Findings, phaseA.Findings...)
	} else if len(staged.BinaryInventory) > 0 {
		eval.BinaryInventory = append(eval.BinaryInventory, staged.BinaryInventory...)
	}

	// Stage 2: Contract Diff + Schema Widening + External $ref + Full-Schema/Unicode/Shadowing
	diff, err := ComputeContractDiff(activeTools, staged.ToolsJSON)
	if err != nil {
		return nil, fmt.Errorf("compute contract diff: %w", err)
	}
	eval.Diff = diff
	appendDiffFindings(eval, diff)

	rawToolMaps := rawMessagesToMaps(staged.ToolsJSON)
	siblings, profileSnapshots := g.collectSiblingTools(toolSourceID)
	scanOpts := contract.ScanOptions{
		ToolSourceID: toolSourceID,
		Siblings:     siblings,
	}

	// Check wire tool name collisions across every Security Profile referencing this Tool Source
	for _, snap := range profileSnapshots {
		combined := buildCombinedToolsForCollisionCheck(snap, toolSourceID, rawToolMaps)
		eval.Findings = append(eval.Findings, contract.CheckNameCollisions(combined, snap.Config)...)
	}

	// Stage 3a: Non-mutating per-leaf DLP EvaluateAll
	g.evaluateDLPFindings(ctx, eval, rawToolMaps)

	// Stage 3b: Static Contract Scanner + Delta-Cached Chunked L2 AI Guard
	g.evaluateGuardFindings(ctx, eval, rawToolMaps, scanOpts)

	// Stage 4 Verdict determination
	finalizeVerdict(eval, phaseA)
	metrics.Default().ObservePromotionGate(eval.Verdict, eval.L2Status, time.Since(eval.ScannedAt))

	// Persist ScanReport in DuckDB
	findingsBytes, _ := json.Marshal(eval.Findings)
	binBytes, _ := json.Marshal(eval.BinaryInventory)
	diffBytes, _ := json.Marshal(eval.Diff)
	if err := store.SaveScanReport(ctx, &ScanReport{
		ToolSourceID:        toolSourceID,
		RevisionID:          revisionID,
		Phase:               "promotion_gate",
		Verdict:             eval.Verdict,
		L2Status:            eval.L2Status,
		FindingsJSON:        findingsBytes,
		BinaryInventoryJSON: binBytes,
		DiffJSON:            diffBytes,
		ScannedAt:           eval.ScannedAt,
	}); err != nil {
		slog.WarnContext(ctx, "Failed to persist promotion gate scan report",
			slog.String("tool_source_id", toolSourceID),
			slog.String("revision_id", revisionID),
			slog.String("error", err.Error()),
		)
	}

	// Transition candidate to ready_for_review so operator can inspect findings & promote/reject
	if staged.State == StateStaged || staged.State == StatePhaseAAudited || staged.State == StateAwaitingProbeAuth {
		if _, err := g.manager.TransitionState(ctx, toolSourceID, revisionID, StateReadyForReview, "promotion-gate", eval.Verdict); err != nil {
			slog.WarnContext(ctx, "Failed to transition revision to ready_for_review",
				slog.String("tool_source_id", toolSourceID),
				slog.String("revision_id", revisionID),
				slog.String("error", err.Error()),
			)
		}
	}

	return eval, nil
}

func appendDiffFindings(eval *GateEvaluation, diff *ContractDiff) {
	for _, w := range diff.SchemaWidenings {
		sev := contract.SeverityHigh
		if strings.EqualFold(w.Severity, "CRITICAL") {
			sev = contract.SeverityCritical
		}
		eval.Findings = append(eval.Findings, contract.Finding{
			RuleID:   w.Rule,
			Category: "schema_widening",
			Severity: sev,
			ToolName: w.ToolName,
			JSONPath: w.JSONPath,
			Message:  w.Message,
		})
	}
	for _, a := range diff.AnnotationDowngrades {
		sev := contract.SeverityHigh
		if strings.EqualFold(a.Severity, "MEDIUM") {
			sev = contract.SeverityMedium
		}
		eval.Findings = append(eval.Findings, contract.Finding{
			RuleID:   "annotation_safety_downgrade",
			Category: "annotation_spoofing",
			Severity: sev,
			ToolName: a.ToolName,
			JSONPath: "$.annotations." + a.Field,
			Message:  a.Message,
		})
	}
}

func (g *PromotionGate) evaluateDLPFindings(ctx context.Context, eval *GateEvaluation, rawToolMaps []map[string]interface{}) {
	if g.dlpFilter == nil {
		return
	}
	matches := g.dlpFilter.EvaluateToolsListContract(ctx, rawToolMaps)
	eval.DLPMatches = matches
	for _, m := range matches {
		sev := contract.SeverityMedium
		if m.Action == dlp.ActionBlock {
			sev = contract.SeverityCritical
		} else if m.Action == dlp.ActionHITL || m.Action == dlp.ActionMask {
			sev = contract.SeverityHigh
		}
		eval.Findings = append(eval.Findings, contract.Finding{
			RuleID:   "dlp_" + m.RuleName,
			Category: "dlp",
			Severity: sev,
			ToolName: m.ToolName,
			JSONPath: m.JSONPath,
			Message:  fmt.Sprintf("DLP rule %q (%s) matched at %s", m.RuleName, m.Action, m.JSONPath),
			Evidence: m.Evidence,
		})
	}
}

func (g *PromotionGate) evaluateGuardFindings(ctx context.Context, eval *GateEvaluation, rawToolMaps []map[string]interface{}, scanOpts contract.ScanOptions) {
	if g.guardFilter == nil {
		// No GuardFilter configured: still run deterministic static scanner and mark L2 explicitly skipped!
		staticRes := g.scanner.ScanTools(rawToolMaps, scanOpts)
		eval.Findings = append(eval.Findings, staticRes.Findings...)
		eval.L2Status = L2StatusSkippedOffline
		return
	}
	guardReport, guardErr := g.guardFilter.InspectToolsListContract(ctx, rawToolMaps, guard.ContractInspectOptions{
		Mode:        guard.ContractModePromotion,
		ScanOptions: scanOpts,
	})
	if guardReport == nil {
		// Fail closed: still enforce deterministic static checks and mark L2 explicitly skipped.
		staticRes := g.scanner.ScanTools(rawToolMaps, scanOpts)
		eval.Findings = append(eval.Findings, staticRes.Findings...)
		eval.L2Status = L2StatusSkippedOffline
		return
	}
	eval.Findings = append(eval.Findings, guardReport.StaticFindings...)
	eval.Findings = append(eval.Findings, guardReport.L2Findings...)
	if len(guardReport.L2Findings) > 0 {
		eval.L2Status = L2StatusBlocked
	} else if guardReport.L2SkippedOffline || guardErr != nil {
		eval.L2Status = L2StatusSkippedOffline
	}
}

func finalizeVerdict(eval *GateEvaluation, phaseA *PhaseAReport) {
	hasCritical := phaseA != nil && phaseA.HasCritical()
	if !hasCritical {
		for _, f := range eval.Findings {
			if f.Severity == contract.SeverityCritical {
				hasCritical = true
				break
			}
		}
	}

	if hasCritical {
		eval.Verdict = VerdictBlockedPromotion
		eval.PromotionAllowed = false
	} else if eval.L2Status == L2StatusSkippedOffline {
		eval.Verdict = VerdictPartialScan
		eval.RequiresPartialAck = true
		eval.PromotionAllowed = true // Allowed only when not strict_promotion and operator passes acknowledge_partial_scan=true
	} else {
		eval.Verdict = VerdictPassed
		eval.PromotionAllowed = true
	}
}

// PromoteWithGate enforces the Two-Phase Promotion Gate fail-closed before activating revisionID.
func (g *PromotionGate) PromoteWithGate(ctx context.Context, req PromoteRequest) (*ToolSourceRevision, *GateEvaluation, error) {
	eval, err := g.EvaluateRevision(ctx, req.ToolSourceID, req.RevisionID, req.PhaseAReport)
	if err != nil {
		return nil, nil, err
	}

	if eval.Verdict == VerdictBlockedPromotion {
		return nil, eval, fmt.Errorf("%w: %d findings blocked promotion of %s/%s", ErrPromotionBlocked, len(eval.Findings), req.ToolSourceID, req.RevisionID)
	}

	strict := req.StrictPromotion
	if !strict && g.manager.protocolStore != nil {
		if p, pErr := g.manager.protocolStore.Get(req.ToolSourceID); pErr == nil && p != nil && p.UpdatePolicy != nil && p.UpdatePolicy.StrictPromotion {
			strict = true
		}
	}

	if eval.L2Status == L2StatusSkippedOffline {
		if strict {
			return nil, eval, fmt.Errorf("%w: strict_promotion forbids promoting with L2_SKIPPED_GUARD_OFFLINE", ErrPromotionBlocked)
		}
		if !req.AcknowledgePartialScan {
			return nil, eval, ErrPartialScanAckRequired
		}
	}

	rev, err := g.manager.Promote(ctx, req.ToolSourceID, req.RevisionID, req.ActorID, req.Reason)
	if err != nil {
		return nil, eval, err
	}
	return rev, eval, nil
}

func (g *PromotionGate) collectSiblingTools(toolSourceID string) ([]contract.SiblingTool, []agent.AgentSnapshot) {
	if g.agentRepo == nil {
		return nil, nil
	}
	snaps, err := g.agentRepo.ListAgentSnapshots()
	if err != nil {
		return nil, nil
	}
	var attached []agent.AgentSnapshot
	var siblings []contract.SiblingTool
	seen := make(map[string]bool)

	for _, snap := range snaps {
		if snap.Config == nil {
			continue
		}
		usesSource := false
		for _, p := range snap.Config.Protocols {
			if strings.EqualFold(p.ID, toolSourceID) || strings.EqualFold(p.Name, toolSourceID) {
				usesSource = true
				break
			}
		}
		if !usesSource {
			continue
		}
		attached = append(attached, snap)
		for _, t := range snap.Manifest {
			if strings.EqualFold(t.ProtocolID, toolSourceID) || strings.EqualFold(t.ProtocolName, toolSourceID) {
				continue
			}
			raw := t.RawName
			if raw == "" {
				raw = t.Name
			}
			key := t.ProtocolID + "|" + raw + "|" + t.Name
			if seen[key] {
				continue
			}
			seen[key] = true
			siblings = append(siblings, contract.SiblingTool{
				ToolSourceID:   t.ProtocolID,
				RawName:        raw,
				AggregatedName: t.Name,
			})
		}
	}
	return siblings, attached
}

func buildCombinedToolsForCollisionCheck(snap agent.AgentSnapshot, targetSourceID string, stagedTools []map[string]interface{}) []agent.ToolMetadata {
	var combined []agent.ToolMetadata
	for _, t := range snap.Manifest {
		if strings.EqualFold(t.ProtocolID, targetSourceID) || strings.EqualFold(t.ProtocolName, targetSourceID) {
			continue
		}
		combined = append(combined, t)
	}
	for _, rt := range stagedTools {
		name, _ := rt["name"].(string)
		if name == "" {
			continue
		}
		combined = append(combined, agent.ToolMetadata{
			ProtocolID: targetSourceID,
			RawName:    name,
			Name:       name,
		})
	}
	return combined
}

func rawMessagesToMaps(raws []json.RawMessage) []map[string]interface{} {
	out := make([]map[string]interface{}, 0, len(raws))
	for _, r := range raws {
		var m map[string]interface{}
		if err := json.Unmarshal(r, &m); err == nil && m != nil {
			out = append(out, m)
		}
	}
	return out
}
