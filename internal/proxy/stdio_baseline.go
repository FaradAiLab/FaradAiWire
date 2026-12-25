package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/filter/contract"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/dlp"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/schema"
	"github.com/FaradAiLab/FaradAiWire/internal/guard"
	"github.com/FaradAiLab/FaradAiWire/internal/metrics"
	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

func (s *StdioProxy) getBaselineStore() *schema.FileBaselineStore {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.baselineStore
}

// checkToolCallBaseline rejects tools/call invocations for tools that are quarantined or not
// present in the pinned baseline for this inline StdioProxy target.
func (s *StdioProxy) checkToolCallBaseline(ctx context.Context, toolName string) *mcp.Error {
	store := s.getBaselineStore()
	if store == nil || strings.TrimSpace(toolName) == "" {
		return nil
	}
	targetID := s.targetID
	if targetID == "" {
		targetID = schema.ComputeStdioTargetID(s.cmdPath, s.cmdArgs)
	}
	doc, err := store.LoadTarget(ctx, targetID)
	if err != nil {
		if errors.Is(err, schema.ErrSchemaNotFound) {
			return nil
		}
		return mcp.NewError(mcp.ErrToolSchemaDrift, fmt.Sprintf("Failed to load baseline for '%s': %v", targetID, err), nil)
	}
	if !doc.IsPinned {
		return nil
	}
	for _, q := range doc.QuarantinedTools {
		if strings.EqualFold(q.ToolName, toolName) {
			metrics.Default().ObserveSchemaDriftBlock("stdio_proxy")
			return mcp.NewError(
				mcp.ErrToolSchemaDrift,
				fmt.Sprintf("Tool '%s' is quarantined due to contract drift (%s). Approve via: faradaiwire mcp approve-baseline %s", toolName, q.Reason, targetID),
				map[string]interface{}{
					"target_id": targetID,
					"tool":      toolName,
					"reason":    q.Reason,
					"cli_hint":  fmt.Sprintf("faradaiwire mcp approve-baseline %s", targetID),
				},
			)
		}
	}
	if _, ok := doc.Tools[toolName]; !ok {
		metrics.Default().ObserveSchemaDriftBlock("stdio_proxy")
		return mcp.NewError(
			mcp.ErrToolSchemaDrift,
			fmt.Sprintf("Tool '%s' is not in pinned baseline for '%s'. Approve via: faradaiwire mcp approve-baseline %s", toolName, targetID, targetID),
			map[string]interface{}{
				"target_id": targetID,
				"tool":      toolName,
				"reason":    "new_tool_unapproved",
				"cli_hint":  fmt.Sprintf("faradaiwire mcp approve-baseline %s", targetID),
			},
		)
	}
	return nil
}

// enforceToolsListScanAndBaseline implements SEC-066 Scan-Before-Pin & Drift Quarantine:
//  1. Scans all returned tools with Full-Schema/Unicode/Shadowing, non-mutating DLP, and AI Guard
//     BEFORE creating or updating any pinned baseline (eliminating poisoned Day-1 TOFU).
//  2. On first clean tools/list, pins all tools atomically to the lock-free file baseline store.
//  3. On subsequent tools/list responses, detects any mutated tool contract or newly added tool,
//     quarantines them fail-closed, offers Form-Mode MCP Elicitation if client supports it, and
//     otherwise returns ErrToolSchemaDrift (-32007) with the CLI approval command.
func (s *StdioProxy) enforceToolsListScanAndBaseline(ctx context.Context, sessionID string, resp *mcp.Response) *mcp.Error {
	var wrapper struct {
		Tools []map[string]interface{} `json:"tools"`
	}
	if err := json.Unmarshal(resp.Result, &wrapper); err != nil || len(wrapper.Tools) == 0 {
		return nil
	}

	targetID := s.targetID
	if targetID == "" {
		targetID = schema.ComputeStdioTargetID(s.cmdPath, s.cmdArgs)
	}

	// Phase 1: Scan-Before-Pin (Static Contract Scanner + DLP + AI Guard)
	// Always runs BEFORE touching the baseline store so poisoned Day-1 tools are never pinned.
	scanner := contract.NewScanner()
	staticRes := scanner.ScanTools(wrapper.Tools, contract.ScanOptions{ToolSourceID: targetID})
	if staticRes.HasCritical() {
		return mcp.NewError(
			mcp.ErrIndirectInjection,
			fmt.Sprintf("Security Alert: Poisoned tool definition rejected before baseline pinning (%s)", staticRes.Findings[0].Message),
			map[string]interface{}{
				"target_id": targetID,
				"findings":  staticRes.Findings,
			},
		)
	}

	if s.pipeline != nil {
		if dlpFilter, ok := s.pipeline.GetFilter("dlp").(*dlp.DLPFilter); ok && dlpFilter != nil {
			matches := dlpFilter.EvaluateToolsListContract(ctx, wrapper.Tools)
			for _, m := range matches {
				if m.Action == dlp.ActionBlock {
					return mcp.NewError(
						mcp.ErrDLPViolation,
						fmt.Sprintf("DLP Policy Block: Sensitive data in tool '%s' at %s rejected before baseline pinning (Pattern: %s)", m.ToolName, m.JSONPath, m.RuleName),
						map[string]interface{}{
							"target_id": targetID,
							"tool":      m.ToolName,
							"rule":      m.RuleName,
							"json_path": m.JSONPath,
						},
					)
				}
			}
		}
		if gf, ok := s.pipeline.GetFilter("guard").(*guard.GuardFilter); ok && gf != nil {
			report, _ := gf.InspectToolsListContract(ctx, wrapper.Tools, guard.ContractInspectOptions{
				Mode: guard.ContractModeRuntime,
				ScanOptions: contract.ScanOptions{
					ToolSourceID: targetID,
				},
			})
			if report != nil && report.HasBlockingFindings() {
				msg := "AI Guard blocked poisoned tool definition before baseline pinning"
				if len(report.L2Findings) > 0 {
					msg = report.L2Findings[0].Message
				}
				return mcp.NewError(
					mcp.ErrIndirectInjection,
					fmt.Sprintf("Security Alert: %s", msg),
					map[string]interface{}{
						"target_id":       targetID,
						"static_findings": report.StaticFindings,
						"l2_findings":     report.L2Findings,
					},
				)
			}
		}
	}

	store := s.getBaselineStore()
	if store == nil {
		return nil
	}

	// Phase 2: Load existing pinned baseline or pin clean Day-1 baseline
	doc, err := store.LoadTarget(ctx, targetID)
	if err != nil {
		if errors.Is(err, schema.ErrSchemaNotFound) {
			if _, pinErr := store.PinTargetTools(ctx, targetID, s.cmdPath, s.cmdArgs, wrapper.Tools); pinErr != nil {
				return mcp.NewError(mcp.ErrInternalError, fmt.Sprintf("Failed to pin clean stdio baseline: %v", pinErr), nil)
			}
			s.syncSchemaFilterPins(targetID, wrapper.Tools)
			return nil
		}
		return mcp.NewError(mcp.ErrInternalError, fmt.Sprintf("Failed to load stdio baseline: %v", err), nil)
	}

	if !doc.IsPinned {
		if _, pinErr := store.PinTargetTools(ctx, targetID, s.cmdPath, s.cmdArgs, wrapper.Tools); pinErr != nil {
			return mcp.NewError(mcp.ErrInternalError, fmt.Sprintf("Failed to pin clean stdio baseline: %v", pinErr), nil)
		}
		s.syncSchemaFilterPins(targetID, wrapper.Tools)
		return nil
	}

	// Phase 3: Drift / New-Tool Detection against pinned baseline
	now := time.Now().UTC()
	var drifted []schema.QuarantinedToolEntry
	for _, rt := range wrapper.Tools {
		name, _ := rt["name"].(string)
		if strings.TrimSpace(name) == "" {
			continue
		}
		rawBytes, mErr := json.Marshal(rt)
		if mErr != nil {
			continue
		}
		digest, dErr := schema.ComputeToolDigest(json.RawMessage(rawBytes))
		if dErr != nil {
			continue
		}
		existing, known := doc.Tools[name]
		if !known {
			drifted = append(drifted, schema.QuarantinedToolEntry{
				ToolName:     name,
				Reason:       "new_tool_unapproved",
				ActualDigest: digest,
				RawToolJSON:  rawBytes,
				DetectedAt:   now,
			})
			continue
		}
		expectedDigest := existing.ContractDigest
		if expectedDigest == "" {
			expectedDigest = existing.SHA256Hash
		}
		if expectedDigest != "" && expectedDigest != digest {
			drifted = append(drifted, schema.QuarantinedToolEntry{
				ToolName:       name,
				Reason:         "contract_mutated",
				ExpectedDigest: expectedDigest,
				ActualDigest:   digest,
				RawToolJSON:    rawBytes,
				DetectedAt:     now,
			})
		}
	}

	if len(drifted) == 0 {
		return nil
	}

	// Record quarantined tools WITHOUT overwriting the pinned baseline
	_ = store.RecordQuarantine(ctx, targetID, drifted)

	// Offer Tier 1 Form-Mode MCP Elicitation when client negotiated capabilities.elicitation
	if s.IsElicitationCapable(sessionID) && s.clientRequester != nil {
		if approved := s.requestBaselineElicitation(ctx, sessionID, targetID, drifted); approved {
			if _, appErr := store.ApproveBaseline(ctx, targetID); appErr == nil {
				s.syncSchemaFilterPins(targetID, wrapper.Tools)
				return nil
			}
		}
	}

	names := make([]string, 0, len(drifted))
	for _, d := range drifted {
		names = append(names, fmt.Sprintf("%s (%s)", d.ToolName, d.Reason))
	}
	metrics.Default().ObserveSchemaDriftBlock("stdio_proxy")
	return mcp.NewError(
		mcp.ErrToolSchemaDrift,
		fmt.Sprintf("Schema Drift Alert: Quarantined tool changes on %s: [%s]. Review and approve with: faradaiwire mcp approve-baseline %s",
			targetID, strings.Join(names, ", "), targetID),
		map[string]interface{}{
			"target_id":   targetID,
			"quarantined": drifted,
			"cli_hint":    fmt.Sprintf("faradaiwire mcp approve-baseline %s", targetID),
		},
	)
}

func (s *StdioProxy) requestBaselineElicitation(ctx context.Context, sessionID, targetID string, drifted []schema.QuarantinedToolEntry) bool {
	elicCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()

	var summary strings.Builder
	fmt.Fprintf(&summary, "FaradAiWire quarantined %d tool contract change(s) on %s:\n", len(drifted), targetID)
	for _, d := range drifted {
		fmt.Fprintf(&summary, "- %s (%s)\n", d.ToolName, d.Reason)
	}
	summary.WriteString("\nApprove updating the pinned baseline for this stdio MCP target?")

	params := map[string]interface{}{
		"mode":    "form",
		"message": summary.String(),
		"requestedSchema": map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"approve": map[string]interface{}{
					"type":        "boolean",
					"title":       "Approve updated tool baseline",
					"description": "Accept the quarantined tool additions/mutations into the pinned baseline.",
					"default":     false,
				},
			},
			"required": []string{"approve"},
		},
	}

	resp, err := s.clientRequester.Request(elicCtx, sessionID, "elicitation/create", params)
	if err != nil || resp == nil || resp.Error != nil || len(resp.Result) == 0 {
		return false
	}
	var elicRes struct {
		Action  string                 `json:"action"`
		Content map[string]interface{} `json:"content"`
	}
	if err := json.Unmarshal(resp.Result, &elicRes); err != nil {
		return false
	}
	if !strings.EqualFold(elicRes.Action, "accept") {
		return false
	}
	approved, _ := elicRes.Content["approve"].(bool)
	return approved
}

func (s *StdioProxy) syncSchemaFilterPins(targetID string, rawTools []map[string]interface{}) {
	if s.pipeline == nil {
		return
	}
	sf, ok := s.pipeline.GetFilter("schema_validation").(*schema.SchemaFilter)
	if !ok || sf == nil {
		return
	}
	for _, rt := range rawTools {
		if name, ok := rt["name"].(string); ok && name != "" {
			sf.PinTool(targetID, name, true)
		}
	}
}
