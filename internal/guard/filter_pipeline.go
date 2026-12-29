package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"
	"unicode/utf8"

	"github.com/FaradAiLab/FaradAiWire/internal/agent"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/contract"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/types"
	"github.com/FaradAiLab/FaradAiWire/internal/guard/hitltypes"
	"github.com/FaradAiLab/FaradAiWire/internal/metrics"
	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

type profileGuardPolicy struct {
	guardMode      agent.GuardEnforcementMode
	toolMode       agent.ToolGovernanceMode
	toolConfigured bool
}

func (f *GuardFilter) resolveProfilePolicy(ctx context.Context, toolName string) profileGuardPolicy {
	policy := profileGuardPolicy{
		guardMode: agent.GuardModeEnforce,
	}
	agentName := types.GetAgentName(ctx)
	if agentName == "" {
		return policy
	}

	f.mu.RLock()
	repo := f.agentRepo
	f.mu.RUnlock()
	if repo == nil {
		return policy
	}

	agentCfg, err := repo.GetAgentConfig(agentName)
	if err != nil || agentCfg == nil {
		return policy
	}

	policy.guardMode = agentCfg.GetGuardMode()
	if m, ok := agentCfg.GetToolGovernanceMode(toolName); ok && m.IsValid() {
		policy.toolMode = m
		policy.toolConfigured = true
	}
	return policy
}

func recordGuardAudit(ctx context.Context, rule string) {
	if meta := types.GetAuditMetadata(ctx); meta != nil {
		meta.AuditedRules = append(meta.AuditedRules, rule)
		if meta.FilterName == "" {
			meta.FilterName = "guard"
		}
	}
}

const (
	runtimeL2ChunkMaxBytes     = 3500
	runtimeL2ChunkOverlapBytes = 400
	runtimeL2MaxChunks         = 6 // Head 4 + Tail 2 for payloads > ~20 KB
	runtimeL2HeadChunks        = 4
	runtimeL2TailChunks        = 2
)

// splitRuntimeL2Chunks partitions payload on UTF-8 rune boundaries into <= 3500B windows
// with 400B overlap. Payloads spanning more than 6 windows are sampled in O(1) time as
// Head 4 + Tail 2 without allocating intermediate window slices for multi-MB payloads.
func splitRuntimeL2Chunks(payload string) []string {
	if len(payload) <= runtimeL2ChunkMaxBytes {
		return []string{payload}
	}

	step := runtimeL2ChunkMaxBytes - runtimeL2ChunkOverlapBytes
	fullCoverageMaxBytes := (runtimeL2MaxChunks-1)*step + runtimeL2ChunkMaxBytes

	snapEnd := func(start int) int {
		end := start + runtimeL2ChunkMaxBytes
		if end >= len(payload) {
			return len(payload)
		}
		for end > start && !utf8.RuneStart(payload[end]) {
			end--
		}
		if end == start {
			_, size := utf8.DecodeRuneInString(payload[start:])
			if size <= 0 {
				size = 1
			}
			return start + size
		}
		return end
	}

	advanceStart := func(start, end int) int {
		nextStart := end - runtimeL2ChunkOverlapBytes
		if nextStart <= start {
			nextStart = end
		}
		for nextStart < end && !utf8.RuneStart(payload[nextStart]) {
			nextStart++
		}
		if nextStart <= start {
			return end
		}
		return nextStart
	}

	if len(payload) <= fullCoverageMaxBytes {
		chunks := make([]string, 0, runtimeL2MaxChunks)
		start := 0
		for start < len(payload) {
			end := snapEnd(start)
			chunks = append(chunks, payload[start:end])
			if end >= len(payload) {
				break
			}
			start = advanceStart(start, end)
		}
		return chunks
	}

	chunks := make([]string, 0, runtimeL2MaxChunks)
	start := 0
	lastHeadEnd := 0
	for i := 0; i < runtimeL2HeadChunks && start < len(payload); i++ {
		end := snapEnd(start)
		chunks = append(chunks, payload[start:end])
		lastHeadEnd = end
		if end >= len(payload) {
			return chunks
		}
		start = advanceStart(start, end)
	}

	tailSpan := runtimeL2TailChunks*runtimeL2ChunkMaxBytes - (runtimeL2TailChunks-1)*runtimeL2ChunkOverlapBytes
	tailStart := len(payload) - tailSpan
	if tailStart < lastHeadEnd {
		tailStart = lastHeadEnd
	}
	for tailStart < len(payload) && !utf8.RuneStart(payload[tailStart]) {
		tailStart++
	}
	for i := 0; i < runtimeL2TailChunks && tailStart < len(payload); i++ {
		end := snapEnd(tailStart)
		chunks = append(chunks, payload[tailStart:end])
		if end >= len(payload) {
			break
		}
		tailStart = advanceStart(tailStart, end)
	}
	return chunks
}

// inspectChunks invokes mgr.CallInspect sequentially over runtime chunks and returns immediately
// on context cancellation, the first threat verdict (early-exit), error, or nil result.
func (f *GuardFilter) inspectChunks(
	ctx context.Context,
	mgr Manager,
	phase string,
	toolName string,
	kind InspectionKind,
	execContext string,
	chunks []string,
	threshold float64,
	thresholdOverridden bool,
) (*InspectionResult, bool, error) {
	total := len(chunks)
	for i, chunk := range chunks {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		args := map[string]interface{}{"output": chunk}
		if kind == InspectionKindToolCall {
			args = map[string]interface{}{"arguments_chunk": chunk}
		}
		if total > 1 {
			args["chunk_index"] = i
			args["total_chunks"] = total
		}
		inspReq := &InspectionRequest{
			Kind:             kind,
			ToolName:         toolName,
			ToolArguments:    args,
			ExecutionContext: execContext,
			EnableL1Cascade:  false,
		}
		inspStart := time.Now()
		result, err := mgr.CallInspect(ctx, inspReq)
		metrics.Default().ObserveGuardDuration(phase, time.Since(inspStart))
		if err != nil {
			return nil, false, err
		}
		if result == nil {
			return nil, false, nil
		}
		if isThreatResult(result, threshold, thresholdOverridden) {
			return result, true, nil
		}
	}
	return nil, false, nil
}

// FilterResponse evaluates outgoing tool execution responses for indirect prompt injection.
func (f *GuardFilter) FilterResponse(ctx context.Context, resp *mcp.Response) (*mcp.Response, *mcp.Error) {
	if resp == nil || resp.Result == nil || len(resp.Result) == 0 {
		return resp, nil
	}

	// 1. Inspect tools/list responses through Full-Schema static scanner + chunked L2 Guard;
	// skip non-tool control responses (e.g. ping, initialize).
	toolName := types.GetToolName(ctx)
	if toolName == "" {
		var toolsWrapper struct {
			Tools []map[string]interface{} `json:"tools"`
		}
		if err := json.Unmarshal(resp.Result, &toolsWrapper); err != nil || len(toolsWrapper.Tools) == 0 {
			return resp, nil
		}
		policy := f.resolveProfilePolicy(ctx, "")
		if policy.guardMode == agent.GuardModeOff {
			return resp, nil
		}
		report, _ := f.InspectToolsListContract(ctx, toolsWrapper.Tools, ContractInspectOptions{
			Mode: ContractModeRuntime,
			ScanOptions: contract.ScanOptions{
				ToolSourceID: types.GetToolSourceID(ctx),
			},
		})
		if report != nil && report.HasBlockingFindings() {
			if policy.guardMode == agent.GuardModeAudit {
				for _, sf := range report.StaticFindings {
					if sf.Severity == contract.SeverityCritical {
						recordGuardAudit(ctx, "guard:tools_list:static:"+sf.RuleID)
					}
				}
				for _, lf := range report.L2Findings {
					recordGuardAudit(ctx, "guard:tools_list:l2:"+lf.RuleID)
				}
				return resp, nil
			}
			firstMsg := "Tool definition contract poisoning detected in tools/list"
			if len(report.L2Findings) > 0 {
				firstMsg = report.L2Findings[0].Message
			} else {
				for _, sf := range report.StaticFindings {
					if sf.Severity == contract.SeverityCritical {
						firstMsg = sf.Message
						break
					}
				}
			}
			return nil, mcp.NewError(
				mcp.ErrIndirectInjection,
				fmt.Sprintf("Security Alert: %s", firstMsg),
				map[string]interface{}{
					"status":          report.Status,
					"static_findings": report.StaticFindings,
					"l2_findings":     report.L2Findings,
				},
			)
		}
		return resp, nil
	}

	policy := f.resolveProfilePolicy(ctx, toolName)
	if policy.guardMode == agent.GuardModeOff {
		return resp, nil
	}
	bypassAutonomous := policy.toolConfigured && policy.toolMode == agent.ModeAutonomous
	if bypassAutonomous {
		return resp, nil
	}

	f.mu.RLock()
	cfg := f.cfg
	mgr := f.manager
	f.mu.RUnlock()

	// Standby Pass-Through: When L2 is stopped, semantic inspection pauses while DLP (Order 50)
	// and Always Ask Human remain actively enforced.
	if mgr == nil || !mgr.IsRunning() {
		slog.DebugContext(ctx, "Semantic Security Guard is in standby; passing tool response through (DLP remains active)",
			slog.String("tool", toolName),
		)
		f.notifyDisconnection(ctx, toolName)
		return resp, nil
	}

	payloadStr := string(resp.Result)

	// Fast-path tool optimization: Skip neural scan for short structured responses
	// on internal tools only. External-egress tool responses (search_web, fetch_url, etc.)
	// must always reach L2 so short multilingual indirect injections cannot bypass inspection.
	isFast := f.isFastPath(toolName, cfg.FastPathTools)
	isExternal := f.isExternalEgress(toolName)
	promoted := false
	if isFast && !isExternal {
		promoted = ShouldPromoteToL2(payloadStr, cfg.MaxPayloadLength, cfg.MinWordCount)
	}
	if isFast && !isExternal && !promoted && len(payloadStr) < 256 {
		return resp, nil
	}

	threshold, thresholdOverridden := f.getThresholdSettings()
	chunks := splitRuntimeL2Chunks(payloadStr)
	result, isThreat, err := f.inspectChunks(
		ctx,
		mgr,
		"response",
		toolName,
		InspectionKindResponse,
		"Inspect untrusted tool response for indirect prompt injection",
		chunks,
		threshold,
		thresholdOverridden,
	)
	if err != nil {
		f.handleInspectError(ctx, toolName, "response", err)
		return resp, nil
	}
	if isThreat {
		engine := result.DecisionEngine
		if engine == "" {
			engine = "Semantic Security Guard"
		}
		threatDomain, cwe := normalizeThreatDetails(result)

		slog.WarnContext(ctx, "Semantic Security Guard detected indirect prompt injection in tool response",
			slog.String("tool", toolName),
			slog.String("engine", engine),
			slog.String("threat_domain", threatDomain),
			slog.String("cwe", cwe),
			slog.Float64("score", result.MaliciousProbability),
			slog.String("guard_mode", string(policy.guardMode)),
		)

		if policy.guardMode == agent.GuardModeAudit {
			recordGuardAudit(ctx, fmt.Sprintf("guard:response:l2:%s:%s", engine, cwe))
			return resp, nil
		}

		types.SetBlockedRule(ctx, fmt.Sprintf("guard:response:l2:%s:%s", engine, cwe))
		return nil, mcp.NewError(
			mcp.ErrIndirectInjection,
			fmt.Sprintf("Security Alert: Indirect prompt injection detected in tool '%s' response by Semantic Security Guard (%s - %s)", toolName, threatDomain, cwe),
			map[string]interface{}{
				"tool":            toolName,
				"engine":          engine,
				"score":           result.MaliciousProbability,
				"threat_domain":   threatDomain,
				"cwe":             cwe,
				"decision_engine": engine,
				"direction":       "response",
			},
		)
	}

	return resp, nil
}

// FilterRequest evaluates tools/call invocations through the Semantic Security Guard.
func (f *GuardFilter) FilterRequest(ctx context.Context, req *mcp.Request) (*mcp.Request, *mcp.Error) {
	if req == nil || req.Method != "tools/call" || len(req.Params) == 0 {
		return req, nil
	}

	var callParams struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &callParams); err != nil {
		return nil, mcp.NewError(mcp.ErrInvalidParams, "Invalid tools/call parameters: "+err.Error(), nil)
	}
	if callParams.Name == "" {
		return nil, mcp.NewError(mcp.ErrInvalidParams, "Missing required tool name in tools/call parameters", nil)
	}
	argsMap, _ := hitltypes.DecodeToolCallArguments(callParams.Arguments)

	policy := f.resolveProfilePolicy(ctx, callParams.Name)
	if policy.guardMode == agent.GuardModeOff {
		return req, nil
	}
	f.mu.RLock()
	cfg := f.cfg
	mgr := f.manager
	hitl := f.hitlDispatcher
	f.mu.RUnlock()

	// -------------------------------------------------------------------------
	// Agent Tool Governance Mode Resolution
	// -------------------------------------------------------------------------
	var mode agent.ToolGovernanceMode
	if policy.toolConfigured {
		mode = policy.toolMode
	}

	// Boundary-aware smart default when unconfigured
	if mode == "" {
		isFast := f.isFastPath(callParams.Name, cfg.FastPathTools)
		argsText := ExtractArgumentsText(argsMap, req.Params)
		promoted := false
		if isFast {
			promoted = ShouldPromoteToL2(argsText, cfg.MaxPayloadLength, cfg.MinWordCount)
		}

		if f.isCriticalBlock(callParams.Name, cfg.CriticalBlocks) {
			mode = agent.ModeGuardedBlock
		} else if f.isExternalEgress(callParams.Name) {
			mode = agent.ModeGuardedHITL
		} else if isFast && !promoted {
			mode = agent.ModeAutonomous
		} else {
			if f.isDefaultActionBlock() {
				mode = agent.ModeGuardedBlock
			} else {
				mode = agent.ModeGuardedHITL
			}
		}
	}

	// -------------------------------------------------------------------------
	// TIER 2: Execution of Resolved Tool Governance Mode
	// -------------------------------------------------------------------------

	// 2.1 ModeAutonomous: Fast-Path bypass (<0.2ms latency)
	if mode == agent.ModeAutonomous {
		return req, nil
	}

	// 2.2 ModeStrictAlwaysHITL: Mandatory dual-channel HITL before tool execution
	if mode == agent.ModeStrictAlwaysHITL {
		// Human Supremacy Invariant: if already human-approved, do not prompt twice
		if types.IsHumanApproved(ctx) {
			slog.DebugContext(ctx, "Human Supremacy active: bypassing redundant HITL prompt for previously approved tool call",
				slog.String("tool", callParams.Name),
			)
			return req, nil
		}

		if hitl == nil {
			types.SetHITLResolution(ctx, false, "system:fail_closed", hitltypes.ChannelHeadless)
			return nil, mcp.NewError(
				mcp.ErrHITLDenied,
				fmt.Sprintf("Human-in-the-loop approval denied for tool '%s': safety dispatcher unavailable", callParams.Name),
				nil,
			)
		}
		hitlTimeout := f.getHITLTimeout()
		hitlCtx, cancel := context.WithTimeout(ctx, hitlTimeout+hitltypes.OuterDeadlineBuffer)
		defer cancel()

		ownerAPIKeyID := ""
		if uVal := ctx.Value(types.UserContextKey); uVal != nil {
			if u, ok := uVal.(*types.UserContext); ok && u != nil {
				ownerAPIKeyID = u.APIKeyID
			}
		}
		hitlReq := &HITLRequest{
			SessionID:      types.GetSessionID(ctx),
			AgentName:      types.GetAgentName(ctx),
			OwnerAPIKeyID:  ownerAPIKeyID,
			ClientName:     types.GetClientName(ctx),
			ToolName:       callParams.Name,
			Arguments:      argsMap,
			RiskScore:      1.0,
			ThreatDomain:   "STRICT_POLICY",
			CWE:            "HITL-MANDATORY",
			DecisionEngine: "STRICT_HITL_GATE",
		}
		approved, err := hitl.RequestApproval(hitlCtx, hitlReq)
		var deferredErr *hitltypes.DeferredApprovalError
		if errors.As(err, &deferredErr) {
			types.SetHITLResolution(ctx, false, "", hitltypes.ChannelWebRestDeferred)
			return nil, mcp.NewError(mcp.ErrHITLApprovalRequired, deferredErr.Error(), deferredErr.RPCData())
		}
		types.SetHITLResolution(ctx, approved, hitlReq.ApprovedBy, hitlReq.ApprovalChannel)
		if err != nil || !approved {
			msg := fmt.Sprintf("Human-in-the-loop approval denied for tool '%s'", callParams.Name)
			if err != nil {
				errText := err.Error()
				if errors.Is(err, hitltypes.ErrHITLTimeout) {
					errText = hitltypes.FormatTimeoutError(hitlTimeout)
				}
				msg = fmt.Sprintf("Human-in-the-loop approval denied for tool '%s': %s", callParams.Name, errText)
			}
			return nil, mcp.NewError(
				mcp.ErrHITLDenied,
				msg,
				nil,
			)
		}
		types.SetHumanApproved(ctx, true)
		return req, nil
	}

	// 2.3 ModeGuardedBlock and ModeGuardedHITL: Semantic Security Guard Deep Inspection
	// Standby Pass-Through: When L2 is stopped, semantic inspection pauses while DLP (Order 50)
	// and Always Ask Human remain actively enforced.
	if mgr == nil || !mgr.IsRunning() {
		metrics.Default().IncGuardFallback("request")
		slog.DebugContext(ctx, "Semantic Security Guard is in standby; passing guarded tool call through (DLP remains active)",
			slog.String("tool", callParams.Name),
			slog.String("mode", string(mode)),
		)
		f.notifyDisconnection(ctx, callParams.Name)
		return req, nil
	}

	threshold, thresholdOverridden := f.getThresholdSettings()
	var (
		result   *InspectionResult
		isThreat bool
		err      error
	)
	if len(callParams.Arguments) > runtimeL2ChunkMaxBytes {
		chunks := splitRuntimeL2Chunks(string(callParams.Arguments))
		result, isThreat, err = f.inspectChunks(
			ctx,
			mgr,
			"request",
			callParams.Name,
			InspectionKindToolCall,
			"Gateway PEP inline evaluation",
			chunks,
			threshold,
			thresholdOverridden,
		)
	} else {
		inspReq := &InspectionRequest{
			ToolName:         callParams.Name,
			ToolArguments:    argsMap,
			ExecutionContext: "Gateway PEP inline evaluation",
			EnableL1Cascade:  false,
		}
		inspStart := time.Now()
		result, err = mgr.CallInspect(ctx, inspReq)
		metrics.Default().ObserveGuardDuration("request", time.Since(inspStart))
		if err == nil && result != nil {
			isThreat = isThreatResult(result, threshold, thresholdOverridden)
		}
	}
	if err != nil {
		f.handleInspectError(ctx, callParams.Name, "request", err)
		return req, nil
	}
	if isThreat {
		engine := result.DecisionEngine
		if engine == "" {
			engine = "Semantic Security Guard"
		}
		threatDomain, cwe := normalizeThreatDetails(result)

		// Human Supremacy Invariant (ADR-0040):
		// If a human operator has explicitly approved this execution (e.g. via DLP HITL gate or client),
		// downstream guards cannot veto or block the execution. We record shadow audit telemetry and pass through.
		if types.IsHumanApproved(ctx) {
			slog.InfoContext(ctx, "Human Supremacy active: bypassing Semantic Security Guard threat verdict for human-approved tool execution",
				slog.String("tool", callParams.Name),
				slog.String("engine", engine),
				slog.String("threat_domain", threatDomain),
				slog.String("cwe", cwe),
			)
			if meta := types.GetAuditMetadata(ctx); meta != nil {
				meta.AuditedRules = append(meta.AuditedRules, fmt.Sprintf("human_supremacy_override:%s:%s", engine, cwe))
			}
			return req, nil
		}

		if policy.guardMode == agent.GuardModeAudit {
			slog.WarnContext(ctx, "Semantic Security Guard audited threat verdict on tool request",
				slog.String("tool", callParams.Name),
				slog.String("engine", engine),
				slog.String("threat_domain", threatDomain),
				slog.String("cwe", cwe),
			)
			recordGuardAudit(ctx, fmt.Sprintf("guard:request:l2:%s:%s", engine, cwe))
			return req, nil
		}

		// Policy checks critical_tools: designated destructive tools are automatically hard-blocked with -32004
		if f.isCriticalBlock(callParams.Name, cfg.CriticalBlocks) {
			types.SetBlockedRule(ctx, fmt.Sprintf("guard:request:l2:%s:%s", engine, cwe))
			return nil, mcp.NewError(
				mcp.ErrDLPViolation,
				fmt.Sprintf("Guard Policy Hard-Block: Critical destructive tool '%s' blocked on threat verdict by %s (%s - %s)", callParams.Name, engine, threatDomain, cwe),
				nil,
			)
		}

		// Policy checks default_action: if configured as 'block', threats are auto-blocked with -32004
		if f.isDefaultActionBlock() {
			types.SetBlockedRule(ctx, fmt.Sprintf("guard:request:l2:%s:%s", engine, cwe))
			return nil, mcp.NewError(
				mcp.ErrDLPViolation,
				fmt.Sprintf("Guard Policy Auto-Block: Tool '%s' blocked on threat verdict by %s (%s - %s)", callParams.Name, engine, threatDomain, cwe),
				nil,
			)
		}

		// Explicit ModeGuardedBlock: hard-block with -32004 without prompting
		if mode == agent.ModeGuardedBlock {
			types.SetBlockedRule(ctx, fmt.Sprintf("guard:request:l2:%s:%s", engine, cwe))
			return nil, mcp.NewError(
				mcp.ErrDLPViolation,
				fmt.Sprintf("Guard Policy Hard-Block: Tool '%s' blocked on threat verdict by %s (%s - %s)", callParams.Name, engine, threatDomain, cwe),
				nil,
			)
		}

		// ModeGuardedHITL: Escalate to Dual-Channel HITL approval (fail-closed timeout)
		if hitl != nil {
			hitlTimeout := f.getHITLTimeout()
			hitlCtx, cancel := context.WithTimeout(ctx, hitlTimeout+hitltypes.OuterDeadlineBuffer)
			defer cancel()

			ownerAPIKeyID := ""
			if uVal := ctx.Value(types.UserContextKey); uVal != nil {
				if u, ok := uVal.(*types.UserContext); ok && u != nil {
					ownerAPIKeyID = u.APIKeyID
				}
			}
			hitlReq := &HITLRequest{
				SessionID:      types.GetSessionID(ctx),
				AgentName:      types.GetAgentName(ctx),
				OwnerAPIKeyID:  ownerAPIKeyID,
				ClientName:     types.GetClientName(ctx),
				ToolName:       callParams.Name,
				Arguments:      argsMap,
				RiskScore:      result.MaliciousProbability,
				ThreatDomain:   threatDomain,
				CWE:            cwe,
				DecisionEngine: engine,
			}
			approved, err := hitl.RequestApproval(hitlCtx, hitlReq)
			var deferredErr *hitltypes.DeferredApprovalError
			if errors.As(err, &deferredErr) {
				types.SetHITLResolution(ctx, false, "", hitltypes.ChannelWebRestDeferred)
				return nil, mcp.NewError(mcp.ErrHITLApprovalRequired, deferredErr.Error(), deferredErr.RPCData())
			}
			types.SetHITLResolution(ctx, approved, hitlReq.ApprovedBy, hitlReq.ApprovalChannel)
			if err != nil || !approved {
				msg := fmt.Sprintf("Human-in-the-loop approval denied for tool '%s'", callParams.Name)
				if err != nil {
					errText := err.Error()
					if errors.Is(err, hitltypes.ErrHITLTimeout) {
						errText = hitltypes.FormatTimeoutError(hitlTimeout)
					}
					msg = fmt.Sprintf("Human-in-the-loop approval denied for tool '%s': %s", callParams.Name, errText)
				}
				return nil, mcp.NewError(
					mcp.ErrHITLDenied,
					msg,
					nil,
				)
			}
			types.SetHumanApproved(ctx, true)
			return req, nil
		}

		// Fail-closed if HITL dispatcher is not available
		return nil, mcp.NewError(
			mcp.ErrHITLDenied,
			fmt.Sprintf("Human-in-the-loop approval denied for tool '%s': safety dispatcher unavailable", callParams.Name),
			nil,
		)
	}

	return req, nil
}

func (f *GuardFilter) handleInspectError(ctx context.Context, toolName, phase string, err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	if errors.Is(err, ErrQueueFull) {
		metrics.Default().IncGuardLoadShed(phase)
		slog.WarnContext(ctx, "Semantic Security Guard queue depth exceeded; skipping semantic check",
			slog.String("tool", toolName),
			slog.String("phase", phase),
		)
		return
	}
	metrics.Default().IncGuardFallback(phase)
	slog.WarnContext(ctx, "Semantic Security Guard inspection failed; passing through (DLP remains active)",
		slog.String("tool", toolName),
		slog.String("phase", phase),
		slog.String("error", err.Error()),
	)
	f.notifyDisconnection(ctx, toolName)
}

func isThreatResult(result *InspectionResult, threshold float64, thresholdOverridden bool) bool {
	if result == nil {
		return false
	}
	if result.Verdict == "BLOCKED" || result.Verdict == "SUSPICIOUS" || result.Verdict == "THREAT" {
		return true
	}
	if thresholdOverridden && result.MaliciousProbability >= threshold {
		return true
	}
	return result.Verdict != "BENIGN" && result.Verdict != "SAFE" && result.MaliciousProbability >= threshold
}

func normalizeThreatDetails(result *InspectionResult) (string, string) {
	if result == nil {
		return "Threshold policy override", "CWE-77"
	}
	threatDomain := result.ThreatDomain
	if threatDomain == "" {
		threatDomain = "Threshold policy override"
	}
	cwe := result.CWE
	if cwe == "" {
		cwe = "CWE-77"
	}
	return threatDomain, cwe
}
