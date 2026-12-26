package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/agent"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/contract"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/dlp"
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

func l1TargetsMatch(re *regexp.Regexp, rawBytes []byte, targets []string) bool {
	if re == nil {
		return false
	}
	if len(targets) == 0 {
		return re.Match(rawBytes)
	}
	for _, t := range targets {
		if re.MatchString(t) {
			return true
		}
	}
	return false
}

type l1EvalResult struct {
	verifiedRule string
	maskedBytes  []byte
	isMasked     bool
}

func buildL1VerifyFailClosedError(dir dlp.RuleDirection, toolName, ruleName string) *mcp.Error {
	errCode := mcp.ErrDLPViolation
	target := "tool request"
	if dir == dlp.DirectionResponse {
		errCode = mcp.ErrIndirectInjection
		target = "tool response"
	}
	return mcp.NewError(
		errCode,
		fmt.Sprintf("L1 Guard Policy Block: rule '%s' matched in %s (L2 unavailable)", ruleName, target),
		map[string]interface{}{
			"rule":         ruleName,
			"tool":         toolName,
			"direction":    string(dir),
			"l1_escalated": true,
		},
	)
}

// resolveVerifyUnavailable handles fail-closed enforcement when an L1 verify rule matched
// and L2 is stopped, errored, or returned nil, while preserving Human Supremacy and GuardModeAudit.
func (f *GuardFilter) resolveVerifyUnavailable(
	ctx context.Context,
	dir dlp.RuleDirection,
	toolName, ruleName string,
	guardMode agent.GuardEnforcementMode,
) *mcp.Error {
	if ruleName == "" {
		return nil
	}
	if dir == dlp.DirectionRequest && types.IsHumanApproved(ctx) {
		slog.InfoContext(ctx, "Human Supremacy active: bypassing L1 verify fail-closed block for human-approved tool execution",
			slog.String("tool", toolName),
			slog.String("rule", ruleName),
		)
		if meta := types.GetAuditMetadata(ctx); meta != nil {
			meta.AuditedRules = append(meta.AuditedRules, "human_supremacy_override:l1_verify:"+ruleName)
		}
		return nil
	}
	if guardMode == agent.GuardModeAudit {
		return nil
	}
	types.SetBlockedRule(ctx, ruleName)
	return buildL1VerifyFailClosedError(dir, toolName, ruleName)
}

// applyL1Masks runs direction-matching mask rules, allocating a string only when at least one
// mask rule actually matches, and validates that the resulting payload remains valid JSON.
func applyL1Masks(
	ctx context.Context,
	rules []L1CompiledRule,
	rawBytes []byte,
	dir dlp.RuleDirection,
	toolName string,
) ([]byte, bool, *mcp.Error) {
	var maskedStr string
	isMasked := false
	for _, rule := range rules {
		if !rule.Direction.AppliesTo(dir) || rule.Action != "mask" || rule.Regex == nil {
			continue
		}
		if !isMasked {
			if !rule.Regex.Match(rawBytes) {
				continue
			}
			maskedStr = string(rawBytes)
		}
		if updated, changed := dlp.ReplaceLiteralPreservingPrefixChanged(rule.Regex, maskedStr, "[REDACTED]"); changed {
			maskedStr = updated
			isMasked = true
		}
	}
	if !isMasked {
		return rawBytes, false, nil
	}
	outBytes := []byte(maskedStr)
	if !json.Valid(outBytes) {
		types.SetBlockedRule(ctx, "guard:invalid_redacted_json")
		if dir == dlp.DirectionResponse {
			return nil, false, mcp.NewError(
				mcp.ErrIndirectInjection,
				"L1 Guard Policy Block: Post-redaction tool response is invalid JSON",
				map[string]interface{}{
					"rule":      "guard:invalid_redacted_json",
					"tool":      toolName,
					"direction": string(dir),
				},
			)
		}
		return nil, false, mcp.NewError(mcp.ErrInvalidParams, "Post-redaction tools/call parameters invalid JSON", nil)
	}
	return outBytes, true, nil
}

// evaluateL1 runs deterministic block rules, then verify rules (no early return), then
// prefix-preserving literal mask rules for the given pipeline direction.
// Clean payloads without '%' avoid string copies and match directly on rawBytes.
func (f *GuardFilter) evaluateL1(
	ctx context.Context,
	rules []L1CompiledRule,
	rawBytes []byte,
	dir dlp.RuleDirection,
	toolName string,
	policy profileGuardPolicy,
	bypassAutonomous bool,
) (l1EvalResult, *mcp.Error) {
	var res l1EvalResult
	var targets []string
	if bytes.IndexByte(rawBytes, '%') != -1 {
		targets = dlp.CanonicalizePayload(string(rawBytes))
	}

	dirLabel := string(dir)
	targetLabel := "tool request"
	blockCode := mcp.ErrDLPViolation
	if dir == dlp.DirectionResponse {
		targetLabel = "tool response"
		blockCode = mcp.ErrIndirectInjection
	}

	if !bypassAutonomous {
		// Pass 1: Deterministic block rules always short-circuit first (<0.2ms).
		for _, rule := range rules {
			if !rule.Direction.AppliesTo(dir) || rule.Action != "block" {
				continue
			}
			if l1TargetsMatch(rule.Regex, rawBytes, targets) {
				slog.WarnContext(ctx, "Semantic Security Guard L1 Policy matched "+targetLabel,
					slog.String("rule", rule.Name),
					slog.String("tool", toolName),
					slog.String("guard_mode", string(policy.guardMode)),
				)
				if policy.guardMode == agent.GuardModeAudit {
					recordGuardAudit(ctx, "guard:"+dirLabel+":l1:"+rule.Name)
					continue
				}
				types.SetBlockedRule(ctx, rule.Name)
				return res, mcp.NewError(
					blockCode,
					fmt.Sprintf("L1 Guard Policy Block: rule '%s' matched in %s", rule.Name, targetLabel),
					map[string]interface{}{
						"rule":      rule.Name,
						"tool":      toolName,
						"direction": dirLabel,
					},
				)
			}
		}

		// Pass 2: Verify rules escalate to L2 without short-circuiting.
		for _, rule := range rules {
			if !rule.Direction.AppliesTo(dir) || rule.Action != "verify" {
				continue
			}
			if l1TargetsMatch(rule.Regex, rawBytes, targets) {
				if res.verifiedRule == "" {
					res.verifiedRule = rule.Name
				}
				slog.WarnContext(ctx, "Semantic Security Guard L1 verify rule matched "+targetLabel+"; escalating to L2",
					slog.String("rule", rule.Name),
					slog.String("tool", toolName),
					slog.String("guard_mode", string(policy.guardMode)),
				)
				if policy.guardMode == agent.GuardModeAudit {
					recordGuardAudit(ctx, "guard:"+dirLabel+":l1:"+rule.Name)
				}
			}
		}
	}

	maskedBytes, isMasked, maskErr := applyL1Masks(ctx, rules, rawBytes, dir, toolName)
	if maskErr != nil {
		return res, maskErr
	}
	res.maskedBytes = maskedBytes
	res.isMasked = isMasked
	return res, nil
}

// FilterResponse evaluates outgoing tool execution responses for indirect prompt injection and sensitive data leaks.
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

	// -------------------------------------------------------------------------
	// TIER 1: L1 Static & DLP In-Memory Regex Engine (< 0.2ms)
	// -------------------------------------------------------------------------
	rawBytes := []byte(resp.Result)

	f.mu.RLock()
	rules := f.compiledL1
	cfg := f.cfg
	mgr := f.manager
	f.mu.RUnlock()

	l1Res, l1Err := f.evaluateL1(ctx, rules, rawBytes, dlp.DirectionResponse, toolName, policy, bypassAutonomous)
	if l1Err != nil {
		return nil, l1Err
	}
	verifiedRuleName := l1Res.verifiedRule
	if l1Res.isMasked {
		rawBytes = l1Res.maskedBytes
		resp.Result = json.RawMessage(rawBytes)
	}

	if bypassAutonomous {
		return resp, nil
	}

	// -------------------------------------------------------------------------
	// TIER 2: Semantic Security Guard Deep Neural Inspection
	// -------------------------------------------------------------------------
	// Fault tolerance / Graceful Degradation: When engine is stopped, safely fallback to L1-Only
	// (fail-closed when an L1 verify rule matched and GuardMode is not Audit).
	if mgr == nil || !mgr.IsRunning() {
		if mcpErr := f.resolveVerifyUnavailable(ctx, dlp.DirectionResponse, toolName, verifiedRuleName, policy.guardMode); mcpErr != nil {
			return nil, mcpErr
		}
		slog.DebugContext(ctx, "Semantic Security Guard is stopped; degrading tool response safely to L1-Only fallback",
			slog.String("tool", toolName),
		)
		f.notifyDisconnection(ctx, toolName)
		return resp, nil
	}

	payloadStr := string(rawBytes)

	// Fast-path tool optimization: Skip neural scan for short structured responses
	// unless an L1 verify rule explicitly forced L2 escalation.
	isFast := f.isFastPath(toolName, cfg.FastPathTools)
	promoted := false
	if isFast {
		promoted = ShouldPromoteToL2(payloadStr, cfg.MaxPayloadLength, cfg.MinWordCount)
	}
	if verifiedRuleName == "" && isFast && !promoted && len(payloadStr) < 256 {
		return resp, nil
	}

	// Keep ExecutionContext strictly neutral — never inject L1 hints that self-poison L2.
	inspReq := &InspectionRequest{
		ToolName: toolName,
		ToolArguments: map[string]interface{}{
			"output": payloadStr,
		},
		ExecutionContext: "Response path: Tool output indirect prompt injection inspection",
		EnableL1Cascade:  false, // L1 already executed above in Go
	}

	inspStart := time.Now()
	result, err := mgr.CallInspect(ctx, inspReq)
	metrics.Default().ObserveGuardDuration("response", time.Since(inspStart))
	if err != nil {
		f.handleInspectError(ctx, toolName, "response", err)
		if mcpErr := f.resolveVerifyUnavailable(ctx, dlp.DirectionResponse, toolName, verifiedRuleName, policy.guardMode); mcpErr != nil {
			return nil, mcpErr
		}
		return resp, nil
	}
	if result == nil {
		if mcpErr := f.resolveVerifyUnavailable(ctx, dlp.DirectionResponse, toolName, verifiedRuleName, policy.guardMode); mcpErr != nil {
			return nil, mcpErr
		}
		return resp, nil
	}

	threshold, thresholdOverridden := f.getThresholdSettings()
	if isThreatResult(result, threshold, thresholdOverridden) {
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
				"l1_escalated":    verifiedRuleName != "",
			},
		)
	}

	if verifiedRuleName != "" {
		slog.DebugContext(ctx, "L1 verify rule cleared by L2 benign verdict",
			slog.String("rule", verifiedRuleName),
			slog.String("tool", toolName),
			slog.String("direction", "response"),
		)
	}

	return resp, nil
}

// FilterRequest evaluates tools/call invocations through the two-tiered fail-fast cascade.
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
	bypassAutonomous := policy.toolConfigured && policy.toolMode == agent.ModeAutonomous

	// -------------------------------------------------------------------------
	// TIER 1: L1 Static & DLP In-Memory Regex Engine (< 0.2ms)
	// -------------------------------------------------------------------------
	rawBytes := []byte(req.Params)

	f.mu.RLock()
	rules := f.compiledL1
	cfg := f.cfg
	mgr := f.manager
	hitl := f.hitlDispatcher
	f.mu.RUnlock()

	l1Res, l1Err := f.evaluateL1(ctx, rules, rawBytes, dlp.DirectionRequest, callParams.Name, policy, bypassAutonomous)
	if l1Err != nil {
		return nil, l1Err
	}
	verifiedRuleName := l1Res.verifiedRule
	if l1Res.isMasked {
		req.Params = json.RawMessage(l1Res.maskedBytes)
		// Re-sync arguments map for downstream L2 inspection; fail closed if masking broke JSON structure
		if err := json.Unmarshal(req.Params, &callParams); err != nil {
			return nil, mcp.NewError(mcp.ErrInvalidParams, "Post-redaction tools/call parameters invalid: "+err.Error(), nil)
		}
		argsMap, _ = hitltypes.DecodeToolCallArguments(callParams.Arguments)
	}

	// -------------------------------------------------------------------------
	// TIER 1.5: Agent Tool Governance Mode Resolution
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
		} else if isFast && !promoted && verifiedRuleName == "" {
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
	// Fault tolerance / Graceful Degradation: When Semantic Security Guard is stopped, safely fallback to L1-Only mode
	// (fail-closed when an L1 verify rule matched, preserving Human Supremacy and GuardModeAudit).
	if mgr == nil || !mgr.IsRunning() {
		metrics.Default().IncGuardFallback("request")
		if verifiedRuleName != "" {
			if mcpErr := f.resolveVerifyUnavailable(ctx, dlp.DirectionRequest, callParams.Name, verifiedRuleName, policy.guardMode); mcpErr != nil {
				return nil, mcpErr
			}
			return req, nil
		}
		slog.DebugContext(ctx, "Semantic Security Guard is stopped; degrading guarded tool safely to L1-Only fallback",
			slog.String("tool", callParams.Name),
			slog.String("mode", string(mode)),
		)
		f.notifyDisconnection(ctx, callParams.Name)
		return req, nil
	}

	// Keep ExecutionContext strictly neutral — never inject L1 hints that self-poison L2.
	inspReq := &InspectionRequest{
		ToolName:         callParams.Name,
		ToolArguments:    argsMap,
		ExecutionContext: "Gateway PEP inline evaluation",
		EnableL1Cascade:  false, // L1 already executed above in Go
	}

	inspStart := time.Now()
	result, err := mgr.CallInspect(ctx, inspReq)
	metrics.Default().ObserveGuardDuration("request", time.Since(inspStart))
	if err != nil {
		f.handleInspectError(ctx, callParams.Name, "request", err)
		if mcpErr := f.resolveVerifyUnavailable(ctx, dlp.DirectionRequest, callParams.Name, verifiedRuleName, policy.guardMode); mcpErr != nil {
			return nil, mcpErr
		}
		return req, nil
	}
	if result == nil {
		if mcpErr := f.resolveVerifyUnavailable(ctx, dlp.DirectionRequest, callParams.Name, verifiedRuleName, policy.guardMode); mcpErr != nil {
			return nil, mcpErr
		}
		return req, nil
	}

	threshold, thresholdOverridden := f.getThresholdSettings()
	if isThreatResult(result, threshold, thresholdOverridden) {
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

	if verifiedRuleName != "" {
		slog.DebugContext(ctx, "L1 verify rule cleared by L2 benign verdict",
			slog.String("rule", verifiedRuleName),
			slog.String("tool", callParams.Name),
			slog.String("direction", "request"),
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
		slog.WarnContext(ctx, "Semantic Security Guard queue depth exceeded; load shedding to L1",
			slog.String("tool", toolName),
			slog.String("phase", phase),
		)
		return
	}
	metrics.Default().IncGuardFallback(phase)
	slog.WarnContext(ctx, "Semantic Security Guard inspection failed; degrading safely to L1-Only fallback",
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
