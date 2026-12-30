package dlp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/FaradAiLab/FaradAiWire/internal/config"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/types"
	"github.com/FaradAiLab/FaradAiWire/internal/guard/hitltypes"
	"github.com/FaradAiLab/FaradAiWire/internal/metrics"
	"github.com/FaradAiLab/FaradAiWire/internal/settings"
	"github.com/FaradAiLab/FaradAiWire/pkg/filter"
	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

// Ensure DLPFilter implements filter.SecurityFilter, filter.RequestFilter, and filter.ResponseFilter.
var (
	_ filter.SecurityFilter = (*DLPFilter)(nil)
	_ filter.RequestFilter  = (*DLPFilter)(nil)
	_ filter.ResponseFilter = (*DLPFilter)(nil)
)

// HITLApprover abstracts human-in-the-loop approval escalation.
type HITLApprover = hitltypes.HITLApprover

// DLPFilter coordinates DLP rule enforcement for incoming requests and outgoing responses.
// It delegates rule resolution to a RuleProvider (DIP) and sanitization to Sanitize (SRP).
type DLPFilter struct {
	provider       RuleProvider
	hitlDispatcher HITLApprover
	settingsCache  *settings.Cache
	mu             sync.RWMutex
}

// SetHITLDispatcher thread-safely binds the HITL dispatcher to the DLP filter.
func (d *DLPFilter) SetHITLDispatcher(dispatcher HITLApprover) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.hitlDispatcher = dispatcher
}

// SetSettingsCache binds the dynamic atomic operational settings cache to DLPFilter.
func (d *DLPFilter) SetSettingsCache(c *settings.Cache) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.settingsCache = c
}

func (d *DLPFilter) getHITLTimeout() time.Duration {
	d.mu.RLock()
	c := d.settingsCache
	d.mu.RUnlock()
	if c != nil {
		if s := c.Get(); s != nil && s.Guard.HITLTimeoutSec > 0 {
			return time.Duration(s.Guard.HITLTimeoutSec) * time.Second
		}
	}
	return 60 * time.Second
}

// HITLDispatcher returns the currently configured HITL dispatcher.
func (d *DLPFilter) HITLDispatcher() HITLApprover {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.hitlDispatcher
}

// NewDLPFilterWithProvider constructs a DLPFilter with a custom RuleProvider.
func NewDLPFilterWithProvider(provider RuleProvider) *DLPFilter {
	return &DLPFilter{provider: provider}
}

// NewDLPFilter compiles baseline patterns and initializes a file-based AgentFileProvider.
func NewDLPFilter(enabled bool, excludeTools []string, patterns []config.DLPPattern, agentsDir ...string) (*DLPFilter, error) {
	compiled, err := compileBaselinePatterns(patterns)
	if err != nil {
		return nil, fmt.Errorf("compile baseline DLP patterns: %w", err)
	}

	targetDir := "/etc/faradaiwire/agents"
	if len(agentsDir) > 0 && agentsDir[0] != "" {
		targetDir = agentsDir[0]
	}

	provider := NewAgentFileProvider(enabled, excludeTools, compiled, targetDir)
	return NewDLPFilterWithProvider(provider), nil
}

// Name returns the identifier of the filter.
func (d *DLPFilter) Name() string {
	return "dlp"
}

// Order returns the pipeline execution precedence (OrderDLP = 50).
func (d *DLPFilter) Order() int {
	return filter.OrderDLP
}

// ExecuteRequest satisfies filter.SecurityFilter for unified pipeline execution.
func (d *DLPFilter) ExecuteRequest(ctx context.Context, req *mcp.Request) (*mcp.Response, error) {
	_, err := d.FilterRequest(ctx, req)
	if err != nil {
		return nil, err
	}
	return nil, nil
}

// ExecuteResponse satisfies filter.SecurityFilter for unified pipeline execution.
func (d *DLPFilter) ExecuteResponse(ctx context.Context, resp *mcp.Response) (*mcp.Response, error) {
	res, err := d.FilterResponse(ctx, resp)
	if err != nil {
		return nil, err
	}
	return res, nil
}

// ReloadAgentDLP clears cached rules for an agent if the provider supports reloading.
func (d *DLPFilter) ReloadAgentDLP(agentName string) {
	if reloader, ok := d.provider.(Reloader); ok {
		reloader.Reload(agentName)
	}
}

// MaskPreview redacts text using only the DLP rules resolved for the agent carried in ctx
// (mask, hitl and block actions; audit-only rules and exempt tools are left untouched).
func (d *DLPFilter) MaskPreview(ctx context.Context, text string) string {
	if d == nil || d.provider == nil || text == "" {
		return text
	}
	rules := d.provider.ResolveRules(ctx)
	if !rules.Enabled || len(rules.Patterns) == 0 {
		return text
	}
	if toolName := extractToolName(ctx, nil); toolName != "" && rules.IsExempt(toolName, FlagExemptRequest) {
		return text
	}
	return MaskForPreview(text, rules.Patterns)
}

func recordDLPAudit(ctx context.Context, filterName string, rules []string) {
	if len(rules) == 0 {
		return
	}
	if meta, ok := ctx.Value(types.AuditMetadataKey).(*types.AuditMetadata); ok && meta != nil {
		meta.AuditedRules = append(meta.AuditedRules, rules...)
		if meta.FilterName == "" {
			meta.FilterName = filterName
		}
	}
}

func validateRedactedJSON(ctx context.Context, output string, errCode int, errMsg string) (json.RawMessage, *mcp.Error) {
	outBytes := []byte(output)
	if !json.Valid(outBytes) {
		types.SetBlockedRule(ctx, "dlp:invalid_redacted_json")
		return nil, mcp.NewError(errCode, errMsg, nil)
	}
	return json.RawMessage(outBytes), nil
}

// FilterRequest scans and filters incoming tool call arguments.
func (d *DLPFilter) FilterRequest(ctx context.Context, req *mcp.Request) (*mcp.Request, *mcp.Error) {
	if req.Method != "tools/call" || len(req.Params) == 0 {
		return req, nil
	}

	rules := d.provider.ResolveRules(ctx)
	if !rules.Enabled || len(rules.Patterns) == 0 {
		return req, nil
	}

	toolName := extractToolName(ctx, req.Params)
	if rules.IsExempt(toolName, FlagExemptRequest) {
		return req, nil
	}

	result, hybErr := SanitizeJSONHybrid(string(req.Params), rules.Patterns, DirectionRequest)
	if errors.Is(hybErr, ErrDuplicateJSONKey) {
		types.SetBlockedRule(ctx, "dlp:duplicate_json_key")
		metrics.Default().IncDLPDuplicateJSONKey("request")
		slog.WarnContext(ctx, "DLP rejected duplicate JSON object key",
			slog.String("phase", "request"),
			slog.String("tool_name", toolName),
			slog.String("agent", types.GetAgentName(ctx)),
		)
		return nil, mcp.NewError(mcp.ErrInvalidParams, "Invalid JSON payload: duplicate object key rejected", nil)
	}
	if errors.Is(hybErr, ErrJSONDepthExceeded) {
		types.SetBlockedRule(ctx, "dlp:json_depth_exceeded")
		slog.WarnContext(ctx, "DLP rejected overly nested JSON payload",
			slog.String("phase", "request"),
			slog.String("tool_name", toolName),
			slog.String("agent", types.GetAgentName(ctx)),
		)
		return nil, mcp.NewError(mcp.ErrInvalidParams, "Invalid JSON payload: nesting depth exceeded", nil)
	}
	if result.Blocked {
		types.SetBlockedRule(ctx, result.BlockingRule)
		return nil, mcp.NewError(
			mcp.ErrDLPViolation,
			fmt.Sprintf("DLP Policy Block: Sensitive data detected (Pattern: %s)", result.BlockingRule),
			nil,
		)
	}

	if result.RequiresHITL {
		var callParams struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		_ = json.Unmarshal(req.Params, &callParams)
		if callParams.Name == "" {
			callParams.Name = toolName
		}
		argsMap, _ := hitltypes.DecodeToolCallArguments(callParams.Arguments)

		targetLabel := fmt.Sprintf("tool '%s'", callParams.Name)
		if mcpErr := d.requestHITLApproval(ctx, callParams.Name, targetLabel, argsMap, result); mcpErr != nil {
			return nil, mcpErr
		}
		// Apply remaining audit and mask rules now that human approval has been granted.
		result = applyAuditAndMaskJSONHybrid(string(req.Params), rules.Patterns, DirectionRequest)
	}

	if result.Audited {
		recordDLPAudit(ctx, d.Name(), result.AuditedRules)
	}

	if result.Modified {
		raw, mcpErr := validateRedactedJSON(ctx, result.Output, mcp.ErrInvalidParams, "Post-redaction tools/call parameters invalid JSON")
		if mcpErr != nil {
			return nil, mcpErr
		}
		req.Params = raw
	}

	return req, nil
}

// FilterResponse scans and filters outgoing tool results.
func (d *DLPFilter) FilterResponse(ctx context.Context, resp *mcp.Response) (*mcp.Response, *mcp.Error) {
	if resp.Result == nil {
		return resp, nil
	}

	rules := d.provider.ResolveRules(ctx)
	if !rules.Enabled || len(rules.Patterns) == 0 {
		return resp, nil
	}

	toolName := extractToolName(ctx, nil)
	if rules.IsExempt(toolName, FlagExemptResponse) {
		return resp, nil
	}

	rawResult := string(resp.Result)

	// tools/list responses carry JSON tool schemas: evaluate non-mutating per-leaf DLP
	// so ActionMask never breaks JSON quotes and ActionHITL never deadlocks session init.
	if toolName == "" {
		if rawTools, ok := extractToolsListFromResult(resp.Result); ok {
			matches := EvaluateToolsList(rawTools, rules.Patterns)
			if len(matches) == 0 {
				return resp, nil
			}
			var blockMatch *Match
			for i := range matches {
				m := &matches[i]
				if m.Action == ActionBlock && blockMatch == nil {
					blockMatch = m
				} else {
					recordDLPAudit(ctx, d.Name(), []string{fmt.Sprintf("dlp:contract:%s:%s", m.Action, m.RuleName)})
				}
			}
			if blockMatch != nil {
				types.SetBlockedRule(ctx, blockMatch.RuleName)
				return nil, mcp.NewError(
					mcp.ErrDLPViolation,
					fmt.Sprintf("DLP Policy Block: Sensitive data detected in tools/list contract for tool '%s' at %s (Pattern: %s)", blockMatch.ToolName, blockMatch.JSONPath, blockMatch.RuleName),
					map[string]interface{}{
						"rule":      blockMatch.RuleName,
						"tool":      blockMatch.ToolName,
						"json_path": blockMatch.JSONPath,
						"matches":   matches,
					},
				)
			}
			return resp, nil
		}
	}

	result, hybErr := SanitizeJSONHybrid(rawResult, rules.Patterns, DirectionResponse)
	if errors.Is(hybErr, ErrDuplicateJSONKey) {
		types.SetBlockedRule(ctx, "dlp:duplicate_json_key")
		metrics.Default().IncDLPDuplicateJSONKey("response")
		slog.WarnContext(ctx, "DLP rejected duplicate JSON object key",
			slog.String("phase", "response"),
			slog.String("tool_name", toolName),
			slog.String("agent", types.GetAgentName(ctx)),
		)
		return nil, mcp.NewError(mcp.ErrInvalidParams, "Invalid JSON response payload: duplicate object key rejected", nil)
	}
	if errors.Is(hybErr, ErrJSONDepthExceeded) {
		types.SetBlockedRule(ctx, "dlp:json_depth_exceeded")
		slog.WarnContext(ctx, "DLP rejected overly nested JSON payload",
			slog.String("phase", "response"),
			slog.String("tool_name", toolName),
			slog.String("agent", types.GetAgentName(ctx)),
		)
		return nil, mcp.NewError(mcp.ErrInvalidParams, "Invalid JSON response payload: nesting depth exceeded", nil)
	}
	if result.Blocked {
		types.SetBlockedRule(ctx, result.BlockingRule)
		return nil, mcp.NewError(
			mcp.ErrDLPViolation,
			fmt.Sprintf("DLP Policy Block: Sensitive data detected in response (Pattern: %s)", result.BlockingRule),
			nil,
		)
	}

	if result.RequiresHITL {
		hitlToolName := toolName
		targetLabel := "response"
		if hitlToolName == "" {
			hitlToolName = "response"
		} else {
			targetLabel = fmt.Sprintf("tool '%s' response", hitlToolName)
		}
		args := map[string]interface{}{
			"direction":          "response",
			"rule":               result.HITLRule,
			"response_preview":   truncateUTF8(rawResult, 512),
			"response_truncated": len(rawResult) > 512,
			"response_bytes":     len(rawResult),
		}
		if mcpErr := d.requestHITLApproval(ctx, hitlToolName, targetLabel, args, result); mcpErr != nil {
			return nil, mcpErr
		}
		// Apply remaining audit and mask rules now that human approval has been granted.
		result = applyAuditAndMaskJSONHybrid(rawResult, rules.Patterns, DirectionResponse)
	}

	if result.Audited {
		recordDLPAudit(ctx, d.Name(), result.AuditedRules)
	}

	if result.Modified {
		raw, mcpErr := validateRedactedJSON(ctx, result.Output, mcp.ErrDLPViolation, "DLP Policy Block: Post-redaction response payload is invalid JSON")
		if mcpErr != nil {
			return nil, mcpErr
		}
		resp.Result = raw
	}

	return resp, nil
}

func (d *DLPFilter) requestHITLApproval(
	ctx context.Context,
	toolName string,
	targetLabel string,
	arguments map[string]interface{},
	res SanitizeResult,
) *mcp.Error {
	d.mu.RLock()
	dispatcher := d.hitlDispatcher
	d.mu.RUnlock()

	if dispatcher == nil {
		types.SetHITLResolution(ctx, false, "system:fail_closed", hitltypes.ChannelHeadless)
		return mcp.NewError(
			mcp.ErrHITLDenied,
			fmt.Sprintf("Human-in-the-loop approval denied for %s: safety dispatcher unavailable", targetLabel),
			nil,
		)
	}

	hitlTimeout := d.getHITLTimeout()
	hitlCtx, cancel := context.WithTimeout(ctx, hitlTimeout+hitltypes.OuterDeadlineBuffer)
	defer cancel()

	matchedRules := res.HITLRules
	if len(matchedRules) == 0 && res.HITLRule != "" {
		matchedRules = []string{res.HITLRule}
	}
	var matchedCWEs []string
	cweSeen := make(map[string]struct{})
	for i := range res.HITLRuleDetails {
		c := res.HITLRuleDetails[i].CWE
		if c == "" {
			continue
		}
		if _, dup := cweSeen[c]; !dup {
			cweSeen[c] = struct{}{}
			matchedCWEs = append(matchedCWEs, c)
		}
	}
	cwe := "CWE-UNKNOWN"
	if len(matchedCWEs) > 0 {
		cwe = matchedCWEs[0]
	} else if res.HITLRuleDetail != nil && res.HITLRuleDetail.CWE != "" {
		cwe = res.HITLRuleDetail.CWE
	} else if res.HITLRule != "" {
		cwe = res.HITLRule
	}

	ownerAPIKeyID := ""
	if uVal := ctx.Value(types.UserContextKey); uVal != nil {
		if u, ok := uVal.(*types.UserContext); ok && u != nil {
			ownerAPIKeyID = u.APIKeyID
		}
	}
	hitlReq := &hitltypes.HITLRequest{
		SessionID:      types.GetSessionID(ctx),
		AgentName:      types.GetAgentName(ctx),
		OwnerAPIKeyID:  ownerAPIKeyID,
		ClientName:     types.GetClientName(ctx),
		ToolName:       toolName,
		Arguments:      arguments,
		RiskScore:      1.0,
		ThreatDomain:   "DLP_POLICY",
		CWE:            cwe,
		MatchedRules:   matchedRules,
		MatchedCWEs:    matchedCWEs,
		DecisionEngine: "DLP_HITL_GATE",
	}
	approved, err := dispatcher.RequestApproval(hitlCtx, hitlReq)
	if err != nil {
		var deferredErr *hitltypes.DeferredApprovalError
		if errors.As(err, &deferredErr) {
			types.SetHITLResolution(ctx, false, "", hitltypes.ChannelWebRestDeferred)
			return mcp.NewError(mcp.ErrHITLApprovalRequired, deferredErr.Error(), deferredErr.RPCData())
		}
		if errors.Is(err, hitltypes.ErrHITLTimeout) || errors.Is(err, hitltypes.ErrHeadlessFailClosed) {
			types.SetHITLResolution(ctx, false, hitlReq.ApprovedBy, hitlReq.ApprovalChannel)
		} else if errors.Is(err, hitltypes.ErrHITLDenied) {
			types.SetHITLResolution(ctx, false, hitlReq.ApprovedBy, hitlReq.ApprovalChannel)
		} else {
			types.SetHITLResolution(ctx, false, "", "")
		}
		errText := err.Error()
		if errors.Is(err, hitltypes.ErrHITLTimeout) {
			errText = hitltypes.FormatTimeoutError(hitlTimeout)
		}
		return mcp.NewError(
			mcp.ErrHITLDenied,
			fmt.Sprintf("Human-in-the-loop approval denied for %s: %s", targetLabel, errText),
			nil,
		)
	}
	types.SetHITLResolution(ctx, approved, hitlReq.ApprovedBy, hitlReq.ApprovalChannel)
	if !approved {
		return mcp.NewError(
			mcp.ErrHITLDenied,
			fmt.Sprintf("Human-in-the-loop approval denied for %s", targetLabel),
			nil,
		)
	}

	// Mark human approval for request-path Human Supremacy and audit provenance;
	// GuardFilter.FilterResponse does not honor IsHumanApproved so unseen response bytes stay protected.
	types.SetHumanApproved(ctx, true)
	return nil
}

// truncateUTF8 truncates s so the returned UTF-8 string never exceeds maxBytes.
func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 3 {
		cut := maxBytes
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		return s[:cut]
	}
	cut := maxBytes - 3
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

func compileBaselinePatterns(patterns []config.DLPPattern) ([]CompiledPattern, error) {
	compiled := make([]CompiledPattern, 0, len(patterns))
	for _, p := range patterns {
		re, err := regexp.Compile(p.Regex)
		if err != nil {
			return nil, err
		}
		act, err := ParseAction(p.Action)
		if err != nil {
			return nil, fmt.Errorf("rule %q: %w", p.Name, err)
		}
		dir, dirValid := NormalizeDirection(p.Direction)
		if !dirValid {
			slog.Warn("Invalid DLP baseline rule direction; failing closed to 'both'",
				slog.String("rule", p.Name),
				slog.String("direction", p.Direction),
			)
		}
		validatorName, validatorFn := resolveCompiledValidator(p.Name, p.Validator)
		cp := CompiledPattern{
			RuleID:          p.RuleID,
			Name:            p.Name,
			Regex:           re,
			Action:          act,
			Direction:       dir,
			Placeholder:     p.Placeholder,
			Validator:       validatorName,
			ValidatorFn:     validatorFn,
			ContextKeywords: p.ContextKeywords,
		}
		cp.Prepare()
		compiled = append(compiled, cp)
	}
	return compiled, nil
}

// EvaluateToolsListContract evaluates all resolved DLP patterns across a slice of raw MCP Tool
// definitions without mutating JSON or triggering interactive HITL.
func (d *DLPFilter) EvaluateToolsListContract(ctx context.Context, rawTools []map[string]interface{}) []Match {
	if d == nil || d.provider == nil || len(rawTools) == 0 {
		return nil
	}
	rules := d.provider.ResolveRules(ctx)
	if !rules.Enabled || len(rules.Patterns) == 0 {
		return nil
	}
	return EvaluateToolsList(rawTools, rules.Patterns)
}

func extractToolsListFromResult(raw json.RawMessage) ([]map[string]interface{}, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	var wrapper struct {
		Tools []map[string]interface{} `json:"tools"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil || wrapper.Tools == nil {
		return nil, false
	}
	return wrapper.Tools, true
}

func extractToolName(ctx context.Context, params json.RawMessage) string {
	if s := types.GetToolName(ctx); s != "" {
		return s
	}

	if len(params) > 0 {
		var callParams struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(params, &callParams); err == nil && callParams.Name != "" {
			return callParams.Name
		}
	}

	return ""
}

// Canonical baseline DLP regex patterns shared across runtime defaults and presets.
const (
	PrivateKeysRegex           = `-----BEGIN (?:(?:RSA|EC|OPENSSH|DSA|PGP|ENCRYPTED) )?PRIVATE KEY-----`
	SensitiveFilesRegex        = `(?i)(?:(?P<prefix>^|[^A-Za-z0-9_])\.env(?:rc|[._-][A-Za-z0-9._-]+|[0-9]+)?\b|\.aws/credentials|id_rsa|id_ed25519|/etc/shadow|/etc/passwd)`
	SensitiveFileContentsRegex = `(?m)(?:(?:^|[\n\r"']|\\[nr])root:(?:[^:\s]*:0:0:|\$[0-9a-z]+\$[^\s:"']+)|(?i)(?:^|[\n\r"']|\\[nr])(?:DATABASE_URL|JWT_SECRET|POSTGRES_PASSWORD|MYSQL_ROOT_PASSWORD|REDIS_PASSWORD|STRIPE_SECRET_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY)\s*=\s*(?:\\?["'])?[^\s"'\\]{8,})`
	AWSCredentialsRegex        = `(?i)(?P<prefix>["']?(?:aws_secret_access_key|aws_access_key_id)["']?\s*[:=]?\s*["']?)[A-Za-z0-9/+=]{16,}`
)

// DefaultBaselinePatterns returns the standard security DLP rules for credential and system file protection
// in accordance with SPEC-SEC-002 (Section 4.4) and SEC-011.
func DefaultBaselinePatterns() []config.DLPPattern {
	return []config.DLPPattern{
		{
			Name:      "private_keys",
			Regex:     PrivateKeysRegex,
			Action:    "block",
			Direction: string(DirectionBoth),
		},
		{
			Name:      "sensitive_files",
			Regex:     SensitiveFilesRegex,
			Action:    "block",
			Direction: string(DirectionRequest),
		},
		{
			Name:      "sensitive_file_contents",
			Regex:     SensitiveFileContentsRegex,
			Action:    "block",
			Direction: string(DirectionResponse),
		},
		{
			Name:      "aws_credentials",
			Regex:     AWSCredentialsRegex,
			Action:    "mask",
			Direction: string(DirectionBoth),
		},
	}
}
