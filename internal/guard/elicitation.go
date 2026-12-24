package guard

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/FaradAiLab/FaradAiWire/internal/filter/types"
	"github.com/FaradAiLab/FaradAiWire/internal/guard/hitltypes"
	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

const (
	maxElicitationPreviewRunes = 200
	maxLeafScanRunes           = 512
)

// ElicitationRequester abstracts MCP 2025-06-18 client capability lookup and bidirectional
// server->client JSON-RPC invocation without coupling internal/guard to transport packages.
type ElicitationRequester interface {
	IsElicitationCapable(ctx context.Context, sessionID, agentName, ownerAPIKeyID string) bool
	HasClientChannel(sessionID string) bool
	RequestClient(ctx context.Context, sessionID, method string, params interface{}) (*mcp.Response, error)
}

type elicitationOutcome int

const (
	elicitationFallthrough elicitationOutcome = iota
	elicitationApproved
	elicitationDenied
	elicitationTimeout
)

var (
	secretKeyHints = []string{
		"password", "passwd", "passphrase", "secret", "client_secret", "token",
		"api_key", "apikey", "access_key", "authorization", "auth", "credential",
		"private_key", "cookie", "session_key", "jwt",
	}
	secretValuePatterns = []*regexp.Regexp{
		regexp.MustCompile(`-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----[\s\S]*?(-----END [A-Z0-9 ]+PRIVATE KEY-----|$)`),
		regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{8,}`),
		regexp.MustCompile(`(?i)\bBasic\s+[A-Za-z0-9+/=]{8,}`),
		regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
		regexp.MustCompile(`\bfaw_(?:live|admin)_[A-Za-z0-9_\-]{8,}`),
		regexp.MustCompile(`\b(?:gh[pous]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})`),
		regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9\-]{10,}`),
		regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{20,}`),
		regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{12,}`),
		regexp.MustCompile(`\bsk-[A-Za-z0-9_\-]{12,}`),
		regexp.MustCompile(`https?://[^/\s:@]+:[^/\s@]+@`),
		regexp.MustCompile(`\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b`),
		regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`),
		regexp.MustCompile(`\b[1-9]\d{10}\b`),
	}
	elicitationRequestedSchema = map[string]any{
		"type":     "object",
		"required": []string{"confirm"},
		"properties": map[string]any{
			"confirm": map[string]any{
				"type":        "boolean",
				"title":       "Approve this tool call?",
				"description": "Set to true to authorize this single execution.",
			},
			"reason": map[string]any{
				"type":        "string",
				"title":       "Optional reason",
				"description": "Optional note recorded in audit provenance.",
				"maxLength":   500,
			},
		},
	}
)

func isSecretArgKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	normalized := strings.ReplaceAll(lower, "-", "_")
	for _, hint := range secretKeyHints {
		if strings.Contains(normalized, hint) {
			return true
		}
	}
	return false
}

func maskSecretText(s string) string {
	out := s
	for _, re := range secretValuePatterns {
		out = re.ReplaceAllString(out, "[REDACTED]")
	}
	return out
}

func redactArgsForPreview(v any) any {
	switch val := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, item := range val {
			if isSecretArgKey(k) {
				out[k] = "[REDACTED]"
				continue
			}
			out[k] = redactArgsForPreview(item)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(val))
		for k, item := range val {
			if isSecretArgKey(k) {
				out[k] = "[REDACTED]"
				continue
			}
			out[k] = truncateRunes(item, maxLeafScanRunes)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = redactArgsForPreview(item)
		}
		return out
	case []string:
		out := make([]string, len(val))
		for i, item := range val {
			out[i] = truncateRunes(item, maxLeafScanRunes)
		}
		return out
	case json.RawMessage:
		if len(val) == 0 {
			return nil
		}
		var parsed any
		if err := json.Unmarshal(val, &parsed); err != nil {
			return truncateRunes(string(val), maxLeafScanRunes)
		}
		return redactArgsForPreview(parsed)
	case string:
		return truncateRunes(val, maxLeafScanRunes)
	default:
		return val
	}
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	count := 0
	for idx := range s {
		if count == maxRunes {
			return s[:idx]
		}
		count++
	}
	return s
}

func formatMaskedArgsPreview(args map[string]any) string {
	return formatMaskedArgsPreviewWith(context.Background(), nil, nil, args)
}

// PreviewMasker applies agent-scoped DLP redaction to elicitation argument previews.
type PreviewMasker interface {
	MaskPreview(ctx context.Context, text string) string
}

func formatMaskedArgsPreviewWith(ctx context.Context, req *HITLRequest, masker PreviewMasker, args map[string]any) string {
	if len(args) == 0 {
		return "{}"
	}
	sanitized := redactArgsForPreview(args)
	raw, err := json.Marshal(sanitized)
	if err != nil {
		return "[unserializable]"
	}
	masked := string(raw)
	if masker != nil {
		maskCtx := ctx
		if req != nil {
			maskCtx = context.WithValue(maskCtx, types.AgentNameContextKey, cmp.Or(req.AgentName, "default"))
			if req.ToolName != "" {
				maskCtx = context.WithValue(maskCtx, types.ToolNameContextKey, req.ToolName)
			}
		}
		masked = masker.MaskPreview(maskCtx, masked)
	}
	// Defense-in-depth secret floor: applies even when DLP is disabled or no masker is bound.
	masked = maskSecretText(masked)
	return truncateRunes(masked, maxElicitationPreviewRunes)
}

func buildElicitationParams(req *HITLRequest) map[string]any {
	return buildElicitationParamsWith(context.Background(), req, nil)
}

func buildElicitationParamsWith(ctx context.Context, req *HITLRequest, masker PreviewMasker) map[string]any {
	profile := cmp.Or(req.AgentName, "default")
	clientApp := cmp.Or(req.ClientName, "unknown")
	domain := cmp.Or(req.ThreatDomain, "HITL_POLICY")
	preview := formatMaskedArgsPreviewWith(ctx, req, masker, req.Arguments)

	message := fmt.Sprintf(
		"FaradAiWire approval required\nTool: %s\nProfile: %s\nClient: %s\nThreat: %s (risk %.2f)\nArgs preview: %s",
		req.ToolName,
		profile,
		clientApp,
		domain,
		req.RiskScore,
		preview,
	)

	return map[string]any{
		"message":         message,
		"requestedSchema": elicitationRequestedSchema,
	}
}

func parseElicitationResponse(resp *mcp.Response) (elicitationOutcome, string) {
	if resp == nil || resp.Error != nil || len(resp.Result) == 0 {
		return elicitationFallthrough, ""
	}
	var payload struct {
		Action  string `json:"action"`
		Content struct {
			Confirm *bool  `json:"confirm"`
			Reason  string `json:"reason"`
		} `json:"content"`
	}
	if err := json.Unmarshal(resp.Result, &payload); err != nil {
		return elicitationFallthrough, ""
	}
	switch strings.ToLower(strings.TrimSpace(payload.Action)) {
	case "accept":
		if payload.Content.Confirm != nil && *payload.Content.Confirm {
			return elicitationApproved, strings.TrimSpace(payload.Content.Reason)
		}
		return elicitationDenied, strings.TrimSpace(payload.Content.Reason)
	case "decline", "cancel":
		return elicitationDenied, strings.TrimSpace(payload.Content.Reason)
	default:
		return elicitationFallthrough, ""
	}
}

type elicitationResult struct {
	outcome elicitationOutcome
	channel string
	reason  string
	errMsg  string
}

func tryElicitationWithResult(ctx context.Context, reqr ElicitationRequester, req *HITLRequest, timeout time.Duration, masker PreviewMasker) elicitationResult {
	if reqr == nil || req == nil || req.SessionID == "" {
		return elicitationResult{outcome: elicitationFallthrough, errMsg: "no active session channel"}
	}
	eCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	resp, err := reqr.RequestClient(eCtx, req.SessionID, "elicitation/create", buildElicitationParamsWith(eCtx, req, masker))
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(eCtx.Err(), context.DeadlineExceeded) {
			return elicitationResult{outcome: elicitationTimeout, channel: hitltypes.ChannelMCPElicitation, errMsg: err.Error()}
		}
		return elicitationResult{outcome: elicitationFallthrough, errMsg: err.Error()}
	}
	outcome, reason := parseElicitationResponse(resp)
	if outcome == elicitationFallthrough {
		errMsg := "invalid or unrecognized elicitation response"
		if resp != nil && resp.Error != nil {
			errMsg = fmt.Sprintf("client rpc error %d: %s", resp.Error.Code, resp.Error.Message)
		}
		return elicitationResult{outcome: elicitationFallthrough, errMsg: errMsg}
	}
	return elicitationResult{
		outcome: outcome,
		channel: hitltypes.ChannelMCPElicitation,
		reason:  reason,
	}
}

func tryElicitation(ctx context.Context, reqr ElicitationRequester, req *HITLRequest, timeout time.Duration) (elicitationOutcome, string) {
	res := tryElicitationWithResult(ctx, reqr, req, timeout, nil)
	return res.outcome, res.channel
}
