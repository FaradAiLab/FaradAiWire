package hitl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/filter/types"
	"github.com/FaradAiLab/FaradAiWire/internal/guard/hitltypes"
	"github.com/FaradAiLab/FaradAiWire/internal/settings"
	"github.com/FaradAiLab/FaradAiWire/internal/transport"
	"github.com/FaradAiLab/FaradAiWire/pkg/filter"
	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

// Ensure HITLFilter implements filter.SecurityFilter and filter.RequestFilter.
var (
	_ filter.SecurityFilter = (*HITLFilter)(nil)
	_ filter.RequestFilter  = (*HITLFilter)(nil)
)

// HITLApprover abstracts dual-channel human-in-the-loop approval escalation.
type HITLApprover = hitltypes.HITLApprover

// HITLFilter intercepts destructive tool calls and prompts for human confirmation.
type HITLFilter struct {
	enabled          bool
	destructiveTools map[string]bool
	approvalMode     string // "tiered" (default; "cli" alias) or "webhook"
	webhookURL       string
	timeout          time.Duration
	httpClient       *http.Client
	ssrfOpts         transport.SafeTransportOptions
	hitlDispatcher   HITLApprover
	settingsCache    *settings.Cache
	onResolved       func(hitltypes.HITLResolutionInfo)
	mu               sync.RWMutex
}

// NewHITLFilter initializes a HITLFilter using default SSRF safe egress guardrails.
func NewHITLFilter(enabled bool, destructiveTools []string, approvalMode, webhookURL string, timeoutSeconds int) *HITLFilter {
	return NewHITLFilterWithSSRF(enabled, destructiveTools, approvalMode, webhookURL, timeoutSeconds, transport.DefaultSafeOptions())
}

// DefaultDestructiveTools returns the code-owned zero-config destructive tool baseline.
func DefaultDestructiveTools() []string {
	return []string{"write_to_db", "delete_records", "execute_sql", "send_email"}
}

// NewHITLFilterWithSSRF initializes a HITLFilter with explicit SSRF safe options.
func NewHITLFilterWithSSRF(enabled bool, destructiveTools []string, approvalMode, webhookURL string, timeoutSeconds int, ssrfOpts transport.SafeTransportOptions) *HITLFilter {
	if len(destructiveTools) == 0 {
		destructiveTools = DefaultDestructiveTools()
	}
	toolsMap := make(map[string]bool, len(destructiveTools))
	for _, t := range destructiveTools {
		if norm := strings.ToLower(strings.TrimSpace(t)); norm != "" {
			toolsMap[norm] = true
		}
	}

	if timeoutSeconds <= 0 {
		timeoutSeconds = 60 // 60 seconds default aligned with guard.hitl_timeout_sec
	}

	mode := strings.ToLower(strings.TrimSpace(approvalMode))
	if mode == "" || mode == "cli" {
		mode = "tiered"
	}

	timeout := time.Duration(timeoutSeconds) * time.Second
	client := transport.NewSafeStreamingHTTPClient(ssrfOpts, 10*time.Second)

	return &HITLFilter{
		enabled:          enabled,
		destructiveTools: toolsMap,
		approvalMode:     mode,
		webhookURL:       webhookURL,
		timeout:          timeout,
		httpClient:       client,
		ssrfOpts:         ssrfOpts,
	}
}

// SetHITLDispatcher thread-safely binds the HITL dispatcher to the filter.
func (h *HITLFilter) SetHITLDispatcher(dispatcher HITLApprover) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hitlDispatcher = dispatcher
}

// SetSettingsCache binds the dynamic atomic operational settings cache.
func (h *HITLFilter) SetSettingsCache(c *settings.Cache) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.settingsCache = c
}

func (h *HITLFilter) getTimeout() time.Duration {
	h.mu.RLock()
	c := h.settingsCache
	fallback := h.timeout
	h.mu.RUnlock()
	if c != nil {
		if s := c.Get(); s != nil && s.Guard.HITLTimeoutSec > 0 {
			return time.Duration(s.Guard.HITLTimeoutSec) * time.Second
		}
	}
	if fallback > 0 {
		return fallback
	}
	return 60 * time.Second
}

// SetOnResolved registers a callback fired when direct CLI or webhook channels resolve HITL.
func (h *HITLFilter) SetOnResolved(fn func(hitltypes.HITLResolutionInfo)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.onResolved = fn
}

// HasSecurityResolutionHook reports whether an OnResolved security audit callback is registered.
func (h *HITLFilter) HasSecurityResolutionHook() bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.onResolved != nil
}

func (h *HITLFilter) emitResolved(info hitltypes.HITLResolutionInfo) {
	h.mu.RLock()
	fn := h.onResolved
	h.mu.RUnlock()
	if fn != nil {
		fn(info)
	}
}

// HITLDispatcher returns the currently configured dual-channel HITL dispatcher.
func (h *HITLFilter) HITLDispatcher() HITLApprover {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.hitlDispatcher
}

// SetHTTPClient allows overriding the HTTP client (e.g. for unit testing).
func (h *HITLFilter) SetHTTPClient(client *http.Client) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.httpClient = client
}

// Name returns the identifier of the filter.
func (h *HITLFilter) Name() string {
	return "hitl"
}

// Order returns the pipeline execution precedence (OrderHITL = 70).
func (h *HITLFilter) Order() int {
	return filter.OrderHITL
}

// ExecuteRequest satisfies filter.SecurityFilter for unified pipeline execution.
func (h *HITLFilter) ExecuteRequest(ctx context.Context, req *mcp.Request) (*mcp.Response, error) {
	_, err := h.FilterRequest(ctx, req)
	if err != nil {
		return nil, err
	}
	return nil, nil
}

// ExecuteResponse satisfies filter.SecurityFilter for unified pipeline execution.
func (h *HITLFilter) ExecuteResponse(ctx context.Context, resp *mcp.Response) (*mcp.Response, error) {
	return resp, nil
}

// FilterRequest intercepts destructive actions and waits for approval.
func (h *HITLFilter) FilterRequest(ctx context.Context, req *mcp.Request) (*mcp.Request, *mcp.Error) {
	if !h.enabled || req == nil || req.Method != "tools/call" {
		return req, nil
	}

	var callParams struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &callParams); err != nil {
		return nil, mcp.NewError(mcp.ErrInvalidParams, "Invalid params in tools/call: "+err.Error(), nil)
	}

	// Check if the tool is registered as destructive (exact match or aggregated <protoSlug>__<tool> suffix)
	if !h.isDestructiveTool(callParams.Name) {
		return req, nil
	}

	// Respect Human Supremacy when an upstream filter already obtained explicit human approval.
	if types.IsHumanApproved(ctx) {
		return req, nil
	}

	// Extract user details
	userID := "unknown"
	if val := ctx.Value(types.UserContextKey); val != nil {
		if u, ok := val.(*types.UserContext); ok {
			userID = u.UserID
		}
	}

	slog.InfoContext(ctx, "Pausing execution of destructive tool, waiting for approval", slog.String("tool", callParams.Name), slog.String("user_id", userID))

	approved := false
	var err error

	h.mu.RLock()
	dispatcher := h.hitlDispatcher
	h.mu.RUnlock()

	if strings.EqualFold(h.approvalMode, "webhook") {
		if strings.TrimSpace(h.webhookURL) == "" {
			types.SetHITLResolution(ctx, false, "system:misconfigured", "webhook")
			return nil, mcp.NewError(mcp.ErrHITLDenied, "Human-in-the-loop approval failed: webhook mode configured without webhook URL", nil)
		}
		var approvedBy string
		approved, approvedBy, err = h.promptWebhook(ctx, callParams.Name, callParams.Arguments, userID)
		outcome := "denied"
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, hitltypes.ErrHITLTimeout) {
				outcome = "timeout"
				approvedBy = "system:timeout"
			} else if approvedBy == "" {
				approvedBy = "webhook"
			}
		} else if approved {
			outcome = "allowed"
		}
		types.SetHITLResolution(ctx, approved, approvedBy, "webhook")
		h.emitResolved(hitltypes.HITLResolutionInfo{
			SessionID:       types.GetSessionID(ctx),
			ClientName:      types.GetClientName(ctx),
			ToolName:        callParams.Name,
			Approved:        approved,
			ApprovedBy:      approvedBy,
			ApprovalChannel: "webhook",
			Outcome:         outcome,
			DecisionEngine:  "hitl_filter",
		})
	} else if dispatcher != nil {
		argsMap, _ := hitltypes.DecodeToolCallArguments(callParams.Arguments)
		waitCtx, cancel := context.WithTimeout(ctx, h.getTimeout()+hitltypes.OuterDeadlineBuffer)
		defer cancel()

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
			ToolName:       callParams.Name,
			Arguments:      argsMap,
			RiskScore:      1.0,
			ThreatDomain:   "DESTRUCTIVE_TOOL_POLICY",
			DecisionEngine: "hitl_filter",
		}
		approved, err = dispatcher.RequestApproval(waitCtx, hitlReq)
		var deferredErr *hitltypes.DeferredApprovalError
		if errors.As(err, &deferredErr) {
			types.SetHITLResolution(ctx, false, "", hitltypes.ChannelWebRestDeferred)
			return nil, mcp.NewError(mcp.ErrHITLApprovalRequired, deferredErr.Error(), deferredErr.RPCData())
		}
		if errors.Is(err, hitltypes.ErrHITLDenied) {
			err = nil
			approved = false
		}
		types.SetHITLResolution(ctx, approved, hitlReq.ApprovedBy, hitlReq.ApprovalChannel)
	} else {
		// Fail closed when no HITL dispatcher is attached (zero OS/TTY fallback).
		err = hitltypes.ErrHeadlessFailClosed
		types.SetHITLResolution(ctx, false, "system:fail_closed", hitltypes.ChannelHeadless)
		h.emitResolved(hitltypes.HITLResolutionInfo{
			SessionID:       types.GetSessionID(ctx),
			ClientName:      types.GetClientName(ctx),
			ToolName:        callParams.Name,
			Approved:        false,
			ApprovedBy:      "system:fail_closed",
			ApprovalChannel: hitltypes.ChannelHeadless,
			Outcome:         "denied",
			DecisionEngine:  "hitl_filter",
		})
	}

	if err != nil {
		errText := err.Error()
		if errors.Is(err, hitltypes.ErrHITLTimeout) {
			errText = hitltypes.FormatTimeoutError(h.getTimeout())
		}
		return nil, mcp.NewError(mcp.ErrHITLDenied, "Human-in-the-loop approval failed: "+errText, nil)
	}

	if !approved {
		return nil, mcp.NewError(mcp.ErrHITLDenied, fmt.Sprintf("Action denied: Destructive tool '%s' was rejected by safety operator", callParams.Name), nil)
	}

	types.SetHumanApproved(ctx, true)
	return req, nil
}

// FilterResponse passes through response payloads.
func (h *HITLFilter) FilterResponse(ctx context.Context, resp *mcp.Response) (*mcp.Response, *mcp.Error) {
	return resp, nil
}

func (h *HITLFilter) isDestructiveTool(name string) bool {
	norm := strings.ToLower(strings.TrimSpace(name))
	if norm == "" {
		return false
	}
	if h.destructiveTools[norm] {
		return true
	}
	if _, tool, ok := strings.Cut(norm, "__"); ok && tool != "" {
		return h.destructiveTools[tool]
	}
	return false
}

type webhookPayload struct {
	ToolName  string          `json:"tool_name"`
	Arguments json.RawMessage `json:"arguments"`
	UserID    string          `json:"user_id"`
}

type webhookResponse struct {
	Approved   bool   `json:"approved"`
	ApprovedBy string `json:"approved_by,omitempty"`
}

func redactURLForLog(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid-url>"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func (h *HITLFilter) promptWebhook(ctx context.Context, toolName string, args json.RawMessage, userID string) (bool, string, error) {
	resolvedURL := os.ExpandEnv(h.webhookURL)
	safeLogURL := redactURLForLog(resolvedURL)
	if err := transport.ValidateURL(resolvedURL, h.ssrfOpts); err != nil {
		slog.WarnContext(ctx, "Webhook URL rejected by SSRF guardrails", slog.String("url", safeLogURL), slog.String("error", err.Error()))
		return false, "webhook", fmt.Errorf("SSRF protection blocked webhook dispatch: %w", err)
	}

	payload := webhookPayload{
		ToolName:  toolName,
		Arguments: args,
		UserID:    userID,
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return false, "webhook", err
	}

	waitCtx, cancel := context.WithTimeout(ctx, h.getTimeout())
	defer cancel()

	req, err := http.NewRequestWithContext(waitCtx, "POST", resolvedURL, bytes.NewBuffer(bodyBytes))
	if err != nil {
		return false, "webhook", fmt.Errorf("failed to construct webhook request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	h.mu.RLock()
	httpClient := h.httpClient
	h.mu.RUnlock()

	resp, err := httpClient.Do(req)
	if err != nil {
		if errors.Is(waitCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			return false, "system:timeout", hitltypes.ErrHITLTimeout
		}
		var uErr *url.Error
		if errors.As(err, &uErr) {
			return false, "webhook", fmt.Errorf("webhook request failed: %w", uErr.Err)
		}
		return false, "webhook", fmt.Errorf("webhook request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return false, "webhook", fmt.Errorf("webhook returned non-200 status: %d", resp.StatusCode)
	}

	var webResp webhookResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&webResp); err != nil {
		return false, "webhook", fmt.Errorf("failed to decode webhook response: %w", err)
	}

	approvedBy := strings.TrimSpace(webResp.ApprovedBy)
	if approvedBy == "" {
		approvedBy = "webhook"
	}
	return webResp.Approved, approvedBy, nil
}
