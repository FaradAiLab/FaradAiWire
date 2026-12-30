// Package hitltypes defines pure-Go human-in-the-loop approval contracts so
// cross-platform filter packages do not transitively pull CGO/DuckDB dependencies.
package hitltypes

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Canonical HITL Provenance channel identifiers (ADR-0067).
const (
	ChannelMCPElicitation  = "mcp_elicitation"
	ChannelWebWS           = "web_ws"
	ChannelWebRestDeferred = "web_rest_deferred"
	ChannelWebhook         = "webhook"
	ChannelHeadless        = "headless"
)

var (
	// ErrHITLDenied indicates human-in-the-loop approval was denied by an operator.
	ErrHITLDenied = errors.New("human-in-the-loop approval denied")

	// ErrHITLTimeout indicates approval timed out without operator interaction.
	ErrHITLTimeout = errors.New("human-in-the-loop approval timed out without operator interaction")

	// ErrHeadlessFailClosed indicates approval failed-closed because no interactive channels are attached.
	ErrHeadlessFailClosed = errors.New("human-in-the-loop approval denied: headless environment with no Web Console attached")

	// ErrHITLApprovalRequired indicates execution is deferred until an operator approves the request.
	ErrHITLApprovalRequired = errors.New("human-in-the-loop approval required")
)

// DeferredApprovalError represents a non-blocking HITL challenge returned as JSON-RPC -32005.
type DeferredApprovalError struct {
	ApprovalID  string
	ToolName    string
	ExpiresAt   time.Time
	ApprovalURL string
}

// Error returns a clear LLM-facing retry instruction without leaking internal details.
func (e *DeferredApprovalError) Error() string {
	if e == nil {
		return ErrHITLApprovalRequired.Error()
	}
	expires := e.ExpiresAt.UTC().Format(time.RFC3339)
	msg := fmt.Sprintf("Human approval required for tool '%s' (approval_id: %s, expires_at: %s).", e.ToolName, e.ApprovalID, expires)
	if e.ApprovalURL != "" {
		msg += fmt.Sprintf(" Ask the user to approve this action at %s,", e.ApprovalURL)
	} else {
		msg += " Ask the user to approve this action in the FaradAiWire Admin Console,"
	}
	msg += " then retry the exact same tool call with identical arguments. Do not try alternative tools to bypass this check."
	return msg
}

// Unwrap allows errors.Is(err, ErrHITLApprovalRequired) matching.
func (e *DeferredApprovalError) Unwrap() error {
	return ErrHITLApprovalRequired
}

// RPCData formats the structured JSON-RPC error data payload for code -32005.
func (e *DeferredApprovalError) RPCData() map[string]interface{} {
	data := map[string]interface{}{
		"approval_id": e.ApprovalID,
		"status":      "pending",
		"expires_at":  e.ExpiresAt.UTC().Format(time.RFC3339),
	}
	if e.ApprovalURL != "" {
		data["approval_url"] = e.ApprovalURL
	}
	return data
}

// OuterDeadlineBuffer pads caller context timeouts so HITLDispatcher's internal timer
// expires first on genuine operator timeouts while retaining a bounded safety deadline.
const OuterDeadlineBuffer = 5 * time.Second

// FormatTimeoutError formats ErrHITLTimeout with the configured timeout duration in whole seconds.
func FormatTimeoutError(timeout time.Duration) string {
	secs := int(timeout.Round(time.Second).Seconds())
	if secs <= 0 && timeout > 0 {
		secs = int(timeout.Seconds())
	}
	return fmt.Sprintf("%s (after %ds)", ErrHITLTimeout.Error(), secs)
}

// HITLRequest holds the payload and semantic risk metadata for human-in-the-loop review.
type HITLRequest struct {
	CallID          string                 `json:"call_id"`
	SessionID       string                 `json:"session_id,omitempty"`
	AgentName       string                 `json:"agent_name,omitempty"`
	OwnerAPIKeyID   string                 `json:"-"`
	ClientName      string                 `json:"client_name,omitempty"`
	ToolName        string                 `json:"tool_name"`
	Arguments       map[string]interface{} `json:"arguments"`
	RiskScore       float64                `json:"risk_score"`
	ThreatDomain    string                 `json:"threat_domain"`
	CWE             string                 `json:"cwe"`
	MatchedRules    []string               `json:"matched_rules,omitempty"`
	MatchedCWEs     []string               `json:"matched_cwes,omitempty"`
	DecisionEngine  string                 `json:"decision_engine"`
	CreatedAt       time.Time              `json:"created_at"`
	ExpiresAt       time.Time              `json:"expires_at"`
	ApprovedBy      string                 `json:"approved_by,omitempty"`
	ApprovalChannel string                 `json:"approval_channel,omitempty"`
	ResolutionState string                 `json:"resolution_state,omitempty"`
}

// HITLResolutionInfo captures immutable metadata about how an HITL request terminated.
type HITLResolutionInfo struct {
	CallID          string
	SessionID       string
	ClientName      string
	ToolName        string
	Approved        bool
	ApprovedBy      string
	ApprovalChannel string
	Outcome         string // "allowed", "denied", "timeout", "cancelled", "headless_fail_closed"
	ActorIP         string
	DecisionEngine  string
}

// HITLApprover abstracts dual-channel or interactive human-in-the-loop approval escalation.
type HITLApprover interface {
	RequestApproval(ctx context.Context, req *HITLRequest) (bool, error)
}
