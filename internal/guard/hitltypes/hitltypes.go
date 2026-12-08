// Package hitltypes defines pure-Go human-in-the-loop approval contracts so
// cross-platform filter packages do not transitively pull CGO/DuckDB dependencies.
package hitltypes

import (
	"context"
	"errors"
	"fmt"
	"time"
)

var (
	// ErrHITLDenied indicates human-in-the-loop approval was denied by an operator.
	ErrHITLDenied = errors.New("human-in-the-loop approval denied")

	// ErrHITLTimeout indicates approval timed out without operator interaction.
	ErrHITLTimeout = errors.New("human-in-the-loop approval timed out without operator interaction")

	// ErrHeadlessFailClosed indicates approval failed-closed because no interactive channels are attached.
	ErrHeadlessFailClosed = errors.New("human-in-the-loop approval denied: headless environment with neither TTY nor Web Console attached")
)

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
	ClientName      string                 `json:"client_name,omitempty"`
	ToolName        string                 `json:"tool_name"`
	Arguments       map[string]interface{} `json:"arguments"`
	RiskScore       float64                `json:"risk_score"`
	ThreatDomain    string                 `json:"threat_domain"`
	CWE             string                 `json:"cwe"`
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
