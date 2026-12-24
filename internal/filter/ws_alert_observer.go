package filter

import (
	"cmp"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/guard/hitltypes"
	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

// AlertBroadcaster delivers metadata-only real-time alerts to connected console clients.
type AlertBroadcaster interface {
	Broadcast(event interface{})
}

type alertBroadcasterBox struct {
	b AlertBroadcaster
}

// SecurityAlertMessage is the metadata-only payload broadcast as a SECURITY_ALERT frame over /ws.
// It intentionally omits raw payloads, tool arguments, responses, and freeform error messages.
type SecurityAlertMessage struct {
	Type           string `json:"type"`
	Category       string `json:"category"`
	Title          string `json:"title"`
	Message        string `json:"message"`
	TargetFragment string `json:"target_fragment"`
	EventID        string `json:"event_id"`
	Timestamp      string `json:"timestamp"`
	ToolName       string `json:"tool_name,omitempty"`
	FilterName     string `json:"filter_name,omitempty"`
	Decision       string `json:"decision,omitempty"`
}

// WSAlertObserver implements AuditLogger and broadcasts metadata-only SECURITY_ALERT events
// for BLOCKED and CRITICAL verdicts over a lazily bound AlertBroadcaster (e.g. admin.WSHub).
type WSAlertObserver struct {
	broadcaster atomic.Pointer[alertBroadcasterBox]
}

var _ AuditLogger = (*WSAlertObserver)(nil)

// NewWSAlertObserver constructs a WSAlertObserver. A nil broadcaster is permitted so the
// observer can be wired into the filter pipeline before the AdminServer WSHub is initialized.
func NewWSAlertObserver(b AlertBroadcaster) *WSAlertObserver {
	o := &WSAlertObserver{}
	o.SetBroadcaster(b)
	return o
}

// SetBroadcaster atomically replaces or clears the underlying AlertBroadcaster.
func (o *WSAlertObserver) SetBroadcaster(b AlertBroadcaster) {
	if o == nil {
		return
	}
	if b == nil {
		o.broadcaster.Store(nil)
		return
	}
	o.broadcaster.Store(&alertBroadcasterBox{b: b})
}

// LogEvent inspects an audit event and broadcasts a metadata-only SECURITY_ALERT when
// the verdict is BLOCKED or CRITICAL (excluding operator-denied HITL decisions).
// Non-alert verdicts return immediately with zero allocations.
func (o *WSAlertObserver) LogEvent(event *AuditEvent) {
	if o == nil || event == nil {
		return
	}

	var decision string
	switch event.Decision {
	case DecisionBlocked, DecisionCritical:
		decision = event.Decision
	case DecisionAllowed, DecisionMasked, DecisionAudit, DecisionPending, DecisionError, "":
		return
	default:
		norm := normalizeDecisionName(event.Decision)
		if norm != DecisionBlocked && norm != DecisionCritical {
			return
		}
		decision = norm
	}

	if isOperatorDeniedHITL(event) {
		return
	}

	box := o.broadcaster.Load()
	if box == nil || box.b == nil {
		return
	}

	ts := event.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	} else {
		ts = ts.UTC()
	}

	category := "block"
	title := "Security Policy Blocked Request"
	if decision == DecisionCritical {
		category = "critical"
		title = "Critical Security Threat Blocked"
	}

	eventID := cmp.Or(event.ID, event.TraceID)
	if eventID == "" {
		eventID = fmt.Sprintf("evt-%d", ts.UnixNano())
	}

	source := cmp.Or(event.FilterName, event.MatchedRule, "policy")
	if event.FilterName != "" && event.MatchedRule != "" && event.MatchedRule != event.FilterName {
		source = fmt.Sprintf("%s (%s)", event.FilterName, event.MatchedRule)
	}
	target := cmp.Or(event.ToolName, event.Method, "request")

	msg := SecurityAlertMessage{
		Type:           "SECURITY_ALERT",
		Category:       category,
		Title:          title,
		Message:        fmt.Sprintf("%s blocked %s", source, target),
		TargetFragment: "audit",
		EventID:        eventID,
		Timestamp:      ts.Format(time.RFC3339),
		ToolName:       event.ToolName,
		FilterName:     event.FilterName,
		Decision:       decision,
	}

	box.b.Broadcast(msg)
}

func isOperatorDeniedHITL(event *AuditEvent) bool {
	if event == nil || event.ErrorCode != mcp.ErrHITLDenied || event.HumanApproved {
		return false
	}
	if event.ApprovedBy == "" || strings.HasPrefix(event.ApprovedBy, "system:") {
		return false
	}
	if strings.EqualFold(event.ApprovalChannel, hitltypes.ChannelHeadless) {
		return false
	}
	return true
}
