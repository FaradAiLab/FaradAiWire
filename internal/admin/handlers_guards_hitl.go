package admin

import (
	"cmp"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/guard/hitltypes"
)

// pendingHITLItem unifies live Tier 2 WebSocket requests and deferred ApprovalStore records.
type pendingHITLItem struct {
	Kind           string         `json:"kind"`
	CallID         string         `json:"call_id"`
	ApprovalID     string         `json:"approval_id,omitempty"`
	SessionID      string         `json:"session_id,omitempty"`
	AgentName      string         `json:"agent_name,omitempty"`
	ClientName     string         `json:"client_name,omitempty"`
	ToolName       string         `json:"tool_name"`
	Arguments      map[string]any `json:"arguments"`
	RiskScore      float64        `json:"risk_score"`
	ThreatDomain   string         `json:"threat_domain"`
	CWE            string         `json:"cwe"`
	MatchedRules   []string       `json:"matched_rules,omitempty"`
	MatchedCWEs    []string       `json:"matched_cwes,omitempty"`
	DecisionEngine string         `json:"decision_engine"`
	CreatedAt      time.Time      `json:"created_at"`
	ExpiresAt      time.Time      `json:"expires_at"`
}

func buildPendingHITLItem(
	kind, callID, approvalID, sessionID, agentName, clientName, toolName string,
	args map[string]any,
	riskScore float64,
	threatDomain, cwe, engine string,
	createdAt, expiresAt time.Time,
) pendingHITLItem {
	if args == nil {
		args = map[string]any{}
	}
	return pendingHITLItem{
		Kind:           kind,
		CallID:         callID,
		ApprovalID:     approvalID,
		SessionID:      sessionID,
		AgentName:      agentName,
		ClientName:     clientName,
		ToolName:       toolName,
		Arguments:      args,
		RiskScore:      riskScore,
		ThreatDomain:   cmp.Or(threatDomain, "SEMANTIC_RISK"),
		CWE:            cmp.Or(cwe, "CWE-UNKNOWN"),
		DecisionEngine: cmp.Or(engine, "Semantic Security Guard"),
		CreatedAt:      createdAt,
		ExpiresAt:      expiresAt,
	}
}

// handleHITLRespond handles REST responses to pending live or deferred HITL safety approvals.
// Endpoint: POST /admin/guards/hitl/respond
// Body: {"call_id": "...", "approval_id": "...", "approved": true|false}
func (a *AdminServer) handleHITLRespond(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CallID     string `json:"call_id"`
		ApprovalID string `json:"approval_id"`
		Approved   bool   `json:"approved"`
	}
	if err := decodeJSON(w, r, maxSmallAdminBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", "Request body must contain 'call_id' or 'approval_id' and 'approved' boolean")
		return
	}
	req.CallID = strings.TrimSpace(req.CallID)
	req.ApprovalID = strings.TrimSpace(req.ApprovalID)
	if req.CallID == "" && req.ApprovalID == "" {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", "Request body must contain 'call_id' or 'approval_id' and 'approved' boolean")
		return
	}

	hitl := a.guardHITL
	if hitl == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "HITL safety dispatcher is not initialized")
		return
	}

	actor := adminActorFromRequest(r)

	// Prefer live resolution if the caller supplied an active live prompt ID (same apr_* ID across Tier 2->3).
	lookupLiveID := cmp.Or(req.CallID, req.ApprovalID)
	if lookupLiveID != "" {
		if _, ok := hitl.GetPending(lookupLiveID); ok {
			if hitl.ResolveWithContext(lookupLiveID, req.Approved, hitltypes.ChannelWebWS, actor.ActorID, actor.ClientIP) {
				if !hitl.HasOnResolved() {
					outcome := "denied"
					if req.Approved {
						outcome = "allowed"
					}
					a.logSecurityAudit(r, "HITL_RESOLVED", "hitl_resolve", "hitl_request", lookupLiveID, outcome, hitltypes.ChannelWebWS, map[string]any{
						"approval_channel": hitltypes.ChannelWebWS,
						"approved":         req.Approved,
					})
				}
				writeJSON(w, http.StatusOK, map[string]any{
					"status":      "resolved",
					"kind":        "live",
					"call_id":     lookupLiveID,
					"approval_id": lookupLiveID,
					"approved":    req.Approved,
				})
				return
			}
		}
	}

	// Deferred resolution (or apr_* passed via legacy call_id field).
	targetDeferredID := req.ApprovalID
	if targetDeferredID == "" && strings.HasPrefix(req.CallID, "apr_") {
		targetDeferredID = req.CallID
	}
	if targetDeferredID != "" {
		_, err := hitl.ResolveDeferred(r.Context(), targetDeferredID, req.Approved, actor.ActorID, actor.ClientIP)
		if err != nil {
			switch {
			case errors.Is(err, hitltypes.ErrApprovalNotFound):
				writeError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Deferred HITL approval request '%s' not found", targetDeferredID))
			case errors.Is(err, hitltypes.ErrApprovalAlreadyResolved):
				writeError(w, http.StatusConflict, "ALREADY_RESOLVED", fmt.Sprintf("Deferred HITL approval request '%s' was already resolved", targetDeferredID))
			case errors.Is(err, hitltypes.ErrApprovalExpired):
				writeError(w, http.StatusConflict, "EXPIRED", fmt.Sprintf("Deferred HITL approval request '%s' has expired", targetDeferredID))
			default:
				slog.ErrorContext(r.Context(), "Failed to resolve deferred HITL approval",
					slog.String("approval_id", targetDeferredID),
					slog.String("error", err.Error()),
				)
				writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to resolve deferred HITL approval")
			}
			return
		}
		if !hitl.HasOnResolved() {
			outcome := "denied"
			if req.Approved {
				outcome = "allowed"
			}
			a.logSecurityAudit(r, "HITL_RESOLVED", "hitl_resolve", "hitl_request", targetDeferredID, outcome, hitltypes.ChannelWebRestDeferred, map[string]any{
				"approval_channel": hitltypes.ChannelWebRestDeferred,
				"approved":         req.Approved,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":      "resolved",
			"kind":        "deferred",
			"approval_id": targetDeferredID,
			"call_id":     targetDeferredID,
			"approved":    req.Approved,
		})
		return
	}

	if !hitl.ResolveWithContext(req.CallID, req.Approved, hitltypes.ChannelWebWS, actor.ActorID, actor.ClientIP) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Pending HITL approval request '%s' not found or already resolved", req.CallID))
		return
	}
	if !hitl.HasOnResolved() {
		outcome := "denied"
		if req.Approved {
			outcome = "allowed"
		}
		a.logSecurityAudit(r, "HITL_RESOLVED", "hitl_resolve", "hitl_request", req.CallID, outcome, hitltypes.ChannelWebWS, map[string]any{
			"approval_channel": hitltypes.ChannelWebWS,
			"approved":         req.Approved,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "resolved",
		"kind":     "live",
		"call_id":  req.CallID,
		"approved": req.Approved,
	})
}

// handleHITLPending lists all currently unresolved live and deferred HITL safety approvals.
// Endpoint: GET /admin/guards/hitl/pending
func (a *AdminServer) handleHITLPending(w http.ResponseWriter, r *http.Request) {
	hitl := a.guardHITL
	if hitl == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"pending": []pendingHITLItem{},
		})
		return
	}

	liveList := hitl.ListPending()
	deferred, err := hitl.ListDeferredPending(r.Context())
	if err != nil {
		slog.ErrorContext(r.Context(), "Failed to list deferred pending HITL approvals",
			slog.String("error", err.Error()),
		)
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to load pending deferred approvals")
		return
	}

	items := make([]pendingHITLItem, 0, len(liveList)+len(deferred))
	for _, live := range liveList {
		if live == nil {
			continue
		}
		item := buildPendingHITLItem(
			"live", live.CallID, "", live.SessionID, live.AgentName, live.ClientName, live.ToolName,
			live.Arguments, live.RiskScore, live.ThreatDomain, live.CWE, live.DecisionEngine,
			live.CreatedAt, live.ExpiresAt,
		)
		if len(live.MatchedRules) > 0 {
			item.MatchedRules = append([]string(nil), live.MatchedRules...)
		}
		if len(live.MatchedCWEs) > 0 {
			item.MatchedCWEs = append([]string(nil), live.MatchedCWEs...)
		}
		items = append(items, item)
	}
	for _, rec := range deferred {
		if rec == nil {
			continue
		}
		item := buildPendingHITLItem(
			"deferred", rec.ApprovalID, rec.ApprovalID, rec.SessionID, rec.AgentName, rec.ClientName, rec.ToolName,
			rec.Arguments, rec.RiskScore, rec.ThreatDomain, rec.CWE, rec.DecisionEngine,
			rec.CreatedAt, rec.ExpiresAt,
		)
		if len(rec.MatchedRules) > 0 {
			item.MatchedRules = append([]string(nil), rec.MatchedRules...)
		}
		if len(rec.MatchedCWEs) > 0 {
			item.MatchedCWEs = append([]string(nil), rec.MatchedCWEs...)
		}
		items = append(items, item)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"pending": items,
	})
}

// handleWebSocket handles WebSocket connections for the Web Console modal.
func (a *AdminServer) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	hub := a.wsHub
	if hub == nil {
		http.Error(w, "WebSocket hub unavailable", http.StatusServiceUnavailable)
		return
	}
	hub.ServeHTTP(w, r)
}
