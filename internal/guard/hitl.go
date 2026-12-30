package guard

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/agent"
	"github.com/FaradAiLab/FaradAiWire/internal/config"
	"github.com/FaradAiLab/FaradAiWire/internal/guard/hitltypes"
	"github.com/FaradAiLab/FaradAiWire/internal/metrics"
	"github.com/FaradAiLab/FaradAiWire/internal/settings"
)

var (
	// ErrHITLDenied indicates human-in-the-loop approval was denied by an operator.
	ErrHITLDenied = hitltypes.ErrHITLDenied

	// ErrHITLTimeout indicates approval timed out without operator interaction.
	ErrHITLTimeout = hitltypes.ErrHITLTimeout

	// ErrHeadlessFailClosed indicates approval failed-closed because no interactive channels are attached.
	ErrHeadlessFailClosed = hitltypes.ErrHeadlessFailClosed
)

// HITLRequest holds the payload and semantic risk metadata for human-in-the-loop review.
type HITLRequest = hitltypes.HITLRequest

// WebSocketHub abstracts real-time event distribution and client presence for HITL escalations.
type WebSocketHub interface {
	Broadcast(event interface{})
	ClientCount() int
}

const (
	hitlStatePending int32 = iota
	hitlStateApproved
	hitlStateDenied
	hitlStateTimeout
	hitlStateCancelled
)

type hitlDecision struct {
	approved bool
	channel  string
	actorID  string
	actorIP  string
	state    string
}

type pendingApproval struct {
	req    *HITLRequest
	respCh chan hitlDecision
	state  atomic.Int32
}

// HITLDispatcherConfig provides tuning and channel bindings for the HITL safety engine.
type HITLDispatcherConfig struct {
	Timeout         time.Duration
	DeferredTTL     time.Duration
	AllowRESTOnly   bool
	AdminDisabled   bool
	AdminHost       string
	AdminPort       int
	AdminTLSEnabled bool
	AdminPublicURL  string
	WSHub           WebSocketHub
	ApprovalStore   hitltypes.ApprovalStore
	Elicitation     ElicitationRequester
	PreviewMasker   PreviewMasker
	AgentRepo       agent.Resolver
	SettingsCache   *settings.Cache
	OnResolved      func(hitltypes.HITLResolutionInfo)
}

// DefaultHITLDispatcherConfig provides the standard 60-second fail-closed configuration.
func DefaultHITLDispatcherConfig() HITLDispatcherConfig {
	return HITLDispatcherConfig{
		Timeout: 60 * time.Second,
	}
}

// HITLDispatcher coordinates Web Console human verification over WebSocket.
type HITLDispatcher struct {
	cfg           HITLDispatcherConfig
	settingsCache *settings.Cache
	pending       map[string]*pendingApproval
	mu            sync.RWMutex
}

// NewHITLDispatcher constructs an initialized HITLDispatcher.
func NewHITLDispatcher(cfg HITLDispatcherConfig) *HITLDispatcher {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 60 * time.Second
	}
	return &HITLDispatcher{
		cfg:           cfg,
		settingsCache: cfg.SettingsCache,
		pending:       make(map[string]*pendingApproval),
	}
}

// SetSettingsCache binds the dynamic atomic operational settings cache.
func (d *HITLDispatcher) SetSettingsCache(c *settings.Cache) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.settingsCache = c
}

func resolveHITLTimeout(baseTimeout time.Duration, sCache *settings.Cache) time.Duration {
	timeout := baseTimeout
	if sCache != nil {
		if s := sCache.Get(); s != nil && s.Guard.HITLTimeoutSec > 0 {
			timeout = time.Duration(s.Guard.HITLTimeoutSec) * time.Second
		}
	}
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	return timeout
}

// SetWSHub dynamically updates or binds the WebSocket hub.
func (d *HITLDispatcher) SetWSHub(hub WebSocketHub) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cfg.WSHub = hub
}

// SetApprovalStore binds or clears the deferred HITL ApprovalStore.
func (d *HITLDispatcher) SetApprovalStore(store hitltypes.ApprovalStore) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cfg.ApprovalStore = store
}

// ApprovalStore returns the currently bound deferred HITL ApprovalStore.
func (d *HITLDispatcher) ApprovalStore() hitltypes.ApprovalStore {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.cfg.ApprovalStore
}

// SetElicitationRequester binds or clears the MCP 2025-06-18 elicitation adapter (Tier 1).
func (d *HITLDispatcher) SetElicitationRequester(reqr ElicitationRequester) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cfg.Elicitation = reqr
}

// SetPreviewMasker binds or clears the agent-scoped DLP preview masker used for Tier 1 prompts.
func (d *HITLDispatcher) SetPreviewMasker(m PreviewMasker) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cfg.PreviewMasker = m
}

// SetAgentRepository binds the Security Profile resolver for require_out_of_band_approval checks.
func (d *HITLDispatcher) SetAgentRepository(repo agent.Resolver) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cfg.AgentRepo = repo
}

func (d *HITLDispatcher) requireOutOfBandApproval(ctx context.Context, agentName string) bool {
	d.mu.RLock()
	repo := d.cfg.AgentRepo
	d.mu.RUnlock()
	if repo == nil || agentName == "" {
		return false
	}
	cfg, err := repo.GetAgentConfig(agentName)
	if err != nil {
		if errors.Is(err, agent.ErrAgentNotFound) {
			return false
		}
		slog.WarnContext(ctx, "HITL profile lookup failed during out-of-band check; failing closed to out-of-band approval",
			slog.String("agent", agentName),
			slog.String("error", err.Error()),
		)
		return true
	}
	return cfg != nil && cfg.RequireOutOfBandApproval
}

func (d *HITLDispatcher) resolveSafeApprovalURL() string {
	d.mu.RLock()
	publicURL := strings.TrimRight(strings.TrimSpace(d.cfg.AdminPublicURL), "/")
	adminHost := strings.TrimSpace(d.cfg.AdminHost)
	adminPort := d.cfg.AdminPort
	tlsEnabled := d.cfg.AdminTLSEnabled
	d.mu.RUnlock()

	if publicURL != "" {
		if err := config.ValidateAdminPublicURL(publicURL); err != nil {
			return ""
		}
		return publicURL + "/admin/dashboard#audit"
	}
	if adminPort <= 0 || !isLoopbackAdminHost(adminHost) {
		return ""
	}
	scheme := "http"
	if tlsEnabled {
		scheme = "https"
	}
	host := adminHost
	if host == "" {
		host = "127.0.0.1"
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return fmt.Sprintf("%s://%s:%d/admin/dashboard#audit", scheme, host, adminPort)
}

func isLoopbackAdminHost(host string) bool {
	h := strings.TrimSpace(strings.Trim(host, "[]"))
	if h == "" || strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// HasAttachedChannel checks whether at least one interactive operator channel is attached.
func (d *HITLDispatcher) HasAttachedChannel() bool {
	d.mu.RLock()
	wsHub := d.cfg.WSHub
	d.mu.RUnlock()

	return wsHub != nil && wsHub.ClientCount() > 0
}

// HasAttachedChannelForSession checks whether either a Tier 2 WebSocket console OR a Tier 1
// MCP elicitation channel is available for the given session.
func (d *HITLDispatcher) HasAttachedChannelForSession(ctx context.Context, sessionID, agentName, ownerAPIKeyID string) bool {
	d.mu.RLock()
	wsHub := d.cfg.WSHub
	elic := d.cfg.Elicitation
	d.mu.RUnlock()

	if wsHub != nil && wsHub.ClientCount() > 0 {
		return true
	}
	if elic != nil && sessionID != "" && !d.requireOutOfBandApproval(ctx, agentName) &&
		elic.HasClientChannel(sessionID) && elic.IsElicitationCapable(ctx, sessionID, agentName, ownerAPIKeyID) {
		return true
	}
	return false
}

func generateCallID() string {
	bytes := make([]byte, 8)
	if _, err := rand.Read(bytes); err != nil {
		panic(fmt.Sprintf("guard: crypto/rand failed: %v", err))
	}
	return fmt.Sprintf("hitl-%s", hex.EncodeToString(bytes))
}

func (d *HITLDispatcher) escalateToDeferred(
	ctx context.Context,
	store hitltypes.ApprovalStore,
	req *HITLRequest,
	grantKey hitltypes.GrantKey,
	deferredTTL time.Duration,
	approvalID string,
	approvedBy string,
	channel string,
	detachCtx bool,
) (bool, error) {
	persistCtx := ctx
	var persistCancel context.CancelFunc
	if detachCtx {
		persistCtx, persistCancel = context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer persistCancel()
	}
	rec, reused, err := store.GetOrCreatePending(persistCtx, &hitltypes.ApprovalRecord{
		ApprovalID:     approvalID,
		SessionID:      grantKey.SessionID,
		OwnerAPIKeyID:  grantKey.OwnerAPIKeyID,
		AgentName:      grantKey.AgentName,
		ToolName:       grantKey.ToolName,
		ArgsHash:       grantKey.ArgsHash,
		ClientName:     req.ClientName,
		ThreatDomain:   req.ThreatDomain,
		CWE:            req.CWE,
		MatchedRules:   append([]string(nil), req.MatchedRules...),
		MatchedCWEs:    append([]string(nil), req.MatchedCWEs...),
		RiskScore:      req.RiskScore,
		DecisionEngine: req.DecisionEngine,
		Arguments:      req.Arguments,
	}, deferredTTL)
	if err != nil {
		if errors.Is(err, hitltypes.ErrHITLDenied) {
			actor := "local-operator"
			if rec != nil && rec.ResolvedBy != "" {
				actor = rec.ResolvedBy
			}
			req.ApprovedBy = actor
			req.ApprovalChannel = hitltypes.ChannelWebRestDeferred
			req.ResolutionState = "denied"
			metrics.Default().IncHITLDecision(hitltypes.ChannelWebRestDeferred, "denied")
			return false, ErrHITLDenied
		}
		req.ApprovedBy = "system:fail_closed"
		req.ApprovalChannel = hitltypes.ChannelHeadless
		req.ResolutionState = "error"
		metrics.Default().IncHITLDecision(hitltypes.ChannelHeadless, "error")
		return false, fmt.Errorf("create deferred approval failed: %w", err)
	}
	req.ApprovedBy = approvedBy
	req.ApprovalChannel = channel
	req.ResolutionState = "pending"
	metrics.Default().IncHITLDecision(channel, "deferred")
	slog.InfoContext(ctx, "HITL escalation deferred (pending operator approval)",
		slog.String("approval_id", rec.ApprovalID),
		slog.String("tool", req.ToolName),
		slog.String("channel", channel),
		slog.Bool("reused", reused),
	)
	return false, &hitltypes.DeferredApprovalError{
		ApprovalID:  rec.ApprovalID,
		ToolName:    req.ToolName,
		ExpiresAt:   rec.ExpiresAt,
		ApprovalURL: d.resolveSafeApprovalURL(),
	}
}

// RequestApproval broadcasts the tool call to the Web Console WebSocket hub,
// blocking until approved, denied, or timed out (fail-closed).
func (d *HITLDispatcher) RequestApproval(ctx context.Context, req *HITLRequest) (bool, error) {
	if req == nil {
		return false, errors.New("nil HITLRequest")
	}

	d.mu.RLock()
	baseTimeout := d.cfg.Timeout
	deferredTTL := d.cfg.DeferredTTL
	sCache := d.settingsCache
	allowRESTOnly := d.cfg.AllowRESTOnly
	adminDisabled := d.cfg.AdminDisabled
	wsHub := d.cfg.WSHub
	store := d.cfg.ApprovalStore
	elicitation := d.cfg.Elicitation
	previewMasker := d.cfg.PreviewMasker
	d.mu.RUnlock()
	timeout := resolveHITLTimeout(baseTimeout, sCache)
	if deferredTTL <= 0 {
		deferredTTL = hitltypes.DefaultApprovalTTL
	}

	if req.CallID == "" {
		if !adminDisabled && store != nil {
			req.CallID = hitltypes.GenerateApprovalID()
		} else {
			req.CallID = generateCallID()
		}
	}

	// Pre-escalation grant consumption / denial check when an ApprovalStore is attached.
	var grantKey hitltypes.GrantKey
	if store != nil {
		argsHash, hashErr := hitltypes.CanonicalArgsHash(req.Arguments)
		if hashErr != nil {
			req.ApprovedBy = "system:fail_closed"
			req.ApprovalChannel = hitltypes.ChannelHeadless
			req.ResolutionState = "error"
			metrics.Default().IncHITLDecision(hitltypes.ChannelHeadless, "error")
			return false, fmt.Errorf("compute approval args hash: %w", hashErr)
		}
		grantKey = hitltypes.GrantKey{
			SessionID:     req.SessionID,
			OwnerAPIKeyID: req.OwnerAPIKeyID,
			AgentName:     cmp.Or(req.AgentName, "default"),
			ToolName:      req.ToolName,
			ArgsHash:      argsHash,
		}
		if rec, consumed, cErr := store.ConsumeGrant(ctx, grantKey); cErr != nil {
			req.ApprovedBy = "system:fail_closed"
			req.ApprovalChannel = hitltypes.ChannelHeadless
			req.ResolutionState = "error"
			metrics.Default().IncHITLDecision(hitltypes.ChannelHeadless, "error")
			slog.WarnContext(ctx, "HITL approval store error during ConsumeGrant; failing closed",
				slog.String("tool", req.ToolName),
				slog.String("error", cErr.Error()),
			)
			return false, fmt.Errorf("approval store consume grant failed: %w", cErr)
		} else if consumed && rec != nil {
			req.ApprovedBy = cmp.Or(rec.ResolvedBy, "local-operator")
			req.ApprovalChannel = hitltypes.ChannelWebRestDeferred
			req.ResolutionState = "approved"
			metrics.Default().IncHITLDecision(hitltypes.ChannelWebRestDeferred, "consumed")
			slog.InfoContext(ctx, "HITL deferred approval grant consumed (single-use)",
				slog.String("approval_id", rec.ApprovalID),
				slog.String("tool", req.ToolName),
				slog.String("actor_id", req.ApprovedBy),
			)
			return true, nil
		}
		if rec, denied, dErr := store.CheckDenied(ctx, grantKey); dErr != nil {
			req.ApprovedBy = "system:fail_closed"
			req.ApprovalChannel = hitltypes.ChannelHeadless
			req.ResolutionState = "error"
			metrics.Default().IncHITLDecision(hitltypes.ChannelHeadless, "error")
			slog.WarnContext(ctx, "HITL approval store error during CheckDenied; failing closed",
				slog.String("tool", req.ToolName),
				slog.String("error", dErr.Error()),
			)
			return false, fmt.Errorf("approval store check denied failed: %w", dErr)
		} else if denied && rec != nil {
			req.ApprovedBy = cmp.Or(rec.ResolvedBy, "local-operator")
			req.ApprovalChannel = hitltypes.ChannelWebRestDeferred
			req.ResolutionState = "denied"
			metrics.Default().IncHITLDecision(hitltypes.ChannelWebRestDeferred, "denied")
			slog.WarnContext(ctx, "HITL request matched operator-denied deferred decision",
				slog.String("approval_id", rec.ApprovalID),
				slog.String("tool", req.ToolName),
			)
			return false, ErrHITLDenied
		}
	}

	// Tier 1: Inline MCP Elicitation (2025-06-18 Form Mode) unless profile enforces out-of-band approval.
	agentName := cmp.Or(req.AgentName, grantKey.AgentName, "default")
	if !d.requireOutOfBandApproval(ctx, agentName) &&
		elicitation != nil &&
		req.SessionID != "" &&
		elicitation.HasClientChannel(req.SessionID) &&
		elicitation.IsElicitationCapable(ctx, req.SessionID, agentName, req.OwnerAPIKeyID) {
		eRes := tryElicitationWithResult(ctx, elicitation, req, timeout, previewMasker)
		switch eRes.outcome {
		case elicitationApproved:
			req.ApprovedBy = "ide-operator"
			req.ApprovalChannel = eRes.channel
			req.ResolutionState = "approved"
			metrics.Default().IncElicitationRequest("approved")
			metrics.Default().IncHITLDecision(eRes.channel, "approved")
			if eRes.reason != "" {
				slog.InfoContext(ctx, "HITL Tier 1 elicitation approved with operator reason",
					slog.String("call_id", req.CallID),
					slog.String("tool", req.ToolName),
					slog.String("reason", truncateRunes(eRes.reason, 200)),
				)
			}
			d.notifyResolved(hitltypes.HITLResolutionInfo{
				CallID:          req.CallID,
				SessionID:       req.SessionID,
				ClientName:      req.ClientName,
				ToolName:        req.ToolName,
				Approved:        true,
				ApprovedBy:      "ide-operator",
				ApprovalChannel: eRes.channel,
				Outcome:         "allowed",
				DecisionEngine:  req.DecisionEngine,
			})
			return true, nil
		case elicitationDenied:
			req.ApprovedBy = "ide-operator"
			req.ApprovalChannel = eRes.channel
			req.ResolutionState = "denied"
			metrics.Default().IncElicitationRequest("denied")
			metrics.Default().IncHITLDecision(eRes.channel, "denied")
			if eRes.reason != "" {
				slog.WarnContext(ctx, "HITL Tier 1 elicitation denied with operator reason",
					slog.String("call_id", req.CallID),
					slog.String("tool", req.ToolName),
					slog.String("reason", truncateRunes(eRes.reason, 200)),
				)
			}
			d.notifyResolved(hitltypes.HITLResolutionInfo{
				CallID:          req.CallID,
				SessionID:       req.SessionID,
				ClientName:      req.ClientName,
				ToolName:        req.ToolName,
				Approved:        false,
				ApprovedBy:      "ide-operator",
				ApprovalChannel: eRes.channel,
				Outcome:         "denied",
				DecisionEngine:  req.DecisionEngine,
			})
			return false, ErrHITLDenied
		case elicitationTimeout:
			metrics.Default().IncElicitationRequest("timeout")
			if !adminDisabled && store != nil {
				_, dErr := d.escalateToDeferred(ctx, store, req, grantKey, deferredTTL, req.CallID, "system:timeout", hitltypes.ChannelMCPElicitation, true)
				var defErr *hitltypes.DeferredApprovalError
				if errors.As(dErr, &defErr) || errors.Is(dErr, ErrHITLDenied) {
					return false, dErr
				}
				slog.WarnContext(ctx, "HITL Tier 1 timeout deferred escalation failed; falling back to ErrHITLTimeout",
					slog.String("call_id", req.CallID),
					slog.String("error", fmt.Sprint(dErr)),
				)
			}
			req.ApprovedBy = "system:timeout"
			req.ApprovalChannel = hitltypes.ChannelMCPElicitation
			req.ResolutionState = "timeout"
			metrics.Default().IncHITLDecision(hitltypes.ChannelMCPElicitation, "timeout")
			d.notifyResolved(hitltypes.HITLResolutionInfo{
				CallID:          req.CallID,
				SessionID:       req.SessionID,
				ClientName:      req.ClientName,
				ToolName:        req.ToolName,
				Approved:        false,
				ApprovedBy:      "system:timeout",
				ApprovalChannel: hitltypes.ChannelMCPElicitation,
				Outcome:         "timeout",
				DecisionEngine:  req.DecisionEngine,
			})
			return false, ErrHITLTimeout
		case elicitationFallthrough:
			metrics.Default().IncElicitationRequest("fallthrough")
			slog.DebugContext(ctx, "HITL Tier 1 elicitation unavailable/errored; falling through to Tier 2/3",
				slog.String("tool", req.ToolName),
				slog.String("reason", eRes.errMsg),
			)
		}
	}

	hasChannel := wsHub != nil && wsHub.ClientCount() > 0

	// Unattended headless path: route to Deferred Approval (-32005) when Admin is enabled,
	// or fail closed only when AdminDisabled (or no ApprovalStore is bound).
	if !allowRESTOnly && !hasChannel {
		if !adminDisabled && store != nil {
			return d.escalateToDeferred(ctx, store, req, grantKey, deferredTTL, "", "", hitltypes.ChannelWebRestDeferred, false)
		}

		slog.WarnContext(ctx, "HITL escalation in headless environment: no operator attached, failing-closed",
			slog.String("call_id", req.CallID),
			slog.String("tool", req.ToolName),
		)
		req.ApprovedBy = "system:fail_closed"
		req.ApprovalChannel = hitltypes.ChannelHeadless
		req.ResolutionState = "headless_fail_closed"
		metrics.Default().IncHITLDecision(hitltypes.ChannelHeadless, "error")
		d.notifyResolved(hitltypes.HITLResolutionInfo{
			CallID:          req.CallID,
			SessionID:       req.SessionID,
			ClientName:      req.ClientName,
			ToolName:        req.ToolName,
			Approved:        false,
			ApprovedBy:      "system:fail_closed",
			ApprovalChannel: hitltypes.ChannelHeadless,
			Outcome:         "denied",
			DecisionEngine:  req.DecisionEngine,
		})
		return false, ErrHeadlessFailClosed
	}

	req.CreatedAt = time.Now()
	req.ExpiresAt = req.CreatedAt.Add(timeout)

	pa := &pendingApproval{
		req:    req,
		respCh: make(chan hitlDecision, 1),
	}

	d.mu.Lock()
	d.pending[req.CallID] = pa
	d.mu.Unlock()

	defer d.removePending(req.CallID)

	// Broadcast to Web Console WebSocket channel
	if wsHub != nil {
		payload := map[string]interface{}{
			"type":            "HITL_APPROVAL_REQUIRED",
			"call_id":         req.CallID,
			"session_id":      req.SessionID,
			"client_name":     req.ClientName,
			"tool_name":       req.ToolName,
			"arguments":       req.Arguments,
			"risk_score":      req.RiskScore,
			"threat_domain":   req.ThreatDomain,
			"cwe":             req.CWE,
			"decision_engine": req.DecisionEngine,
			"created_at":      req.CreatedAt.Format(time.RFC3339),
			"expires_at":      req.ExpiresAt.Format(time.RFC3339),
		}
		if len(req.MatchedRules) > 0 {
			payload["matched_rules"] = append([]string(nil), req.MatchedRules...)
		}
		if len(req.MatchedCWEs) > 0 {
			payload["matched_cwes"] = append([]string(nil), req.MatchedCWEs...)
		}
		wsHub.Broadcast(payload)
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	// Await operator response or enforce fail-closed timeout expiration
	timeoutChannel := defaultTimeoutChannel(wsHub, allowRESTOnly)
	select {
	case dec := <-pa.respCh:
		req.ApprovedBy = dec.actorID
		req.ApprovalChannel = dec.channel
		req.ResolutionState = dec.state
		if dec.approved {
			slog.InfoContext(ctx, "HITL tool call approved by operator",
				slog.String("call_id", req.CallID),
				slog.String("tool", req.ToolName),
				slog.String("channel", dec.channel),
				slog.String("actor_id", dec.actorID),
			)
			return true, nil
		}
		slog.WarnContext(ctx, "HITL tool call rejected by operator",
			slog.String("call_id", req.CallID),
			slog.String("tool", req.ToolName),
			slog.String("channel", dec.channel),
			slog.String("actor_id", dec.actorID),
		)
		return false, ErrHITLDenied

	case <-timer.C:
		if pa.state.CompareAndSwap(hitlStatePending, hitlStateTimeout) {
			d.removePending(req.CallID)
			if !adminDisabled && store != nil {
				_, dErr := d.escalateToDeferred(ctx, store, req, grantKey, deferredTTL, req.CallID, "system:timeout", timeoutChannel, true)
				var defErr *hitltypes.DeferredApprovalError
				if errors.As(dErr, &defErr) || errors.Is(dErr, ErrHITLDenied) {
					d.broadcastResolution(req.CallID, false, "deferred")
					return false, dErr
				}
				slog.WarnContext(ctx, "HITL timeout deferred escalation failed; falling back to ErrHITLTimeout",
					slog.String("call_id", req.CallID),
					slog.String("error", fmt.Sprint(dErr)),
				)
			}

			req.ApprovedBy = "system:timeout"
			req.ApprovalChannel = timeoutChannel
			req.ResolutionState = "timeout"
			metrics.Default().IncHITLDecision(timeoutChannel, "timeout")
			slog.WarnContext(ctx, "HITL tool call timed out: failing-closed",
				slog.String("call_id", req.CallID),
				slog.String("tool", req.ToolName),
				slog.Duration("timeout", timeout),
				slog.String("channel", timeoutChannel),
			)
			d.broadcastResolution(req.CallID, false, "timeout")
			d.notifyResolved(hitltypes.HITLResolutionInfo{
				CallID:          req.CallID,
				SessionID:       req.SessionID,
				ClientName:      req.ClientName,
				ToolName:        req.ToolName,
				Approved:        false,
				ApprovedBy:      "system:timeout",
				ApprovalChannel: timeoutChannel,
				Outcome:         "timeout",
				DecisionEngine:  req.DecisionEngine,
			})
		} else {
			select {
			case dec := <-pa.respCh:
				req.ApprovedBy = dec.actorID
				req.ApprovalChannel = dec.channel
				req.ResolutionState = dec.state
				if dec.approved {
					return true, nil
				}
				return false, ErrHITLDenied
			default:
			}
		}
		return false, ErrHITLTimeout

	case <-ctx.Done():
		if pa.state.CompareAndSwap(hitlStatePending, hitlStateCancelled) {
			d.removePending(req.CallID)
			req.ApprovedBy = "system:cancelled"
			req.ApprovalChannel = timeoutChannel
			req.ResolutionState = "cancelled"
			metrics.Default().IncHITLDecision(timeoutChannel, "cancelled")
			d.broadcastResolution(req.CallID, false, "cancelled")
			d.notifyResolved(hitltypes.HITLResolutionInfo{
				CallID:          req.CallID,
				SessionID:       req.SessionID,
				ClientName:      req.ClientName,
				ToolName:        req.ToolName,
				Approved:        false,
				ApprovedBy:      "system:cancelled",
				ApprovalChannel: timeoutChannel,
				Outcome:         "cancelled",
				DecisionEngine:  req.DecisionEngine,
			})
		}
		return false, ctx.Err()
	}
}

// SetOnResolved attaches an optional callback fired once whenever an HITL request terminates.
func (d *HITLDispatcher) SetOnResolved(fn func(hitltypes.HITLResolutionInfo)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cfg.OnResolved = fn
}

// HasOnResolved reports whether an OnResolved hook is currently configured on this dispatcher.
func (d *HITLDispatcher) HasOnResolved() bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.cfg.OnResolved != nil
}

func (d *HITLDispatcher) notifyResolved(info hitltypes.HITLResolutionInfo) {
	d.mu.RLock()
	fn := d.cfg.OnResolved
	d.mu.RUnlock()
	if fn != nil {
		fn(info)
	}
}

func defaultTimeoutChannel(wsHub WebSocketHub, allowRESTOnly bool) string {
	if wsHub != nil && wsHub.ClientCount() > 0 {
		return hitltypes.ChannelWebWS
	}
	if allowRESTOnly {
		return hitltypes.ChannelWebRestDeferred
	}
	return hitltypes.ChannelWebWS
}

// Resolve resolves a pending approval request by CallID using default local operator provenance.
// Returns true if successfully resolved, or false if not found or already resolved.
func (d *HITLDispatcher) Resolve(callID string, approved bool) bool {
	return d.ResolveWithContext(callID, approved, hitltypes.ChannelWebWS, "local-operator", "")
}

// ResolveWithProvenance resolves a pending approval request with explicit channel and actor attribution.
func (d *HITLDispatcher) ResolveWithProvenance(callID string, approved bool, channel, actorID string) bool {
	return d.ResolveWithContext(callID, approved, channel, actorID, "")
}

// ResolveWithContext resolves a pending approval request with explicit channel, actor ID, and source IP.
func (d *HITLDispatcher) ResolveWithContext(callID string, approved bool, channel, actorID, actorIP string) bool {
	d.mu.RLock()
	pa, exists := d.pending[callID]
	d.mu.RUnlock()

	if !exists {
		return false
	}

	if channel == "" {
		channel = hitltypes.ChannelWebWS
	}
	if actorID == "" {
		actorID = "local-operator"
	}

	targetState := hitlStateDenied
	stateStr := "denied"
	outcome := "denied"
	if approved {
		targetState = hitlStateApproved
		stateStr = "approved"
		outcome = "allowed"
	}
	if !pa.state.CompareAndSwap(hitlStatePending, targetState) {
		return false
	}

	metrics.Default().IncHITLDecision(channel, outcome)
	d.broadcastResolution(callID, approved, stateStr)
	d.removePending(callID)
	d.notifyResolved(hitltypes.HITLResolutionInfo{
		CallID:          callID,
		SessionID:       pa.req.SessionID,
		ClientName:      pa.req.ClientName,
		ToolName:        pa.req.ToolName,
		Approved:        approved,
		ApprovedBy:      actorID,
		ApprovalChannel: channel,
		Outcome:         outcome,
		ActorIP:         actorIP,
		DecisionEngine:  pa.req.DecisionEngine,
	})
	pa.respCh <- hitlDecision{
		approved: approved,
		channel:  channel,
		actorID:  actorID,
		actorIP:  actorIP,
		state:    stateStr,
	}
	return true
}

func (d *HITLDispatcher) removePending(callID string) {
	d.mu.Lock()
	delete(d.pending, callID)
	d.mu.Unlock()
}

func (d *HITLDispatcher) broadcastResolution(callID string, approved bool, reason string) {
	d.mu.RLock()
	hub := d.cfg.WSHub
	d.mu.RUnlock()

	if hub != nil {
		hub.Broadcast(map[string]interface{}{
			"type":     "HITL_RESOLVED",
			"call_id":  callID,
			"approved": approved,
			"reason":   reason,
		})
	}
}

func cloneHITLRequest(req *HITLRequest) *HITLRequest {
	if req == nil {
		return nil
	}
	cp := *req
	if req.Arguments != nil {
		argsCopy := make(map[string]any, len(req.Arguments))
		for k, v := range req.Arguments {
			argsCopy[k] = v
		}
		cp.Arguments = argsCopy
	}
	if req.MatchedRules != nil {
		cp.MatchedRules = append([]string(nil), req.MatchedRules...)
	}
	if req.MatchedCWEs != nil {
		cp.MatchedCWEs = append([]string(nil), req.MatchedCWEs...)
	}
	return &cp
}

// ListPending returns cloned snapshots of all currently unresolved approval requests.
func (d *HITLDispatcher) ListPending() []*HITLRequest {
	d.mu.RLock()
	defer d.mu.RUnlock()

	res := make([]*HITLRequest, 0, len(d.pending))
	for _, pa := range d.pending {
		res = append(res, cloneHITLRequest(pa.req))
	}
	return res
}

// GetPending retrieves a cloned snapshot of a specific unresolved approval request.
func (d *HITLDispatcher) GetPending(callID string) (*HITLRequest, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	pa, ok := d.pending[callID]
	if !ok {
		return nil, false
	}
	return cloneHITLRequest(pa.req), true
}

// PendingCount returns the current number of live in-flight HITL requests.
func (d *HITLDispatcher) PendingCount() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return len(d.pending)
}

// ListDeferredPending returns all unexpired pending deferred approval requests from the ApprovalStore.
func (d *HITLDispatcher) ListDeferredPending(ctx context.Context) ([]*hitltypes.ApprovalRecord, error) {
	d.mu.RLock()
	store := d.cfg.ApprovalStore
	d.mu.RUnlock()
	if store == nil {
		return []*hitltypes.ApprovalRecord{}, nil
	}
	return store.ListPending(ctx)
}

// ResolveDeferred atomically approves or denies a deferred approval request, broadcasts HITL_RESOLVED,
// and emits the canonical web_rest_deferred HITLResolutionInfo audit event.
func (d *HITLDispatcher) ResolveDeferred(ctx context.Context, approvalID string, approved bool, actorID, actorIP string) (*hitltypes.ApprovalRecord, error) {
	d.mu.RLock()
	store := d.cfg.ApprovalStore
	hub := d.cfg.WSHub
	d.mu.RUnlock()
	if store == nil {
		return nil, hitltypes.ErrApprovalNotFound
	}
	actor := cmp.Or(actorID, "local-operator")
	rec, err := store.Resolve(ctx, approvalID, approved, actor, hitltypes.ChannelWebRestDeferred)
	if err != nil {
		return nil, err
	}
	stateStr := "denied"
	outcome := "denied"
	if approved {
		stateStr = "approved"
		outcome = "allowed"
	}
	metrics.Default().IncHITLDecision(hitltypes.ChannelWebRestDeferred, outcome)
	if hub != nil {
		hub.Broadcast(map[string]interface{}{
			"type":        "HITL_RESOLVED",
			"call_id":     approvalID,
			"approval_id": approvalID,
			"approved":    approved,
			"reason":      stateStr,
		})
	}
	d.notifyResolved(hitltypes.HITLResolutionInfo{
		CallID:          approvalID,
		SessionID:       rec.SessionID,
		ClientName:      rec.ClientName,
		ToolName:        rec.ToolName,
		Approved:        approved,
		ApprovedBy:      actor,
		ApprovalChannel: hitltypes.ChannelWebRestDeferred,
		Outcome:         outcome,
		ActorIP:         actorIP,
		DecisionEngine:  rec.DecisionEngine,
	})
	return rec, nil
}
