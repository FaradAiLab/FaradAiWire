package session

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/agent"
	"github.com/FaradAiLab/FaradAiWire/internal/config"
	"github.com/FaradAiLab/FaradAiWire/internal/filter"
	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

type directProtocolContextKey struct{}

// WithDirectProtocol attaches the bound Direct-mode protocol identifier to ctx.
func WithDirectProtocol(ctx context.Context, protoID string) context.Context {
	if ctx == nil || strings.TrimSpace(protoID) == "" {
		return ctx
	}
	return context.WithValue(ctx, directProtocolContextKey{}, strings.TrimSpace(protoID))
}

// DirectProtocolFromContext returns the bound Direct-mode protocol identifier stored in ctx, if any.
func DirectProtocolFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(directProtocolContextKey{}).(string)
	return v
}

// InboundCoordinator coordinates message decoding, security filter pipeline execution,
// manifest aggregation, tool dispatching (local stdio vs remote), and upstream forwarding.
type InboundCoordinator struct {
	pipeline           *filter.Pipeline
	agentRepo          agent.Resolver
	sessionMgr         *Manager
	manifestAggregator agent.ManifestAggregator
	toolDispatcher     ToolDispatcher
	correlationStore   CorrelationStore
	forwarder          UpstreamForwarder
	clientStore        *SessionClientStore
	clientRequester    *ClientRequester
	defaultTargetURL   string
	mu                 sync.RWMutex
}

// NewInboundCoordinator creates a new InboundCoordinator with all required services.
func NewInboundCoordinator(
	pipeline *filter.Pipeline,
	agentRepo agent.Resolver,
	sessionMgr *Manager,
	manifestAggregator agent.ManifestAggregator,
	toolDispatcher ToolDispatcher,
	correlationStore CorrelationStore,
	forwarder UpstreamForwarder,
	defaultTargetURL string,
) *InboundCoordinator {
	c := &InboundCoordinator{
		pipeline:           pipeline,
		agentRepo:          agentRepo,
		sessionMgr:         sessionMgr,
		manifestAggregator: manifestAggregator,
		toolDispatcher:     toolDispatcher,
		correlationStore:   correlationStore,
		forwarder:          forwarder,
		clientStore:        NewSessionClientStore(),
		clientRequester:    NewClientRequester(),
		defaultTargetURL:   defaultTargetURL,
	}
	c.bindForwarderRequester()
	return c
}

// bindForwarderRequester shares the coordinator's ClientRequester with a concrete Forwarder
// so Direct SSE streams can carry gateway-initiated requests.
func (c *InboundCoordinator) bindForwarderRequester() {
	if fwd, ok := c.forwarder.(*Forwarder); ok && fwd != nil {
		fwd.SetClientRequester(c.clientRequester)
	}
}

// SetPipeline updates the active security filter pipeline.
func (c *InboundCoordinator) SetPipeline(p *filter.Pipeline) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pipeline = p
}

// SetAgentRepository updates the agent repository and default aggregator/dispatcher.
func (c *InboundCoordinator) SetAgentRepository(repo agent.Resolver) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.agentRepo = repo
	c.manifestAggregator = agent.NewManifestAggregator(repo)
	if c.sessionMgr == nil && repo != nil {
		c.sessionMgr = NewManager(repo, nil)
	}
	if c.sessionMgr != nil {
		c.toolDispatcher = NewToolDispatcher(repo, c.sessionMgr)
	}
}

// SetSessionManager updates the active session manager.
func (c *InboundCoordinator) SetSessionManager(mgr *Manager) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sessionMgr = mgr
	if c.agentRepo != nil {
		c.toolDispatcher = NewToolDispatcher(c.agentRepo, mgr)
	}
}

// SetToolDispatcher configures a custom tool dispatcher.
func (c *InboundCoordinator) SetToolDispatcher(dispatcher ToolDispatcher) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.toolDispatcher = dispatcher
}

// SetManifestAggregator configures a custom manifest aggregator.
func (c *InboundCoordinator) SetManifestAggregator(agg agent.ManifestAggregator) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.manifestAggregator = agg
}

// SetCorrelationStore configures the correlation store.
func (c *InboundCoordinator) SetCorrelationStore(store CorrelationStore) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.correlationStore = store
}

// SetForwarder configures the upstream forwarder.
func (c *InboundCoordinator) SetForwarder(f UpstreamForwarder) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.forwarder = f
	c.bindForwarderRequester()
}

// Pipeline returns the active security filter pipeline.
func (c *InboundCoordinator) Pipeline() *filter.Pipeline {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.pipeline
}

// AgentRepository returns the active agent resolver.
func (c *InboundCoordinator) AgentRepository() agent.Resolver {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.agentRepo
}

// SessionManager returns the active session manager.
func (c *InboundCoordinator) SessionManager() *Manager {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.sessionMgr
}

// Forwarder returns the active upstream forwarder.
func (c *InboundCoordinator) Forwarder() UpstreamForwarder {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.forwarder
}

// CorrelationStore returns the active correlation store.
func (c *InboundCoordinator) CorrelationStore() CorrelationStore {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.correlationStore
}

// ManifestAggregator returns the active manifest aggregator.
func (c *InboundCoordinator) ManifestAggregator() agent.ManifestAggregator {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.manifestAggregator
}

// ToolDispatcher returns the active tool dispatcher.
func (c *InboundCoordinator) ToolDispatcher() ToolDispatcher {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.toolDispatcher
}

// ClientStore returns the active session client identity store (nil-safe).
func (c *InboundCoordinator) ClientStore() *SessionClientStore {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.clientStore
}

// SetClientStore replaces the session client identity store.
func (c *InboundCoordinator) SetClientStore(cs *SessionClientStore) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.clientStore = cs
}

// ClientRequester returns the active bidirectional server->client requester (nil-safe).
func (c *InboundCoordinator) ClientRequester() *ClientRequester {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.clientRequester
}

// SetClientRequester replaces the bidirectional server->client requester.
func (c *InboundCoordinator) SetClientRequester(cr *ClientRequester) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.clientRequester = cr
	c.bindForwarderRequester()
}

// ExecuteMessage coordinates request authentication verification, in-flight correlation tracking,
// filter pipeline execution, tools/list synthesis, local tool execution, and upstream forwarding.
func (c *InboundCoordinator) ExecuteMessage(
	w http.ResponseWriter,
	r *http.Request,
	userCtx context.Context,
	clientSessionID string,
	agentName string,
	body []byte,
	req *mcp.Request,
	sessionTargetResolver func(sessionID string) (string, bool),
) string {
	c.mu.RLock()
	pipeline := c.pipeline
	agentRepo := c.agentRepo
	sessionMgr := c.sessionMgr
	aggregator := c.manifestAggregator
	dispatcher := c.toolDispatcher
	cStore := c.correlationStore
	forwarder := c.forwarder
	clientStore := c.clientStore
	defaultTargetURL := c.defaultTargetURL
	c.mu.RUnlock()

	var bridge *AgentSessionBridge
	var hasBridge bool
	if sessionMgr != nil && clientSessionID != "" {
		bridge, hasBridge = sessionMgr.PeekBridge(clientSessionID)
	}
	var callerAPIKeyID string
	if uVal := userCtx.Value(filter.UserContextKey); uVal != nil {
		if u, ok := uVal.(*filter.UserContext); ok && u != nil {
			callerAPIKeyID = u.APIKeyID
		}
	}
	if hasBridge && bridge != nil {
		if agentName != "" && bridge.AgentName != "" && !strings.EqualFold(bridge.AgentName, agentName) {
			errMsg := fmt.Sprintf("AGENT_ACCESS_DENIED: session bridge '%s' belongs to agent '%s', not '%s'", clientSessionID, bridge.AgentName, agentName)
			var reqID interface{}
			if req != nil {
				reqID = req.ID
			}
			resp := mcp.NewErrorResponse(reqID, mcp.ErrPolicyDenied, errMsg, nil)
			respBytes, _ := json.Marshal(resp)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write(respBytes)
			return ""
		}
		if bridge.OwnerAPIKeyID != "" && bridge.OwnerAPIKeyID != callerAPIKeyID {
			errMsg := fmt.Sprintf("SESSION_ACCESS_DENIED: session bridge '%s' is owned by a different API key", clientSessionID)
			var reqID interface{}
			if req != nil {
				reqID = req.ID
			}
			resp := mcp.NewErrorResponse(reqID, mcp.ErrPolicyDenied, errMsg, nil)
			respBytes, _ := json.Marshal(resp)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write(respBytes)
			return ""
		}
		bridge.Touch()
		if agentName == "" && bridge.AgentName != "" {
			agentName = bridge.AgentName
			userCtx = context.WithValue(userCtx, filter.AgentNameContextKey, agentName)
			r = r.WithContext(userCtx)
		}
	}

	auditSessionID, _ := userCtx.Value(filter.SessionIDContextKey).(string)
	storeSessionID := auditSessionID
	if storeSessionID == "" && clientSessionID != "" && !strings.HasPrefix(clientSessionID, "ephem_") {
		storeSessionID = clientSessionID
	}

	var initClientName, initClientVersion, initProtoVersion string
	var initElicitationCapable bool
	if req != nil && req.Method == "initialize" && !req.IsNotification() {
		initClientName, initClientVersion = req.ExtractClientInfo()
		initProtoVersion, initElicitationCapable = req.ExtractClientCapabilities()
	}

	var resolvedClientName, resolvedClientVersion string
	if clientStore != nil && storeSessionID != "" {
		resolvedClientName, resolvedClientVersion, _ = clientStore.Get(userCtx, storeSessionID, agentName, callerAPIKeyID)
	}
	if resolvedClientName == "" && initClientName != "" {
		// Temporarily bind extracted clientInfo to context so blocked/panicked initialize attempts are audited,
		// while deferring write-once persistence until after pipeline.ProcessRequest succeeds.
		resolvedClientName = initClientName
		resolvedClientVersion = initClientVersion
	}
	if resolvedClientName != "" {
		userCtx = context.WithValue(userCtx, filter.ClientNameContextKey, resolvedClientName)
		if resolvedClientVersion != "" {
			userCtx = context.WithValue(userCtx, filter.ClientVersionContextKey, resolvedClientVersion)
		}
		r = r.WithContext(userCtx)
	}

	isMCPPath := strings.HasPrefix(r.URL.Path, "/mcp")
	writeMCPJSON := func(status int, payload []byte) {
		if auditSessionID != "" && isMCPPath {
			w.Header().Set("Mcp-Session-Id", auditSessionID)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(payload)
	}

	isRequest := (req != nil)
	traceID := ""
	if tVal := userCtx.Value(filter.TraceIDContextKey); tVal != nil {
		if t, ok := tVal.(string); ok {
			traceID = t
		}
	}
	var invocationID string
	var toolName string

	if isRequest {
		if req.Method == "tools/call" || req.Method == "tools/list" {
			invocationID = filter.GenerateTraceID()
			userCtx = context.WithValue(userCtx, filter.InvocationIDContextKey, invocationID)
			if req.Method == "tools/call" {
				var callParams struct {
					Name string `json:"name"`
				}
				if err := json.Unmarshal(req.Params, &callParams); err == nil {
					toolName = callParams.Name
				}
			}
		}
		if traceID == "" {
			if invocationID != "" {
				traceID = invocationID
			} else {
				traceID = filter.GenerateTraceID()
			}
			userCtx = context.WithValue(userCtx, filter.TraceIDContextKey, traceID)
		}
		r = r.WithContext(userCtx)

		if req.ID != nil && cStore != nil {
			reqIDStr := fmt.Sprintf("%v", req.ID)
			var uCtx *filter.UserContext
			if uVal := userCtx.Value(filter.UserContextKey); uVal != nil {
				if u, ok := uVal.(*filter.UserContext); ok {
					uCtx = u
				}
			}
			cStore.Put(NewCorrelationKey(clientSessionID, reqIDStr), &PendingRequest{
				UserCtx:      uCtx,
				Context:      context.WithoutCancel(r.Context()),
				SessionID:    auditSessionID,
				ToolName:     toolName,
				AgentName:    agentName,
				TraceID:      traceID,
				InvocationID: invocationID,
				Timestamp:    time.Now(),
			})
		}

		var origParams []byte
		if req != nil && len(req.Params) > 0 {
			origParams = bytes.Clone(req.Params)
		}

		if pipeline != nil {
			finalReq, mcpErr := pipeline.ProcessRequest(userCtx, req)
			if mcpErr != nil {
				resp := mcp.NewErrorResponse(req.ID, mcpErr.Code, mcpErr.Message, mcpErr.Data)
				respBytes, _ := json.Marshal(resp)
				writeMCPJSON(http.StatusOK, respBytes)

				if req.ID != nil && cStore != nil {
					reqIDStr := fmt.Sprintf("%v", req.ID)
					cStore.Remove(NewCorrelationKey(clientSessionID, reqIDStr))
				}
				return resolvedClientName
			}
			if finalReq != nil {
				req = finalReq
				if len(req.Params) > 0 && (len(origParams) == 0 || !bytes.Equal(origParams, req.Params)) {
					body = syncRequestBodyWithParams(body, req.Params)
				}
			}
		}

		// Commit write-once MCP Client Identity & negotiated capabilities strictly AFTER pipeline validation succeeds.
		if clientStore != nil && req.Method == "initialize" && !req.IsNotification() && (initClientName != "" || initElicitationCapable) && storeSessionID != "" {
			clientStore.RecordOnceWithCapabilities(storeSessionID, agentName, callerAPIKeyID, initClientName, initClientVersion, initElicitationCapable)
		}

		// MCP protocol lifecycle: initialize
		if req.Method == "initialize" {
			effectiveAgent := agentName
			if effectiveAgent == "" && bridge != nil {
				effectiveAgent = bridge.AgentName
			}
			serverName := "farad-ai-wire"
			if effectiveAgent != "" {
				serverName = fmt.Sprintf("farad-ai-%s", effectiveAgent)
			}
			resultBytes, _ := json.Marshal(map[string]interface{}{
				"protocolVersion": mcp.NegotiateProtocolVersion(initProtoVersion),
				"capabilities": map[string]interface{}{
					"tools": map[string]interface{}{
						"listChanged": true,
					},
				},
				"serverInfo": map[string]interface{}{
					"name":    serverName,
					"version": strings.TrimPrefix(config.GetVersion(), "v"),
				},
			})
			jsonResp := &mcp.Response{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result:  resultBytes,
			}
			respBytes, _ := json.Marshal(jsonResp)
			if auditSessionID != "" {
				w.Header().Set("Mcp-Session-Id", auditSessionID)
			} else if clientSessionID != "" && !strings.HasPrefix(clientSessionID, "ephem_") {
				w.Header().Set("Mcp-Session-Id", clientSessionID)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(respBytes)
			return resolvedClientName
		}

		// MCP protocol lifecycle: notifications (e.g. notifications/initialized)
		if req.Method == "notifications/initialized" || strings.HasPrefix(req.Method, "notifications/") {
			w.WriteHeader(http.StatusAccepted)
			return resolvedClientName
		}

		// MCP protocol lifecycle: ping
		if req.Method == "ping" && (agentName != "" || bridge != nil) {
			jsonResp := &mcp.Response{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result:  json.RawMessage(`{}`),
			}
			respBytes, _ := json.Marshal(jsonResp)
			writeMCPJSON(http.StatusOK, respBytes)
			return resolvedClientName
		}

		// Profile-scoped tools/list synthesis (aggregated & direct) — default-deny, never leak raw upstream tools/list
		if req.Method == "tools/list" {
			targetAgent := agentName
			if targetAgent == "" && bridge != nil {
				targetAgent = bridge.AgentName
			}
			var toolsList []map[string]interface{}
			shouldSynthesize := false

			if targetAgent != "" && agentRepo != nil {
				agentCfg, cfgErr := agentRepo.GetAgentConfig(targetAgent)
				if cfgErr != nil || agentCfg == nil {
					// Fail closed on profile lookup errors: never fall through to raw upstream tools/list.
					toolsList = []map[string]interface{}{}
					shouldSynthesize = true
				} else if agentCfg.IsAggregated() {
					if aggregator != nil {
						compiled, aggErr := aggregator.CompileToolsList(r.Context(), targetAgent)
						if aggErr == nil && len(compiled) > 0 {
							toolsList = compiled
						} else {
							toolsList = []map[string]interface{}{}
						}
					} else {
						toolsList = []map[string]interface{}{}
					}
					shouldSynthesize = true
				} else if agentCfg.IsDirect() {
					targetProto := resolveDirectTargetProtocol(agentCfg, r.URL.Path, userCtx, clientSessionID, sessionTargetResolver)
					if targetProto == nil {
						// Fail closed when direct protocol cannot be uniquely determined.
						toolsList = []map[string]interface{}{}
					} else {
						manifest, _ := agentRepo.GetAgentManifest(targetAgent)
						effective := agentCfg.ComputeEffectiveTools(manifest)
						toolsList = formatDirectEffectiveTools(effective, agentCfg, targetProto)
					}
					shouldSynthesize = true
				}
			} else if aggregator != nil {
				// Preserve standalone/custom aggregator behavior when no agentRepo is attached (e.g. unit tests).
				compiled, aggErr := aggregator.CompileToolsList(r.Context(), targetAgent)
				if aggErr == nil && len(compiled) > 0 {
					toolsList = compiled
					shouldSynthesize = true
				}
			}

			if shouldSynthesize {
				if toolsList == nil {
					toolsList = []map[string]interface{}{}
				}
				resultBytes, _ := json.Marshal(map[string]interface{}{
					"tools": toolsList,
				})
				jsonResp := &mcp.Response{
					JSONRPC: "2.0",
					ID:      req.ID,
					Result:  resultBytes,
				}

				respCtx := userCtx
				if targetAgent != "" {
					respCtx = context.WithValue(respCtx, filter.AgentNameContextKey, targetAgent)
				}

				var filteredResp *mcp.Response = jsonResp
				if pipeline != nil {
					var mcpErr *mcp.Error
					filteredResp, mcpErr = pipeline.ProcessResponse(respCtx, jsonResp)
					if mcpErr != nil {
						if req.ID != nil && cStore != nil {
							cStore.Remove(NewCorrelationKey(clientSessionID, fmt.Sprintf("%v", req.ID)))
						}
						errResp := mcp.NewErrorResponse(req.ID, mcpErr.Code, mcpErr.Message, mcpErr.Data)
						respBytes, _ := json.Marshal(errResp)
						writeMCPJSON(http.StatusOK, respBytes)
						return resolvedClientName
					}
				}
				if req.ID != nil && cStore != nil {
					cStore.Remove(NewCorrelationKey(clientSessionID, fmt.Sprintf("%v", req.ID)))
				}
				respBytes, _ := json.Marshal(filteredResp)
				writeMCPJSON(http.StatusOK, respBytes)
				return resolvedClientName
			}
		}
	}

	targetURL := defaultTargetURL
	targetSessionID := ""
	var authToken string
	var dispatchRes *ToolExecutionResult

	// toolName was hoisted from the initial tools/call parse to avoid a duplicate json.Unmarshal.

	rejectToolPolicyViolation := func(filterName, errMsg string, data map[string]interface{}) {
		var reqID interface{}
		if req != nil {
			reqID = req.ID
		}
		if reqID != nil && cStore != nil {
			cStore.GetAndRemove(NewCorrelationKey(clientSessionID, fmt.Sprintf("%v", reqID)))
		}
		errResp := mcp.NewErrorResponse(reqID, -32004, errMsg, data)
		respBytes, _ := json.Marshal(errResp)
		if pipeline != nil {
			effectiveAgent := agentName
			if effectiveAgent == "" && bridge != nil {
				effectiveAgent = bridge.AgentName
			}
			pipeline.EmitResponseFailure(userCtx, invocationID, traceID, effectiveAgent, toolName, filterName, filter.DecisionBlocked, errMsg, respBytes)
		}
		writeMCPJSON(http.StatusOK, respBytes)
	}

	// Dual-layer zero-trust enforcement for BOTH aggregated and direct modes (default-deny, fail-closed).
	if isRequest && req != nil && req.Method == "tools/call" && agentRepo != nil {
		effectiveAgent := agentName
		if effectiveAgent == "" && bridge != nil {
			effectiveAgent = bridge.AgentName
		}
		if effectiveAgent != "" {
			agentCfg, cfgErr := agentRepo.GetAgentConfig(effectiveAgent)
			if cfgErr != nil || agentCfg == nil {
				rejectToolPolicyViolation(
					"tool_scoping",
					"Security policy violation: Unable to verify agent profile policy",
					map[string]interface{}{
						"agent": effectiveAgent,
						"tool":  toolName,
					},
				)
				return resolvedClientName
			}

			layer1Allowed := false
			protoLabel := ""
			if agentCfg.IsDirect() {
				if proto := resolveDirectTargetProtocol(agentCfg, r.URL.Path, userCtx, clientSessionID, sessionTargetResolver); proto != nil {
					layer1Allowed = proto.IsToolAllowed(toolName)
					protoLabel = cmp.Or(proto.Name, proto.ID)
				}
			} else if toolInfo, _ := agentRepo.ResolveToolProtocol(effectiveAgent, toolName); toolInfo != nil {
				layer1Allowed = toolInfo.IsToolAllowed(toolName)
				protoLabel = cmp.Or(toolInfo.ProtocolName, toolInfo.ProtocolID)
			}

			if !layer1Allowed {
				rejectToolPolicyViolation(
					"protocol_whitelist",
					fmt.Sprintf("Security policy violation: Tool '%s' is not allowed by protocol whitelist", toolName),
					map[string]interface{}{
						"agent":    effectiveAgent,
						"protocol": protoLabel,
						"tool":     toolName,
					},
				)
				return resolvedClientName
			}

			if !agentCfg.IsToolAllowed(toolName) {
				rejectToolPolicyViolation(
					"tool_scoping",
					fmt.Sprintf("Security policy violation: Tool '%s' is not allowed by agent tool scoping policy", toolName),
					map[string]interface{}{
						"agent": effectiveAgent,
						"tool":  toolName,
					},
				)
				return resolvedClientName
			}

			// ARCH-102: Server-side v2 enforcement for stale clients (Claude Desktop / Claude Code)
			// that ignore mid-session notifications/tools/list_changed.
			if sessionMgr != nil && toolName != "" {
				if resolvedTarget, rErr := agentRepo.ResolveToolProtocol(effectiveAgent, toolName); rErr == nil && resolvedTarget != nil {
					rawTool := resolvedTarget.RawToolName
					if rawTool == "" {
						rawTool = toolName
					}
					if activeRev, removed := sessionMgr.ValidateToolAvailableInActiveRevision(resolvedTarget.ProtocolID, rawTool); removed {
						var reqID interface{}
						if req != nil {
							reqID = req.ID
						}
						if reqID != nil && cStore != nil {
							cStore.GetAndRemove(NewCorrelationKey(clientSessionID, fmt.Sprintf("%v", reqID)))
						}
						errMsg := fmt.Sprintf("Tool source '%s' updated to revision %s; reconnect MCP session to refresh tool schemas", resolvedTarget.ProtocolID, activeRev)
						errResp := mcp.NewErrorResponse(reqID, mcp.ErrToolSchemaDrift, errMsg, map[string]interface{}{
							"tool_source_id":     resolvedTarget.ProtocolID,
							"active_revision_id": activeRev,
							"tool":               rawTool,
							"action_required":    "reconnect_mcp_session",
						})
						respBytes, _ := json.Marshal(errResp)
						writeMCPJSON(http.StatusOK, respBytes)
						return resolvedClientName
					}
				}
			}
		}
	}

	if bridge != nil && dispatcher != nil {
		var dispatchErr error
		dispatchRes, dispatchErr = dispatcher.DispatchTool(userCtx, bridge.AgentName, toolName, req, r.Header, bridge)
		if dispatchErr != nil {
			var reqID interface{}
			if req != nil {
				reqID = req.ID
			}
			if reqID != nil && cStore != nil {
				cStore.GetAndRemove(NewCorrelationKey(clientSessionID, fmt.Sprintf("%v", reqID)))
			}
			errResp := mcp.NewErrorResponse(reqID, mcp.ErrInternalError, dispatchErr.Error(), nil)
			respBytes, _ := json.Marshal(errResp)
			if pipeline != nil {
				pipeline.EmitResponseFailure(userCtx, invocationID, traceID, bridge.AgentName, toolName, "dispatcher", filter.DecisionError, dispatchErr.Error(), respBytes)
			}
			writeMCPJSON(http.StatusOK, respBytes)
			return resolvedClientName
		}

		if dispatchRes != nil {
			if dispatchRes.ExecutedLocally {
				resp := dispatchRes.Response
				respCtx := userCtx
				if toolName != "" {
					respCtx = context.WithValue(respCtx, filter.ToolNameContextKey, toolName)
				}
				if bridge.AgentName != "" {
					respCtx = context.WithValue(respCtx, filter.AgentNameContextKey, bridge.AgentName)
				}

				var filteredResp *mcp.Response = resp
				if pipeline != nil {
					var mcpErr *mcp.Error
					filteredResp, mcpErr = pipeline.ProcessResponse(respCtx, resp)
					if mcpErr != nil {
						if req != nil && req.ID != nil && cStore != nil {
							cStore.Remove(NewCorrelationKey(clientSessionID, fmt.Sprintf("%v", req.ID)))
						}
						var reqID interface{}
						if req != nil {
							reqID = req.ID
						}
						errResp := mcp.NewErrorResponse(reqID, mcpErr.Code, mcpErr.Message, mcpErr.Data)
						respBytes, _ := json.Marshal(errResp)
						writeMCPJSON(http.StatusOK, respBytes)
						return resolvedClientName
					}
				}

				if req != nil && req.ID != nil && cStore != nil {
					reqIDStr := fmt.Sprintf("%v", req.ID)
					cStore.Remove(NewCorrelationKey(clientSessionID, reqIDStr))
				}

				respBytes, _ := json.Marshal(filteredResp)
				writeMCPJSON(http.StatusOK, respBytes)
				return resolvedClientName
			}

			if dispatchRes.TargetURL != "" {
				targetURL = dispatchRes.TargetURL
			}
			if dispatchRes.TargetSessionID != "" && !strings.HasPrefix(r.URL.Path, "/mcp") {
				targetSessionID = dispatchRes.TargetSessionID
			}
			if dispatchRes.AuthToken != "" {
				authToken = dispatchRes.AuthToken
			}
		}

		if targetURL == defaultTargetURL && targetSessionID == "" {
			bridge.Touch()
			for _, pName := range []string{"primary", "default"} {
				if up := bridge.GetUpstream(pName); up != nil && up.IsHealthy() {
					targetURL = up.URLOrCommand
					if !strings.HasPrefix(r.URL.Path, "/mcp") {
						targetSessionID = up.GetBackendSessionID()
					}
					authToken = up.AuthToken
					break
				}
			}
		}
	} else if reqPath := strings.TrimRight(r.URL.Path, "/"); (strings.HasPrefix(reqPath, "/sse/") || strings.HasPrefix(reqPath, "/mcp/")) && agentRepo != nil {
		var rest string
		if strings.HasPrefix(reqPath, "/mcp/") {
			rest = strings.TrimPrefix(reqPath, "/mcp/")
		} else {
			rest = strings.TrimPrefix(reqPath, "/sse/")
		}
		segs := strings.Split(rest, "/")
		if len(segs) >= 2 && segs[len(segs)-1] == "message" {
			segs = segs[:len(segs)-1]
		}
		basePath := "/sse/" + strings.Join(segs, "/")
		if resolved, err := agentRepo.ResolveTargetURLFromPath(basePath, defaultTargetURL); err == nil && resolved != "" {
			targetURL = resolved
		}
	} else if clientSessionID != "" && sessionTargetResolver != nil {
		if boundURL, ok := sessionTargetResolver(clientSessionID); ok && boundURL != "" {
			targetURL = boundURL
		}
	}

	if targetURL == "" {
		targetURL = defaultTargetURL
	}

	if isRequest && req != nil && req.Method == "tools/call" {
		rawToolName := ""
		if dispatchRes != nil && dispatchRes.RawToolName != "" {
			rawToolName = dispatchRes.RawToolName
		} else if strings.Contains(toolName, "__") {
			parts := strings.SplitN(toolName, "__", 2)
			rawToolName = parts[1]
		}
		if rawToolName != "" && rawToolName != toolName {
			body = rewriteToolCallBody(body, rawToolName)
		}
	}

	var reqID interface{}
	if req != nil {
		reqID = req.ID
	}

	if forwarder != nil {
		forwarder.ForwardMessage(w, r, userCtx, targetURL, targetSessionID, clientSessionID, body, reqID, authToken)
	} else {
		http.Error(w, "upstream forwarder not configured", http.StatusInternalServerError)
	}
	return resolvedClientName
}

// extractDirectProtocolFromPath extracts the {protocol} segment from /mcp/{profile}/{protocol}[/message]
// or /sse/{profile}/{protocol}[/message] without heap allocations, returning "" for /sse/{profile}/message.
func extractDirectProtocolFromPath(reqPath string) string {
	trimmed := strings.TrimRight(reqPath, "/")
	var rest string
	switch {
	case strings.HasPrefix(trimmed, "/mcp/"):
		rest = strings.TrimPrefix(trimmed, "/mcp/")
	case strings.HasPrefix(trimmed, "/sse/"):
		rest = strings.TrimPrefix(trimmed, "/sse/")
	default:
		return ""
	}
	_, afterProfile, ok := strings.Cut(rest, "/")
	if !ok || afterProfile == "" {
		return ""
	}
	protoSeg, _, hasMore := strings.Cut(afterProfile, "/")
	if !hasMore && protoSeg == "message" {
		return ""
	}
	return protoSeg
}

func trimEndpointSuffix(raw string) string {
	u := strings.TrimSpace(raw)
	if beforeQuery, _, hasQuery := strings.Cut(u, "?"); hasQuery {
		u = beforeQuery
	}
	u = strings.TrimRight(u, "/")
	for _, suffix := range []string{"/message", "/sse", "/mcp"} {
		u = strings.TrimSuffix(u, suffix)
	}
	return strings.TrimRight(u, "/")
}

// resolveDirectTargetProtocol strictly resolves the single protocol bound to a Direct-mode request
// using the URL path, the Direct-session context binding, or a unique target URL match.
// Prefers exact URL matches before suffix-trimmed matches. Returns nil when ambiguous or unknown.
func resolveDirectTargetProtocol(
	agentCfg *agent.RouteConfig,
	reqPath string,
	userCtx context.Context,
	clientSessionID string,
	sessionTargetResolver func(string) (string, bool),
) *agent.ProtocolConfig {
	if agentCfg == nil {
		return nil
	}
	if directProto := cmp.Or(extractDirectProtocolFromPath(reqPath), DirectProtocolFromContext(userCtx)); directProto != "" {
		return agentCfg.FindProtocol(directProto)
	}
	if clientSessionID != "" && sessionTargetResolver != nil {
		if boundURL, ok := sessionTargetResolver(clientSessionID); ok && strings.TrimSpace(boundURL) != "" {
			boundTrim := strings.TrimRight(strings.TrimSpace(boundURL), "/")
			var exactMatch *agent.ProtocolConfig
			exactMatches := 0
			for i := range agentCfg.Protocols {
				p := &agentCfg.Protocols[i]
				pURL := strings.TrimRight(strings.TrimSpace(p.URLOrCommand), "/")
				if pURL != "" && pURL == boundTrim {
					exactMatch = p
					exactMatches++
				}
			}
			if exactMatches == 1 {
				return exactMatch
			}
			if exactMatches > 1 {
				return nil
			}

			boundBase := trimEndpointSuffix(boundURL)
			if boundBase == "" {
				return nil
			}
			var baseMatch *agent.ProtocolConfig
			baseMatches := 0
			for i := range agentCfg.Protocols {
				p := &agentCfg.Protocols[i]
				pURL := strings.TrimSpace(p.URLOrCommand)
				if pURL != "" && trimEndpointSuffix(pURL) == boundBase {
					baseMatch = p
					baseMatches++
				}
			}
			if baseMatches == 1 {
				return baseMatch
			}
		}
	}
	return nil
}

// formatDirectEffectiveTools formats effective manifest tools for Direct-mode tools/list responses,
// filtering strictly to targetProto and exposing raw upstream tool names.
func formatDirectEffectiveTools(effective []agent.ToolMetadata, agentCfg *agent.RouteConfig, targetProto *agent.ProtocolConfig) []map[string]interface{} {
	toolsList := make([]map[string]interface{}, 0, len(effective))
	for _, t := range effective {
		matchedProto := agentCfg.FindProtocol(t.ProtocolID)
		if matchedProto == nil {
			matchedProto = agentCfg.FindProtocol(t.ProtocolName)
		}
		if targetProto != nil {
			if matchedProto == nil || (!strings.EqualFold(matchedProto.ID, targetProto.ID) && !strings.EqualFold(matchedProto.Name, targetProto.Name)) {
				continue
			}
		}
		rawName := t.RawName
		if rawName == "" {
			if prefix, rest, ok := strings.Cut(t.Name, "__"); ok && matchedProto != nil {
				slug := agent.GetProtocolSlug(matchedProto)
				if strings.EqualFold(prefix, matchedProto.ID) ||
					strings.EqualFold(prefix, matchedProto.Name) ||
					(slug != "" && strings.EqualFold(prefix, slug)) ||
					(slug != "" && strings.EqualFold(prefix, agent.CompactLegacyProtocolSlug(slug))) {
					rawName = rest
				} else {
					rawName = t.Name
				}
			} else {
				rawName = t.Name
			}
		}
		toolsList = append(toolsList, agent.BuildWireToolMap(t, rawName))
	}
	return toolsList
}

// rewriteToolCallBody rewrites the "params.name" field in the JSON-RPC body to rawToolName.
func rewriteToolCallBody(body []byte, rawToolName string) []byte {
	if len(body) == 0 || rawToolName == "" {
		return body
	}
	var reqMap map[string]interface{}
	if err := json.Unmarshal(body, &reqMap); err != nil {
		return body
	}
	if method, _ := reqMap["method"].(string); method != "tools/call" {
		return body
	}
	params, ok := reqMap["params"].(map[string]interface{})
	if !ok || params == nil {
		return body
	}
	params["name"] = rawToolName
	reqMap["params"] = params
	newBody, err := json.Marshal(reqMap)
	if err != nil {
		return body
	}
	return newBody
}

// syncRequestBodyWithParams replaces the "params" field in body with newParams while preserving other fields.
func syncRequestBodyWithParams(body []byte, newParams []byte) []byte {
	if len(body) == 0 || len(newParams) == 0 {
		return body
	}
	var reqMap map[string]interface{}
	if err := json.Unmarshal(body, &reqMap); err != nil {
		return body
	}
	reqMap["params"] = json.RawMessage(newParams)
	newBody, err := json.Marshal(reqMap)
	if err != nil {
		return body
	}
	return newBody
}
