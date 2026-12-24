package proxy

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/agent"
	"github.com/FaradAiLab/FaradAiWire/internal/auth"
	"github.com/FaradAiLab/FaradAiWire/internal/config"
	"github.com/FaradAiLab/FaradAiWire/internal/filter"
	"github.com/FaradAiLab/FaradAiWire/internal/middleware"
	"github.com/FaradAiLab/FaradAiWire/internal/session"
	"github.com/FaradAiLab/FaradAiWire/internal/settings"
	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

type sessionBinding struct {
	targetURL     string
	backendPath   string
	agentName     string
	protocolID    string
	ownerAPIKeyID string
	timestamp     time.Time
}

type mcpSSEStream struct {
	id            uint64
	ownerAPIKeyID string
	agentName     string
	cancel        context.CancelFunc
	eventCh       chan session.SSEEvent
}

var (
	mcpStreamKeepaliveInterval = 25 * time.Second
	errSSEClientBackpressure   = errors.New("client SSE stream backpressured")
)

// SSEProxy acts as a thin HTTP Reverse Proxy for SSE and MCP JSON-RPC messages.
type SSEProxy struct {
	host                string
	port                int
	targetURL           string
	server              *http.Server
	httpClient          *http.Client
	mu                  sync.RWMutex
	sessionTargets      map[string]sessionBinding // sessionId -> sessionBinding
	mcpStreams          map[string]*mcpSSEStream  // sessionId -> active GET /mcp stream
	mcpStreamSeq        atomic.Uint64
	contextExtractor    *ContextExtractor
	secCfg              config.SecurityConfig
	keyValidator        auth.KeyValidator
	securityAuditLogger filter.SecurityAuditLogger
	drainingMiddleware  func(http.Handler) http.Handler
	settingsCache       atomic.Pointer[settings.Cache]
	shutdownOnce        sync.Once
	closed              bool
	baseCtx             context.Context
	baseCancel          context.CancelFunc

	coordinator *session.InboundCoordinator
}

// SetSettingsCache binds the dynamic atomic operational settings cache to SSEProxy.
func (s *SSEProxy) SetSettingsCache(c *settings.Cache) {
	s.settingsCache.Store(c)
}

// SetHTTPClient updates the underlying HTTP transport client.
func (s *SSEProxy) SetHTTPClient(client *http.Client) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.httpClient = client
	if s.coordinator != nil {
		if fwd := s.coordinator.Forwarder(); fwd != nil {
			fwd.SetHTTPClient(client)
		}
	}
}

// NewSSEProxyWithCoordinator creates an SSEProxy with an injected InboundCoordinator (Composition Root pattern).
func NewSSEProxyWithCoordinator(
	port int,
	targetURL string,
	coordinator *session.InboundCoordinator,
	secCfg ...config.SecurityConfig,
) *SSEProxy {
	var sc config.SecurityConfig
	if len(secCfg) > 0 {
		sc = secCfg[0]
	}
	var httpClient *http.Client
	if coordinator == nil {
		httpClient = &http.Client{Timeout: 0}
		cStore := NewMemoryCorrelationStore()
		fwd := session.NewForwarder(httpClient, nil, cStore)
		coordinator = session.NewInboundCoordinator(nil, nil, nil, nil, nil, cStore, fwd, targetURL)
	}

	return &SSEProxy{
		port:             port,
		targetURL:        targetURL,
		httpClient:       httpClient,
		sessionTargets:   make(map[string]sessionBinding),
		mcpStreams:       make(map[string]*mcpSSEStream),
		contextExtractor: NewContextExtractor(),
		secCfg:           sc,
		coordinator:      coordinator,
	}
}

// NewSSEProxy initializes a new SSEProxy with constructor dependency injection (convenience / legacy).
func NewSSEProxy(
	port int,
	targetURL string,
	pipeline *filter.Pipeline,
	agentRepo agent.Resolver,
	sessionMgr *session.Manager,
	secCfg ...config.SecurityConfig,
) *SSEProxy {
	var sc config.SecurityConfig
	if len(secCfg) > 0 {
		sc = secCfg[0]
	}
	httpClient := &http.Client{Timeout: 0}
	if sessionMgr == nil && agentRepo != nil {
		sessionMgr = session.NewManager(agentRepo, nil)
	}

	var aggregator agent.ManifestAggregator
	if agentRepo != nil {
		aggregator = agent.NewManifestAggregator(agentRepo)
	}

	var dispatcher session.ToolDispatcher
	if agentRepo != nil && sessionMgr != nil {
		dispatcher = session.NewToolDispatcher(agentRepo, sessionMgr)
	}

	cStore := NewMemoryCorrelationStore()
	fwd := session.NewForwarder(httpClient, pipeline, cStore)
	coord := session.NewInboundCoordinator(pipeline, agentRepo, sessionMgr, aggregator, dispatcher, cStore, fwd, targetURL)

	return NewSSEProxyWithCoordinator(port, targetURL, coord, sc)
}

// Handler builds and returns the configured HTTP handler with security headers and rate limiting applied.
func (s *SSEProxy) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/sse", s.handleSSE)
	mux.HandleFunc("/sse/", s.handleSSE)
	mux.HandleFunc("/message", s.handleMessage)
	mux.HandleFunc("/mcp", s.handleMCP)
	mux.HandleFunc("/mcp/", s.handleMCP)

	var h http.Handler = mux
	if s.secCfg.RateLimiting.Enabled == nil || *s.secCfg.RateLimiting.Enabled {
		rate := s.secCfg.RateLimiting.Rate
		if rate <= 0 {
			rate = 50.0
		}
		burst := s.secCfg.RateLimiting.Burst
		if burst <= 0 {
			burst = 100
		}
		h = middleware.HTTPRateLimitWithOptions(rate, burst, middleware.RateLimitOptions{
			Port: "proxy",
			SkipRequest: func(r *http.Request) bool {
				return r.URL.Path == "/health" && (r.Method == http.MethodGet || r.Method == http.MethodHead)
			},
		})(h)
	}

	secMiddleware := middleware.SecurityHeaders(middleware.SecurityHeadersConfig{
		AllowedOrigins: s.secCfg.CORSAllowedOrigins,
	})
	h = secMiddleware(h)
	h = middleware.AccessLog("proxy")(h)

	s.mu.RLock()
	drainMW := s.drainingMiddleware
	s.mu.RUnlock()
	if drainMW != nil {
		h = drainMW(h)
	}
	return h
}

var healthResponseBytes = []byte(fmt.Sprintf(`{"status":"ok","version":"%s"}`, config.Version))

func (s *SSEProxy) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(healthResponseBytes)
	}
}

func (s *SSEProxy) handleSSE(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		s.handleMessage(w, r)
		return
	case http.MethodGet, http.MethodHead:
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	uCtx, err := s.authenticate(r)
	if err != nil {
		if errors.Is(err, ErrForbiddenAdminKeyOnIngress) {
			s.writeForbiddenIngressRole(w, r, err)
			return
		}
		s.writeUnauthorized(w, r)
		return
	}
	if uCtx != nil {
		r = r.WithContext(context.WithValue(r.Context(), filter.UserContextKey, uCtx))
	}
	if err := validateNoLegacyRoutingQuery(r); err != nil {
		s.writeRoutingError(w, r, err)
		return
	}
	if _, _, valid := extractSessionID(r); !valid {
		http.Error(w, "Invalid session identifier", http.StatusBadRequest)
		return
	}
	if traceID := extractTraceIDFromHeader(r); traceID != "" {
		r = r.WithContext(context.WithValue(r.Context(), filter.TraceIDContextKey, traceID))
	}

	if agentName, isAgg, err := s.checkAggregatedAgent(r); err != nil {
		s.writeRoutingError(w, r, err)
		return
	} else if isAgg {
		if agentName != "" {
			r = r.WithContext(context.WithValue(r.Context(), filter.AgentNameContextKey, agentName))
		}
		s.handleAggregatedSSE(w, r, agentName)
		return
	}

	targetURLStr, err := s.resolveTargetURL(r)
	if err != nil {
		s.writeRoutingError(w, r, err)
		return
	}

	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		return
	}

	_, directProfile, directProtocol, _ := parseIngressPath(r.URL.Path)
	ownerAPIKeyID := ""
	if uCtx != nil {
		ownerAPIKeyID = uCtx.APIKeyID
	}
	if meta := middleware.GetRequestLogMeta(r.Context()); meta != nil {
		if directProfile != "" {
			meta.AgentName = directProfile
		}
		if tr, _ := r.Context().Value(filter.TraceIDContextKey).(string); tr != "" {
			meta.TraceID = tr
		}
	}
	fwd := s.getCoordinator().Forwarder()
	if fwd != nil {
		onEp := s.onDirectEndpoint(targetURLStr, directProfile, directProtocol, ownerAPIKeyID)
		meta := middleware.GetRequestLogMeta(r.Context())
		var directSID string
		defer func() {
			if meta != nil && directSID != "" {
				if cs := s.getCoordinator().ClientStore(); cs != nil {
					lookupCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 250*time.Millisecond)
					defer cancel()
					if cName, _, ok := cs.Get(lookupCtx, directSID, directProfile, ownerAPIKeyID); ok && cName != "" {
						meta.ClientName = cName
					}
				}
			}
		}()
		fwd.ForwardDirectSSE(w, r, targetURLStr, func(gatewaySID, cleanData string) {
			if gatewaySID != "" {
				directSID = gatewaySID
				if meta != nil {
					meta.SessionID = gatewaySID
				}
			}
			onEp(gatewaySID, cleanData)
		})
	}
}

func (s *SSEProxy) handleAggregatedSSE(w http.ResponseWriter, r *http.Request, agentName string) {
	clientSessionID, explicit, valid := extractSessionID(r)
	if !valid || !isSafeControlFree(agentName) {
		http.Error(w, "Invalid agent or session identifier", http.StatusBadRequest)
		return
	}
	if !explicit {
		clientSessionID = session.GenerateSessionID("sess")
	}

	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
		return
	}
	mgr := s.getCoordinator().SessionManager()
	if mgr == nil {
		http.Error(w, "session manager not initialized", http.StatusInternalServerError)
		return
	}

	ownerAPIKeyID := ""
	if uVal := r.Context().Value(filter.UserContextKey); uVal != nil {
		if uCtx, ok := uVal.(*filter.UserContext); ok && uCtx != nil {
			ownerAPIKeyID = uCtx.APIKeyID
		}
	}
	r = r.WithContext(context.WithValue(r.Context(), filter.SessionIDContextKey, clientSessionID))
	if meta := middleware.GetRequestLogMeta(r.Context()); meta != nil {
		meta.SessionID = clientSessionID
		if agentName != "" {
			meta.AgentName = agentName
		}
		if tr, _ := r.Context().Value(filter.TraceIDContextKey).(string); tr != "" {
			meta.TraceID = tr
		}
	}
	defer func() {
		if meta := middleware.GetRequestLogMeta(r.Context()); meta != nil && clientSessionID != "" {
			if cs := s.getCoordinator().ClientStore(); cs != nil {
				lookupCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 250*time.Millisecond)
				defer cancel()
				if cName, _, ok := cs.Get(lookupCtx, clientSessionID, agentName, ownerAPIKeyID); ok && cName != "" {
					meta.ClientName = cName
				}
			}
		}
	}()

	bridge, err := mgr.CreateBridgeWithOwner(r.Context(), agentName, clientSessionID, ownerAPIKeyID, r.Header)
	if err != nil {
		if errors.Is(err, session.ErrBridgeAlreadyExists) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer mgr.RemoveBridge(clientSessionID)

	if reqr := s.getCoordinator().ClientRequester(); reqr != nil {
		reqr.RegisterSender(clientSessionID, func(sendCtx context.Context, payload []byte) error {
			if bridge.BridgeCtx.Err() != nil {
				return session.ErrClientSessionClosed
			}
			enqTimer := time.NewTimer(2 * time.Second)
			defer enqTimer.Stop()
			select {
			case <-bridge.BridgeCtx.Done():
				return session.ErrClientSessionClosed
			case <-sendCtx.Done():
				return sendCtx.Err()
			case <-enqTimer.C:
				return errSSEClientBackpressure
			case bridge.EventCh <- session.SSEEvent{Event: "message", Data: string(payload)}:
				return nil
			}
		})
		defer reqr.UnregisterSession(clientSessionID)
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	endpointData := fmt.Sprintf("/sse/%s/message?sessionId=%s", url.PathEscape(agentName), url.QueryEscape(clientSessionID))
	_, _ = w.Write([]byte(fmt.Sprintf("event: endpoint\ndata: %s\n\n", endpointData)))
	flusher.Flush()

	s.streamBridgeEvents(bridge, w, flusher, clientSessionID)
}

func (s *SSEProxy) resolveMCPStream(sessionID string) (*mcpSSEStream, bool) {
	if s == nil || sessionID == "" {
		return nil, false
	}
	s.mu.RLock()
	st, ok := s.mcpStreams[sessionID]
	s.mu.RUnlock()
	return st, ok && st != nil
}

func (s *SSEProxy) handleMCP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		s.handleMessage(w, r)
	case http.MethodGet, http.MethodHead:
		s.handleMCPStream(w, r)
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleMCPStream serves optional gateway-local Streamable HTTP GET /mcp SSE streams
// for bidirectional server->client requests (e.g. MCP 2025-06-18 elicitation/create).
// Requires an explicit Mcp-Session-Id header, enforces strict tenant ownership, supports
// reconnect takeover, and emits periodic keepalive comments.
func (s *SSEProxy) handleMCPStream(w http.ResponseWriter, r *http.Request) {
	uCtx, err := s.authenticate(r)
	if err != nil {
		if errors.Is(err, ErrForbiddenAdminKeyOnIngress) {
			s.writeForbiddenIngressRole(w, r, err)
			return
		}
		s.writeUnauthorized(w, r)
		return
	}
	if uCtx != nil {
		r = r.WithContext(context.WithValue(r.Context(), filter.UserContextKey, uCtx))
	}
	if err := validateNoLegacyRoutingQuery(r); err != nil {
		s.writeRoutingError(w, r, err)
		return
	}

	clientSessionID, explicitSession, validSession := extractSessionID(r)
	if !validSession {
		http.Error(w, "Invalid session identifier", http.StatusBadRequest)
		return
	}
	if !explicitSession || clientSessionID == "" {
		s.writeRoutingError(w, r, errors.New("MISSING_SESSION_ID: Mcp-Session-Id header is required for GET /mcp SSE stream"))
		return
	}

	traceID := extractTraceIDFromHeader(r)
	userCtx := r.Context()
	if traceID != "" {
		userCtx = context.WithValue(userCtx, filter.TraceIDContextKey, traceID)
	}
	userCtx = context.WithValue(userCtx, filter.SessionIDContextKey, clientSessionID)
	r = r.WithContext(userCtx)

	if meta := middleware.GetRequestLogMeta(r.Context()); meta != nil {
		meta.SessionID = clientSessionID
		meta.TraceID = traceID
	}

	keyAgent := ""
	ownerAPIKeyID := ""
	if uCtx != nil {
		ownerAPIKeyID = uCtx.APIKeyID
		if uCtx.AgentName != "" && uCtx.AgentName != "*" {
			keyAgent = strings.TrimSpace(uCtx.AgentName)
		}
	}

	_, pathAgent, pathToolSource, _ := parseIngressPath(r.URL.Path)
	if pathAgent != "" && keyAgent != "" && !strings.EqualFold(keyAgent, pathAgent) {
		s.writeRoutingError(w, r, fmt.Errorf("AGENT_ACCESS_DENIED: API key is scoped to agent '%s', access to '%s' is forbidden", keyAgent, pathAgent))
		return
	}
	agentName := pathAgent
	if agentName == "" && keyAgent != "" {
		agentName = keyAgent
	}
	if meta := middleware.GetRequestLogMeta(r.Context()); meta != nil && agentName != "" {
		meta.AgentName = agentName
	}
	if !isSafeControlFree(agentName) || !isSafeControlFree(pathToolSource) {
		http.Error(w, "Invalid agent identifier", http.StatusBadRequest)
		return
	}

	coord := s.getCoordinator()
	mgr := coord.SessionManager()
	repo := coord.AgentRepository()

	directBinding, hasDirectSession := s.resolveSessionBinding(clientSessionID)
	if hasDirectSession {
		if (agentName != "" && directBinding.agentName != "" && !strings.EqualFold(directBinding.agentName, agentName)) ||
			(directBinding.ownerAPIKeyID != "" && directBinding.ownerAPIKeyID != ownerAPIKeyID) {
			s.writeRoutingError(w, r, fmt.Errorf("SESSION_ACCESS_DENIED: session '%s' belongs to another profile or API key", clientSessionID))
			return
		}
	}

	if mgr != nil {
		if br, ok := mgr.PeekBridge(clientSessionID); ok && br != nil {
			if (br.OwnerAPIKeyID != "" && br.OwnerAPIKeyID != ownerAPIKeyID) ||
				(agentName != "" && br.AgentName != "" && !strings.EqualFold(br.AgentName, agentName)) {
				s.writeRoutingError(w, r, fmt.Errorf("SESSION_ACCESS_DENIED: session '%s' belongs to another profile or API key", clientSessionID))
				return
			}
			br.Touch()
		}
	}

	if prev, hasPrev := s.resolveMCPStream(clientSessionID); hasPrev {
		if (prev.ownerAPIKeyID != "" && prev.ownerAPIKeyID != ownerAPIKeyID) ||
			(agentName != "" && prev.agentName != "" && !strings.EqualFold(prev.agentName, agentName)) {
			s.writeRoutingError(w, r, fmt.Errorf("SESSION_ACCESS_DENIED: session '%s' belongs to another profile or API key", clientSessionID))
			return
		}
	}

	if cs := coord.ClientStore(); cs != nil {
		if _, _, foundAny := cs.LookupBySessionID(r.Context(), clientSessionID); foundAny {
			if _, _, okOwned := cs.Get(r.Context(), clientSessionID, agentName, ownerAPIKeyID); !okOwned {
				s.writeRoutingError(w, r, fmt.Errorf("SESSION_ACCESS_DENIED: session '%s' belongs to another profile or API key", clientSessionID))
				return
			}
		}
	}

	if agentName == "" && repo != nil {
		hasBridge := false
		if mgr != nil {
			if br, ok := mgr.PeekBridge(clientSessionID); ok && br != nil {
				hasBridge = true
			}
		}
		_, hasStream := s.resolveMCPStream(clientSessionID)
		if !hasDirectSession && !hasBridge && !hasStream {
			s.writeRoutingError(w, r, fmt.Errorf("PROFILE_REQUIRED: wildcard API key requires an explicit profile in URL path: '/sse/{profile}' or '/mcp/{profile}'"))
			return
		}
	}

	if repo != nil && agentName != "" {
		agentCfg, rErr := repo.GetAgentConfig(agentName)
		if rErr != nil {
			s.writeRoutingError(w, r, rErr)
			return
		}
		if agentCfg != nil {
			if agentCfg.IsDirect() {
				if pathToolSource == "" && !(pathAgent == "" && hasDirectSession) {
					s.writeRoutingError(w, r, fmt.Errorf("ROUTING_VIOLATION_DIRECT: Agent '%s' is configured in DIRECT mode. Please specify target MCP in path: '/mcp/%s/{mcp_name}'", agentName, agentName))
					return
				}
				if pathToolSource != "" && agentCfg.FindProtocol(pathToolSource) == nil {
					s.writeRoutingError(w, r, agent.NewProtocolNotFoundError(agentName, pathToolSource))
					return
				}
			} else if pathToolSource != "" {
				s.writeRoutingError(w, r, agent.NewRoutingModeViolationError(agentName, "AGGREGATED", fmt.Sprintf("Access using single path: '/mcp/%s'", agentName)))
				return
			}
		}
	}

	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Accel-Buffering", "no")
		w.Header().Set("Mcp-Session-Id", clientSessionID)
		w.WriteHeader(http.StatusOK)
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
		return
	}

	streamCtx, streamCancel := context.WithCancel(r.Context())
	stream := &mcpSSEStream{
		id:            s.mcpStreamSeq.Add(1),
		ownerAPIKeyID: ownerAPIKeyID,
		agentName:     agentName,
		cancel:        streamCancel,
		eventCh:       make(chan session.SSEEvent, 64),
	}

	reqr := coord.ClientRequester()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		streamCancel()
		http.Error(w, "Server shutting down", http.StatusServiceUnavailable)
		return
	}
	if s.mcpStreams == nil {
		s.mcpStreams = make(map[string]*mcpSSEStream)
	}
	if prev := s.mcpStreams[clientSessionID]; prev != nil {
		if (prev.ownerAPIKeyID != "" && prev.ownerAPIKeyID != ownerAPIKeyID) ||
			(agentName != "" && prev.agentName != "" && !strings.EqualFold(prev.agentName, agentName)) {
			s.mu.Unlock()
			streamCancel()
			s.writeRoutingError(w, r, fmt.Errorf("SESSION_ACCESS_DENIED: session '%s' belongs to another profile or API key", clientSessionID))
			return
		}
		prev.cancel()
	}
	s.mcpStreams[clientSessionID] = stream
	// Register sender BEFORE releasing s.mu so an evicted predecessor's defer
	// never unregisters the replacement stream's sender.
	if reqr != nil {
		reqr.RegisterSender(clientSessionID, func(sendCtx context.Context, payload []byte) error {
			if streamCtx.Err() != nil {
				return session.ErrClientSessionClosed
			}
			enqTimer := time.NewTimer(2 * time.Second)
			defer enqTimer.Stop()
			select {
			case <-streamCtx.Done():
				return session.ErrClientSessionClosed
			case <-sendCtx.Done():
				return sendCtx.Err()
			case <-enqTimer.C:
				return errSSEClientBackpressure
			case stream.eventCh <- session.SSEEvent{Event: "message", Data: string(payload)}:
				return nil
			}
		})
	}
	s.mu.Unlock()

	defer func() {
		streamCancel()
		s.mu.Lock()
		isCurrent := s.mcpStreams[clientSessionID] == stream
		if isCurrent {
			delete(s.mcpStreams, clientSessionID)
		}
		s.mu.Unlock()
		if isCurrent && reqr != nil {
			reqr.UnregisterSession(clientSessionID)
		}
	}()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.Header().Set("Mcp-Session-Id", clientSessionID)
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	lifeCtx := s.lifecycleCtx()
	keepalive := time.NewTicker(mcpStreamKeepaliveInterval)
	defer keepalive.Stop()

	for {
		select {
		case <-streamCtx.Done():
			return
		case <-lifeCtx.Done():
			return
		case ev := <-stream.eventCh:
			if _, wErr := fmt.Fprint(w, session.FormatSSEFrame(ev.Event, ev.Data)); wErr != nil {
				return
			}
			flusher.Flush()
		case <-keepalive.C:
			if _, wErr := fmt.Fprint(w, ": keepalive\n\n"); wErr != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func (s *SSEProxy) handleMessage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	uCtx, err := s.authenticate(r)
	if err != nil {
		if errors.Is(err, ErrForbiddenAdminKeyOnIngress) {
			s.writeForbiddenIngressRole(w, r, err)
			return
		}
		s.writeUnauthorized(w, r)
		return
	}
	if uCtx != nil {
		r = r.WithContext(context.WithValue(r.Context(), filter.UserContextKey, uCtx))
	}
	if err := validateNoLegacyRoutingQuery(r); err != nil {
		s.writeRoutingError(w, r, err)
		return
	}

	clientSessionID, explicitSession, validSession := extractSessionID(r)
	if !validSession {
		http.Error(w, "Invalid session identifier", http.StatusBadRequest)
		return
	}

	body, ok := s.readRequestBody(w, r)
	if !ok {
		return
	}

	req, resp, isRequest, parseErr := mcp.ParseMessage(body)
	if parseErr != nil {
		s.writeParseError(w, parseErr)
		return
	}

	statefulSessionID := ""
	if explicitSession {
		statefulSessionID = clientSessionID
	} else if req != nil && req.Method == "initialize" {
		statefulSessionID = session.GenerateSessionID("sess")
	}

	traceID := extractTraceIDFromHeader(r)
	if traceID == "" && req != nil {
		traceID = req.ExtractTraceID()
	}

	userCtx := r.Context()
	if traceID != "" {
		userCtx = context.WithValue(userCtx, filter.TraceIDContextKey, traceID)
	}
	if statefulSessionID != "" {
		userCtx = context.WithValue(userCtx, filter.SessionIDContextKey, statefulSessionID)
	}
	r = r.WithContext(userCtx)

	if meta := middleware.GetRequestLogMeta(r.Context()); meta != nil {
		meta.SessionID = statefulSessionID
		meta.TraceID = traceID
	}

	keyAgent := ""
	ownerAPIKeyID := ""
	if uCtx != nil {
		ownerAPIKeyID = uCtx.APIKeyID
		if uCtx.AgentName != "" && uCtx.AgentName != "*" {
			keyAgent = strings.TrimSpace(uCtx.AgentName)
		}
	}

	transport, pathAgent, pathToolSource, _ := parseIngressPath(r.URL.Path)
	if pathAgent != "" && keyAgent != "" && !strings.EqualFold(keyAgent, pathAgent) {
		s.writeRoutingError(w, r, fmt.Errorf("AGENT_ACCESS_DENIED: API key is scoped to agent '%s', access to '%s' is forbidden", keyAgent, pathAgent))
		return
	}
	agentName := pathAgent
	if agentName == "" && keyAgent != "" {
		agentName = keyAgent
	}
	if meta := middleware.GetRequestLogMeta(r.Context()); meta != nil && agentName != "" {
		meta.AgentName = agentName
	}

	if !isSafeControlFree(agentName) || !isSafeControlFree(pathToolSource) {
		http.Error(w, "Invalid agent identifier", http.StatusBadRequest)
		return
	}

	coord := s.getCoordinator()
	s.mu.RLock()
	hc := s.httpClient
	s.mu.RUnlock()
	if hc != nil {
		if fwd := coord.Forwarder(); fwd != nil {
			fwd.SetHTTPClient(hc)
		}
	}

	directBinding, hasDirectSession := s.resolveSessionBinding(statefulSessionID)
	if hasDirectSession {
		if (agentName != "" && directBinding.agentName != "" && !strings.EqualFold(directBinding.agentName, agentName)) ||
			(directBinding.ownerAPIKeyID != "" && directBinding.ownerAPIKeyID != ownerAPIKeyID) {
			s.writeRoutingError(w, r, fmt.Errorf("SESSION_ACCESS_DENIED: session '%s' belongs to another profile or API key", statefulSessionID))
			return
		}
	}

	mgr := coord.SessionManager()
	repo := coord.AgentRepository()
	if agentName == "" && repo != nil {
		hasBridge := false
		if mgr != nil && statefulSessionID != "" {
			if br, ok := mgr.PeekBridge(statefulSessionID); ok && br != nil {
				if br.OwnerAPIKeyID != "" && br.OwnerAPIKeyID != ownerAPIKeyID {
					s.writeRoutingError(w, r, fmt.Errorf("SESSION_ACCESS_DENIED: session '%s' belongs to another profile or API key", statefulSessionID))
					return
				}
				br.Touch()
				hasBridge = true
			}
		}
		if !hasDirectSession && !hasBridge {
			s.writeRoutingError(w, r, fmt.Errorf("PROFILE_REQUIRED: wildcard API key requires an explicit profile in URL path: '/sse/{profile}' or '/mcp/{profile}'"))
			return
		}
	}

	var agentCfg *agent.RouteConfig
	if repo != nil && agentName != "" {
		agentCfg, err = repo.GetAgentConfig(agentName)
		if err != nil {
			s.writeRoutingError(w, r, err)
			return
		}
		if agentCfg != nil {
			if agentCfg.IsDirect() {
				if pathToolSource == "" && !(pathAgent == "" && hasDirectSession) {
					prefix := "mcp"
					if transport == "sse" {
						prefix = "sse"
					}
					s.writeRoutingError(w, r, fmt.Errorf("ROUTING_VIOLATION_DIRECT: Agent '%s' is configured in DIRECT mode. Please specify target MCP in path: '/%s/%s/{mcp_name}'", agentName, prefix, agentName))
					return
				}
				if pathToolSource != "" && agentCfg.FindProtocol(pathToolSource) == nil {
					s.writeRoutingError(w, r, agent.NewProtocolNotFoundError(agentName, pathToolSource))
					return
				}
			} else if pathToolSource != "" {
				s.writeRoutingError(w, r, agent.NewRoutingModeViolationError(agentName, "AGGREGATED", fmt.Sprintf("Access using single path: '/%s/%s'", transport, agentName)))
				return
			}
		}
	}

	if hasDirectSession {
		if directBinding.timestamp.IsZero() || time.Since(directBinding.timestamp) >= time.Minute {
			s.touchSessionBinding(statefulSessionID)
		}
		if agentName == "" && directBinding.agentName != "" {
			agentName = directBinding.agentName
		}
	}

	if directProto := cmp.Or(pathToolSource, directBinding.protocolID); directProto != "" {
		userCtx = session.WithDirectProtocol(userCtx, directProto)
	}

	if agentName != "" {
		userCtx = context.WithValue(userCtx, filter.AgentNameContextKey, agentName)
		r = r.WithContext(userCtx)
	}
	if meta := middleware.GetRequestLogMeta(r.Context()); meta != nil && meta.AgentName == "" && directBinding.agentName != "" {
		meta.AgentName = directBinding.agentName
	}

	// Intercept inbound client responses to server-initiated requests (e.g. elicitation/create)
	// strictly AFTER auth and session ownership verification and BEFORE GetOrCreateBridgeWithOwner
	// so crafted/late srv_* responses can never spawn bridges or cross tenant boundaries.
	if !isRequest && resp != nil {
		if _, isSrv := session.IsServerRequestID(resp.ID); isSrv {
			ownedActive := hasDirectSession
			if mcpStream, hasMCPStream := s.resolveMCPStream(statefulSessionID); hasMCPStream {
				if (mcpStream.ownerAPIKeyID != "" && mcpStream.ownerAPIKeyID != ownerAPIKeyID) ||
					(agentName != "" && mcpStream.agentName != "" && !strings.EqualFold(mcpStream.agentName, agentName)) {
					s.writeRoutingError(w, r, fmt.Errorf("SESSION_ACCESS_DENIED: session '%s' belongs to another profile or API key", statefulSessionID))
					return
				}
				ownedActive = true
			}
			if mgr != nil && statefulSessionID != "" {
				if br, ok := mgr.PeekBridge(statefulSessionID); ok && br != nil {
					if (br.OwnerAPIKeyID != "" && br.OwnerAPIKeyID != ownerAPIKeyID) ||
						(agentName != "" && br.AgentName != "" && !strings.EqualFold(br.AgentName, agentName)) {
						s.writeRoutingError(w, r, fmt.Errorf("SESSION_ACCESS_DENIED: session '%s' belongs to another profile or API key", statefulSessionID))
						return
					}
					br.Touch()
					ownedActive = true
				}
			}
			if ownedActive {
				if reqr := coord.ClientRequester(); reqr != nil && statefulSessionID != "" {
					_ = reqr.HandleResponse(statefulSessionID, resp)
				}
			}
			w.WriteHeader(http.StatusAccepted)
			return
		}
	}

	execSessionID := statefulSessionID
	if mgr != nil && agentName != "" {
		isDirect := agentCfg != nil && agentCfg.IsDirect()
		if !isDirect {
			if statefulSessionID != "" {
				if _, bErr := mgr.GetOrCreateBridgeWithOwner(s.lifecycleCtx(), agentName, statefulSessionID, ownerAPIKeyID, r.Header); bErr != nil {
					if errors.Is(bErr, session.ErrBridgeAgentMismatch) || errors.Is(bErr, session.ErrBridgeKeyMismatch) {
						s.writeRoutingError(w, r, fmt.Errorf("SESSION_ACCESS_DENIED: %w", bErr))
						return
					}
					slog.WarnContext(r.Context(), "Failed to prepare session bridge for incoming message",
						slog.String("agent", agentName),
						slog.String("session_id", statefulSessionID),
						slog.String("error", bErr.Error()),
					)
				}
			} else if req != nil && req.Method == "tools/call" {
				// Stateless single-shot tool call: create a request-scoped ephemeral bridge
				// so tools execute cleanly without leaking an idle bridge or fabricating session_id.
				ephemID := session.GenerateSessionID("ephem")
				if _, bErr := mgr.GetOrCreateBridgeWithOwner(s.lifecycleCtx(), agentName, ephemID, ownerAPIKeyID, r.Header); bErr == nil {
					execSessionID = ephemID
					defer mgr.RemoveBridge(ephemID)
				}
			}
		}
	}

	resolvedClientName := coord.ExecuteMessage(w, r, userCtx, execSessionID, agentName, body, req, s.resolveSessionTarget)

	if meta := middleware.GetRequestLogMeta(r.Context()); meta != nil && statefulSessionID != "" {
		effectiveAgent := agentName
		if effectiveAgent == "" && hasDirectSession {
			effectiveAgent = directBinding.agentName
		}
		if effectiveAgent == "" && mgr != nil {
			if br, ok := mgr.PeekBridge(statefulSessionID); ok && br != nil {
				effectiveAgent = br.AgentName
			}
		}
		if effectiveAgent != "" && meta.AgentName == "" {
			meta.AgentName = effectiveAgent
		}
		if resolvedClientName != "" {
			meta.ClientName = resolvedClientName
		}
	}
}
