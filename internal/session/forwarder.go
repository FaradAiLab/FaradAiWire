package session

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/filter"
	"github.com/FaradAiLab/FaradAiWire/internal/metrics"
	"github.com/FaradAiLab/FaradAiWire/internal/settings"
	"github.com/FaradAiLab/FaradAiWire/internal/transport"
	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

// UpstreamForwarder abstracts reverse-proxying of MCP requests and SSE streams to backend targets.
type UpstreamForwarder interface {
	ForwardMessage(w http.ResponseWriter, r *http.Request, userCtx context.Context, targetURL, targetSessionID, clientSessionID string, body []byte, reqID interface{}, authToken string)
	ForwardDirectSSE(w http.ResponseWriter, r *http.Request, targetURLStr string, onEndpoint func(sessionID, path string))
	ProcessOutgoingMessage(data, clientSessionID, targetURL string) string
	SetBackendPath(path string)
	BackendPath() string
	SetSessionBackendPath(sessionID, path string)
	SessionBackendPath(sessionID string) string
	SetPipeline(p *filter.Pipeline)
	SetCorrelationStore(store CorrelationStore)
	SetHTTPClient(client *http.Client)
}

// Forwarder manages upstream reverse proxying, credential injection, 10MB payload enforcement,
// and response filter pipeline execution for remote MCP endpoints.
type Forwarder struct {
	httpClient       *http.Client
	pipeline         *filter.Pipeline
	correlationStore CorrelationStore
	settingsCache    *settings.Cache
	mu               sync.RWMutex
	backendPath      string
	sessionPaths     map[string]string
}

// NewForwarder initializes a new upstream Forwarder.
func NewForwarder(httpClient *http.Client, pipeline *filter.Pipeline, cStore CorrelationStore) *Forwarder {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 0}
	}
	return &Forwarder{
		httpClient:       httpClient,
		pipeline:         pipeline,
		correlationStore: cStore,
		backendPath:      "/message",
		sessionPaths:     make(map[string]string),
	}
}

// SetPipeline updates the active security filter pipeline.
func (f *Forwarder) SetPipeline(p *filter.Pipeline) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pipeline = p
}

// SetCorrelationStore updates the active correlation store.
func (f *Forwarder) SetCorrelationStore(store CorrelationStore) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.correlationStore = store
}

// SetHTTPClient updates the underlying HTTP transport client.
func (f *Forwarder) SetHTTPClient(client *http.Client) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if client != nil {
		f.httpClient = client
	}
}

// SetSettingsCache binds the dynamic atomic operational settings cache.
func (f *Forwarder) SetSettingsCache(c *settings.Cache) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.settingsCache = c
}

func (f *Forwarder) getMaxPayloadBytes() int64 {
	f.mu.RLock()
	c := f.settingsCache
	f.mu.RUnlock()
	if c != nil {
		if s := c.Get(); s != nil && s.Limits.MaxPayloadBytes > 0 {
			return s.Limits.MaxPayloadBytes
		}
	}
	return 10 << 20 // Default 10MB
}

// SetBackendPath configures the target message path (e.g. "/message").
func (f *Forwarder) SetBackendPath(path string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.backendPath = strings.TrimSpace(path)
}

// BackendPath returns the currently configured backend message path.
func (f *Forwarder) BackendPath() string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.backendPath == "" {
		return "/message"
	}
	return f.backendPath
}

const maxSessionPaths = 4096

// SetSessionBackendPath associates a specific backend message path with a session.
func (f *Forwarder) SetSessionBackendPath(sessionID, path string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sessionPaths == nil {
		f.sessionPaths = make(map[string]string)
	}
	if _, exists := f.sessionPaths[sessionID]; !exists && len(f.sessionPaths) >= maxSessionPaths {
		for k := range f.sessionPaths {
			delete(f.sessionPaths, k)
			break
		}
	}
	f.sessionPaths[sessionID] = strings.TrimSpace(path)
}

// DeleteSessionBackendPath removes the cached backend path for a closed or evicted session.
func (f *Forwarder) DeleteSessionBackendPath(sessionID string) {
	if sessionID == "" {
		return
	}
	f.mu.Lock()
	delete(f.sessionPaths, sessionID)
	f.mu.Unlock()
}

func redactURLQueryForLog(rawURL string) string {
	if parsed, err := url.Parse(rawURL); err == nil {
		parsed.RawQuery = ""
		parsed.ForceQuery = false
		return parsed.Redacted()
	}
	if idx := strings.IndexByte(rawURL, '?'); idx >= 0 {
		return rawURL[:idx]
	}
	return rawURL
}

func parseSafeHTTPTarget(rawURL string) (*url.URL, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if scheme := strings.ToLower(parsed.Scheme); scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("%w: '%s'", transport.ErrSchemeNotAllowed, parsed.Scheme)
	}
	return parsed, nil
}

func (f *Forwarder) respondForwardFailure(
	w http.ResponseWriter,
	userCtx context.Context,
	clientSessionID string,
	reqID interface{},
	filterName, decision string,
	errCode int,
	errMsg string,
	notifStatus int,
) {
	if decision == filter.DecisionBlocked {
		metrics.Default().ObserveRequest(filter.DecisionBlocked, filter.AuditPhaseResponse, filterName, "")
	}
	if reqID != nil {
		errResp := mcp.NewErrorResponse(reqID, errCode, errMsg, nil)
		respBytes, _ := json.Marshal(errResp)
		f.logUpstreamFailure(userCtx, clientSessionID, reqID, filterName, decision, errCode, errMsg, respBytes)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(respBytes)
		return
	}
	f.logUpstreamFailure(userCtx, clientSessionID, nil, filterName, decision, errCode, errMsg, nil)
	http.Error(w, errMsg, notifStatus)
}

// SessionBackendPath returns the backend message path for the given session ID,
// falling back to the configured global default path if not specifically set.
func (f *Forwarder) SessionBackendPath(sessionID string) string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if sessionID != "" && f.sessionPaths != nil {
		if p, ok := f.sessionPaths[sessionID]; ok && p != "" {
			return p
		}
	}
	if f.backendPath == "" {
		return "/message"
	}
	return f.backendPath
}

// ForwardMessage forwards a POST message to the upstream MCP backend, enforcing 10MB payload
// ceilings, header sanitization, trace propagation, and response filter processing.
func (f *Forwarder) ForwardMessage(
	w http.ResponseWriter,
	r *http.Request,
	userCtx context.Context,
	targetURL, targetSessionID, clientSessionID string,
	body []byte,
	reqID interface{},
	authToken string,
) {
	backendBase, err := parseSafeHTTPTarget(targetURL)
	if err != nil {
		if errors.Is(err, transport.ErrSSRFBlocked) {
			errMsg := fmt.Sprintf("Outbound request blocked by SSRF egress policy: %v", err)
			slog.WarnContext(r.Context(), "Outbound request blocked by SSRF egress policy",
				slog.String("target_url", redactURLQueryForLog(targetURL)),
				slog.String("error", err.Error()),
			)
			f.respondForwardFailure(w, userCtx, clientSessionID, reqID, "ssrf_guard", filter.DecisionBlocked, mcp.ErrSSRFBlocked, errMsg, http.StatusForbidden)
			return
		}
		errMsg := fmt.Sprintf("Upstream MCP server unreachable: invalid target URL: %v", err)
		f.respondForwardFailure(w, userCtx, clientSessionID, reqID, "forwarder", filter.DecisionError, mcp.ErrInternalError, errMsg, http.StatusInternalServerError)
		return
	}

	backPath := f.SessionBackendPath(targetSessionID)
	if backPath == "/message" && clientSessionID != "" {
		backPath = f.SessionBackendPath(clientSessionID)
	}
	backendMessageURL := fmt.Sprintf("%s://%s%s", backendBase.Scheme, backendBase.Host, backPath)
	if targetSessionID != "" {
		backendMessageURL = backendMessageURL + "?sessionId=" + url.QueryEscape(targetSessionID)
	} else if r.URL.RawQuery != "" {
		backendMessageURL = backendMessageURL + "?" + r.URL.RawQuery
	}

	backReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, backendMessageURL, bytes.NewBuffer(body))
	if err != nil {
		safeErr := redactURLError(err)
		errMsg := fmt.Sprintf("Upstream MCP server unreachable: %v", safeErr)
		f.respondForwardFailure(w, userCtx, clientSessionID, reqID, "forwarder", filter.DecisionError, mcp.ErrInternalError, errMsg, http.StatusInternalServerError)
		return
	}

	sanitizedHeaders := SanitizeUpstreamHeaders(r.Header, authToken)
	for k, vv := range sanitizedHeaders {
		for _, v := range vv {
			backReq.Header.Add(k, v)
		}
	}

	traceID := ""
	if tVal := userCtx.Value(filter.TraceIDContextKey); tVal != nil {
		if t, ok := tVal.(string); ok {
			traceID = t
		}
	}
	if traceID != "" && backReq.Header.Get("X-Trace-ID") == "" {
		backReq.Header.Set("X-Trace-ID", traceID)
	}

	logURL := redactURLQueryForLog(backendMessageURL)
	slog.InfoContext(r.Context(), "Forwarding message to backend",
		slog.String("target_url", logURL),
		slog.String("client_session_id", clientSessionID),
		slog.String("trace_id", traceID),
		slog.Int("body_len", len(body)),
	)

	f.mu.RLock()
	client := f.httpClient
	f.mu.RUnlock()

	upStart := time.Now()
	resp, err := client.Do(backReq)
	metrics.Default().ObserveUpstreamDuration("sse", time.Since(upStart))
	if err != nil {
		safeErr := redactURLError(err)
		if errors.Is(safeErr, transport.ErrSSRFBlocked) {
			slog.WarnContext(r.Context(), "Outbound request blocked by SSRF egress policy",
				slog.String("target_url", logURL),
				slog.String("error", safeErr.Error()),
			)
			errMsg := fmt.Sprintf("Outbound request blocked by SSRF egress policy: %v", safeErr)
			f.respondForwardFailure(w, userCtx, clientSessionID, reqID, "ssrf_guard", filter.DecisionBlocked, mcp.ErrSSRFBlocked, errMsg, http.StatusForbidden)
			return
		}
		slog.WarnContext(r.Context(), "Upstream MCP server unreachable",
			slog.String("target_url", logURL),
			slog.String("error", safeErr.Error()),
		)
		errMsg := fmt.Sprintf("Upstream MCP server unreachable: %v", safeErr)
		f.respondForwardFailure(w, userCtx, clientSessionID, reqID, "forwarder", filter.DecisionError, mcp.ErrInternalError, errMsg, http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	maxUpstreamBytes := f.getMaxPayloadBytes()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamBytes+1))
	if err != nil {
		safeErr := redactURLError(err)
		errMsg := fmt.Sprintf("Upstream MCP server unreachable: read response error: %v", safeErr)
		f.respondForwardFailure(w, userCtx, clientSessionID, reqID, "forwarder", filter.DecisionError, mcp.ErrInternalError, errMsg, http.StatusInternalServerError)
		return
	}

	if int64(len(respBody)) > maxUpstreamBytes {
		slog.WarnContext(r.Context(), "Upstream backend response exceeded payload limit",
			slog.String("target_url", logURL),
			slog.Int("bytes_read", len(respBody)),
			slog.Int64("max_allowed", maxUpstreamBytes),
		)
		errMsg := fmt.Sprintf("upstream response exceeds %dMB limit", maxUpstreamBytes/(1024*1024))
		f.respondForwardFailure(w, userCtx, clientSessionID, reqID, "forwarder", filter.DecisionError, mcp.ErrInternalError, errMsg, http.StatusInternalServerError)
		return
	}

	const max5xxBodyPreview = 512
	isJSONResp := strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "application/json")
	if resp.StatusCode >= 500 && !isJSONResp && reqID != nil {
		snippet := respBody
		truncatedSuffix := ""
		if len(snippet) > max5xxBodyPreview {
			snippet = snippet[:max5xxBodyPreview]
			truncatedSuffix = "...(truncated)"
		}
		errMsg := fmt.Sprintf("Upstream MCP server unreachable: backend returned HTTP %d: %s%s", resp.StatusCode, string(snippet), truncatedSuffix)
		f.respondForwardFailure(w, userCtx, clientSessionID, reqID, "forwarder", filter.DecisionError, mcp.ErrInternalError, errMsg, http.StatusBadGateway)
		return
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		lookupID := reqID
		if lookupID == nil && len(respBody) > 0 && isJSONResp {
			if _, jr, isRequest, parseErr := mcp.ParseMessage(respBody); parseErr == nil && !isRequest && jr != nil && jr.ID != nil {
				lookupID = jr.ID
			}
		}
		f.logUpstreamFailure(userCtx, clientSessionID, lookupID, "forwarder", filter.DecisionError, mcp.ErrInternalError, fmt.Sprintf("Upstream MCP server returned HTTP %d", resp.StatusCode), respBody)
	}

	if len(respBody) > 0 && resp.StatusCode >= 200 && resp.StatusCode < 300 && isJSONResp {
		_, jsonResp, isRequest, parseErr := mcp.ParseMessage(respBody)
		if parseErr == nil && !isRequest && jsonResp != nil {
			var (
				toolName     string
				invocationID string
				traceID      string
			)
			f.mu.RLock()
			cStore := f.correlationStore
			pipeline := f.pipeline
			f.mu.RUnlock()

			if jsonResp.ID != nil && cStore != nil {
				reqIDStr := fmt.Sprintf("%v", jsonResp.ID)
				if pending, ok := cStore.GetAndRemove(NewCorrelationKey(clientSessionID, reqIDStr)); ok && pending != nil {
					toolName = pending.ToolName
					invocationID = pending.InvocationID
					traceID = pending.TraceID
				}
			}

			respCtx := userCtx
			if toolName != "" {
				respCtx = context.WithValue(respCtx, filter.ToolNameContextKey, toolName)
			}
			if invocationID != "" {
				respCtx = context.WithValue(respCtx, filter.InvocationIDContextKey, invocationID)
			}
			if traceID != "" {
				respCtx = context.WithValue(respCtx, filter.TraceIDContextKey, traceID)
			}

			if pipeline != nil {
				filteredResp, mcpErr := pipeline.ProcessResponse(respCtx, jsonResp)
				if mcpErr != nil {
					errResp := mcp.NewErrorResponse(jsonResp.ID, mcpErr.Code, mcpErr.Message, mcpErr.Data)
					respBody, _ = json.Marshal(errResp)
				} else {
					respBody, _ = json.Marshal(filteredResp)
				}
			}
		}
	}

	for k, vv := range resp.Header {
		if k != "Content-Length" {
			for _, v := range vv {
				w.Header().Add(k, v)
			}
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

// ForwardDirectSSE streams Server-Sent Events from an upstream backend directly to the client ResponseWriter.
func (f *Forwarder) ForwardDirectSSE(
	w http.ResponseWriter,
	r *http.Request,
	targetURLStr string,
	onEndpoint func(sessionID, path string),
) {
	backendURL, err := parseSafeHTTPTarget(targetURLStr)
	if err != nil {
		if errors.Is(err, transport.ErrSSRFBlocked) {
			metrics.Default().ObserveRequest(filter.DecisionBlocked, filter.AuditPhaseResponse, "ssrf_guard", "")
			http.Error(w, "Outbound request blocked by SSRF egress policy", http.StatusForbidden)
			return
		}
		http.Error(w, "Invalid target URL", http.StatusInternalServerError)
		return
	}

	clientSessionID := r.URL.Query().Get("sessionId")
	if clientSessionID == "" {
		clientSessionID = r.URL.Query().Get("session_id")
	}
	if clientSessionID == "" {
		clientSessionID = fmt.Sprintf("cl-%d-%x", time.Now().UnixNano(), time.Now().Nanosecond()%0xFFFF)
	}

	q := backendURL.Query()
	for k, vv := range r.URL.Query() {
		for _, v := range vv {
			q.Add(k, v)
		}
	}
	backendURL.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, backendURL.String(), nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	sanitizedHeaders := SanitizeUpstreamHeaders(r.Header, "")
	for k, vv := range sanitizedHeaders {
		for _, v := range vv {
			req.Header.Add(k, v)
		}
	}

	f.mu.RLock()
	client := f.httpClient
	f.mu.RUnlock()

	resp, err := client.Do(req)
	if err != nil {
		safeErr := redactURLError(err)
		if errors.Is(safeErr, transport.ErrSSRFBlocked) {
			metrics.Default().ObserveRequest(filter.DecisionBlocked, filter.AuditPhaseResponse, "ssrf_guard", "")
			slog.WarnContext(r.Context(), "Direct SSE upstream blocked by SSRF egress policy", slog.String("error", safeErr.Error()))
			http.Error(w, "Outbound request blocked by SSRF egress policy", http.StatusForbidden)
			return
		}
		// Detailed dial errors (resolved internal IP:port) stay in server logs only.
		slog.WarnContext(r.Context(), "Direct SSE upstream unreachable", slog.String("error", safeErr.Error()))
		http.Error(w, "Upstream MCP server unreachable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	reader := bufio.NewReader(resp.Body)
	flusher, _ := w.(http.Flusher)

	var eventName string
	var eventDataBuilder strings.Builder

	for {
		line, readErr := reader.ReadString('\n')
		if readErr != nil {
			break
		}

		line = strings.TrimSuffix(line, "\n")
		line = strings.TrimSuffix(line, "\r")

		if line == "" {
			f.flushEvent(w, flusher, r.Context(), eventName, eventDataBuilder.String(), &clientSessionID, r, targetURLStr, onEndpoint)
			eventName = ""
			eventDataBuilder.Reset()
			continue
		}

		if strings.HasPrefix(line, "event:") {
			eventName = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		} else if strings.HasPrefix(line, "data:") {
			dataVal := strings.TrimPrefix(line, "data:")
			if eventDataBuilder.Len() > 0 {
				eventDataBuilder.WriteString("\n")
			}
			eventDataBuilder.WriteString(strings.TrimSpace(dataVal))
		} else {
			_, _ = w.Write([]byte(line + "\n"))
			if flusher != nil {
				flusher.Flush()
			}
		}
	}
}

func (f *Forwarder) flushEvent(
	w io.Writer,
	flusher http.Flusher,
	ctx context.Context,
	eventName, data string,
	sessionID *string,
	r *http.Request,
	targetURL string,
	onEndpoint func(sessionID, path string),
) {
	if eventName == "endpoint" {
		cleanData := data
		if idx := strings.Index(data, "?"); idx != -1 {
			cleanData = data[:idx]
		}

		if idx := strings.Index(data, "?"); idx != -1 {
			qStr := data[idx:]
			if u, err := url.Parse(qStr); err == nil {
				realSessionID := u.Query().Get("session_id")
				if realSessionID == "" {
					realSessionID = u.Query().Get("sessionId")
				}
				if realSessionID != "" {
					*sessionID = realSessionID
					if cleanData != "" {
						f.SetSessionBackendPath(realSessionID, cleanData)
					}
					if onEndpoint != nil {
						onEndpoint(realSessionID, cleanData)
					}
				}
			}
		}

		routePrefix := strings.TrimRight(r.URL.Path, "/")
		if routePrefix == "" || routePrefix == "/sse" {
			routePrefix = ""
		}
		rewrittenData := fmt.Sprintf("%s/message%s", routePrefix, extractQueryString(data))
		_, _ = io.WriteString(w, FormatSSEFrame(eventName, rewrittenData))
	} else if eventName == "message" {
		sanitizedData := f.ProcessOutgoingMessage(data, *sessionID, targetURL)
		_, _ = io.WriteString(w, FormatSSEFrame(eventName, sanitizedData))
	} else {
		_, _ = io.WriteString(w, FormatSSEFrame(eventName, data))
	}

	if flusher != nil {
		flusher.Flush()
	}
}

// ProcessOutgoingMessage runs an outbound SSE message frame through the response filter pipeline
// using preserved request correlation metadata.
func (f *Forwarder) ProcessOutgoingMessage(data, clientSessionID, targetURL string) string {
	_, jsonResp, isRequest, err := mcp.ParseMessage([]byte(data))
	f.mu.RLock()
	pipeline := f.pipeline
	cStore := f.correlationStore
	f.mu.RUnlock()

	if err != nil || isRequest || jsonResp == nil || pipeline == nil {
		return data
	}

	reqIDStr := fmt.Sprintf("%v", jsonResp.ID)
	var pending *PendingRequest
	if cStore != nil {
		pending, _ = cStore.GetAndRemove(NewCorrelationKey(clientSessionID, reqIDStr))
	}

	userCtx := context.Background()
	if pending != nil && pending.Context != nil {
		userCtx = pending.Context
	}
	if err := userCtx.Err(); err != nil {
		return ""
	}
	if pending != nil {
		if pending.UserCtx != nil {
			userCtx = context.WithValue(userCtx, filter.UserContextKey, pending.UserCtx)
		}
		if pending.TraceID != "" {
			userCtx = context.WithValue(userCtx, filter.TraceIDContextKey, pending.TraceID)
		}
		if pending.InvocationID != "" {
			userCtx = context.WithValue(userCtx, filter.InvocationIDContextKey, pending.InvocationID)
		}
		if pending.ToolName != "" {
			userCtx = context.WithValue(userCtx, filter.ToolNameContextKey, pending.ToolName)
		}
		if pending.AgentName != "" {
			userCtx = context.WithValue(userCtx, filter.AgentNameContextKey, pending.AgentName)
		}
	}

	filteredResp, mcpErr := pipeline.ProcessResponse(userCtx, jsonResp)
	if mcpErr != nil {
		errResp := mcp.NewErrorResponse(jsonResp.ID, mcpErr.Code, mcpErr.Message, mcpErr.Data)
		respBytes, _ := json.Marshal(errResp)
		return string(respBytes)
	}

	respBytes, _ := json.Marshal(filteredResp)
	return string(respBytes)
}

func (f *Forwarder) logUpstreamFailure(ctx context.Context, clientSessionID string, reqID any, filterName, decision string, errCode int, errMsg string, respBytes []byte) {
	f.mu.RLock()
	pipeline := f.pipeline
	cStore := f.correlationStore
	f.mu.RUnlock()

	var invocationID, traceID, toolName, agentName string
	if reqID != nil && cStore != nil {
		if pending, ok := cStore.GetAndRemove(NewCorrelationKey(clientSessionID, fmt.Sprintf("%v", reqID))); ok && pending != nil {
			invocationID = pending.InvocationID
			traceID = pending.TraceID
			toolName = pending.ToolName
			agentName = pending.AgentName
		}
	}
	if pipeline == nil {
		return
	}
	if ctx != nil {
		if invocationID == "" {
			if v, ok := ctx.Value(filter.InvocationIDContextKey).(string); ok {
				invocationID = v
			}
		}
		if traceID == "" {
			if v, ok := ctx.Value(filter.TraceIDContextKey).(string); ok {
				traceID = v
			}
		}
		if agentName == "" {
			if v, ok := ctx.Value(filter.AgentNameContextKey).(string); ok {
				agentName = v
			}
		}
	}
	if invocationID == "" {
		return
	}
	if filterName == "" {
		filterName = "forwarder"
	}
	if decision == "" {
		decision = filter.DecisionError
	}
	pipeline.EmitResponseFailure(ctx, invocationID, traceID, agentName, toolName, filterName, decision, errMsg, respBytes, errCode)
}

func extractQueryString(urlStr string) string {
	idx := strings.Index(urlStr, "?")
	if idx != -1 {
		return urlStr[idx:]
	}
	return ""
}
