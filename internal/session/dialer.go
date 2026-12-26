package session

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/agent"
	"github.com/FaradAiLab/FaradAiWire/internal/protocol"
	"github.com/FaradAiLab/FaradAiWire/internal/settings"
	"github.com/FaradAiLab/FaradAiWire/internal/transport"
	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

// Dialer provides upstream MCP SSE connection establishment.
type Dialer interface {
	Dial(ctx context.Context, proto agent.ProtocolConfig, eventCh chan<- SSEEvent, clientSessionID string, headers http.Header) *UpstreamSession
}

// UpstreamListChangedCallback is notified internally when an upstream MCP server emits
// notifications/{tools,prompts,resources}/list_changed (suppressed from clients).
type UpstreamListChangedCallback func(protocolID, protocolName, method string)

// HTTPDialer implements Dialer using an HTTP client.
type HTTPDialer struct {
	client                *http.Client
	dialTimeout           time.Duration
	onUpstreamListChanged UpstreamListChangedCallback
}

// SetOnUpstreamListChanged binds an internal hook invoked when upstream list_changed is suppressed.
func (d *HTTPDialer) SetOnUpstreamListChanged(cb UpstreamListChangedCallback) {
	d.onUpstreamListChanged = cb
}

// NewHTTPDialer creates a new HTTPDialer.
func NewHTTPDialer(client *http.Client, dialTimeout time.Duration) *HTTPDialer {
	if client == nil {
		client = &http.Client{Timeout: 0}
	}
	if dialTimeout <= 0 {
		dialTimeout = 500 * time.Millisecond
	}
	return &HTTPDialer{
		client:      client,
		dialTimeout: dialTimeout,
	}
}

// Dial connects to the upstream MCP SSE endpoint and spawns a stream consumer.
func (d *HTTPDialer) Dial(parentCtx context.Context, proto agent.ProtocolConfig, eventCh chan<- SSEEvent, clientSessionID string, headers http.Header) *UpstreamSession {
	upSess := &UpstreamSession{
		ProtocolID:   proto.ID,
		ProtocolName: proto.Name,
		URLOrCommand: proto.URLOrCommand,
		Type:         proto.Type,
		TargetScope:  proto.TargetScope,
		AuthToken:    proto.AuthToken,
		Headers:      proto.Headers,
		Status:       "CONNECTING",
		LastPing:     time.Now(),
	}

	backendURL, err := url.Parse(proto.URLOrCommand)
	if err != nil {
		upSess.SetLastDialError(err)
		upSess.SetStatus("DEGRADED")
		slog.Error("Invalid upstream URL",
			slog.String("protocol", proto.Name),
			slog.String("url", redactURLQueryForLog(proto.URLOrCommand)),
			slog.String("error", err.Error()),
		)
		return upSess
	}
	if scheme := strings.ToLower(backendURL.Scheme); scheme != "http" && scheme != "https" {
		schemeErr := fmt.Errorf("%w: '%s'", transport.ErrSchemeNotAllowed, backendURL.Scheme)
		upSess.SetLastDialError(schemeErr)
		upSess.SetStatus("DEGRADED")
		slog.Warn("Blocked upstream URL scheme",
			slog.String("protocol", proto.Name),
			slog.String("url", redactURLQueryForLog(proto.URLOrCommand)),
			slog.String("error", schemeErr.Error()),
		)
		return upSess
	}

	streamCtx, streamCancel := context.WithCancel(parentCtx)
	upSess.Cancel = streamCancel

	req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, backendURL.String(), nil)
	if err != nil {
		streamCancel()
		upSess.SetStatus("DEGRADED")
		slog.Error("Failed to build upstream request",
			slog.String("protocol", proto.Name),
			slog.String("error", err.Error()),
		)
		return upSess
	}

	sanitizedHeaders := SanitizeUpstreamHeadersWithCustom(headers, proto.AuthToken, proto.Headers)
	for k, vv := range sanitizedHeaders {
		for _, v := range vv {
			req.Header.Add(k, v)
		}
	}

	type dialResult struct {
		resp *http.Response
		err  error
	}
	dialResCh := make(chan dialResult, 1)

	go func() {
		resp, reqErr := d.client.Do(req)
		dialResCh <- dialResult{resp: resp, err: reqErr}
	}()

	var resp *http.Response
	select {
	case <-time.After(d.dialTimeout):
		streamCancel()
		upSess.SetStatus("DEGRADED")
		slog.Warn("Upstream dial timed out",
			slog.String("protocol", proto.Name),
			slog.String("url", redactURLQueryForLog(proto.URLOrCommand)),
			slog.Duration("timeout", d.dialTimeout),
		)
		return upSess
	case <-streamCtx.Done():
		streamCancel()
		upSess.SetStatus("CLOSED")
		return upSess
	case res := <-dialResCh:
		if res.err != nil {
			streamCancel()
			safeErr := redactURLError(res.err)
			upSess.SetLastDialError(safeErr)
			upSess.SetStatus("DEGRADED")
			slog.Warn("Failed to dial upstream protocol",
				slog.String("protocol", proto.Name),
				slog.String("url", redactURLQueryForLog(proto.URLOrCommand)),
				slog.String("error", safeErr.Error()),
			)
			return upSess
		}
		resp = res.resp
	}

	upSess.SetLastDialStatusCode(resp.StatusCode)

	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		streamCancel()
		upSess.SetStatus("DEGRADED")
		slog.Warn("Upstream protocol returned non-200 status",
			slog.String("protocol", proto.Name),
			slog.Int("status", resp.StatusCode),
		)
		return upSess
	}

	upSess.SetStatus("READY")

	endpointDone := make(chan struct{})
	var endpointOnce sync.Once

	// Close resp.Body promptly when context is canceled to unblock reader
	go func() {
		<-streamCtx.Done()
		_ = resp.Body.Close()
	}()

	// Read SSE stream in background goroutine
	go func() {
		defer resp.Body.Close()
		defer streamCancel()
		defer upSess.SetStatus("CLOSED")
		defer endpointOnce.Do(func() { close(endpointDone) })

		reader := bufio.NewReader(resp.Body)
		var eventName string
		var eventDataBuilder strings.Builder

		for {
			select {
			case <-streamCtx.Done():
				return
			default:
			}

			line, rErr := reader.ReadString('\n')
			if rErr != nil {
				if rErr != io.EOF && streamCtx.Err() == nil {
					slog.Debug("Stream closed for protocol",
						slog.String("protocol", proto.Name),
						slog.String("error", rErr.Error()),
					)
				}
				return
			}

			line = strings.TrimSuffix(line, "\n")
			line = strings.TrimSuffix(line, "\r")

			if line == "" {
				// End of event packet
				if eventName != "" || eventDataBuilder.Len() > 0 {
					data := eventDataBuilder.String()
					if eventName == "endpoint" {
						// Intercept backend endpoint event to record upstream session details
						upSess.SetStatus("READY")
						msgPath := strings.TrimSpace(data)
						upSess.SetBackendMessageURL(msgPath)

						if u, parseErr := url.Parse(msgPath); parseErr == nil {
							sid := u.Query().Get("sessionId")
							if sid == "" {
								sid = u.Query().Get("session_id")
							}
							if sid != "" {
								upSess.SetBackendSessionID(sid)
							}
						}
						endpointOnce.Do(func() { close(endpointDone) })
					} else {
						// ARCH-102: Suppress raw upstream list_changed notifications so active sessions
						// remain pinned to v1 until an operator-approved cutover broadcasts list_changed.
						if method, suppressed := detectSuppressedListChangedNotification(data); suppressed {
							if d.onUpstreamListChanged != nil {
								d.onUpstreamListChanged(proto.ID, proto.Name, method)
							}
						} else {
							// Forward downstream
							select {
							case eventCh <- SSEEvent{
								Event:        eventName,
								Data:         data,
								ProtocolName: proto.Name,
							}:
							case <-streamCtx.Done():
								return
							}
						}
					}
				}
				eventName = ""
				eventDataBuilder.Reset()
				continue
			}

			if strings.HasPrefix(line, ":") {
				// SSE comment / heartbeat
				upSess.mu.Lock()
				upSess.LastPing = time.Now()
				upSess.mu.Unlock()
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
			}
		}
	}()

	select {
	case <-endpointDone:
	case <-time.After(d.dialTimeout):
	}

	return upSess
}

// BuildTargetMessageURL constructs the fully-qualified backend POST URL for a tool call.
func BuildTargetMessageURL(protoURL, backendMsgPath string) (string, error) {
	if backendMsgPath == "" {
		backendMsgPath = "/message"
	}

	base, err := url.Parse(protoURL)
	if err != nil {
		return "", fmt.Errorf("invalid proto base URL '%s': %w", protoURL, err)
	}

	if strings.HasPrefix(backendMsgPath, "http://") || strings.HasPrefix(backendMsgPath, "https://") {
		return backendMsgPath, nil
	}

	rel, err := url.Parse(backendMsgPath)
	if err != nil {
		return "", fmt.Errorf("invalid backend msg path '%s': %w", backendMsgPath, err)
	}

	return base.ResolveReference(rel).String(), nil
}

// StdioDialer establishes and manages local stdio subprocess MCP backends.
type StdioDialer struct {
	mu                    sync.RWMutex
	settingsCache         *settings.Cache
	onUpstreamListChanged UpstreamListChangedCallback
}

// SetOnUpstreamListChanged binds an internal hook invoked when stdio upstream list_changed is suppressed.
func (d *StdioDialer) SetOnUpstreamListChanged(cb UpstreamListChangedCallback) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.onUpstreamListChanged = cb
}

func isSuppressedListChangedMethod(method string) bool {
	switch strings.TrimSpace(method) {
	case "notifications/tools/list_changed",
		"notifications/prompts/list_changed",
		"notifications/resources/list_changed":
		return true
	default:
		return false
	}
}

func detectSuppressedListChangedNotification(rawJSON string) (string, bool) {
	if !strings.Contains(rawJSON, "list_changed") {
		return "", false
	}
	var env struct {
		Method string `json:"method"`
	}
	if err := json.Unmarshal([]byte(rawJSON), &env); err != nil {
		return "", false
	}
	if isSuppressedListChangedMethod(env.Method) {
		return env.Method, true
	}
	return "", false
}

// InitializeStdioSession performs the mandatory MCP initialize ("2025-06-18") +
// notifications/initialized handshake on a freshly spawned stdio UpstreamSession so strict MCP
// servers (FastMCP, official TS SDK) accept cut-over tools/call requests immediately.
func InitializeStdioSession(ctx context.Context, upSess *UpstreamSession, timeout time.Duration) error {
	if upSess == nil || !upSess.IsStdio() || !upSess.IsHealthy() {
		return nil
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	initCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	initParams, _ := json.Marshal(map[string]interface{}{
		"protocolVersion": "2025-06-18",
		"capabilities":    map[string]interface{}{},
		"clientInfo": map[string]interface{}{
			"name":    "faradaiwire-cutover",
			"version": "1.0.0",
		},
	})
	initReq := &mcp.Request{
		JSONRPC: "2.0",
		ID:      "faradaiwire-init-1",
		Method:  "initialize",
		Params:  initParams,
	}
	resp, err := upSess.CallTool(initCtx, initReq)
	if err != nil {
		return fmt.Errorf("stdio initialize handshake failed: %w", err)
	}
	if resp != nil && resp.Error != nil {
		return fmt.Errorf("stdio initialize returned error %d: %s", resp.Error.Code, resp.Error.Message)
	}
	notifBytes, _ := json.Marshal(&mcp.Request{
		JSONRPC: "2.0",
		Method:  "notifications/initialized",
	})
	if err := upSess.SendNotification(notifBytes); err != nil {
		return fmt.Errorf("stdio notifications/initialized failed: %w", err)
	}
	return nil
}

// NewStdioDialer creates a new StdioDialer.
func NewStdioDialer() *StdioDialer {
	return &StdioDialer{}
}

// SetSettingsCache binds the dynamic atomic operational settings cache.
func (d *StdioDialer) SetSettingsCache(c *settings.Cache) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.settingsCache = c
}

func (d *StdioDialer) getSettingsCache() *settings.Cache {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.settingsCache
}

func (d *StdioDialer) getMaxScannerBufferBytes() int {
	if c := d.getSettingsCache(); c != nil {
		if active := c.Get(); active != nil && active.Limits.MaxScannerBufferMB > 0 {
			return active.Limits.MaxScannerBufferMB * 1024 * 1024
		}
	}
	return 10 * 1024 * 1024
}

// Dial spawns the configured local command and attaches stdin/stdout pipes for JSON-RPC communication.
func (d *StdioDialer) Dial(parentCtx context.Context, proto agent.ProtocolConfig, eventCh chan<- SSEEvent, clientSessionID string, headers http.Header) *UpstreamSession {
	upSess := &UpstreamSession{
		ProtocolID:   proto.ID,
		ProtocolName: proto.Name,
		URLOrCommand: proto.URLOrCommand,
		Type:         "stdio",
		TargetScope:  proto.TargetScope,
		AuthToken:    proto.AuthToken,
		Status:       "CONNECTING",
		LastPing:     time.Now(),
		pendingCalls:  make(map[string]chan *mcp.Response),
		procExitCh:    make(chan struct{}),
		settingsCache: d.getSettingsCache(),
	}

	command := proto.GetCommand()
	if strings.TrimSpace(command) == "" {
		upSess.SetStatus("DEGRADED")
		upSess.procExitOnce.Do(func() { close(upSess.procExitCh) })
		slog.Error("Empty command for stdio protocol", slog.String("protocol", proto.Name))
		return upSess
	}

	args := proto.Args
	if len(args) == 0 {
		fields := strings.Fields(command)
		if len(fields) > 1 {
			command = fields[0]
			args = fields[1:]
		}
	}

	// ARCH-105: Pre-launch SHA-256 verification for staged local binaries/scripts (fail-closed).
	if strings.EqualFold(proto.ArtifactKind, "local") && strings.TrimSpace(proto.ArtifactDigest) != "" {
		if err := verifyLocalArtifactSHA256(command, proto.ArtifactDigest); err != nil {
			upSess.SetLastDialError(err)
			upSess.SetStatus("DEGRADED")
			upSess.procExitOnce.Do(func() { close(upSess.procExitCh) })
			slog.Error("Staged local stdio artifact failed pre-launch SHA-256 verification",
				slog.String("protocol", proto.Name),
				slog.String("command", command),
				slog.String("error", err.Error()),
			)
			return upSess
		}
	}

	procCtx, procCancel := context.WithCancel(parentCtx)
	upSess.Cancel = procCancel

	cmd := exec.CommandContext(procCtx, command, args...)
	setProcessGroup(cmd)
	setCommandCancel(cmd)
	cmd.Env = BuildOfflineLauncherEnv(proto.ArtifactKind, proto.Env, false)

	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		procCancel()
		upSess.SetStatus("DEGRADED")
		upSess.procExitOnce.Do(func() { close(upSess.procExitCh) })
		slog.Error("Failed to create stdin pipe for stdio protocol",
			slog.String("protocol", proto.Name),
			slog.String("error", err.Error()),
		)
		return upSess
	}

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		procCancel()
		_ = stdinPipe.Close()
		upSess.SetStatus("DEGRADED")
		upSess.procExitOnce.Do(func() { close(upSess.procExitCh) })
		slog.Error("Failed to create stdout pipe for stdio protocol",
			slog.String("protocol", proto.Name),
			slog.String("error", err.Error()),
		)
		return upSess
	}

	stderrWriter := newBoundedStderrWriter(proto.Name, proto.Env)
	stdoutRedactor := protocol.NewLineRedactor(proto.Env)
	cmd.Stderr = stderrWriter
	cmd.WaitDelay = 2 * time.Second

	if err := cmd.Start(); err != nil {
		procCancel()
		_ = stdinPipe.Close()
		stderrWriter.Flush()
		upSess.SetStatus("DEGRADED")
		upSess.procExitOnce.Do(func() { close(upSess.procExitCh) })
		attrs := []any{
			slog.String("protocol", proto.Name),
			slog.String("command", command),
			slog.String("error", err.Error()),
		}
		if tail := stderrWriter.Tail(); len(tail) > 0 {
			attrs = append(attrs, slog.String("stderr_tail", strings.Join(tail, "\n")))
		}
		slog.Error("Failed to start stdio subprocess", attrs...)
		return upSess
	}

	upSess.cmd = cmd
	upSess.stdin = stdinPipe
	upSess.SetStatus("READY")

	slog.Info("Started local stdio MCP subprocess",
		slog.String("protocol", proto.Name),
		slog.String("command", command),
		slog.Int("pid", cmd.Process.Pid),
	)

	// Background reader for stdout JSON-RPC messages
	go func() {
		defer func() {
			_ = stdinPipe.Close()
			waitErr := cmd.Wait()
			stderrWriter.Flush()
			if waitErr != nil && procCtx.Err() == nil {
				if tail := stderrWriter.Tail(); len(tail) > 0 {
					slog.Warn("Stdio subprocess exited with stderr diagnostics",
						slog.String("protocol", proto.Name),
						slog.Int("lines", len(tail)),
						slog.String("stderr_tail", strings.Join(tail, "\n")),
					)
				}
			}
			// Drain and close all pending calls to wake up any blocked callers immediately
			upSess.pendingCallsMu.Lock()
			for reqID, ch := range upSess.pendingCalls {
				if ch != nil {
					close(ch)
				}
				delete(upSess.pendingCalls, reqID)
			}
			upSess.pendingCallsMu.Unlock()

			upSess.markClosedOnExit()
			procCancel()

			// Signal process exit last so callers awaiting ProcExitCh / Close() observe all
			// reader-goroutine state transitions as already completed.
			if upSess.procExitCh != nil {
				upSess.procExitOnce.Do(func() {
					close(upSess.procExitCh)
				})
			}
		}()

		scanner := bufio.NewScanner(stdoutPipe)
		buf := make([]byte, 64*1024)
		scanner.Buffer(buf, d.getMaxScannerBufferBytes())

		for scanner.Scan() {
			lineBytes := bytes.TrimSpace(scanner.Bytes())
			if len(lineBytes) == 0 {
				continue
			}

			upSess.mu.Lock()
			upSess.LastPing = time.Now()
			upSess.mu.Unlock()

			req, resp, isRequest, err := mcp.ParseMessage(lineBytes)
			if err != nil {
				slog.Debug("Failed to parse line from stdio subprocess",
					slog.String("protocol", proto.Name),
					slog.String("line", redactAndTruncateLogLine(stdoutRedactor, lineBytes)),
					slog.String("error", err.Error()),
				)
				continue
			}

			if !isRequest && resp != nil {
				reqIDStr := fmt.Sprintf("%v", resp.ID)
				upSess.pendingCallsMu.Lock()
				ch, ok := upSess.pendingCalls[reqIDStr]
				upSess.pendingCallsMu.Unlock()

				if ok && ch != nil {
					select {
					case ch <- resp:
					default:
					}
				}
			} else if isRequest && req != nil && eventCh != nil {
				// ARCH-102: Suppress raw upstream list_changed notifications from stdio children.
				if isSuppressedListChangedMethod(req.Method) {
					if d.onUpstreamListChanged != nil {
						d.onUpstreamListChanged(proto.ID, proto.Name, req.Method)
					}
					continue
				}
				// Server notification from stdio subprocess
				select {
				case eventCh <- SSEEvent{
					Event:        "message",
					Data:         string(lineBytes),
					ProtocolName: proto.Name,
				}:
				case <-procCtx.Done():
					return
				}
			}
		}

		if err := scanner.Err(); err != nil && procCtx.Err() == nil {
			slog.Warn("Stdio scanner error",
				slog.String("protocol", proto.Name),
				slog.String("error", err.Error()),
			)
		}
	}()

	return upSess
}

// StreamableHTTPDialer establishes lightweight Streamable HTTP sessions without long-lived SSE connections.
// It validates the upstream URL, applies credential injection, and marks the session READY immediately.
type StreamableHTTPDialer struct{}

// NewStreamableHTTPDialer creates a new StreamableHTTPDialer.
func NewStreamableHTTPDialer() *StreamableHTTPDialer {
	return &StreamableHTTPDialer{}
}

// Dial creates a lightweight UpstreamSession for Streamable HTTP protocols.
// No long-lived SSE connection is established — tool calls are dispatched as direct JSON-RPC POSTs.
func (d *StreamableHTTPDialer) Dial(parentCtx context.Context, proto agent.ProtocolConfig, eventCh chan<- SSEEvent, clientSessionID string, headers http.Header) *UpstreamSession {
	upSess := &UpstreamSession{
		ProtocolID:   proto.ID,
		ProtocolName: proto.Name,
		URLOrCommand: proto.URLOrCommand,
		Type:         proto.Type,
		TargetScope:  proto.TargetScope,
		AuthToken:    proto.AuthToken,
		Headers:      proto.Headers,
		Status:       "CONNECTING",
		LastPing:     time.Now(),
	}

	parsed, err := url.Parse(proto.URLOrCommand)
	if err != nil || (strings.ToLower(parsed.Scheme) != "http" && strings.ToLower(parsed.Scheme) != "https") || parsed.Host == "" {
		if err != nil {
			upSess.SetLastDialError(err)
		} else if scheme := strings.ToLower(parsed.Scheme); scheme != "http" && scheme != "https" {
			upSess.SetLastDialError(fmt.Errorf("%w: '%s'", transport.ErrSchemeNotAllowed, parsed.Scheme))
		} else {
			upSess.SetLastDialError(transport.ErrEmptyHost)
		}
		upSess.SetStatus("DEGRADED")
		slog.Error("Invalid upstream URL for Streamable HTTP",
			slog.String("protocol", proto.Name),
			slog.String("url", redactURLQueryForLog(proto.URLOrCommand)),
			slog.Any("error", upSess.LastDialError()),
		)
		return upSess
	}

	sessCtx, sessCancel := context.WithCancel(parentCtx)
	upSess.Cancel = sessCancel

	// No long-lived connection — immediately mark READY.
	// Tool calls are dispatched as direct JSON-RPC POSTs via CallToolHTTP.
	upSess.SetStatus("READY")
	slog.Info("Streamable HTTP session established (stateless)",
		slog.String("protocol", proto.Name),
		slog.String("url", redactURLQueryForLog(proto.URLOrCommand)),
	)

	// Background context watcher to mark session closed when parent context is done
	go func() {
		<-sessCtx.Done()
		upSess.SetStatus("CLOSED")
	}()

	return upSess
}

// CompositeDialer multiplexes between HTTPDialer, StdioDialer, and StreamableHTTPDialer based on protocol type.
type CompositeDialer struct {
	httpDialer           Dialer
	stdioDialer          Dialer
	streamableHTTPDialer Dialer
	stdioDisabled        atomic.Bool
}

// SetStdioAllowed configures whether local stdio subprocess execution is permitted by CompositeDialer.
func (d *CompositeDialer) SetStdioAllowed(allowed bool) {
	if d == nil {
		return
	}
	d.stdioDisabled.Store(!allowed)
}

// SetSettingsCache forwards the operational settings cache to child dialers that support it.
func (d *CompositeDialer) SetSettingsCache(c *settings.Cache) {
	if d == nil {
		return
	}
	if sd, ok := d.stdioDialer.(*StdioDialer); ok && sd != nil {
		sd.SetSettingsCache(c)
	}
}

// IsStdioAllowed reports whether CompositeDialer permits stdio subprocess dialing.
func (d *CompositeDialer) IsStdioAllowed() bool {
	if d == nil {
		return true
	}
	return !d.stdioDisabled.Load()
}

// NewCompositeDialer creates a new CompositeDialer.
func NewCompositeDialer(httpDialer Dialer, stdioDialer Dialer) *CompositeDialer {
	if httpDialer == nil {
		httpDialer = NewHTTPDialer(nil, 500*time.Millisecond)
	}
	if stdioDialer == nil {
		stdioDialer = NewStdioDialer()
	}
	return &CompositeDialer{
		httpDialer:           httpDialer,
		stdioDialer:          stdioDialer,
		streamableHTTPDialer: NewStreamableHTTPDialer(),
	}
}

// NewCompositeDialerWithStreamable creates a CompositeDialer with an explicit Streamable HTTP dialer.
func NewCompositeDialerWithStreamable(httpDialer, stdioDialer, streamableHTTPDialer Dialer) *CompositeDialer {
	cd := NewCompositeDialer(httpDialer, stdioDialer)
	if streamableHTTPDialer != nil {
		cd.streamableHTTPDialer = streamableHTTPDialer
	}
	return cd
}

// Dial routes connection establishment to the appropriate dialer.
func (d *CompositeDialer) Dial(ctx context.Context, proto agent.ProtocolConfig, eventCh chan<- SSEEvent, clientSessionID string, headers http.Header) *UpstreamSession {
	if proto.IsStdio() || (strings.TrimSpace(proto.Type) == "" && strings.TrimSpace(proto.Command) != "") {
		if !d.IsStdioAllowed() {
			slog.Warn("Blocked stdio MCP protocol dial because allow_stdio=false",
				slog.String("protocol", proto.Name),
				slog.String("protocol_id", proto.ID),
			)
			return &UpstreamSession{
				ProtocolID:   proto.ID,
				ProtocolName: proto.Name,
				URLOrCommand: proto.URLOrCommand,
				Type:         "stdio",
				TargetScope:  proto.TargetScope,
				Status:       "DEGRADED",
				LastPing:     time.Now(),
			}
		}
		return d.stdioDialer.Dial(ctx, proto, eventCh, clientSessionID, headers)
	}
	if proto.IsStreamableHTTP() {
		return d.streamableHTTPDialer.Dial(ctx, proto, eventCh, clientSessionID, headers)
	}
	upSess := d.httpDialer.Dial(ctx, proto, eventCh, clientSessionID, headers)
	if upSess != nil && upSess.GetStatus() == "DEGRADED" && d.streamableHTTPDialer != nil {
		// Adaptive Remote Transport Fallback (ADR-0046):
		// If SSE dial resulted in DEGRADED due to HTTP 405 Method Not Allowed (server only accepts POST for JSON-RPC),
		// attempt transparent fallback to Streamable HTTP transport.
		// Never fall back if the remote server was unreachable, connection refused, or timed out.
		if upSess.LastDialStatusCode() == http.StatusMethodNotAllowed {
			slog.Info("SSE dial degraded (HTTP 405); attempting Adaptive Remote Transport fallback to Streamable HTTP",
				slog.String("protocol", proto.Name),
				slog.String("url", proto.URLOrCommand),
			)
			fallbackSess := d.streamableHTTPDialer.Dial(ctx, proto, eventCh, clientSessionID, headers)
			if fallbackSess != nil && fallbackSess.GetStatus() == "READY" {
				slog.Info("Adaptive Remote Transport fallback succeeded (upgraded to Streamable HTTP)",
					slog.String("protocol", proto.Name),
				)
				return fallbackSess
			}
		}
	}
	return upSess
}

// BuildSafeSubprocessEnv constructs a minimal, sanitized execution environment
// for child stdio MCP processes. It eliminates host secret leakage (such as API_KEY,
// ADMIN_API_KEY, AGENT_API_KEY, FARADAI_WIRE_HMAC_SECRET, and host cloud credentials) by strictly whitelisting
// standard runtime fundamentals and appending caller-specified protocol overrides.
// When expandHostRefs is true, explicit ${VAR} references inside protoEnv values are resolved from the host environment.
func BuildSafeSubprocessEnv(protoEnv []string, expandHostRefs bool) []string {
	var baseKeys []string
	if runtime.GOOS == "windows" {
		baseKeys = []string{
			"PATH", "Path", "SYSTEMROOT", "SystemRoot", "WINDIR", "windir",
			"USERPROFILE", "USERNAME", "HOMEDRIVE", "HOMEPATH",
			"LOCALAPPDATA", "APPDATA", "TEMP", "TMP", "COMSPEC",
		}
	} else {
		baseKeys = []string{
			"PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "SHELL",
		}
	}

	safeEnv := make([]string, 0, len(baseKeys)+len(protoEnv)+2)
	seen := make(map[string]struct{}, len(baseKeys))

	for _, k := range baseKeys {
		if v, ok := os.LookupEnv(k); ok && v != "" {
			safeEnv = append(safeEnv, k+"="+v)
			seen[k] = struct{}{}
		}
	}

	// Guarantee TMPDIR / TEMP exists if not already present in the environment
	if _, ok := seen["TMPDIR"]; !ok && runtime.GOOS != "windows" {
		safeEnv = append(safeEnv, "TMPDIR="+os.TempDir())
	}
	if _, ok := seen["TEMP"]; !ok && runtime.GOOS == "windows" {
		safeEnv = append(safeEnv, "TEMP="+os.TempDir())
	}

	// Forward standard Go test helper process flags if present
	for _, testKey := range []string{"GO_WANT_HELPER_PROCESS", "MOCK_MODE"} {
		if v, ok := os.LookupEnv(testKey); ok && v != "" {
			safeEnv = append(safeEnv, testKey+"="+v)
		}
	}

	// Append caller-specified protocol environment overrides (stripping dangerous loader injection vars)
	for _, env := range protoEnv {
		trimmed := strings.TrimSpace(env)
		if trimmed == "" {
			continue
		}
		if k, v, ok := strings.Cut(trimmed, "="); ok {
			if isDangerousLoaderEnvVar(k) {
				slog.Warn("Stripped dangerous loader environment variable from stdio subprocess",
					slog.String("var", k),
				)
				continue
			}
			if expandHostRefs {
				trimmed = k + "=" + expandBracedHostRefs(v)
			}
		}
		safeEnv = append(safeEnv, trimmed)
	}

	return safeEnv
}

// dangerousLoaderEnvVars are stripped unconditionally from stdio subprocess environments
// to prevent runtime code injection via Node/Python/dynamic-linker hooks.
var dangerousLoaderEnvVars = map[string]struct{}{
	"NODE_OPTIONS":          {},
	"LD_PRELOAD":            {},
	"DYLD_INSERT_LIBRARIES": {},
	"PYTHONPATH":            {},
}

func isDangerousLoaderEnvVar(name string) bool {
	_, blocked := dangerousLoaderEnvVars[strings.ToUpper(strings.TrimSpace(name))]
	return blocked
}

// BuildOfflineLauncherEnv builds a sanitized, offline-hardened subprocess environment for staged
// stdio revisions:
//   - Always strips NODE_OPTIONS, LD_PRELOAD, DYLD_INSERT_LIBRARIES, PYTHONPATH
//   - For pypi: forces PYTHONNOUSERSITE=1, PYTHONDONTWRITEBYTECODE=1, PYTHONSAFEPATH=1, UV_OFFLINE=1,
//     UV_NO_SYNC=1, UV_NO_BUILD=1, UV_NO_CONFIG=1, UV_PYTHON_DOWNLOADS=never
//   - For npm: ensures NODE_OPTIONS is unset and zero NODE_PATH reliance is required
func BuildOfflineLauncherEnv(artifactKind string, protoEnv []string, expandHostRefs bool) []string {
	env := BuildSafeSubprocessEnv(protoEnv, expandHostRefs)
	if strings.EqualFold(strings.TrimSpace(artifactKind), "pypi") {
		env = append(env,
			"PYTHONNOUSERSITE=1",
			"PYTHONDONTWRITEBYTECODE=1",
			"PYTHONSAFEPATH=1",
			"UV_OFFLINE=1",
			"UV_NO_SYNC=1",
			"UV_NO_BUILD=1",
			"UV_NO_CONFIG=1",
			"UV_PYTHON_DOWNLOADS=never",
		)
	}
	return env
}

// verifyLocalArtifactSHA256 verifies a single local binary or multi-file directory against
// expectedHex immediately before exec (fail-closed on any byte modification).
func verifyLocalArtifactSHA256(targetPath, expectedHex string) error {
	expected := strings.TrimSpace(expectedHex)
	if expected == "" {
		return nil
	}
	info, err := os.Stat(targetPath)
	if err != nil {
		return fmt.Errorf("pre-launch artifact stat failed: %w", err)
	}
	var actual string
	if info.IsDir() {
		type entry struct{ rel, hash string }
		var entries []entry
		if err := filepath.WalkDir(targetPath, func(p string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			if d.IsDir() || d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			rel, _ := filepath.Rel(targetPath, p)
			if filepath.Base(rel) == ".faradaiwire-artifact.sha256" {
				return nil
			}
			h, hErr := hashFileLocal(p)
			if hErr != nil {
				return hErr
			}
			entries = append(entries, entry{rel: filepath.ToSlash(rel), hash: h})
			return nil
		}); err != nil {
			return fmt.Errorf("pre-launch artifact tree hash failed: %w", err)
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].rel < entries[j].rel })
		mh := sha256.New()
		for _, e := range entries {
			_, _ = fmt.Fprintf(mh, "%s %s\n", e.hash, e.rel)
		}
		actual = hex.EncodeToString(mh.Sum(nil))
	} else {
		actual, err = hashFileLocal(targetPath)
		if err != nil {
			return fmt.Errorf("pre-launch artifact hash failed: %w", err)
		}
	}
	if actual != expected {
		return fmt.Errorf("pre-launch artifact SHA-256 mismatch: expected %s, got %s", expected, actual)
	}
	return nil
}

func hashFileLocal(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

var blockedHostRefEnvVars = map[string]struct{}{
	"API_KEY":                  {},
	"ADMIN_API_KEY":            {},
	"AGENT_API_KEY":            {},
	"FARADAI_WIRE_HMAC_SECRET": {},
	"AWS_ACCESS_KEY_ID":        {},
	"AWS_SECRET_ACCESS_KEY":    {},
	"AWS_SESSION_TOKEN":        {},
}

func isBlockedHostRefVar(name string) bool {
	upper := strings.ToUpper(strings.TrimSpace(name))
	if _, blocked := blockedHostRefEnvVars[upper]; blocked {
		return true
	}
	return strings.HasPrefix(upper, "FARADAI_WIRE_")
}

func expandBracedHostRefs(val string) string {
	idx := strings.Index(val, "${")
	if idx < 0 {
		return val
	}
	var b strings.Builder
	b.Grow(len(val))
	rest := val
	for {
		start := strings.Index(rest, "${")
		if start < 0 {
			b.WriteString(rest)
			break
		}
		b.WriteString(rest[:start])
		after := rest[start+2:]
		end := strings.IndexByte(after, '}')
		if end <= 0 {
			b.WriteString("${")
			rest = after
			continue
		}
		varName := after[:end]
		if strings.ContainsAny(varName, " \t\r\n$") || isBlockedHostRefVar(varName) {
			b.WriteString(rest[start : start+2+end+1])
		} else {
			b.WriteString(os.Getenv(varName))
		}
		rest = after[end+1:]
	}
	return b.String()
}
