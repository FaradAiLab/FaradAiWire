package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/agent"
	"github.com/FaradAiLab/FaradAiWire/internal/filter"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/schema"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/types"
	"github.com/FaradAiLab/FaradAiWire/internal/guard"
	"github.com/FaradAiLab/FaradAiWire/internal/session"
	"github.com/FaradAiLab/FaradAiWire/internal/settings"
	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

// StdioProxy wraps an MCP server command running as a subprocess via session.Dialer
// and redirects stdin/stdout through FaradAiWire security filters.
type StdioProxy struct {
	cmdPath       string
	cmdArgs       []string
	targetID      string
	autoRestart   bool
	pipeline      *filter.Pipeline
	dialer        session.Dialer
	baselineStore *schema.FileBaselineStore

	// Customizable I/O streams (defaults to os.Stdin, os.Stdout)
	in    io.Reader
	out   io.Writer
	outMu sync.Mutex

	mu                 sync.Mutex
	isStopped          bool
	currSession        *session.UpstreamSession
	settingsCache      *settings.Cache
	cachedInitReq      *mcp.Request
	clientName         string
	clientVersion      string
	elicitationCapable bool
	sessionID          string
	runGen             atomic.Uint64
	clientRequester    *session.ClientRequester
}

// ClientRequester returns the bidirectional server->client requester bound to StdioProxy.
func (s *StdioProxy) ClientRequester() *session.ClientRequester {
	if s == nil {
		return nil
	}
	return s.clientRequester
}

func (s *StdioProxy) recordClientInfoOnce(name, version string, elicitationCapable bool) {
	if s == nil || (name == "" && !elicitationCapable) {
		return
	}
	s.mu.Lock()
	if s.clientName == "" && !s.elicitationCapable {
		s.clientName = name
		s.clientVersion = version
		s.elicitationCapable = elicitationCapable
	}
	s.mu.Unlock()
}

// ActiveSessionID returns the current stdio session identifier.
func (s *StdioProxy) ActiveSessionID() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessionID
}

// IsElicitationCapable reports whether the connected stdio client negotiated capabilities.elicitation.
func (s *StdioProxy) IsElicitationCapable(sessionID string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if sessionID != "" && s.sessionID != "" && sessionID != s.sessionID {
		return false
	}
	return s.elicitationCapable
}

func (s *StdioProxy) getClientInfo() (string, string) {
	if s == nil {
		return "", ""
	}
	s.mu.Lock()
	name, ver := s.clientName, s.clientVersion
	s.mu.Unlock()
	return name, ver
}

// SetFileBaselineStore attaches a lock-free per-target JSON baseline store for inline StdioProxy
// scan-before-pin and drift quarantine enforcement.
func (s *StdioProxy) SetFileBaselineStore(store *schema.FileBaselineStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.baselineStore = store
}

// TargetID returns the deterministic stdio_<hash12> identifier for this StdioProxy command+args.
func (s *StdioProxy) TargetID() string {
	if s == nil {
		return ""
	}
	return s.targetID
}

// SetSettingsCache binds the dynamic atomic operational settings cache to StdioProxy,
// propagating it to the underlying dialer and any active session.
func (s *StdioProxy) SetSettingsCache(c *settings.Cache) {
	s.mu.Lock()
	s.settingsCache = c
	dialer := s.dialer
	sess := s.currSession
	s.mu.Unlock()

	if sc, ok := dialer.(interface{ SetSettingsCache(*settings.Cache) }); ok && sc != nil {
		sc.SetSettingsCache(c)
	}
	if sess != nil {
		sess.SetSettingsCache(c)
	}
}

func (s *StdioProxy) getMaxScannerBufferBytes() int {
	s.mu.Lock()
	c := s.settingsCache
	s.mu.Unlock()
	if c != nil {
		if active := c.Get(); active != nil && active.Limits.MaxScannerBufferMB > 0 {
			return active.Limits.MaxScannerBufferMB * 1024 * 1024
		}
	}
	return 10 * 1024 * 1024
}

// NewStdioProxy initializes a new StdioProxy using default OS stdio streams and StdioDialer.
func NewStdioProxy(cmdPath string, cmdArgs []string, autoRestart bool, pipeline *filter.Pipeline) *StdioProxy {
	return NewStdioProxyWithIO(cmdPath, cmdArgs, autoRestart, pipeline, os.Stdin, os.Stdout, session.NewStdioDialer())
}

// NewStdioProxyWithIO initializes a StdioProxy with customizable I/O streams and dialer for testing.
func NewStdioProxyWithIO(
	cmdPath string,
	cmdArgs []string,
	autoRestart bool,
	pipeline *filter.Pipeline,
	in io.Reader,
	out io.Writer,
	dialer session.Dialer,
) *StdioProxy {
	if in == nil {
		in = os.Stdin
	}
	if out == nil {
		out = os.Stdout
	}
	if dialer == nil {
		dialer = session.NewStdioDialer()
	}
	return &StdioProxy{
		cmdPath:         cmdPath,
		cmdArgs:         cmdArgs,
		targetID:        schema.ComputeStdioTargetID(cmdPath, cmdArgs),
		autoRestart:     autoRestart,
		pipeline:        pipeline,
		in:              in,
		out:             out,
		dialer:          dialer,
		clientRequester: session.NewClientRequester(),
	}
}

// Start launches the host stdin reader worker and the child subprocess monitor loop.
// It returns when context is canceled, host stdin reaches EOF, or subprocess exits without auto-restart.
func (s *StdioProxy) Start(ctx context.Context) error {
	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()

	sessionID := session.GenerateSessionID("stdio")

	// Bind StdioProxy as the client notification sink for guard degradation notices
	if s.pipeline != nil {
		if gf, ok := s.pipeline.GetFilter("guard").(*guard.GuardFilter); ok && gf != nil {
			gf.SetNotificationSink(s)
		}
	}

	// Inbound host stdin scanner worker isolated from subprocess lifecycle
	linesCh := make(chan []byte, 128)
	go func() {
		defer close(linesCh)
		scanner := bufio.NewScanner(s.in)
		buf := make([]byte, 0, 64*1024)
		scanner.Buffer(buf, s.getMaxScannerBufferBytes())

		for scanner.Scan() {
			line := scanner.Bytes()
			if len(line) == 0 {
				continue
			}
			lineCopy := make([]byte, len(line))
			copy(lineCopy, line)

			select {
			case <-runCtx.Done():
				return
			case linesCh <- lineCopy:
			}
		}
	}()

	for {
		s.mu.Lock()
		if s.isStopped {
			s.mu.Unlock()
			return nil
		}
		s.mu.Unlock()

		err := s.runOnce(runCtx, sessionID, linesCh)
		if err == nil {
			// Clean exit (e.g. host stdin closed / EOF)
			return nil
		}

		s.mu.Lock()
		if s.isStopped {
			s.mu.Unlock()
			return nil
		}
		if !s.autoRestart {
			s.mu.Unlock()
			return err
		}
		s.mu.Unlock()

		slog.Warn("MCP subprocess exited, auto-restarting in 1 second...", slog.String("error", err.Error()))
		select {
		case <-runCtx.Done():
			return runCtx.Err()
		case <-time.After(1 * time.Second):
		}
	}
}

// runOnce executes a single subprocess session lifecycle.
func (s *StdioProxy) runOnce(ctx context.Context, sessionID string, linesCh <-chan []byte) error {
	s.mu.Lock()
	if s.isStopped {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()

	sessionCtx, sessionCancel := context.WithCancel(ctx)
	defer sessionCancel()

	// Increment per-run generation so draining handlers/senders from a prior subprocess
	// never interfere with a restarted run while preserving the instance sessionID.
	myGen := s.runGen.Add(1)

	userCtx := context.WithValue(sessionCtx, filter.UserContextKey, &filter.UserContext{
		UserID: "local-developer",
		Role:   "Developer",
	})
	if sessionID != "" {
		userCtx = context.WithValue(userCtx, filter.SessionIDContextKey, sessionID)
	}
	targetID := s.targetID
	if targetID == "" {
		targetID = schema.ComputeStdioTargetID(s.cmdPath, s.cmdArgs)
	}
	userCtx = types.WithToolSourceID(userCtx, targetID)

	proto := agent.ProtocolConfig{
		ID:      targetID,
		Name:    targetID,
		Type:    "stdio",
		Command: s.cmdPath,
		Args:    s.cmdArgs,
	}

	eventCh := make(chan session.SSEEvent, 128)
	upSess := s.dialer.Dial(sessionCtx, proto, eventCh, sessionID, nil)
	if upSess == nil || !upSess.IsHealthy() {
		if upSess != nil {
			upSess.Close()
		}
		return fmt.Errorf("failed to dial stdio subprocess: %s", s.cmdPath)
	}

	s.mu.Lock()
	sCache := s.settingsCache
	cachedInit := s.cachedInitReq
	if s.isStopped {
		s.mu.Unlock()
		upSess.Close()
		return nil
	}
	if sCache != nil {
		upSess.SetSettingsCache(sCache)
	}
	s.mu.Unlock()

	// On auto_restart, replay the cached client initialize handshake + notifications/initialized
	// before exposing the respawned session to queued/new calls so strict MCP servers stay usable.
	if myGen > 1 && cachedInit != nil && upSess.IsStdio() && upSess.IsHealthy() {
		initCtx, initCancel := context.WithTimeout(sessionCtx, 5*time.Second)
		resp, initErr := upSess.CallTool(initCtx, cachedInit)
		initCancel()
		if initErr != nil || (resp != nil && resp.Error != nil) {
			upSess.Close()
			if initErr != nil {
				return fmt.Errorf("failed to replay initialize on restarted stdio subprocess: %w", initErr)
			}
			return fmt.Errorf("restarted stdio subprocess rejected replayed initialize: %s", resp.Error.Message)
		}
		notifBytes, _ := json.Marshal(&mcp.Request{
			JSONRPC: "2.0",
			Method:  "notifications/initialized",
		})
		if notifErr := upSess.SendNotification(notifBytes); notifErr != nil {
			upSess.Close()
			return fmt.Errorf("failed to replay notifications/initialized on restarted stdio subprocess: %w", notifErr)
		}
	}

	s.mu.Lock()
	if s.isStopped {
		s.mu.Unlock()
		upSess.Close()
		return nil
	}
	s.currSession = upSess
	s.sessionID = sessionID
	s.mu.Unlock()

	if s.clientRequester != nil {
		s.clientRequester.RegisterSender(sessionID, func(sendCtx context.Context, payload []byte) error {
			if s.runGen.Load() != myGen {
				return session.ErrClientSessionClosed
			}
			if err := sendCtx.Err(); err != nil {
				return err
			}
			return s.writeOutput(payload)
		})
		defer func() {
			if s.runGen.Load() == myGen {
				s.clientRequester.UnregisterSession(sessionID)
			}
		}()
	}

	const maxConcurrentStdioHandlers = 32
	handlerSem := make(chan struct{}, maxConcurrentStdioHandlers)

	var sessionWg sync.WaitGroup
	// Wait for event forwarder and in-flight inbound handlers AFTER upSess.Close() and sessionCancel() run.
	defer func() {
		done := make(chan struct{})
		go func() {
			sessionWg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(150 * time.Millisecond):
			// Avoid hanging shutdown if client stdout pipe is stalled without a reader.
		}
	}()

	defer func() {
		sessionCancel()
		s.mu.Lock()
		if s.currSession == upSess {
			s.currSession = nil
		}
		s.mu.Unlock()
		upSess.Close()
	}()

	// Forward server notifications from eventCh to client stdout
	sessionWg.Add(1)
	go func() {
		defer sessionWg.Done()
		for {
			select {
			case <-sessionCtx.Done():
				return
			case ev, ok := <-eventCh:
				if !ok {
					return
				}
				if sessionCtx.Err() != nil {
					return
				}
				_ = s.writeOutput([]byte(ev.Data))
			}
		}
	}()

	var cachedClientName string
	cachedLineCtx := userCtx

	// Inbound message dispatcher loop
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-upSess.ProcExitCh():
			s.mu.Lock()
			stopped := s.isStopped
			s.mu.Unlock()
			if stopped {
				return nil
			}
			return session.ErrSubprocessTerminated
		case line, ok := <-linesCh:
			if !ok {
				// Host stdin EOF: signal EOF to child subprocess stdin
				upSess.CloseStdin()
				// Await child process exit or server context termination
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-upSess.ProcExitCh():
					return nil
				}
			}
			lineCopy := line
			req, resp, isRequest, parseErr := mcp.ParseMessage(lineCopy)
			if parseErr == nil && isRequest && req != nil && req.Method == "initialize" && !req.IsNotification() {
				cName, cVer := req.ExtractClientInfo()
				_, elicCap := req.ExtractClientCapabilities()
				s.recordClientInfoOnce(cName, cVer, elicCap)
			}
			if cachedClientName == "" {
				if cName, cVer := s.getClientInfo(); cName != "" {
					cachedClientName = cName
					cachedLineCtx = context.WithValue(userCtx, filter.ClientNameContextKey, cName)
					if cVer != "" {
						cachedLineCtx = context.WithValue(cachedLineCtx, filter.ClientVersionContextKey, cVer)
					}
				}
			}
			lineCtx := cachedLineCtx

			select {
			case <-sessionCtx.Done():
				return sessionCtx.Err()
			case handlerSem <- struct{}{}:
				sessionWg.Add(1)
				go func(msgCtx context.Context, rawLine []byte, parsedReq *mcp.Request, parsedResp *mcp.Response, parsedIsReq bool, pErr error) {
					defer func() {
						<-handlerSem
						sessionWg.Done()
					}()
					s.handleInboundLine(sessionCtx, msgCtx, sessionID, myGen, upSess, rawLine, parsedReq, parsedResp, parsedIsReq, pErr)
				}(lineCtx, lineCopy, req, resp, isRequest, parseErr)
			}
		}
	}
}

// handleInboundLine routes a single pre-parsed JSON-RPC line through request/response filters and upSess.
func (s *StdioProxy) handleInboundLine(ctx context.Context, userCtx context.Context, sessionID string, myGen uint64, upSess *session.UpstreamSession, line []byte, req *mcp.Request, resp *mcp.Response, isRequest bool, err error) {
	if s.runGen.Load() != myGen {
		return
	}
	if err != nil {
		if ctx.Err() != nil || s.runGen.Load() != myGen {
			return
		}
		errResp := mcp.NewErrorResponse(nil, mcp.ErrParseError, "Parse error: "+err.Error(), nil)
		_ = s.writeJSON(errResp)
		return
	}

	// Intercept client responses to server-initiated requests (e.g. elicitation/create)
	// before filter pipeline or upstream forwarding.
	if !isRequest && resp != nil {
		if _, isSrv := session.IsServerRequestID(resp.ID); isSrv {
			if s.clientRequester != nil && s.runGen.Load() == myGen {
				_ = s.clientRequester.HandleResponse(sessionID, resp)
			}
			return
		}
	}

	if isRequest && req != nil && !req.IsNotification() {
		var toolName string
		if req.Method == "tools/call" {
			var callParams struct {
				Name string `json:"name"`
			}
			if err := json.Unmarshal(req.Params, &callParams); err == nil {
				toolName = callParams.Name
			}
		}

		invocationID := filter.GenerateTraceID()
		traceID := invocationID
		if extracted := req.ExtractTraceID(); extracted != "" {
			traceID = extracted
		} else if v, ok := userCtx.Value(filter.TraceIDContextKey).(string); ok && v != "" {
			traceID = v
		}
		reqCtx := context.WithValue(userCtx, filter.InvocationIDContextKey, invocationID)
		reqCtx = context.WithValue(reqCtx, filter.TraceIDContextKey, traceID)

		// Enforce pinned baseline quarantine on tools/call before forwarding to child subprocess.
		if req.Method == "tools/call" && toolName != "" {
			if mcpErr := s.checkToolCallBaseline(reqCtx, toolName); mcpErr != nil {
				if ctx.Err() != nil || s.runGen.Load() != myGen {
					return
				}
				_ = s.writeJSON(mcp.NewErrorResponse(req.ID, mcpErr.Code, mcpErr.Message, mcpErr.Data))
				return
			}
		}

		// Process request filters
		filteredReq := req
		if s.pipeline != nil {
			var mcpErr *mcp.Error
			filteredReq, mcpErr = s.pipeline.ProcessRequest(reqCtx, req)
			if mcpErr != nil {
				if ctx.Err() != nil || s.runGen.Load() != myGen {
					return
				}
				resp := mcp.NewErrorResponse(req.ID, mcpErr.Code, mcpErr.Message, mcpErr.Data)
				_ = s.writeJSON(resp)
				return
			}
		}

		// Execute against stdio subprocess
		resp, callErr := upSess.CallTool(reqCtx, filteredReq)
		if callErr != nil {
			if ctx.Err() != nil || s.runGen.Load() != myGen {
				return
			}
			errResp := mcp.NewErrorResponse(req.ID, mcp.ErrInternalError, callErr.Error(), nil)
			if s.pipeline != nil {
				errBytes, _ := json.Marshal(errResp)
				s.pipeline.EmitResponseFailure(reqCtx, invocationID, traceID, "", toolName, "stdio", filter.DecisionError, callErr.Error(), errBytes)
			}
			_ = s.writeJSON(errResp)
			return
		}

		// Cache the filtered initialize request only after the child accepts it, so
		// auto_restart never replays a rejected or unfiltered initialize frame.
		if filteredReq.Method == "initialize" && resp != nil && resp.Error == nil {
			reqCopy := *filteredReq
			if len(filteredReq.Params) > 0 {
				reqCopy.Params = append(json.RawMessage(nil), filteredReq.Params...)
			}
			s.mu.Lock()
			if s.cachedInitReq == nil {
				s.cachedInitReq = &reqCopy
			}
			s.mu.Unlock()
		}

		// Scan-Before-Pin & Drift Quarantine for tools/list BEFORE SchemaFilter pins anything.
		if req.Method == "tools/list" && resp != nil && len(resp.Result) > 0 {
			if mcpErr := s.enforceToolsListScanAndBaseline(reqCtx, sessionID, resp); mcpErr != nil {
				if s.runGen.Load() != myGen {
					return
				}
				_ = s.writeJSON(mcp.NewErrorResponse(req.ID, mcpErr.Code, mcpErr.Message, mcpErr.Data))
				return
			}
		}

		// Process response filters
		filteredResp := resp
		if s.pipeline != nil {
			respCtx := reqCtx
			if toolName != "" {
				respCtx = context.WithValue(respCtx, filter.ToolNameContextKey, toolName)
			}
			var mcpRespErr *mcp.Error
			filteredResp, mcpRespErr = s.pipeline.ProcessResponse(respCtx, resp)
			if mcpRespErr != nil {
				if s.runGen.Load() != myGen {
					return
				}
				errResp := mcp.NewErrorResponse(req.ID, mcpRespErr.Code, mcpRespErr.Message, mcpRespErr.Data)
				_ = s.writeJSON(errResp)
				return
			}
		}

		if s.runGen.Load() != myGen {
			return
		}
		_ = s.writeJSON(filteredResp)
	} else {
		// Notifications or raw messages
		if isRequest && req != nil && s.pipeline != nil {
			filteredReq, mcpErr := s.pipeline.ProcessRequest(userCtx, req)
			if mcpErr != nil {
				return // Drop blocked notification
			}
			reqBytes, _ := json.Marshal(filteredReq)
			_ = upSess.SendNotification(reqBytes)
		} else {
			_ = upSess.SendNotification(line)
		}
	}
}

// Stop terminates the active stdio subprocess and cancels monitoring immediately.
func (s *StdioProxy) Stop() {
	s.mu.Lock()
	s.isStopped = true
	sess := s.currSession
	s.mu.Unlock()

	if sess != nil {
		sess.Close()
	}
}

func (s *StdioProxy) writeJSON(v interface{}) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.writeOutput(data)
}

func (s *StdioProxy) writeOutput(data []byte) error {
	s.outMu.Lock()
	defer s.outMu.Unlock()
	buf := make([]byte, len(data)+1)
	copy(buf, data)
	buf[len(data)] = '\n'
	_, err := s.out.Write(buf)
	return err
}

// SendNotification writes an MCP JSON-RPC 2.0 notification directly to client stdout.
func (s *StdioProxy) SendNotification(ctx context.Context, method string, params interface{}) error {
	rawParams, err := json.Marshal(params)
	if err != nil {
		return err
	}
	notif := mcp.Request{
		JSONRPC: "2.0",
		Method:  method,
		Params:  rawParams,
	}
	return s.writeJSON(notif)
}
