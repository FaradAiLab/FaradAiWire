package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/agent"
	"github.com/FaradAiLab/FaradAiWire/internal/filter"
	"github.com/FaradAiLab/FaradAiWire/internal/session"
	"github.com/FaradAiLab/FaradAiWire/internal/settings"
	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

type syncBuffer struct {
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (n int, err error) {
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	return b.buf.String()
}

func TestStdioProxy_EndToEnd_RequestResponse(t *testing.T) {
	inReader, inWriter := io.Pipe()
	outReader, outWriter := io.Pipe()

	t.Setenv("GO_WANT_HELPER_PROCESS", "1")
	t.Setenv("MOCK_MODE", "normal")

	cmdPath := os.Args[0]
	cmdArgs := []string{"-test.run=TestHelperProcess", "--"}

	p := NewStdioProxyWithIO(
		cmdPath,
		cmdArgs,
		false,
		nil,
		inReader,
		outWriter,
		nil,
	)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	startErrCh := make(chan error, 1)
	go func() {
		startErrCh <- p.Start(ctx)
	}()

	// Send a JSON-RPC tool call request
	req := `{"jsonrpc":"2.0","id":"test-call-1","method":"tools/call","params":{"name":"echo","arguments":{}}}`
	_, err := inWriter.Write([]byte(req + "\n"))
	if err != nil {
		t.Fatalf("failed to write request to proxy: %v", err)
	}

	// Read response from proxy output
	outScanner := bufio.NewScanner(outReader)
	respCh := make(chan string, 1)
	go func() {
		if outScanner.Scan() {
			respCh <- outScanner.Text()
		}
	}()

	select {
	case line := <-respCh:
		var resp mcp.Response
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			t.Fatalf("malformed response: %v, raw: %s", err, line)
		}
		if resp.ID != "test-call-1" {
			t.Errorf("expected resp.ID 'test-call-1', got: %v", resp.ID)
		}
		if !strings.Contains(string(resp.Result), "local stdio execution output") {
			t.Errorf("unexpected result: %s", string(resp.Result))
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for response from StdioProxy")
	}

	// Close client stdin to trigger graceful shutdown
	_ = inWriter.Close()

	select {
	case err := <-startErrCh:
		if err != nil {
			t.Errorf("expected clean exit on stdin EOF, got: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("StdioProxy did not exit after stdin EOF")
	}
}

func TestStdioProxy_ServerNotificationForwarding(t *testing.T) {
	inReader, inWriter := io.Pipe()
	outReader, outWriter := io.Pipe()

	t.Setenv("GO_WANT_HELPER_PROCESS", "1")
	t.Setenv("MOCK_MODE", "notify_before_response")

	cmdPath := os.Args[0]
	cmdArgs := []string{"-test.run=TestHelperProcess", "--"}

	p := NewStdioProxyWithIO(
		cmdPath,
		cmdArgs,
		false,
		nil,
		inReader,
		outWriter,
		nil,
	)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	go func() {
		_ = p.Start(ctx)
	}()

	req := `{"jsonrpc":"2.0","id":"notify-call-1","method":"tools/call","params":{"name":"echo"}}`
	_, _ = inWriter.Write([]byte(req + "\n"))

	outScanner := bufio.NewScanner(outReader)
	lines := make([]string, 0, 2)
	doneCh := make(chan struct{})

	go func() {
		for outScanner.Scan() {
			lines = append(lines, outScanner.Text())
			if len(lines) == 2 {
				close(doneCh)
				return
			}
		}
	}()

	select {
	case <-doneCh:
		// Expect one notification and one response
		joined := strings.Join(lines, " ")
		if !strings.Contains(joined, "notifications/test") {
			t.Errorf("expected server notification in output, got: %v", lines)
		}
		if !strings.Contains(joined, "notify-call-1") {
			t.Errorf("expected response in output, got: %v", lines)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for notification + response, received lines: %v", lines)
	}

	p.Stop()
	_ = inWriter.Close()
}

type mockBlockingFilter struct{}

func (m *mockBlockingFilter) Name() string { return "mock_blocker" }
func (m *mockBlockingFilter) FilterRequest(ctx context.Context, req *mcp.Request) (*mcp.Request, *mcp.Error) {
	return nil, mcp.NewError(mcp.ErrPolicyDenied, "blocked by policy", nil)
}

func TestStdioProxy_FilterBlockingRequest(t *testing.T) {
	inReader, inWriter := io.Pipe()
	outReader, outWriter := io.Pipe()

	t.Setenv("GO_WANT_HELPER_PROCESS", "1")
	t.Setenv("MOCK_MODE", "normal")

	cmdPath := os.Args[0]
	cmdArgs := []string{"-test.run=TestHelperProcess", "--"}
	pipeline := filter.NewPipeline(nil)
	pipeline.SetFilters([]filter.NamedFilter{&mockBlockingFilter{}})

	p := NewStdioProxyWithIO(
		cmdPath,
		cmdArgs,
		false,
		pipeline,
		inReader,
		outWriter,
		nil,
	)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	go func() {
		_ = p.Start(ctx)
	}()

	req := `{"jsonrpc":"2.0","id":"blocked-req","method":"tools/call","params":{"name":"forbidden"}}`
	_, _ = inWriter.Write([]byte(req + "\n"))

	outScanner := bufio.NewScanner(outReader)
	respCh := make(chan string, 1)
	go func() {
		if outScanner.Scan() {
			respCh <- outScanner.Text()
		}
	}()

	select {
	case line := <-respCh:
		var resp mcp.Response
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			t.Fatalf("malformed response: %v", err)
		}
		if resp.Error == nil {
			t.Fatalf("expected error response from blocking filter, got success")
		}
		if resp.Error.Code != mcp.ErrPolicyDenied {
			t.Errorf("expected error code %d, got: %d", mcp.ErrPolicyDenied, resp.Error.Code)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for blocked response")
	}

	p.Stop()
	_ = inWriter.Close()
}

func TestStdioProxy_SubprocessCrash_DeadlockElimination(t *testing.T) {
	inReader, inWriter := io.Pipe()
	outReader, outWriter := io.Pipe()

	t.Setenv("GO_WANT_HELPER_PROCESS", "1")
	t.Setenv("MOCK_MODE", "crash_on_first_request")

	cmdPath := os.Args[0]
	cmdArgs := []string{"-test.run=TestHelperProcess", "--"}

	p := NewStdioProxyWithIO(
		cmdPath,
		cmdArgs,
		false, // No auto-restart
		nil,
		inReader, // host stdin remains OPEN!
		outWriter,
		nil,
	)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	startErrCh := make(chan error, 1)
	go func() {
		startErrCh <- p.Start(ctx)
	}()

	// Trigger the crash by sending the first request
	start := time.Now()
	_, _ = inWriter.Write([]byte(`{"jsonrpc":"2.0","id":"crash-trigger","method":"tools/call"}` + "\n"))

	// Verify that Start() returns quickly and does NOT deadlock on unclosed inWriter!
	select {
	case err := <-startErrCh:
		elapsed := time.Since(start)
		if err == nil {
			t.Fatalf("expected error from StdioProxy on child crash, got nil")
		}
		t.Logf("StdioProxy cleanly exited in %v with error: %v (no deadlock on open stdin!)", elapsed, err)
		if elapsed > 1*time.Second {
			t.Errorf("StdioProxy took too long to exit: %v (> 1s)", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("DEADLOCK DETECTED: StdioProxy.Start() did not return after child process crash!")
	}

	_ = inWriter.Close()
	_ = outReader.Close()
}

func TestStdioProxy_ContextCancellation(t *testing.T) {
	inReader, inWriter := io.Pipe()
	_, outWriter := io.Pipe()

	t.Setenv("GO_WANT_HELPER_PROCESS", "1")
	t.Setenv("MOCK_MODE", "normal")

	cmdPath := os.Args[0]
	cmdArgs := []string{"-test.run=TestHelperProcess", "--"}

	p := NewStdioProxyWithIO(
		cmdPath,
		cmdArgs,
		false,
		nil,
		inReader,
		outWriter,
		nil,
	)

	ctx, cancel := context.WithCancel(context.Background())

	startErrCh := make(chan error, 1)
	go func() {
		startErrCh <- p.Start(ctx)
	}()

	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case err := <-startErrCh:
		if err != context.Canceled {
			t.Logf("StdioProxy returned: %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("StdioProxy did not terminate on context cancellation")
	}

	_ = inWriter.Close()
}

func TestStdioProxy_Stop(t *testing.T) {
	inReader, inWriter := io.Pipe()
	_, outWriter := io.Pipe()

	t.Setenv("GO_WANT_HELPER_PROCESS", "1")
	t.Setenv("MOCK_MODE", "normal")

	cmdPath := os.Args[0]
	cmdArgs := []string{"-test.run=TestHelperProcess", "--"}

	p := NewStdioProxyWithIO(
		cmdPath,
		cmdArgs,
		true, // auto-restart true, but Stop() should override it
		nil,
		inReader,
		outWriter,
		nil,
	)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	startErrCh := make(chan error, 1)
	go func() {
		startErrCh <- p.Start(ctx)
	}()

	time.Sleep(50 * time.Millisecond)
	p.Stop()

	select {
	case err := <-startErrCh:
		if err != nil {
			t.Errorf("expected clean exit on Stop(), got: %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("StdioProxy did not terminate on Stop()")
	}

	_ = inWriter.Close()
}

func TestStdioProxy_SubprocessCrash_AutoRestart(t *testing.T) {
	inReader, inWriter := io.Pipe()
	outReader, outWriter := io.Pipe()

	t.Setenv("GO_WANT_HELPER_PROCESS", "1")
	t.Setenv("MOCK_MODE", "normal")

	cmdPath := os.Args[0]
	cmdArgs := []string{"-test.run=TestHelperProcess", "--"}

	p := NewStdioProxyWithIO(
		cmdPath,
		cmdArgs,
		true, // autoRestart enabled!
		nil,
		inReader,
		outWriter,
		nil,
	)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	startErrCh := make(chan error, 1)
	go func() {
		startErrCh <- p.Start(ctx)
	}()

	// First request succeeds
	req1 := `{"jsonrpc":"2.0","id":"req-before-crash","method":"tools/call","params":{"name":"echo"}}`
	_, _ = inWriter.Write([]byte(req1 + "\n"))

	outScanner := bufio.NewScanner(outReader)
	if !outScanner.Scan() {
		t.Fatalf("failed to read first response")
	}
	t.Logf("First response: %s", outScanner.Text())

	// Kill child process directly
	p.mu.Lock()
	sess := p.currSession
	p.mu.Unlock()
	if sess != nil && sess.ProcExitCh() != nil {
		sess.Close()
	}

	// Wait 1.2s for auto-restart to complete (1s backoff)
	time.Sleep(1200 * time.Millisecond)

	// Send second request to the restarted child
	req2 := `{"jsonrpc":"2.0","id":"req-after-crash","method":"tools/call","params":{"name":"echo"}}`
	_, _ = inWriter.Write([]byte(req2 + "\n"))

	respCh := make(chan string, 1)
	go func() {
		if outScanner.Scan() {
			respCh <- outScanner.Text()
		}
	}()

	select {
	case line := <-respCh:
		var resp mcp.Response
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			t.Fatalf("malformed response: %v, raw: %s", err, line)
		}
		if resp.ID != "req-after-crash" {
			t.Errorf("expected resp.ID 'req-after-crash', got: %v", resp.ID)
		}
		t.Logf("Second response after auto-restart: %s", line)
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for response after auto-restart")
	}

	p.Stop()
	_ = inWriter.Close()
	_ = outReader.Close()

	select {
	case err := <-startErrCh:
		if err != nil {
			t.Errorf("expected clean exit on Stop(), got: %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("StdioProxy did not terminate on Stop()")
	}
}

type blockingDialer struct {
	dialStarted chan struct{}
	releaseDial chan struct{}
	inner       session.Dialer
	dialCount   atomic.Int32
	sessMu      sync.Mutex
	lastSess    *session.UpstreamSession
	startOnce   sync.Once
}

func (d *blockingDialer) Dial(ctx context.Context, proto agent.ProtocolConfig, eventCh chan<- session.SSEEvent, clientSessionID string, headers http.Header) *session.UpstreamSession {
	d.dialCount.Add(1)
	d.startOnce.Do(func() {
		close(d.dialStarted)
	})
	<-d.releaseDial
	sess := d.inner.Dial(ctx, proto, eventCh, clientSessionID, headers)
	d.sessMu.Lock()
	d.lastSess = sess
	d.sessMu.Unlock()
	return sess
}

func TestStdioProxy_StopDuringDial(t *testing.T) {
	inReader, inWriter := io.Pipe()
	_, outWriter := io.Pipe()
	t.Cleanup(func() {
		_ = inWriter.Close()
		_ = outWriter.Close()
	})

	t.Setenv("GO_WANT_HELPER_PROCESS", "1")
	t.Setenv("MOCK_MODE", "normal")

	dialer := &blockingDialer{
		dialStarted: make(chan struct{}),
		releaseDial: make(chan struct{}),
		inner:       session.NewStdioDialer(),
	}

	p := NewStdioProxyWithIO(
		os.Args[0],
		[]string{"-test.run=TestHelperProcess", "--"},
		true,
		nil,
		inReader,
		outWriter,
		dialer,
	)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	startErrCh := make(chan error, 1)
	go func() {
		startErrCh <- p.Start(ctx)
	}()

	select {
	case <-dialer.dialStarted:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for Dial to start")
	}

	// Stop arrives while Dial is in-flight (currSession is still nil).
	p.Stop()
	close(dialer.releaseDial)

	select {
	case err := <-startErrCh:
		if err != nil {
			t.Fatalf("expected clean exit when Stop occurred during Dial, got: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("StdioProxy looped or hung after Stop() during Dial()")
	}

	if got := dialer.dialCount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 Dial attempt after Stop during Dial, got %d", got)
	}

	dialer.sessMu.Lock()
	sess := dialer.lastSess
	dialer.sessMu.Unlock()
	if sess == nil {
		t.Fatalf("expected blockingDialer to capture dialed session")
	}
	if sess.IsHealthy() {
		t.Fatalf("expected dialed session to be closed immediately after Stop()")
	}
	if ch := sess.ProcExitCh(); ch != nil {
		select {
		case <-ch:
		case <-time.After(2 * time.Second):
			t.Fatalf("expected spawned subprocess to exit when session closed after Stop()")
		}
	}
}

type stdioSessionSpyDialer struct {
	mu           sync.Mutex
	sessionIDs   []string
	failFirst    bool
	dialCalls    int
	lastExitCh   chan struct{}
}

func (d *stdioSessionSpyDialer) Dial(ctx context.Context, proto agent.ProtocolConfig, eventCh chan<- session.SSEEvent, clientSessionID string, headers http.Header) *session.UpstreamSession {
	d.mu.Lock()
	d.dialCalls++
	call := d.dialCalls
	d.sessionIDs = append(d.sessionIDs, clientSessionID)
	d.mu.Unlock()

	if d.failFirst && call == 1 {
		return nil
	}
	return session.NewStdioDialer().Dial(ctx, proto, eventCh, clientSessionID, headers)
}

type stdioCtxCaptureFilter struct {
	mu       sync.Mutex
	sessions []string
	traces   []string
	clients  []string
	versions []string
}

func (f *stdioCtxCaptureFilter) Name() string { return "stdio-ctx-capture" }

func (f *stdioCtxCaptureFilter) FilterRequest(ctx context.Context, req *mcp.Request) (*mcp.Request, *mcp.Error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sid, _ := ctx.Value(filter.SessionIDContextKey).(string)
	tr, _ := ctx.Value(filter.TraceIDContextKey).(string)
	cn, _ := ctx.Value(filter.ClientNameContextKey).(string)
	cv, _ := ctx.Value(filter.ClientVersionContextKey).(string)
	f.sessions = append(f.sessions, sid)
	f.traces = append(f.traces, tr)
	f.clients = append(f.clients, cn)
	f.versions = append(f.versions, cv)
	return req, nil
}

func TestStdioProxy_PerInstanceSessionID_AutoRestartAndNotifications(t *testing.T) {
	t.Setenv("GO_WANT_HELPER_PROCESS", "1")
	t.Setenv("MOCK_MODE", "normal")

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	pipe := filter.NewPipeline(nil)
	capFilter := &stdioCtxCaptureFilter{}
	pipe.SetFilters([]filter.NamedFilter{capFilter})

	spy := &stdioSessionSpyDialer{failFirst: true}
	p := NewStdioProxyWithIO(os.Args[0], []string{"-test.run=TestHelperProcess", "--"}, true, pipe, inR, outW, spy)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- p.Start(ctx)
	}()

	// Send notification + request with params._meta.trace_id
	_, _ = inW.Write([]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n"))
	_, _ = inW.Write([]byte(`{"jsonrpc":"2.0","id":"std-1","method":"tools/call","params":{"name":"echo","_meta":{"trace_id":"stdio-meta-tr-9"}}}` + "\n"))

	sc := bufio.NewScanner(outR)
	if !sc.Scan() {
		t.Fatalf("expected response line from StdioProxy, err=%v", sc.Err())
	}
	_ = inW.Close()
	<-doneCh

	spy.mu.Lock()
	sids := append([]string(nil), spy.sessionIDs...)
	spy.mu.Unlock()
	if len(sids) < 2 {
		t.Fatalf("expected >=2 dial attempts across autoRestart, got %d (%v)", len(sids), sids)
	}
	if !strings.HasPrefix(sids[0], "stdio_") || !session.ValidateSessionID(sids[0]) {
		t.Fatalf("expected stdio_<24-hex> session ID, got %q", sids[0])
	}
	if sids[0] != sids[1] {
		t.Fatalf("expected autoRestart to preserve session ID: %q != %q", sids[0], sids[1])
	}

	capFilter.mu.Lock()
	defer capFilter.mu.Unlock()
	if len(capFilter.sessions) != 2 || capFilter.sessions[0] != sids[0] || capFilter.sessions[1] != sids[0] {
		t.Fatalf("expected notification & request to share %q, got %v", sids[0], capFilter.sessions)
	}
	// Inbound lines are handled concurrently, so filter invocation order is not
	// guaranteed; assert that one of the two calls carried the _meta trace.
	foundTrace := false
	for _, tr := range capFilter.traces {
		if tr == "stdio-meta-tr-9" {
			foundTrace = true
		}
	}
	if !foundTrace {
		t.Fatalf("expected params._meta trace 'stdio-meta-tr-9' in filter calls, got %q", capFilter.traces)
	}
}

func TestStdioProxy_PipelinedClientInfoAndBlockedNotifications(t *testing.T) {
	t.Setenv("GO_WANT_HELPER_PROCESS", "1")
	t.Setenv("MOCK_MODE", "normal")

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()

	var auditMu sync.Mutex
	var events []*filter.AuditEvent
	auditSpy := &stdioRecordingAuditLogger{onLog: func(ev *filter.AuditEvent) {
		auditMu.Lock()
		events = append(events, ev)
		auditMu.Unlock()
	}}

	pipe := filter.NewPipeline(auditSpy)
	capFilter := &stdioCtxCaptureFilter{}
	pipe.SetFilters([]filter.NamedFilter{capFilter})

	spy := &stdioSessionSpyDialer{failFirst: true}
	p := NewStdioProxyWithIO(os.Args[0], []string{"-test.run=TestHelperProcess", "--"}, true, pipe, inR, outW, spy)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- p.Start(ctx)
	}()

	// Pipelined initialize + notification + tools/call written back-to-back without waiting.
	_, _ = inW.Write([]byte(
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"antigravity","version":"2.0.1"}}}` + "\n" +
			`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n" +
			`{"jsonrpc":"2.0","id":"std-2","method":"tools/call","params":{"name":"echo"}}` + "\n",
	))

	sc := bufio.NewScanner(outR)
	seen := 0
	for seen < 2 && sc.Scan() {
		seen++
	}
	if seen < 2 {
		t.Fatalf("expected 2 responses from StdioProxy, got %d (err=%v)", seen, sc.Err())
	}
	_ = inW.Close()
	<-doneCh

	capFilter.mu.Lock()
	defer capFilter.mu.Unlock()
	if len(capFilter.clients) != 3 {
		t.Fatalf("expected 3 captured filter calls, got %d (%v)", len(capFilter.clients), capFilter.clients)
	}
	for i := range capFilter.clients {
		if capFilter.clients[i] != "antigravity" || capFilter.versions[i] != "2.0.1" {
			t.Fatalf("call %d expected (antigravity, 2.0.1), got (%q, %q)", i, capFilter.clients[i], capFilter.versions[i])
		}
	}

	auditMu.Lock()
	defer auditMu.Unlock()
	if len(events) == 0 {
		t.Fatal("expected emitted audit events")
	}
	for _, ev := range events {
		if ev.ClientName != "antigravity" || ev.ClientVersion != "2.0.1" {
			t.Fatalf("expected audit event client attribution (antigravity, 2.0.1), got (%q, %q) method=%s", ev.ClientName, ev.ClientVersion, ev.Method)
		}
	}
}

type stdioRecordingAuditLogger struct {
	onLog func(*filter.AuditEvent)
}

func (l *stdioRecordingAuditLogger) LogEvent(ev *filter.AuditEvent) {
	if l.onLog != nil {
		l.onLog(ev)
	}
}

func TestStdioProxy_SettingsCacheTimeoutPropagation(t *testing.T) {
	t.Setenv("GO_WANT_HELPER_PROCESS", "1")
	t.Setenv("MOCK_MODE", "hang_silent")

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	t.Cleanup(func() {
		_ = inW.Close()
		_ = outW.Close()
	})

	p := NewStdioProxyWithIO(os.Args[0], []string{"-test.run=^TestHelperProcess$", "--"}, false, nil, inR, outW, nil)
	sc := settings.NewCache(nil)
	s := settings.DefaultOperationalSettings()
	s.Timeouts.ToolExecutionTimeoutSec = 1
	sc.Update(s)
	p.SetSettingsCache(sc)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- p.Start(ctx)
	}()

	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":"slow-1","method":"tools/call","params":{"name":"hang"}}`+"\n")

	lineCh := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(outR)
		if scanner.Scan() {
			lineCh <- scanner.Text()
		}
	}()

	select {
	case line := <-lineCh:
		if !strings.Contains(line, "deadline exceeded") {
			t.Fatalf("expected deadline exceeded error response, got: %s", line)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("StdioProxy failed to propagate ToolExecutionTimeoutSec to UpstreamSession")
	}

	_ = inW.Close()
	<-doneCh
}

// TestStrictRestartHelperProcess requires initialize + notifications/initialized before tools/call
// and crashes on the first tools/call to verify StdioProxy auto_restart handshake replay.
func TestStrictRestartHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" || os.Getenv("MOCK_MODE") != "strict_restart" {
		return
	}
	defer os.Exit(0)

	markerPath := ""
	for i, a := range os.Args {
		if a == "--" && i+1 < len(os.Args) {
			markerPath = os.Args[i+1]
			break
		}
	}
	initialized := false
	gotNotif := false
	dec := json.NewDecoder(os.Stdin)
	for {
		var req mcp.Request
		if err := dec.Decode(&req); err != nil {
			return
		}
		switch req.Method {
		case "initialize":
			initialized = true
			idBytes, _ := json.Marshal(req.ID)
			fmt.Printf(`{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{}}}`+"\n", idBytes)
		case "notifications/initialized":
			if initialized {
				gotNotif = true
			}
		case "tools/call":
			if markerPath != "" {
				if _, err := os.Stat(markerPath); os.IsNotExist(err) {
					_ = os.WriteFile(markerPath, []byte("crashed"), 0o600)
					os.Exit(1)
				}
			}
			idBytes, _ := json.Marshal(req.ID)
			if !initialized || !gotNotif {
				fmt.Printf(`{"jsonrpc":"2.0","id":%s,"error":{"code":-32002,"message":"not initialized"}}`+"\n", idBytes)
				continue
			}
			fmt.Printf(`{"jsonrpc":"2.0","id":%s,"result":{"ok":true}}`+"\n", idBytes)
		}
	}
}

func TestStdioProxy_AutoRestartReplaysInitialize(t *testing.T) {
	marker := t.TempDir() + "/crashed.marker"
	t.Setenv("GO_WANT_HELPER_PROCESS", "1")
	t.Setenv("MOCK_MODE", "strict_restart")

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	t.Cleanup(func() {
		_ = inW.Close()
		_ = outW.Close()
	})

	p := NewStdioProxyWithIO(
		os.Args[0],
		[]string{"-test.run=TestStrictRestartHelperProcess", "--", marker},
		true,
		nil,
		inR,
		outW,
		nil,
	)

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- p.Start(ctx)
	}()

	lines := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(outR)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()

	// 1. Client sends initialize + notifications/initialized once.
	_, _ = io.WriteString(inW,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}`+"\n"+
			`{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n",
	)
	select {
	case l := <-lines:
		if !strings.Contains(l, `"protocolVersion"`) {
			t.Fatalf("expected initialize response, got: %s", l)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initialize response")
	}

	// 2. First tools/call triggers crash on child #1. Wait for crash marker deterministically.
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo"}}`+"\n")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(marker); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("timed out waiting for child #1 crash marker")
	}

	// 3. Wait for auto_restart (1s backoff) and send second tools/call WITHOUT client re-sending initialize.
	time.Sleep(1300 * time.Millisecond)
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo"}}`+"\n")
	respDeadline := time.After(3 * time.Second)
	for {
		select {
		case l := <-lines:
			if strings.Contains(l, `"id":3`) || strings.Contains(l, `"ok":true`) {
				if !strings.Contains(l, `"ok":true`) {
					t.Fatalf("expected restarted strict child to succeed after replayed initialize, got: %s", l)
				}
				_ = inW.Close()
				<-doneCh
				return
			}
		case <-respDeadline:
			t.Fatal("timed out waiting for response from restarted child #2")
		}
	}
}

func TestStdioProxy_FailedInitializeIsNotCached(t *testing.T) {
	t.Setenv("GO_WANT_HELPER_PROCESS", "1")
	t.Setenv("MOCK_MODE", "reject_initialize")

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	t.Cleanup(func() {
		_ = inW.Close()
		_ = outW.Close()
	})

	// Child always rejects initialize with a JSON-RPC error frame.
	p := NewStdioProxyWithIO(
		os.Args[0],
		[]string{"-test.run=^TestHelperProcess$", "--"},
		false,
		nil,
		inR,
		outW,
		nil,
	)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- p.Start(ctx)
	}()

	lineCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(outR)
		if sc.Scan() {
			lineCh <- sc.Text()
		}
	}()

	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`+"\n")
	select {
	case l := <-lineCh:
		if !strings.Contains(l, `"bad init"`) {
			t.Fatalf("expected initialize error frame, got: %s", l)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for failed initialize response")
	}

	p.mu.Lock()
	cached := p.cachedInitReq
	p.mu.Unlock()
	if cached != nil {
		t.Fatalf("expected failed initialize NOT to be cached, got: %+v", cached)
	}

	_ = inW.Close()
	<-doneCh
}
