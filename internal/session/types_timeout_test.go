package session

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/settings"
	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

func newMockStdioUpstream(t *testing.T, timeoutSec int) (*UpstreamSession, io.ReadCloser, func()) {
	t.Helper()
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	sc := settings.NewCache(nil)
	if timeoutSec > 0 {
		s := settings.DefaultOperationalSettings()
		s.Timeouts.ToolExecutionTimeoutSec = timeoutSec
		sc.Update(s)
	}
	up := &UpstreamSession{
		ProtocolID:    "mock",
		ProtocolName:  "mock",
		Type:          "stdio",
		Status:        "READY",
		stdin:         pw,
		pendingCalls:  make(map[string]chan *mcp.Response),
		procExitCh:    make(chan struct{}),
		settingsCache: sc,
	}
	cleanup := func() {
		up.Close()
		_ = pr.Close()
	}
	return up, pr, cleanup
}

func TestUpstreamSession_CallTool_TimeoutAndCancellation(t *testing.T) {
	t.Run("enforces ToolExecutionTimeoutSec and sends numeric requestId cancellation", func(t *testing.T) {
		up, stdinReader, cleanup := newMockStdioUpstream(t, 1)
		defer cleanup()

		var (
			mu       sync.Mutex
			received []map[string]any
		)
		readDone := make(chan struct{})
		go func() {
			defer close(readDone)
			sc := bufio.NewScanner(stdinReader)
			for sc.Scan() {
				var msg map[string]any
				if err := json.Unmarshal(sc.Bytes(), &msg); err == nil {
					mu.Lock()
					received = append(received, msg)
					mu.Unlock()
				}
			}
		}()

		req := &mcp.Request{JSONRPC: "2.0", ID: json.Number("42"), Method: "tools/call", Params: json.RawMessage(`{"name":"slow"}`)}
		start := time.Now()
		_, err := up.CallTool(context.Background(), req)
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
		if elapsed > 3*time.Second {
			t.Fatalf("timeout took too long: %v", elapsed)
		}

		// Subprocess must remain healthy (not blindly killed on single timeout).
		if !up.IsHealthy() {
			t.Fatal("expected shared healthy subprocess to remain READY after single-call timeout")
		}

		time.Sleep(50 * time.Millisecond)
		cleanup()
		<-readDone

		mu.Lock()
		defer mu.Unlock()
		var foundCancel bool
		for _, m := range received {
			if m["method"] == "notifications/cancelled" {
				params, _ := m["params"].(map[string]any)
				if idVal, ok := params["requestId"].(float64); ok && idVal == 42 {
					foundCancel = true
				} else {
					t.Fatalf("expected numeric requestId=42 in notifications/cancelled, got %#v", params)
				}
			}
		}
		if !foundCancel {
			t.Fatalf("expected notifications/cancelled to be sent, got messages: %#v", received)
		}
	})

	t.Run("preserves string requestId and never cancels initialize", func(t *testing.T) {
		up, stdinReader, cleanup := newMockStdioUpstream(t, 5)
		defer cleanup()

		var (
			mu       sync.Mutex
			received []map[string]any
		)
		readDone := make(chan struct{})
		go func() {
			defer close(readDone)
			sc := bufio.NewScanner(stdinReader)
			for sc.Scan() {
				var msg map[string]any
				if err := json.Unmarshal(sc.Bytes(), &msg); err == nil {
					mu.Lock()
					received = append(received, msg)
					mu.Unlock()
				}
			}
		}()

		// 1. Earlier caller deadline beats longer ToolExecutionTimeoutSec (5s) for string ID.
		shortCtx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer cancel()
		if _, err := up.CallTool(shortCtx, &mcp.Request{JSONRPC: "2.0", ID: "req-str-1", Method: "tools/call"}); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected DeadlineExceeded, got %v", err)
		}

		// 2. initialize must never emit notifications/cancelled.
		initCtx, initCancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer initCancel()
		if _, err := up.CallTool(initCtx, &mcp.Request{JSONRPC: "2.0", ID: "init-1", Method: "initialize"}); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected DeadlineExceeded on init, got %v", err)
		}

		time.Sleep(50 * time.Millisecond)
		cleanup()
		<-readDone

		mu.Lock()
		defer mu.Unlock()
		var stringCancelCount, initCancelCount int
		for _, m := range received {
			if m["method"] == "notifications/cancelled" {
				params, _ := m["params"].(map[string]any)
				switch params["requestId"] {
				case "req-str-1":
					stringCancelCount++
				case "init-1":
					initCancelCount++
				}
			}
		}
		if stringCancelCount != 1 {
			t.Fatalf("expected 1 string cancellation for req-str-1, got %d (msgs=%#v)", stringCancelCount, received)
		}
		if initCancelCount != 0 {
			t.Fatalf("expected 0 cancellations for initialize, got %d", initCancelCount)
		}
	})

	t.Run("concurrent healthy call survives sibling timeout", func(t *testing.T) {
		up, stdinReader, cleanup := newMockStdioUpstream(t, 5)
		defer cleanup()

		go func() {
			sc := bufio.NewScanner(stdinReader)
			for sc.Scan() {
				var req mcp.Request
				if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
					continue
				}
				if req.ID == "fast" {
					up.pendingCallsMu.Lock()
					ch := up.pendingCalls["fast"]
					up.pendingCallsMu.Unlock()
					if ch != nil {
						ch <- &mcp.Response{JSONRPC: "2.0", ID: "fast", Result: json.RawMessage(`{"ok":true}`)}
					}
				}
			}
		}()

		errCh := make(chan error, 1)
		go func() {
			slowCtx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			_, err := up.CallTool(slowCtx, &mcp.Request{JSONRPC: "2.0", ID: "slow", Method: "tools/call"})
			errCh <- err
		}()

		fastCtx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		resp, err := up.CallTool(fastCtx, &mcp.Request{JSONRPC: "2.0", ID: "fast", Method: "tools/call"})
		if err != nil || resp == nil {
			t.Fatalf("expected fast call to succeed, got resp=%v err=%v", resp, err)
		}
		if slowErr := <-errCh; !errors.Is(slowErr, context.DeadlineExceeded) {
			t.Fatalf("expected slow call DeadlineExceeded, got %v", slowErr)
		}
		if !up.IsHealthy() {
			t.Fatal("expected session to remain healthy after sibling timeout")
		}
	})

	t.Run("wedged stdin pipe times out cleanly and closes session", func(t *testing.T) {
		up, stdinReader, cleanup := newMockStdioUpstream(t, 5)
		defer cleanup()
		_ = stdinReader // intentionally never read so OS pipe buffer fills up

		// Send large payload to fill the pipe buffer (~64KB on macOS/Linux) so write blocks.
		large := make([]byte, 256*1024)
		for i := range large {
			large[i] = 'a'
		}
		params, _ := json.Marshal(map[string]string{"blob": string(large)})

		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		_, err := up.CallTool(ctx, &mcp.Request{JSONRPC: "2.0", ID: 99, Method: "tools/call", Params: params})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected DeadlineExceeded on wedged stdin pipe, got %v", err)
		}
		if up.IsHealthy() {
			t.Fatal("expected wedged subprocess session to be closed")
		}
	})

	t.Run("sendCancelledNotification timeout does not close healthy subprocess", func(t *testing.T) {
		up, stdinReader, cleanup := newMockStdioUpstream(t, 5)
		defer cleanup()
		_ = stdinReader // intentionally never read so OS pipe buffer fills up

		// Fill the pipe buffer using a direct write on a separate pipe write end via non-blocking check,
		// or simply hold writeSem so sendCancelledNotification hits its 250ms timeout.
		sem := up.getWriteSem()
		sem <- struct{}{}
		up.sendCancelledNotification(json.Number("77"), context.DeadlineExceeded)
		<-sem

		if !up.IsHealthy() {
			t.Fatal("expected sendCancelledNotification timeout under contention NOT to close healthy session")
		}

		// Also verify closeOnTimeout=false on writeStdinLineCtx keeps session healthy when Write itself blocks.
		shortCtx, shortCancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer shortCancel()
		large := make([]byte, 256*1024)
		for i := range large {
			large[i] = 'b'
		}
		wedged, err := up.writeStdinLineCtx(shortCtx, large, false)
		if !errors.Is(err, context.DeadlineExceeded) || wedged {
			t.Fatalf("expected (false, DeadlineExceeded) with closeOnTimeout=false, got (%v, %v)", wedged, err)
		}
		if !up.IsHealthy() {
			t.Fatal("expected session to stay healthy when closeOnTimeout=false expires during Write")
		}
	})
}
