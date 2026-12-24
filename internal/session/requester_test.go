package session

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

func TestClientRequester_CorrelatesAndIsolates(t *testing.T) {
	reqr := NewClientRequester()

	sentCh := make(chan []byte, 4)
	reqr.RegisterSender("sess_a", func(_ context.Context, payload []byte) error {
		sentCh <- append([]byte(nil), payload...)
		return nil
	})
	if !reqr.HasSender("sess_a") {
		t.Fatal("expected HasSender(sess_a) == true")
	}
	if reqr.HasSender("sess_b") {
		t.Fatal("expected HasSender(sess_b) == false")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	var gotResp *mcp.Response
	var reqErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		gotResp, reqErr = reqr.Request(ctx, "sess_a", "elicitation/create", map[string]any{"message": "approve?"})
	}()

	rawSent := <-sentCh
	parsed, _, isReq, err := mcp.ParseMessage(rawSent)
	if err != nil || !isReq || parsed == nil {
		t.Fatalf("ParseMessage outbound failed: %v", err)
	}
	reqID, isSrv := IsServerRequestID(parsed.ID)
	if !isSrv {
		t.Fatalf("expected srv_ prefixed ID, got %v", parsed.ID)
	}

	// Wrong session cannot fulfill sess_a's waiter.
	if reqr.HandleResponse("sess_b", &mcp.Response{JSONRPC: "2.0", ID: reqID, Result: json.RawMessage(`{"action":"accept"}`)}) {
		t.Fatal("cross-session response must not match")
	}

	// Correct session delivers cleanly.
	if !reqr.HandleResponse("sess_a", &mcp.Response{JSONRPC: "2.0", ID: reqID, Result: json.RawMessage(`{"action":"accept","content":{"confirm":true}}`)}) {
		t.Fatal("expected matching HandleResponse to return true")
	}

	// Duplicate response dropped safely.
	if reqr.HandleResponse("sess_a", &mcp.Response{JSONRPC: "2.0", ID: reqID, Result: json.RawMessage(`{"action":"decline"}`)}) {
		t.Fatal("duplicate response must be dropped")
	}

	// Unknown ID dropped safely.
	if reqr.HandleResponse("sess_a", &mcp.Response{JSONRPC: "2.0", ID: "srv_doesnotexist", Result: json.RawMessage(`{}`)}) {
		t.Fatal("unknown srv_* response must be dropped")
	}

	wg.Wait()
	if reqErr != nil || gotResp == nil {
		t.Fatalf("Request failed: resp=%v err=%v", gotResp, reqErr)
	}
	if string(gotResp.Result) != `{"action":"accept","content":{"confirm":true}}` {
		t.Fatalf("unexpected response result: %s", string(gotResp.Result))
	}
}

func TestClientRequester_UnregisterCancelsWaiters(t *testing.T) {
	reqr := NewClientRequester()
	started := make(chan struct{})
	reqr.RegisterSender("sess_close", func(_ context.Context, _ []byte) error {
		close(started)
		return nil
	})

	errCh := make(chan error, 1)
	go func() {
		_, err := reqr.Request(context.Background(), "sess_close", "elicitation/create", map[string]any{})
		errCh <- err
	}()

	<-started
	reqr.UnregisterSession("sess_close")

	select {
	case err := <-errCh:
		if !errors.Is(err, ErrClientSessionClosed) {
			t.Fatalf("expected ErrClientSessionClosed, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("UnregisterSession did not cancel active waiter promptly")
	}
	if reqr.HasSender("sess_close") {
		t.Fatal("expected sender removed after UnregisterSession")
	}
}
