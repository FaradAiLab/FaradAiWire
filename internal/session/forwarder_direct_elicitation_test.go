package session

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

func TestForwarder_ForwardDirectSSE_ElicitationInterleavesWithoutFrameCorruption(t *testing.T) {
	upstream := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)
		fmt.Fprintf(w, "event: endpoint\ndata: /backend/message?sessionId=upstream-sess-1\n\n")
		flusher.Flush()
		for i := 0; i < 40; i++ {
			fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tick\",\"params\":{\"n\":%d}}\n\n", i)
			flusher.Flush()
			time.Sleep(5 * time.Millisecond)
		}
		<-r.Context().Done()
	}))
	defer upstream.Close()

	f := NewForwarder(nil, nil, nil)
	reqr := NewClientRequester()
	f.SetClientRequester(reqr)

	sidCh := make(chan string, 1)
	gateway := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.ForwardDirectSSE(w, r, upstream.URL, func(sessionID, _ string) {
			select {
			case sidCh <- sessionID:
			default:
			}
		})
	}))
	defer gateway.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	httpReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, gateway.URL, nil)
	resp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatalf("GET gateway: %v", err)
	}
	defer resp.Body.Close()

	var sid string
	select {
	case sid = <-sidCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for gateway session id")
	}

	type result struct {
		resp *mcp.Response
		err  error
	}
	resCh := make(chan result, 1)
	go func() {
		// Wait until the sender is registered by the forwarder.
		for i := 0; i < 100 && !reqr.HasSender(sid); i++ {
			time.Sleep(10 * time.Millisecond)
		}
		r, rErr := reqr.Request(ctx, sid, "elicitation/create", map[string]any{"message": "approve?"})
		resCh <- result{r, rErr}
	}()

	var elicitID string
	scanner := bufio.NewScanner(resp.Body)
	var event, data string
	for scanner.Scan() && elicitID == "" {
		line := scanner.Text()
		switch {
		case strings.HasPrefix(line, "event:"):
			event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		case strings.HasPrefix(line, "data:"):
			data = strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		case line == "":
			if event == "message" {
				var m map[string]any
				if err := json.Unmarshal([]byte(data), &m); err != nil {
					t.Fatalf("corrupted/interleaved SSE frame %q: %v", data, err)
				}
				if id, ok := IsServerRequestID(m["id"]); ok && m["method"] == "elicitation/create" {
					elicitID = id
				}
			}
			event, data = "", ""
		}
	}
	if elicitID == "" {
		t.Fatalf("never received elicitation/create frame (scan err=%v)", scanner.Err())
	}
	if !reqr.HandleResponse(sid, &mcp.Response{JSONRPC: "2.0", ID: elicitID, Result: json.RawMessage(`{"action":"accept","content":{"confirm":true}}`)}) {
		t.Fatal("expected HandleResponse to match active waiter")
	}
	got := <-resCh
	if got.err != nil || got.resp == nil || !strings.Contains(string(got.resp.Result), `"confirm":true`) {
		t.Fatalf("unexpected elicitation result: resp=%+v err=%v", got.resp, got.err)
	}
}
