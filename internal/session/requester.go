package session

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

const (
	// ServerRequestIDPrefix marks server-initiated JSON-RPC requests sent to MCP clients.
	ServerRequestIDPrefix = "srv_"

	maxPendingClientRequestsPerSession = 32
	maxPendingClientRequestsTotal      = 512
)

var (
	// ErrNoClientChannel indicates no active outbound SSE/Stdio sender is registered for the session.
	ErrNoClientChannel = errors.New("no active client channel for server-initiated request")

	// ErrClientSessionClosed indicates the target client session closed while awaiting a response.
	ErrClientSessionClosed = errors.New("client session closed while awaiting response")

	// ErrTooManyClientRequests indicates bounded pending request limits were reached.
	ErrTooManyClientRequests = errors.New("too many pending server-initiated client requests")
)

// ClientSender delivers a serialized JSON-RPC request frame to the connected MCP client.
type ClientSender func(ctx context.Context, payload []byte) error

type clientWaiterKey struct {
	sessionID string
	requestID string
}

type clientWaiter struct {
	ch     chan *mcp.Response
	closed bool
}

// ClientRequester coordinates bounded bidirectional server->client JSON-RPC requests
// (e.g. MCP elicitation/create) correlated by srv_<16-hex> identifiers.
type ClientRequester struct {
	mu            sync.RWMutex
	senders       map[string]ClientSender
	waiters       map[clientWaiterKey]*clientWaiter
	perSessionCnt map[string]int
}

// NewClientRequester creates a bounded ClientRequester.
func NewClientRequester() *ClientRequester {
	return &ClientRequester{
		senders:       make(map[string]ClientSender),
		waiters:       make(map[clientWaiterKey]*clientWaiter),
		perSessionCnt: make(map[string]int),
	}
}

// IsServerRequestID reports whether id is a string matching the srv_ prefix.
func IsServerRequestID(id interface{}) (string, bool) {
	s, ok := id.(string)
	if !ok {
		return "", false
	}
	if !strings.HasPrefix(s, ServerRequestIDPrefix) || len(s) <= len(ServerRequestIDPrefix) {
		return "", false
	}
	return s, true
}

func generateServerRequestID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("session: crypto/rand failed: %v", err))
	}
	return ServerRequestIDPrefix + hex.EncodeToString(b[:])
}

// RegisterSender associates an outbound transport writer with sessionID.
func (r *ClientRequester) RegisterSender(sessionID string, sender ClientSender) {
	if r == nil || sessionID == "" || sender == nil {
		return
	}
	r.mu.Lock()
	r.senders[sessionID] = sender
	r.mu.Unlock()
}

// HasSender reports whether sessionID currently has an active outbound sender.
func (r *ClientRequester) HasSender(sessionID string) bool {
	if r == nil || sessionID == "" {
		return false
	}
	r.mu.RLock()
	sender, ok := r.senders[sessionID]
	r.mu.RUnlock()
	return ok && sender != nil
}

// UnregisterSession removes the sender for sessionID and cancels all active waiters immediately.
func (r *ClientRequester) UnregisterSession(sessionID string) {
	if r == nil || sessionID == "" {
		return
	}
	r.mu.Lock()
	delete(r.senders, sessionID)
	delete(r.perSessionCnt, sessionID)
	for key, w := range r.waiters {
		if key.sessionID == sessionID {
			if !w.closed {
				w.closed = true
				close(w.ch)
			}
			delete(r.waiters, key)
		}
	}
	r.mu.Unlock()
}

// Request sends a server-initiated JSON-RPC request to sessionID and waits for the matching
// response, context cancellation, or session close.
func (r *ClientRequester) Request(ctx context.Context, sessionID, method string, params interface{}) (*mcp.Response, error) {
	if r == nil || sessionID == "" {
		return nil, ErrNoClientChannel
	}
	if ctx == nil {
		ctx = context.Background()
	}

	rawParams, err := json.Marshal(params)
	if err != nil {
		return nil, fmt.Errorf("marshal server request params: %w", err)
	}

	reqID := generateServerRequestID()
	key := clientWaiterKey{sessionID: sessionID, requestID: reqID}
	waiter := &clientWaiter{ch: make(chan *mcp.Response, 1)}

	r.mu.Lock()
	sender, hasSender := r.senders[sessionID]
	if !hasSender || sender == nil {
		r.mu.Unlock()
		return nil, ErrNoClientChannel
	}
	if r.perSessionCnt[sessionID] >= maxPendingClientRequestsPerSession || len(r.waiters) >= maxPendingClientRequestsTotal {
		r.mu.Unlock()
		return nil, ErrTooManyClientRequests
	}
	r.waiters[key] = waiter
	r.perSessionCnt[sessionID]++
	r.mu.Unlock()

	cleanup := func() {
		r.mu.Lock()
		if cur, ok := r.waiters[key]; ok && cur == waiter {
			delete(r.waiters, key)
			if r.perSessionCnt[sessionID] > 1 {
				r.perSessionCnt[sessionID]--
			} else {
				delete(r.perSessionCnt, sessionID)
			}
		}
		r.mu.Unlock()
	}

	payload, err := json.Marshal(&mcp.Request{
		JSONRPC: "2.0",
		ID:      reqID,
		Method:  method,
		Params:  rawParams,
	})
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("marshal server request: %w", err)
	}

	if err := sender(ctx, payload); err != nil {
		cleanup()
		return nil, err
	}

	select {
	case resp, ok := <-waiter.ch:
		cleanup()
		if !ok || resp == nil {
			return nil, ErrClientSessionClosed
		}
		return resp, nil
	case <-ctx.Done():
		cleanup()
		return nil, ctx.Err()
	}
}

// HandleResponse routes an inbound JSON-RPC response matching (sessionID, srv_*) to its waiter.
// Returns true when the response matched an active waiter; unknown or duplicate IDs are safely dropped.
func (r *ClientRequester) HandleResponse(sessionID string, resp *mcp.Response) bool {
	if r == nil || sessionID == "" || resp == nil {
		return false
	}
	reqID, ok := IsServerRequestID(resp.ID)
	if !ok {
		return false
	}
	key := clientWaiterKey{sessionID: sessionID, requestID: reqID}

	r.mu.Lock()
	waiter, exists := r.waiters[key]
	if !exists || waiter.closed {
		r.mu.Unlock()
		return false
	}
	delete(r.waiters, key)
	if r.perSessionCnt[sessionID] > 1 {
		r.perSessionCnt[sessionID]--
	} else {
		delete(r.perSessionCnt, sessionID)
	}
	waiter.closed = true
	cp := *resp
	waiter.ch <- &cp
	close(waiter.ch)
	r.mu.Unlock()
	return true
}
