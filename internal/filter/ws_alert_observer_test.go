package filter

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

type recordingBroadcaster struct {
	mu     sync.Mutex
	events []interface{}
}

func (r *recordingBroadcaster) Broadcast(event interface{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event)
}

func (r *recordingBroadcaster) snapshot() []interface{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]interface{}, len(r.events))
	copy(out, r.events)
	return out
}

func TestWSAlertObserver_FilteringAndMetadata(t *testing.T) {
	fixedTime := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)

	tests := []struct {
		name         string
		event        *AuditEvent
		wantCount    int
		wantCategory string
		wantFragment string
		wantEventID  string
		wantDecision string
	}{
		{
			name: "blocked emits block alert",
			event: &AuditEvent{
				ID:          "inv-1",
				Timestamp:   fixedTime,
				FilterName:  "dlp",
				MatchedRule: "tckn",
				ToolName:    "query_db",
				Decision:    DecisionBlocked,
			},
			wantCount:    1,
			wantCategory: "block",
			wantFragment: "audit",
			wantEventID:  "inv-1",
			wantDecision: DecisionBlocked,
		},
		{
			name: "critical emits critical alert",
			event: &AuditEvent{
				ID:         "inv-2",
				Timestamp:  fixedTime,
				FilterName: "guard",
				ToolName:   "exec_cmd",
				Decision:   DecisionCritical,
			},
			wantCount:    1,
			wantCategory: "critical",
			wantFragment: "audit",
			wantEventID:  "inv-2",
			wantDecision: DecisionCritical,
		},
		{
			name: "lowercase legacy block normalized",
			event: &AuditEvent{
				TraceID:    "trace-3",
				Timestamp:  fixedTime,
				FilterName: "dlp",
				Method:     "tools/call",
				Decision:   "denied",
			},
			wantCount:    1,
			wantCategory: "block",
			wantFragment: "audit",
			wantEventID:  "trace-3",
			wantDecision: DecisionBlocked,
		},
		{
			name: "operator denied HITL suppressed",
			event: &AuditEvent{
				ID:              "inv-hitl-op",
				Timestamp:       fixedTime,
				FilterName:      "hitl",
				ToolName:        "drop_table",
				Decision:        DecisionBlocked,
				ErrorCode:       mcp.ErrHITLDenied,
				HumanApproved:   false,
				ApprovedBy:      "local-operator",
				ApprovalChannel: "web_ws",
			},
			wantCount: 0,
		},
		{
			name: "system fail-closed HITL NOT suppressed",
			event: &AuditEvent{
				ID:              "inv-hitl-sys",
				Timestamp:       fixedTime,
				FilterName:      "hitl",
				ToolName:        "drop_table",
				Decision:        DecisionBlocked,
				ErrorCode:       mcp.ErrHITLDenied,
				HumanApproved:   false,
				ApprovedBy:      "system:fail_closed",
				ApprovalChannel: "headless",
			},
			wantCount:    1,
			wantCategory: "block",
			wantFragment: "audit",
			wantEventID:  "inv-hitl-sys",
			wantDecision: DecisionBlocked,
		},
		{
			name: "system timeout HITL NOT suppressed",
			event: &AuditEvent{
				ID:              "inv-hitl-timeout",
				Timestamp:       fixedTime,
				FilterName:      "guard",
				ToolName:        "delete_bucket",
				Decision:        DecisionBlocked,
				ErrorCode:       mcp.ErrHITLDenied,
				HumanApproved:   false,
				ApprovedBy:      "system:timeout",
				ApprovalChannel: "web_ws",
			},
			wantCount:    1,
			wantCategory: "block",
			wantFragment: "audit",
			wantEventID:  "inv-hitl-timeout",
			wantDecision: DecisionBlocked,
		},
		{
			name:      "allowed ignored",
			event:     &AuditEvent{ID: "inv-ok", Decision: DecisionAllowed},
			wantCount: 0,
		},
		{
			name:      "masked ignored",
			event:     &AuditEvent{ID: "inv-mask", Decision: DecisionMasked},
			wantCount: 0,
		},
		{
			name:      "audit ignored",
			event:     &AuditEvent{ID: "inv-aud", Decision: DecisionAudit},
			wantCount: 0,
		},
		{
			name:      "pending ignored",
			event:     &AuditEvent{ID: "inv-pend", Decision: DecisionPending},
			wantCount: 0,
		},
		{
			name:      "error ignored",
			event:     &AuditEvent{ID: "inv-err", Decision: DecisionError},
			wantCount: 0,
		},
		{
			name:      "nil event ignored",
			event:     nil,
			wantCount: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := &recordingBroadcaster{}
			obs := NewWSAlertObserver(rec)
			obs.LogEvent(tc.event)

			got := rec.snapshot()
			if len(got) != tc.wantCount {
				t.Fatalf("broadcast count = %d, want %d", len(got), tc.wantCount)
			}
			if tc.wantCount == 0 {
				return
			}

			msg, ok := got[0].(SecurityAlertMessage)
			if !ok {
				t.Fatalf("expected SecurityAlertMessage, got %T", got[0])
			}
			if msg.Type != "SECURITY_ALERT" {
				t.Errorf("type = %q, want SECURITY_ALERT", msg.Type)
			}
			if msg.Category != tc.wantCategory {
				t.Errorf("category = %q, want %q", msg.Category, tc.wantCategory)
			}
			if msg.TargetFragment != tc.wantFragment {
				t.Errorf("target_fragment = %q, want %q", msg.TargetFragment, tc.wantFragment)
			}
			if msg.EventID != tc.wantEventID {
				t.Errorf("event_id = %q, want %q", msg.EventID, tc.wantEventID)
			}
			if msg.Decision != tc.wantDecision {
				t.Errorf("decision = %q, want %q", msg.Decision, tc.wantDecision)
			}
			if msg.Timestamp != fixedTime.Format(time.RFC3339) {
				t.Errorf("timestamp = %q, want %q", msg.Timestamp, fixedTime.Format(time.RFC3339))
			}
		})
	}
}

func TestWSAlertObserver_SecretHygiene(t *testing.T) {
	rec := &recordingBroadcaster{}
	obs := NewWSAlertObserver(rec)

	canaries := []string{
		"sk-secret-canary-999",
		"SSN-123-45-6789",
		"raw-arg-secret-value",
		"response-secret-token",
		"error-msg-secret-leak",
	}

	obs.LogEvent(&AuditEvent{
		ID:               "inv-secret-1",
		Timestamp:        time.Now().UTC(),
		FilterName:       "dlp",
		MatchedRule:      "api_key",
		ToolName:         "http_post",
		Decision:         DecisionBlocked,
		RawPayload:       canaries[0],
		OriginalPayload:  canaries[1],
		OriginalRequest:  canaries[2],
		Request:          canaries[2],
		OriginalResponse: canaries[3],
		Response:         canaries[3],
		Message:          canaries[4],
		ErrorMessage:     canaries[4],
	})

	got := rec.snapshot()
	if len(got) != 1 {
		t.Fatalf("expected 1 broadcast, got %d", len(got))
	}
	rawJSON, err := json.Marshal(got[0])
	if err != nil {
		t.Fatalf("marshal alert: %v", err)
	}
	s := string(rawJSON)
	for _, canary := range canaries {
		if strings.Contains(s, canary) {
			t.Errorf("SECURITY_ALERT leaked canary secret %q: %s", canary, s)
		}
	}
}

func TestWSAlertObserver_LazyBindingAndRaceSafety(t *testing.T) {
	obs := NewWSAlertObserver(nil)
	// Calling before broadcaster is bound must be a safe no-op.
	obs.LogEvent(&AuditEvent{ID: "pre-bind", Decision: DecisionBlocked})

	rec := &recordingBroadcaster{}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				if (idx+j)%3 == 0 {
					obs.SetBroadcaster(rec)
				}
				obs.LogEvent(&AuditEvent{
					ID:         "race-evt",
					FilterName: "dlp",
					ToolName:   "read_file",
					Decision:   DecisionBlocked,
				})
			}
		}(i)
	}
	wg.Wait()

	if len(rec.snapshot()) == 0 {
		t.Fatal("expected at least one broadcast after lazy SetBroadcaster")
	}
}

func TestWSAlertObserver_ZeroAllocOnAllowed(t *testing.T) {
	rec := &recordingBroadcaster{}
	obs := NewWSAlertObserver(rec)
	ev := &AuditEvent{
		ID:         "inv-allowed",
		FilterName: "dlp",
		ToolName:   "list_files",
		Decision:   DecisionAllowed,
	}

	allocs := testing.AllocsPerRun(100, func() {
		obs.LogEvent(ev)
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocations on ALLOWED event, got %.2f", allocs)
	}
	if len(rec.snapshot()) != 0 {
		t.Fatalf("expected 0 broadcasts on ALLOWED event, got %d", len(rec.snapshot()))
	}
}

type staticErrorFilter struct {
	BaseSecurityFilter
	name string
	err  *mcp.Error
}

func (f staticErrorFilter) Name() string { return f.name }
func (f staticErrorFilter) Order() int   { return 70 }
func (f staticErrorFilter) ExecuteRequest(_ context.Context, _ *mcp.Request) (*mcp.Response, error) {
	return nil, f.err
}

type capturingAuditLogger struct {
	mu     sync.Mutex
	events []*AuditEvent
}

func (c *capturingAuditLogger) LogEvent(ev *AuditEvent) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, ev)
}

func TestPipeline_DeferredApproval_RecordsPendingWithoutWSAlert(t *testing.T) {
	broadcaster := &recordingBroadcaster{}
	wsObs := NewWSAlertObserver(broadcaster)
	capture := &capturingAuditLogger{}
	pipe := NewPipeline(NewMultiAuditLogger(capture, wsObs))
	pipe.RegisterFilter(staticErrorFilter{
		name: "hitl",
		err:  mcp.NewError(mcp.ErrHITLApprovalRequired, "approval required", map[string]interface{}{"approval_id": "apr_test123"}),
	})

	req := &mcp.Request{
		JSONRPC: "2.0",
		ID:      1,
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"delete_record","arguments":{"id":"42"}}`),
	}
	_, mcpErr := pipe.ProcessRequest(context.Background(), req)
	if mcpErr == nil || mcpErr.Code != mcp.ErrHITLApprovalRequired {
		t.Fatalf("expected -32005 ErrHITLApprovalRequired, got %+v", mcpErr)
	}

	capture.mu.Lock()
	defer capture.mu.Unlock()
	if len(capture.events) != 1 {
		t.Fatalf("expected 1 audit event, got %d", len(capture.events))
	}
	ev := capture.events[0]
	if ev.Decision != DecisionPending || ev.RequestDecision != DecisionPending {
		t.Fatalf("expected PENDING decision, got decision=%q req_decision=%q", ev.Decision, ev.RequestDecision)
	}
	if len(broadcaster.snapshot()) != 0 {
		t.Fatalf("expected 0 SECURITY_ALERT broadcasts for PENDING -32005, got %d", len(broadcaster.snapshot()))
	}
}
