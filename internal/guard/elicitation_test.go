package guard

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/FaradAiLab/FaradAiWire/internal/agent"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/types"
	"github.com/FaradAiLab/FaradAiWire/internal/guard/hitltypes"
	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

type fakeElicitationRequester struct {
	capable    bool
	hasChannel bool
	called     int
	lastMethod string
	lastParams map[string]interface{}
	resp       *mcp.Response
	err        error
}

func (f *fakeElicitationRequester) IsElicitationCapable(_ context.Context, _, _, _ string) bool {
	return f.capable
}

func (f *fakeElicitationRequester) HasClientChannel(_ string) bool {
	return f.hasChannel
}

func (f *fakeElicitationRequester) RequestClient(_ context.Context, _, method string, params interface{}) (*mcp.Response, error) {
	f.called++
	f.lastMethod = method
	if m, ok := params.(map[string]interface{}); ok {
		f.lastParams = m
	}
	return f.resp, f.err
}

type staticAgentResolver struct {
	agent.Resolver
	cfgs map[string]*agent.RouteConfig
}

func (r staticAgentResolver) GetAgentConfig(agentName string) (*agent.RouteConfig, error) {
	if cfg, ok := r.cfgs[agentName]; ok {
		return cfg, nil
	}
	return nil, errors.New("not found")
}

type stubPreviewMasker struct{ lastAgent any }

func (m *stubPreviewMasker) MaskPreview(ctx context.Context, text string) string {
	m.lastAgent = ctx.Value(types.AgentNameContextKey)
	return strings.ReplaceAll(text, "CUST-987654", "[REDACTED:MUSTERI_NO]")
}

func TestBuildElicitationParams_ActivePreviewMaskerAndSecretFloor(t *testing.T) {
	req := &HITLRequest{
		ToolName:  "send_email",
		AgentName: "finance",
		Arguments: map[string]interface{}{
			"body":    "Musteri CUST-987654",
			"api_key": "sk-super-secret-value-1234567890",
		},
	}
	masker := &stubPreviewMasker{}
	msg := buildElicitationParamsWith(context.Background(), req, masker)["message"].(string)
	if strings.Contains(msg, "CUST-987654") || !strings.Contains(msg, "[REDACTED:MUSTERI_NO]") {
		t.Fatalf("expected DLP masker redaction, got %s", msg)
	}
	if strings.Contains(msg, "sk-super-secret") {
		t.Fatalf("secret floor leaked api key: %s", msg)
	}
	if masker.lastAgent != "finance" {
		t.Fatalf("expected agent-scoped ctx, got %v", masker.lastAgent)
	}

	// nil masker (DLP disabled) still enforces the secret floor.
	msgNil := buildElicitationParamsWith(context.Background(), req, nil)["message"].(string)
	if strings.Contains(msgNil, "sk-super-secret") {
		t.Fatalf("secret floor leaked without masker: %s", msgNil)
	}
}

func TestBuildElicitationParams_SecretMaskingAndPreviewCap(t *testing.T) {
	longVal := strings.Repeat("x", 400)
	req := &HITLRequest{
		ToolName:     "http_post",
		AgentName:    "default",
		ClientName:   "cursor-ide",
		ThreatDomain: "DLP_POLICY",
		RiskScore:    0.92,
		Arguments: map[string]interface{}{
			"api_key":  "sk-super-secret-value-1234567890",
			"password": "my-secret-password",
			"header":   "Bearer eyJhbGciOiJIUzI1NiJ9.abcdef",
			"payload":  longVal,
		},
	}

	params := buildElicitationParams(req)
	msg, ok := params["message"].(string)
	if !ok {
		t.Fatalf("expected string message, got %T", params["message"])
	}
	for _, canary := range []string{"sk-super-secret-value-1234567890", "my-secret-password", "eyJhbGciOiJIUzI1NiJ9"} {
		if strings.Contains(msg, canary) {
			t.Fatalf("elicitation message leaked secret %q: %s", canary, msg)
		}
	}
	if !strings.Contains(msg, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] placeholder in message: %s", msg)
	}
	_, preview, ok := strings.Cut(msg, "Args preview: ")
	if !ok {
		t.Fatalf("missing Args preview line in message: %s", msg)
	}
	if utf8.RuneCountInString(preview) > maxElicitationPreviewRunes {
		t.Fatalf("expected preview <= %d runes, got %d", maxElicitationPreviewRunes, utf8.RuneCountInString(preview))
	}

	schema, ok := params["requestedSchema"].(map[string]interface{})
	if !ok || schema["type"] != "object" {
		t.Fatalf("unexpected requestedSchema: %+v", params["requestedSchema"])
	}
}

func TestHITLDispatcher_TieredOrchestrator_ElicitationPaths(t *testing.T) {
	store := newMemoryApprovalStore()

	// 1. accept + confirm:true approves via mcp_elicitation
	elicApprove := &fakeElicitationRequester{
		capable:    true,
		hasChannel: true,
		resp:       &mcp.Response{JSONRPC: "2.0", ID: "srv_1", Result: json.RawMessage(`{"action":"accept","content":{"confirm":true}}`)},
	}
	d1 := NewHITLDispatcher(HITLDispatcherConfig{
		Timeout:       50 * time.Millisecond,
		ApprovalStore: store,
		Elicitation:   elicApprove,
	})
	req1 := &HITLRequest{SessionID: "sess_e1", AgentName: "default", ToolName: "delete_record", Arguments: map[string]interface{}{"id": 1}}
	ok, err := d1.RequestApproval(context.Background(), req1)
	if !ok || err != nil || req1.ApprovalChannel != hitltypes.ChannelMCPElicitation {
		t.Fatalf("expected mcp_elicitation approval, got ok=%v ch=%q err=%v", ok, req1.ApprovalChannel, err)
	}
	if elicApprove.called != 1 || elicApprove.lastMethod != "elicitation/create" {
		t.Fatalf("expected single elicitation/create call, got %d (%s)", elicApprove.called, elicApprove.lastMethod)
	}

	// 2. decline / cancel / accept+confirm:false deny (-32000)
	for _, rawResult := range []string{
		`{"action":"decline"}`,
		`{"action":"cancel"}`,
		`{"action":"accept","content":{"confirm":false}}`,
	} {
		elicDeny := &fakeElicitationRequester{
			capable:    true,
			hasChannel: true,
			resp:       &mcp.Response{JSONRPC: "2.0", ID: "srv_2", Result: json.RawMessage(rawResult)},
		}
		dDeny := NewHITLDispatcher(HITLDispatcherConfig{
			Timeout:       50 * time.Millisecond,
			ApprovalStore: store,
			Elicitation:   elicDeny,
		})
		ok, err := dDeny.RequestApproval(context.Background(), &HITLRequest{SessionID: "sess_e2", ToolName: "drop", Arguments: map[string]interface{}{"r": rawResult}})
		if ok || !errors.Is(err, ErrHITLDenied) {
			t.Fatalf("result %s: expected ErrHITLDenied, got ok=%v err=%v", rawResult, ok, err)
		}
	}

	// 3. Transport error falls through to Tier 2 (WS) / Tier 3 (Deferred)
	elicErr := &fakeElicitationRequester{
		capable:    true,
		hasChannel: true,
		err:        errors.New("broken pipe"),
	}
	dFall := NewHITLDispatcher(HITLDispatcherConfig{
		Timeout:       50 * time.Millisecond,
		ApprovalStore: store,
		Elicitation:   elicErr,
		AdminHost:     "127.0.0.1",
		AdminPort:     19415,
	})
	ok, err = dFall.RequestApproval(context.Background(), &HITLRequest{SessionID: "sess_e3", ToolName: "drop", Arguments: map[string]interface{}{"id": 3}})
	var defErr *hitltypes.DeferredApprovalError
	if ok || !errors.As(err, &defErr) {
		t.Fatalf("expected fallthrough to DeferredApprovalError, got ok=%v err=%v", ok, err)
	}

	// 4. Timeout on Tier 1 escalates directly to Tier 3 Deferred Approval (-32005)
	elicTO := &fakeElicitationRequester{
		capable:    true,
		hasChannel: true,
		err:        context.DeadlineExceeded,
	}
	dTO := NewHITLDispatcher(HITLDispatcherConfig{
		Timeout:       40 * time.Millisecond,
		ApprovalStore: store,
		Elicitation:   elicTO,
		WSHub:         &mockWSHub{clientCount: 1},
	})
	ok, err = dTO.RequestApproval(context.Background(), &HITLRequest{SessionID: "sess_e4", ToolName: "drop", Arguments: map[string]interface{}{"id": 4}})
	var defErrTO *hitltypes.DeferredApprovalError
	if ok || !errors.As(err, &defErrTO) {
		t.Fatalf("expected Tier 1 timeout -> DeferredApprovalError, got ok=%v err=%v", ok, err)
	}

	// 5. require_out_of_band_approval: true skips Tier 1 completely
	elicOOB := &fakeElicitationRequester{
		capable:    true,
		hasChannel: true,
		resp:       &mcp.Response{JSONRPC: "2.0", ID: "srv_5", Result: json.RawMessage(`{"action":"accept","content":{"confirm":true}}`)},
	}
	dOOB := NewHITLDispatcher(HITLDispatcherConfig{
		Timeout:       40 * time.Millisecond,
		ApprovalStore: store,
		Elicitation:   elicOOB,
		AgentRepo: staticAgentResolver{
			cfgs: map[string]*agent.RouteConfig{
				"prod-strict": {AgentName: "prod-strict", RequireOutOfBandApproval: true},
			},
		},
	})
	ok, err = dOOB.RequestApproval(context.Background(), &HITLRequest{SessionID: "sess_e5", AgentName: "prod-strict", ToolName: "drop", Arguments: map[string]interface{}{"id": 5}})
	var defErrOOB *hitltypes.DeferredApprovalError
	if ok || !errors.As(err, &defErrOOB) {
		t.Fatalf("expected OOB profile to skip Tier 1 and defer, got ok=%v err=%v", ok, err)
	}
	if elicOOB.called != 0 {
		t.Fatalf("expected Tier 1 elicitation NOT called when require_out_of_band_approval=true, got %d", elicOOB.called)
	}
}
