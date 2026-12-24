package mcp_test

import (
	"encoding/json"
	"testing"

	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

func TestProtocolPublicAPI(t *testing.T) {
	// 1. Test error creation
	errObj := mcp.NewError(mcp.ErrDLPViolation, "DLP blocked", map[string]string{"rule": "credit_card"})
	if errObj.Code != mcp.ErrDLPViolation {
		t.Errorf("expected code %d, got %d", mcp.ErrDLPViolation, errObj.Code)
	}
	if errStr := errObj.Error(); errStr == "" {
		t.Errorf("expected formatted error string")
	}

	// 2. Test response wrapper
	respObj := mcp.NewErrorResponse("req-1", mcp.ErrPrefillInjection, "Prefill blocked", nil)
	if respObj.JSONRPC != "2.0" {
		t.Errorf("expected JSON-RPC 2.0")
	}
	if respObj.Error.Code != mcp.ErrPrefillInjection {
		t.Errorf("expected code %d, got %d", mcp.ErrPrefillInjection, respObj.Error.Code)
	}

	// 3. Test parse request
	rawReq := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"test"},"meta":{"trace_id":"trc-123"}}`)
	req, resp, isReq, err := mcp.ParseMessage(rawReq)
	if err != nil {
		t.Fatalf("unexpected error parsing request: %v", err)
	}
	if !isReq || req == nil || resp != nil {
		t.Fatalf("expected request parsed successfully")
	}
	if req.ExtractTraceID() != "trc-123" {
		t.Errorf("expected trace id 'trc-123', got '%s'", req.ExtractTraceID())
	}
	if req.IsNotification() {
		t.Errorf("expected IsNotification to be false for call with id")
	}

	// 4. Test parse response
	rawResp := []byte(`{"jsonrpc":"2.0","id":1,"result":{"status":"ok"}}`)
	req2, resp2, isReq2, err2 := mcp.ParseMessage(rawResp)
	if err2 != nil {
		t.Fatalf("unexpected error parsing response: %v", err2)
	}
	if isReq2 || req2 != nil || resp2 == nil {
		t.Fatalf("expected response parsed successfully")
	}

	var resMap map[string]string
	if err := json.Unmarshal(resp2.Result, &resMap); err != nil || resMap["status"] != "ok" {
		t.Errorf("expected result status 'ok'")
	}
}

func TestExtractTraceID_ParamsMetaPrecedence(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "params._meta trace_id",
			raw:  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","_meta":{"trace_id":"spec-tr-1"}}}`,
			want: "spec-tr-1",
		},
		{
			name: "params._meta traceId camelCase",
			raw:  `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"t","_meta":{"traceId":"spec-tr-2"}}}`,
			want: "spec-tr-2",
		},
		{
			name: "params._meta overrides legacy meta",
			raw:  `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"t","_meta":{"trace_id":"spec-wins"}},"meta":{"trace_id":"legacy"}}`,
			want: "spec-wins",
		},
		{
			name: "absent meta returns empty",
			raw:  `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"t"}}`,
			want: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, _, isReq, err := mcp.ParseMessage([]byte(tc.raw))
			if err != nil || !isReq || req == nil {
				t.Fatalf("ParseMessage failed: isReq=%v err=%v", isReq, err)
			}
			if got := req.ExtractTraceID(); got != tc.want {
				t.Errorf("ExtractTraceID() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestExtractClientInfo(t *testing.T) {
	longUTF8 := ""
	for i := 0; i < 70; i++ {
		longUTF8 += "ğ"
	}
	wantTruncName := ""
	for i := 0; i < 64; i++ {
		wantTruncName += "ğ"
	}
	wantTruncVer := ""
	for i := 0; i < 32; i++ {
		wantTruncVer += "ğ"
	}

	cases := []struct {
		name        string
		raw         string
		wantName    string
		wantVersion string
	}{
		{
			name:        "standard initialize clientInfo",
			raw:         `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"claude-code","version":"2.1.0"}}}`,
			wantName:    "claude-code",
			wantVersion: "2.1.0",
		},
		{
			name:        "non-initialize tools/call ignored",
			raw:         `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","clientInfo":{"name":"spoofed","version":"9.9.9"}}}`,
			wantName:    "",
			wantVersion: "",
		},
		{
			name:        "numeric version ignored tolerantly without dropping name",
			raw:         `{"jsonrpc":"2.0","id":3,"method":"initialize","params":{"clientInfo":{"name":"my-sdk-agent","version":123}}}`,
			wantName:    "my-sdk-agent",
			wantVersion: "",
		},
		{
			name:        "strips ascii, C1, bidi, and line separators before trimming",
			raw:         "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"initialize\",\"params\":{\"clientInfo\":{\"name\":\"\\u0000  \\u202ecursor\\u0085-ide\\u2028  \\u007f\",\"version\":\"\\u2029 1.0\\u0007 \"}}}",
			wantName:    "cursor-ide",
			wantVersion: "1.0",
		},
		{
			name:        "utf8 rune-safe truncation for name (64) and version (32)",
			raw:         `{"jsonrpc":"2.0","id":5,"method":"initialize","params":{"clientInfo":{"name":"` + longUTF8 + `","version":"` + longUTF8 + `"}}}`,
			wantName:    wantTruncName,
			wantVersion: wantTruncVer,
		},
		{
			name:        "orphan version discarded when name is empty",
			raw:         `{"jsonrpc":"2.0","id":6,"method":"initialize","params":{"clientInfo":{"name":"  \u202e  ","version":"1.2.3"}}}`,
			wantName:    "",
			wantVersion: "",
		},
		{
			name:        "missing clientInfo returns empty",
			raw:         `{"jsonrpc":"2.0","id":7,"method":"initialize","params":{}}`,
			wantName:    "",
			wantVersion: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, _, isReq, err := mcp.ParseMessage([]byte(tc.raw))
			if err != nil || !isReq || req == nil {
				t.Fatalf("ParseMessage failed: isReq=%v err=%v", isReq, err)
			}
			gotName, gotVer := req.ExtractClientInfo()
			if gotName != tc.wantName || gotVer != tc.wantVersion {
				t.Fatalf("ExtractClientInfo() = (%q, %q), want (%q, %q)", gotName, gotVer, tc.wantName, tc.wantVersion)
			}
		})
	}

	var nilReq *mcp.Request
	if gotName, gotVer := nilReq.ExtractClientInfo(); gotName != "" || gotVer != "" {
		t.Fatalf("nil Request.ExtractClientInfo() = (%q, %q), want empty", gotName, gotVer)
	}
}

func TestExtractClientCapabilities_And_NegotiateProtocolVersion(t *testing.T) {
	cases := []struct {
		name     string
		raw      string
		wantVer  string
		wantElic bool
		wantNeg  string
	}{
		{
			name:     "2025-06-18 with elicitation object",
			raw:      `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{"elicitation":{}}}}`,
			wantVer:  "2025-06-18",
			wantElic: true,
			wantNeg:  "2025-06-18",
		},
		{
			name:     "newer date negotiates 2025-06-18",
			raw:      `{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2026-01-15","capabilities":{"elicitation":{"form":{}}}}}`,
			wantVer:  "2026-01-15",
			wantElic: true,
			wantNeg:  "2025-06-18",
		},
		{
			name:     "2024-11-05 without elicitation",
			raw:      `{"jsonrpc":"2.0","id":3,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{}}}`,
			wantVer:  "2024-11-05",
			wantElic: false,
			wantNeg:  "2024-11-05",
		},
		{
			name:     "2024-11-05 with elicitation object rejected by version gate",
			raw:      `{"jsonrpc":"2.0","id":7,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{"elicitation":{}}}}`,
			wantVer:  "2024-11-05",
			wantElic: false,
			wantNeg:  "2024-11-05",
		},
		{
			name:     "elicitation null or boolean rejected",
			raw:      `{"jsonrpc":"2.0","id":4,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{"elicitation":true}}}`,
			wantVer:  "2025-06-18",
			wantElic: false,
			wantNeg:  "2025-06-18",
		},
		{
			name:     "non-initialize ignored",
			raw:      `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"protocolVersion":"2025-06-18","capabilities":{"elicitation":{}}}}`,
			wantVer:  "",
			wantElic: false,
			wantNeg:  "2024-11-05",
		},
		{
			name:     "notification initialize ignored",
			raw:      `{"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{"elicitation":{}}}}`,
			wantVer:  "",
			wantElic: false,
			wantNeg:  "2024-11-05",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, _, isReq, err := mcp.ParseMessage([]byte(tc.raw))
			if err != nil || !isReq {
				t.Fatalf("ParseMessage failed: %v", err)
			}
			gotVer, gotElic := req.ExtractClientCapabilities()
			if gotVer != tc.wantVer || gotElic != tc.wantElic {
				t.Fatalf("ExtractClientCapabilities() = (%q, %v), want (%q, %v)", gotVer, gotElic, tc.wantVer, tc.wantElic)
			}
			if gotNeg := mcp.NegotiateProtocolVersion(gotVer); gotNeg != tc.wantNeg {
				t.Fatalf("NegotiateProtocolVersion(%q) = %q, want %q", gotVer, gotNeg, tc.wantNeg)
			}
		})
	}
}
