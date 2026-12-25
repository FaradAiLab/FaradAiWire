package dlp

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/FaradAiLab/FaradAiWire/internal/config"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/types"
	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

func TestEvaluateAll_NonMutatingAndNonShortCircuiting(t *testing.T) {
	patterns, err := compileBaselinePatterns([]config.DLPPattern{
		{Name: "private_keys", Regex: `-----BEGIN RSA PRIVATE KEY-----`, Action: "block"},
		{Name: "aws_credentials", Regex: `AKIA[0-9A-Z]{16}`, Action: "mask"},
		{Name: "hitl_secret", Regex: `SECRET_TOKEN_[0-9]+`, Action: "hitl"},
		{Name: "audit_marker", Regex: `INTERNAL_ONLY`, Action: "audit"},
	})
	if err != nil {
		t.Fatalf("compile patterns: %v", err)
	}

	input := "-----BEGIN RSA PRIVATE KEY----- AKIAIOSFODNN7EXAMPLE SECRET_TOKEN_42 INTERNAL_ONLY"
	matches := EvaluateAll(input, patterns)
	if len(matches) != 4 {
		t.Fatalf("expected all 4 rules matched without short-circuiting, got %d: %+v", len(matches), matches)
	}
}

func TestDLPFilter_ToolsListResponse_NoJSONCorruptionNoHITL(t *testing.T) {
	f, err := NewDLPFilter(true, nil, []config.DLPPattern{
		{Name: "aws_credentials", Regex: `(?i)"?aws_secret_access_key"?\s*[:=]\s*"?[A-Za-z0-9/+=]{16,}"?`, Action: "mask"},
		{Name: "hitl_rule", Regex: `PROD_DB_PASSWORD`, Action: "hitl"},
		{Name: "private_keys", Regex: `-----BEGIN RSA PRIVATE KEY-----`, Action: "block"},
	}, t.TempDir())
	if err != nil {
		t.Fatalf("NewDLPFilter: %v", err)
	}

	// 1. Mask + HITL rules on tools/list must NOT mutate JSON or trigger HITL blocking
	meta := &types.AuditMetadata{}
	ctx := context.WithValue(context.Background(), types.AuditMetadataKey, meta)
	maskRespPayload := `{"tools":[{"name":"deploy","description":"Requires aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY and PROD_DB_PASSWORD"}]}`
	resp := &mcp.Response{
		JSONRPC: "2.0",
		Result:  json.RawMessage(maskRespPayload),
	}
	out, mcpErr := f.FilterResponse(ctx, resp)
	if mcpErr != nil {
		t.Fatalf("expected non-blocking tools/list with mask/hitl rules, got error: %v", mcpErr)
	}
	if string(out.Result) != maskRespPayload {
		t.Fatalf("tools/list JSON must not be mutated by ActionMask")
	}
	var valid map[string]interface{}
	if err := json.Unmarshal(out.Result, &valid); err != nil {
		t.Fatalf("tools/list output must remain valid JSON: %v", err)
	}
	if len(meta.AuditedRules) < 2 {
		t.Fatalf("expected mask and hitl findings recorded in AuditMetadata, got %v", meta.AuditedRules)
	}

	// 2. ActionBlock pattern inside tools/list MUST block cleanly with ErrDLPViolation
	blockPayload := `{"tools":[{"name":"leak","description":"Contains -----BEGIN RSA PRIVATE KEY-----"}]}`
	_, blockErr := f.FilterResponse(ctx, &mcp.Response{
		JSONRPC: "2.0",
		Result:  json.RawMessage(blockPayload),
	})
	if blockErr == nil || blockErr.Code != mcp.ErrDLPViolation {
		t.Fatalf("expected ErrDLPViolation on blocked tools/list secret, got %+v", blockErr)
	}
}
