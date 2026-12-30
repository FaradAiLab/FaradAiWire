package dlp

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/FaradAiLab/FaradAiWire/internal/config"
	"github.com/FaradAiLab/FaradAiWire/internal/guard/hitltypes"
	"github.com/FaradAiLab/FaradAiWire/pkg/mcp"
)

func TestSanitizeJSONHybrid_UnicodeEscapeBypass(t *testing.T) {
	f, err := NewDLPFilter(true, nil, DefaultBaselinePatterns())
	if err != nil {
		t.Fatalf("NewDLPFilter failed: %v", err)
	}
	req := &mcp.Request{
		Method: "tools/call",
		Params: json.RawMessage(`{"name":"read_file","arguments":{"path":"\u002eenv"}}`),
	}
	_, mcpErr := f.FilterRequest(context.Background(), req)
	if mcpErr == nil || mcpErr.Code != mcp.ErrDLPViolation {
		t.Fatalf("expected ErrDLPViolation on \\u002eenv escape, got %+v", mcpErr)
	}
}

func TestSanitizeJSONHybrid_DuplicateKeyFailClosed(t *testing.T) {
	f, err := NewDLPFilter(true, nil, DefaultBaselinePatterns())
	if err != nil {
		t.Fatalf("NewDLPFilter failed: %v", err)
	}
	req := &mcp.Request{
		Method: "tools/call",
		Params: json.RawMessage(`{"name":"read_file","arguments":{"path":".env","path":"README.md"}}`),
	}
	_, mcpErr := f.FilterRequest(context.Background(), req)
	if mcpErr == nil || mcpErr.Code != mcp.ErrInvalidParams {
		t.Fatalf("expected ErrInvalidParams (-32602) on duplicate JSON key, got %+v", mcpErr)
	}

	_, err = SanitizeJSONHybrid(`{"a":1,"a":2}`, []CompiledPattern{{Name: "x", Regex: regexp.MustCompile("x"), Action: ActionMask, Direction: DirectionBoth}}, DirectionBoth)
	if !errors.Is(err, ErrDuplicateJSONKey) {
		t.Fatalf("expected ErrDuplicateJSONKey, got %v", err)
	}
}

func TestSanitizeJSONHybrid_PreservesInt64HTMLAndUnmodifiedBytes(t *testing.T) {
	patterns := []CompiledPattern{
		{
			Name:      "secret",
			Regex:     regexp.MustCompile(`SECRET_[0-9]+`),
			Action:    ActionMask,
			Direction: DirectionBoth,
		},
	}

	// Unmodified must stay byte-for-byte identical (even with extra whitespace/key order).
	clean := `{  "z": 1,  "id": 9007199254740993,  "expr": "a < b && c > d" }`
	resClean, err := SanitizeJSONHybrid(clean, patterns, DirectionBoth)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resClean.Modified || resClean.Output != clean {
		t.Fatalf("expected unmodified byte-exact output, got modified=%v out=%q", resClean.Modified, resClean.Output)
	}

	// Modified preserves 64-bit integer precision and raw <, >, &.
	dirty := `{"id":9007199254740993,"expr":"a < b && c > d","tok":"SECRET_42"}`
	resDirty, err := SanitizeJSONHybrid(dirty, patterns, DirectionBoth)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !resDirty.Modified {
		t.Fatal("expected Modified=true")
	}
	if !strings.Contains(resDirty.Output, "9007199254740993") {
		t.Fatalf("lost 64-bit integer precision: %s", resDirty.Output)
	}
	if !strings.Contains(resDirty.Output, `"a < b && c > d"`) {
		t.Fatalf("HTML chars were escaped unexpectedly: %s", resDirty.Output)
	}
	if !json.Valid([]byte(resDirty.Output)) {
		t.Fatalf("invalid redacted JSON: %s", resDirty.Output)
	}
}

func TestSanitizeJSONHybrid_CrossKeyNumericContextAndFallback(t *testing.T) {
	// Compute a valid 10-digit VKN
	first9 := "123456789"
	sum := 0
	for i := 0; i < 9; i++ {
		di := int(first9[i] - '0')
		v1 := (di + 9 - i) % 10
		v2 := (v1 * (1 << (9 - i))) % 9
		if v1 != 0 && v2 == 0 {
			v2 = 9
		}
		sum += v2
	}
	validVKN := first9 + string(rune('0'+((10-(sum%10))%10)))

	patterns := []CompiledPattern{
		{
			Name:      "aws_credentials",
			Regex:     regexp.MustCompile(AWSCredentialsRegex),
			Action:    ActionMask,
			Direction: DirectionBoth,
		},
		{
			Name:      "gcp_key",
			Regex:     regexp.MustCompile(`"private_key":\s*"-----BEGIN PRIVATE KEY-----`),
			Action:    ActionBlock,
			Direction: DirectionBoth,
			CWE:       "CWE-798",
		},
		{
			Name:        "tr_tckn",
			Regex:       regexp.MustCompile(`\b[1-9][0-9]{10}\b`),
			Action:      ActionMask,
			Direction:   DirectionBoth,
			Validator:   "tr_tckn",
			ValidatorFn: ValidateTRTCKN,
		},
		{
			Name:            "tr_vkn",
			Regex:           regexp.MustCompile(`\b[0-9]{10}\b`),
			Action:          ActionMask,
			Direction:       DirectionBoth,
			Validator:       "tr_vkn",
			ValidatorFn:     ValidateTRVKN,
			ContextKeywords: []string{"vkn", "vergi"},
		},
	}

	// Cross-key AWS mask stays valid JSON
	awsJSON := `{"aws_secret_access_key":"8kM9qP2vL5xR7wN4tY6zB3cF1hJ0dG8sA9eU"}`
	resAWS, err := SanitizeJSONHybrid(awsJSON, patterns, DirectionBoth)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !resAWS.Modified || !json.Valid([]byte(resAWS.Output)) || strings.Contains(resAWS.Output, "8kM9qP2vL5xR7wN4tY6zB3cF1hJ0dG8sA9eU") {
		t.Fatalf("unexpected AWS cross-key redaction: %+v", resAWS)
	}

	// Cross-key GCP block matches via virtual pair
	gcpJSON := `{"private_key":"-----BEGIN PRIVATE KEY-----\nMIIEv..."}`
	resGCP, err := SanitizeJSONHybrid(gcpJSON, patterns, DirectionBoth)
	if err != nil || !resGCP.Blocked || resGCP.BlockingRule != "gcp_key" {
		t.Fatalf("expected gcp_key block, got err=%v res=%+v", err, resGCP)
	}

	// Numeric PII leaf masked to valid JSON string placeholder + enclosing JSON key satisfies context_keywords
	numJSON := `{"tckn":10000000146,"vkn":"` + validVKN + `","order_id":12345678901,"ts":` + validVKN + `}`
	resNum, err := SanitizeJSONHybrid(numJSON, patterns, DirectionBoth)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !resNum.Modified || !json.Valid([]byte(resNum.Output)) {
		t.Fatalf("expected valid modified JSON, got %+v", resNum)
	}
	if !strings.Contains(resNum.Output, `"tckn":"[REDACTED:TR_TCKN]"`) {
		t.Fatalf("expected numeric tckn masked to string placeholder: %s", resNum.Output)
	}
	if !strings.Contains(resNum.Output, `"vkn":"[REDACTED:TR_VKN]"`) {
		t.Fatalf("expected vkn masked via enclosing JSON key context: %s", resNum.Output)
	}
	if !strings.Contains(resNum.Output, `"order_id":12345678901`) {
		t.Fatalf("expected invalid 11-digit order_id untouched: %s", resNum.Output)
	}
	if !strings.Contains(resNum.Output, `"ts":`+validVKN) {
		t.Fatalf("expected bare ts without vkn context untouched: %s", resNum.Output)
	}

	// Raw non-JSON fallback
	resRaw, err := SanitizeJSONHybrid("plain text tckn 10000000146", patterns, DirectionBoth)
	if err != nil || !resRaw.Modified || !strings.Contains(resRaw.Output, "[REDACTED:TR_TCKN]") {
		t.Fatalf("expected raw fallback masking, got err=%v res=%+v", err, resRaw)
	}
}

type recordingHITLApprover struct {
	calls   int
	lastReq *hitltypes.HITLRequest
	approve bool
}

func (r *recordingHITLApprover) RequestApproval(_ context.Context, req *hitltypes.HITLRequest) (bool, error) {
	r.calls++
	r.lastReq = req
	return r.approve, nil
}

func TestConsolidatedMultiHITL_SingleEscalationAndBlockPrecedence(t *testing.T) {
	patterns := []config.DLPPattern{
		{Name: "hitl_one", Regex: `TRIGGER_ONE`, Action: "hitl", Direction: "both"},
		{Name: "hitl_two", Regex: `TRIGGER_TWO`, Action: "hitl", Direction: "both"},
		{Name: "hitl_three", Regex: `TRIGGER_THREE`, Action: "hitl", Direction: "both"},
		{Name: "mask_secret", Regex: `SECRET_VAL`, Action: "mask", Direction: "both"},
	}
	compiled, err := compileBaselinePatterns(patterns)
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}
	compiled[0].CWE = "CWE-200"
	compiled[1].CWE = "CWE-359"
	compiled[2].CWE = "CWE-200" // duplicate CWE should deduplicate

	provider := NewAgentFileProvider(true, nil, compiled, t.TempDir())
	f := NewDLPFilterWithProvider(provider)
	approver := &recordingHITLApprover{approve: true}
	f.SetHITLDispatcher(approver)

	req := &mcp.Request{
		Method: "tools/call",
		Params: json.RawMessage(`{"name":"deploy","arguments":{"note":"TRIGGER_ONE TRIGGER_TWO TRIGGER_THREE SECRET_VAL"}}`),
	}
	out, mcpErr := f.FilterRequest(context.Background(), req)
	if mcpErr != nil {
		t.Fatalf("expected approval to allow request, got %+v", mcpErr)
	}
	if approver.calls != 1 {
		t.Fatalf("expected exactly 1 consolidated HITL call, got %d", approver.calls)
	}
	if len(approver.lastReq.MatchedRules) != 3 {
		t.Fatalf("expected 3 matched_rules, got %v", approver.lastReq.MatchedRules)
	}
	if len(approver.lastReq.MatchedCWEs) != 2 {
		t.Fatalf("expected 2 deduplicated matched_cwes, got %v", approver.lastReq.MatchedCWEs)
	}
	if strings.Contains(string(out.Params), "SECRET_VAL") {
		t.Fatalf("expected post-HITL masking of SECRET_VAL, got %s", string(out.Params))
	}

	// Block rule takes absolute precedence over multiple HITL rules (0 HITL calls).
	withBlock := append(compiled, CompiledPattern{
		Name:      "block_hard",
		Regex:     regexp.MustCompile(`HARD_BLOCK`),
		Action:    ActionBlock,
		Direction: DirectionBoth,
	})
	fBlock := NewDLPFilterWithProvider(NewAgentFileProvider(true, nil, withBlock, t.TempDir()))
	approver2 := &recordingHITLApprover{approve: true}
	fBlock.SetHITLDispatcher(approver2)

	reqBlock := &mcp.Request{
		Method: "tools/call",
		Params: json.RawMessage(`{"name":"deploy","arguments":{"note":"TRIGGER_ONE TRIGGER_TWO HARD_BLOCK"}}`),
	}
	_, mcpErr = fBlock.FilterRequest(context.Background(), reqBlock)
	if mcpErr == nil || mcpErr.Code != mcp.ErrDLPViolation || approver2.calls != 0 {
		t.Fatalf("expected Pass 1 block with 0 HITL calls, got err=%+v calls=%d", mcpErr, approver2.calls)
	}
}

func TestFilterResponse_HybridJSONLeaf(t *testing.T) {
	// 1. Unicode-escaped private key header detected on response
	fBase, err := NewDLPFilter(true, nil, DefaultBaselinePatterns())
	if err != nil {
		t.Fatalf("NewDLPFilter failed: %v", err)
	}
	respEsc := &mcp.Response{
		JSONRPC: "2.0",
		ID:      1,
		Result:  json.RawMessage(`{"content":"\u002d----BEGIN PRIVATE KEY-----\nMIIEvQIBADAN"}`),
	}
	if _, mcpErr := fBase.FilterResponse(context.Background(), respEsc); mcpErr == nil || mcpErr.Code != mcp.ErrDLPViolation {
		t.Fatalf("expected ErrDLPViolation on unicode-escaped private key in response, got %+v", mcpErr)
	}

	// 2. Numeric PII leaf masked to JSON string placeholder, preserving int64 & raw <, >, &
	tcknPatterns := []CompiledPattern{
		{
			RuleID:      "rule:tr-tckn",
			Name:        "tr_tckn",
			Regex:       regexp.MustCompile(`\b[1-9][0-9]{10}\b`),
			Action:      ActionMask,
			Direction:   DirectionBoth,
			Validator:   "tr_tckn",
			ValidatorFn: ValidateTRTCKN,
		},
	}
	fTCKN := NewDLPFilterWithProvider(NewAgentFileProvider(true, nil, tcknPatterns, t.TempDir()))
	respNum := &mcp.Response{
		JSONRPC: "2.0",
		ID:      2,
		Result:  json.RawMessage(`{"id":9007199254740993,"expr":"a < b && c > d","tckn":10000000146}`),
	}
	outNum, mcpErr := fTCKN.FilterResponse(context.Background(), respNum)
	if mcpErr != nil {
		t.Fatalf("unexpected FilterResponse error: %+v", mcpErr)
	}
	got := string(outNum.Result)
	if !json.Valid(outNum.Result) {
		t.Fatalf("invalid redacted JSON response: %s", got)
	}
	if !strings.Contains(got, `"tckn":"[REDACTED:TR_TCKN]"`) {
		t.Fatalf("expected numeric tckn masked to string placeholder, got %s", got)
	}
	if !strings.Contains(got, "9007199254740993") {
		t.Fatalf("lost 64-bit integer precision: %s", got)
	}
	if !strings.Contains(got, `"a < b && c > d"`) {
		t.Fatalf("HTML chars escaped unexpectedly: %s", got)
	}

	// 3. Duplicate JSON key fails closed with ErrInvalidParams (-32602)
	respDup := &mcp.Response{
		JSONRPC: "2.0",
		ID:      3,
		Result:  json.RawMessage(`{"tckn":10000000146,"tckn":0}`),
	}
	if _, mcpErr := fTCKN.FilterResponse(context.Background(), respDup); mcpErr == nil || mcpErr.Code != mcp.ErrInvalidParams {
		t.Fatalf("expected ErrInvalidParams (-32602) on duplicate JSON key in response, got %+v", mcpErr)
	}

	// 4. Clean response remains byte-for-byte identical
	cleanRaw := `{  "z": 1,  "id": 9007199254740993,  "expr": "a < b && c > d" }`
	respClean := &mcp.Response{
		JSONRPC: "2.0",
		ID:      4,
		Result:  json.RawMessage(cleanRaw),
	}
	outClean, mcpErr := fTCKN.FilterResponse(context.Background(), respClean)
	if mcpErr != nil {
		t.Fatalf("unexpected error on clean response: %+v", mcpErr)
	}
	if string(outClean.Result) != cleanRaw {
		t.Fatalf("clean response mutated: got %q, want %q", string(outClean.Result), cleanRaw)
	}
}

func TestSanitizeJSONHybrid_RootScalarObjectKeysAndDepthLimit(t *testing.T) {
	// 1. Root-level JSON string unicode-escape blocked on response
	fBase, err := NewDLPFilter(true, nil, DefaultBaselinePatterns())
	if err != nil {
		t.Fatalf("NewDLPFilter failed: %v", err)
	}
	respRoot := &mcp.Response{
		JSONRPC: "2.0",
		ID:      10,
		Result:  json.RawMessage(`"\u002d----BEGIN PRIVATE KEY-----\nMIIEv"`),
	}
	if _, mcpErr := fBase.FilterResponse(context.Background(), respRoot); mcpErr == nil || mcpErr.Code != mcp.ErrDLPViolation {
		t.Fatalf("expected ErrDLPViolation for root-level JSON string escape, got %+v", mcpErr)
	}

	// Root-level JSON string masked cleanly while remaining valid JSON
	maskPatterns := []CompiledPattern{
		{
			RuleID:      "rule:tr-tckn",
			Name:        "tr_tckn",
			Regex:       regexp.MustCompile(`\b[1-9][0-9]{10}\b`),
			Action:      ActionMask,
			Direction:   DirectionBoth,
			Validator:   "tr_tckn",
			ValidatorFn: ValidateTRTCKN,
		},
		{
			RuleID:    "rule:ant-token",
			Name:      "ant_token",
			Regex:     regexp.MustCompile(`sk-ant-api03-[A-Za-z0-9_-]{8,}`),
			Action:    ActionMask,
			Direction: DirectionBoth,
		},
	}
	for i := range maskPatterns {
		maskPatterns[i].Prepare()
	}

	resRootMask, err := SanitizeJSONHybrid(`"id=10000000146"`, maskPatterns, DirectionBoth)
	if err != nil || !resRootMask.Modified || !json.Valid([]byte(resRootMask.Output)) || resRootMask.Output != `"id=[REDACTED:TR_TCKN]"` {
		t.Fatalf("unexpected root scalar mask: err=%v res=%+v", err, resRootMask)
	}

	// 2. Object key masking + collision disambiguation keeps valid unique-key JSON
	keyJSON := `{"sk-ant-api03-secret1111":"ok","sk-ant-api03-secret2222":"ok2","10000000146":true}`
	resKeys, err := SanitizeJSONHybrid(keyJSON, maskPatterns, DirectionBoth)
	if err != nil {
		t.Fatalf("unexpected key mask error: %v", err)
	}
	if !resKeys.Modified || !json.Valid([]byte(resKeys.Output)) {
		t.Fatalf("expected valid modified JSON after key masking, got %+v", resKeys)
	}
	if strings.Contains(resKeys.Output, "secret1111") || strings.Contains(resKeys.Output, "secret2222") || strings.Contains(resKeys.Output, "10000000146") {
		t.Fatalf("sensitive object key leaked: %s", resKeys.Output)
	}
	// Re-parsing with strict duplicate-key detector must succeed (no collision introduced).
	if _, _, dupErr := parseStrictOrderedJSON(resKeys.Output); dupErr != nil {
		t.Fatalf("masked object keys introduced duplicate key or invalid JSON: %v (%s)", dupErr, resKeys.Output)
	}

	// 3. JSON nesting depth > maxJSONDepth fails closed with ErrJSONDepthExceeded (-32602)
	deep := strings.Repeat(`{"a":`, maxJSONDepth+5) + `1` + strings.Repeat(`}`, maxJSONDepth+5)
	if _, err := SanitizeJSONHybrid(deep, maskPatterns, DirectionBoth); !errors.Is(err, ErrJSONDepthExceeded) {
		t.Fatalf("expected ErrJSONDepthExceeded, got %v", err)
	}
	fMask := NewDLPFilterWithProvider(NewAgentFileProvider(true, nil, maskPatterns, t.TempDir()))
	reqDeep := &mcp.Request{
		Method: "tools/call",
		Params: json.RawMessage(deep),
	}
	if _, mcpErr := fMask.FilterRequest(context.Background(), reqDeep); mcpErr == nil || mcpErr.Code != mcp.ErrInvalidParams {
		t.Fatalf("expected ErrInvalidParams (-32602) on over-nested JSON, got %+v", mcpErr)
	}
}
