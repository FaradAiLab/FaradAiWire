package hitltypes

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCanonicalArgsHash_DeterministicAndSensitive(t *testing.T) {
	hEmptyNil, err := CanonicalArgsHash(nil)
	if err != nil {
		t.Fatalf("nil args hash: %v", err)
	}
	hEmptyMap, err := CanonicalArgsHash(map[string]interface{}{})
	if err != nil {
		t.Fatalf("empty args hash: %v", err)
	}
	if hEmptyNil != hEmptyMap {
		t.Fatalf("nil and empty map must match: %s vs %s", hEmptyNil, hEmptyMap)
	}

	h1, err := CanonicalArgsHash(map[string]interface{}{
		"b": 2,
		"a": map[string]interface{}{"y": true, "x": "hello"},
		"c": json.RawMessage(`{ "z" : 3 , "k" : [1, 2] }`),
	})
	if err != nil {
		t.Fatalf("h1: %v", err)
	}
	h2, err := CanonicalArgsHash(map[string]interface{}{
		"c": json.RawMessage(`{"k":[1,2],"z":3}`),
		"a": map[string]interface{}{"x": "hello", "y": true},
		"b": 2,
	})
	if err != nil {
		t.Fatalf("h2: %v", err)
	}
	if h1 != h2 {
		t.Fatalf("expected identical hash for reordered keys/whitespace, got %s vs %s", h1, h2)
	}
	if len(h1) != 64 {
		t.Fatalf("expected 64-char sha256 hex, got len=%d", len(h1))
	}

	hStr, _ := CanonicalArgsHash(map[string]interface{}{"v": "1"})
	hNum, _ := CanonicalArgsHash(map[string]interface{}{"v": 1})
	hBool, _ := CanonicalArgsHash(map[string]interface{}{"v": true})
	if hStr == hNum || hNum == hBool || hStr == hBool {
		t.Fatalf("expected type distinctions to produce distinct hashes: str=%s num=%s bool=%s", hStr, hNum, hBool)
	}

	hChanged, _ := CanonicalArgsHash(map[string]interface{}{"v": 2})
	if hChanged == hNum {
		t.Fatal("expected value change to alter hash")
	}

	// 64-bit integer precision > 2^53 must NOT collide when decoded with UseNumber.
	argsA, err := DecodeToolCallArguments(json.RawMessage(`{"account_id": 9007199254740992}`))
	if err != nil {
		t.Fatalf("DecodeToolCallArguments A: %v", err)
	}
	argsB, err := DecodeToolCallArguments(json.RawMessage(`{"account_id": 9007199254740993}`))
	if err != nil {
		t.Fatalf("DecodeToolCallArguments B: %v", err)
	}
	hA, err := CanonicalArgsHash(argsA)
	if err != nil {
		t.Fatalf("hash A: %v", err)
	}
	hB, err := CanonicalArgsHash(argsB)
	if err != nil {
		t.Fatalf("hash B: %v", err)
	}
	if hA == hB {
		t.Fatalf("64-bit integer collision detected: %s == %s", hA, hB)
	}

	// Non-object JSON arguments must not collide with {"raw": ...}.
	nonObj, err := DecodeToolCallArguments(json.RawMessage(`[1,2]`))
	if err != nil {
		t.Fatalf("DecodeToolCallArguments non-object: %v", err)
	}
	rawObj, err := DecodeToolCallArguments(json.RawMessage(`{"raw":"[1,2]"}`))
	if err != nil {
		t.Fatalf("DecodeToolCallArguments raw object: %v", err)
	}
	hNonObj, _ := CanonicalArgsHash(nonObj)
	hRawObj, _ := CanonicalArgsHash(rawObj)
	if hNonObj == hRawObj {
		t.Fatalf("non-object args collided with real {\"raw\": ...} object: %s", hNonObj)
	}

	// Custom typed value encoding to a JSON number terminating at EOF (tests bytes.NewReader io.EOF handling).
	type customNum int64
	hCustom, err := CanonicalArgsHash(map[string]any{"n": customNum(9007199254740993)})
	if err != nil {
		t.Fatalf("custom numeric hash failed: %v", err)
	}
	if len(hCustom) != 64 {
		t.Fatalf("unexpected custom hash len=%d", len(hCustom))
	}
}

func TestApprovalRecordClone_DeepCopiesArguments(t *testing.T) {
	orig := &ApprovalRecord{
		ApprovalID:    "apr_test",
		OwnerAPIKeyID: "key_1",
		Arguments: map[string]any{
			"nested": map[string]any{"k": "v"},
			"list":   []any{"a"},
		},
	}
	cp := orig.Clone()
	cp.Arguments["nested"].(map[string]any)["k"] = "mutated"
	cp.Arguments["list"].([]any)[0] = "z"
	if orig.Arguments["nested"].(map[string]any)["k"] != "v" {
		t.Fatal("Clone shared nested map reference")
	}
	if orig.Arguments["list"].([]any)[0] != "a" {
		t.Fatal("Clone shared nested slice reference")
	}
}

func TestGenerateApprovalID(t *testing.T) {
	id1 := GenerateApprovalID()
	id2 := GenerateApprovalID()
	if !strings.HasPrefix(id1, "apr_") || len(id1) != 28 {
		t.Fatalf("unexpected approval ID format: %q", id1)
	}
	if id1 == id2 {
		t.Fatalf("expected unique approval IDs, got duplicate %q", id1)
	}
}

func TestDeferredApprovalError(t *testing.T) {
	expires := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)
	errWithoutURL := &DeferredApprovalError{
		ApprovalID: "apr_0123456789abcdef01234567",
		ToolName:   "delete_record",
		ExpiresAt:  expires,
	}
	if !errors.Is(errWithoutURL, ErrHITLApprovalRequired) {
		t.Fatal("expected errors.Is(ErrHITLApprovalRequired) to be true")
	}
	data := errWithoutURL.RPCData()
	if data["status"] != "pending" || data["approval_id"] != errWithoutURL.ApprovalID {
		t.Fatalf("unexpected RPCData: %+v", data)
	}
	if _, hasURL := data["approval_url"]; hasURL {
		t.Fatalf("did not expect approval_url when empty: %+v", data)
	}

	errWithURL := &DeferredApprovalError{
		ApprovalID:  "apr_0123456789abcdef01234567",
		ToolName:    "delete_record",
		ExpiresAt:   expires,
		ApprovalURL: "https://console.example.com/admin/dashboard#audit",
	}
	if !strings.Contains(errWithURL.Error(), "https://console.example.com/admin/dashboard#audit") {
		t.Fatalf("expected URL in error message, got %q", errWithURL.Error())
	}
	if got := errWithURL.RPCData()["approval_url"]; got != errWithURL.ApprovalURL {
		t.Fatalf("approval_url = %v, want %q", got, errWithURL.ApprovalURL)
	}
}
