package agent

import (
	"encoding/json"
	"testing"
)

func TestBuildWireToolMap_PreservesMCP2025Fields(t *testing.T) {
	meta := ToolMetadata{
		Name:           "github__search",
		RawName:        "search",
		Title:          "Search GitHub",
		Description:    "Search repositories",
		RawInputSchema: json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"}},"additionalProperties":false}`),
		OutputSchema:   json.RawMessage(`{"type":"object","properties":{"count":{"type":"integer"}}}`),
		Annotations:    json.RawMessage(`{"readOnlyHint":true,"openWorldHint":true}`),
		Icons:          json.RawMessage(`[{"src":"https://example.com/icon.png"}]`),
		Execution:      json.RawMessage(`{"taskSupport":"optional"}`),
		Meta:           json.RawMessage(`{"vendor":"faradai"}`),
	}

	wire := BuildWireToolMap(meta, "github__search")
	raw, err := json.Marshal(wire)
	if err != nil {
		t.Fatalf("marshal wire tool map failed: %v", err)
	}

	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	for _, field := range []string{"name", "title", "description", "inputSchema", "outputSchema", "annotations", "icons", "execution", "_meta"} {
		if _, ok := decoded[field]; !ok {
			t.Errorf("expected MCP field %q to be preserved in wire tool map, got %s", field, string(raw))
		}
	}
}
