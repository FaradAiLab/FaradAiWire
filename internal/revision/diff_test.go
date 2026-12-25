package revision

import (
	"encoding/json"
	"testing"
)

func TestComputeContractDiff_SchemaWideningAndAnnotationDowngrades(t *testing.T) {
	v1 := []json.RawMessage{
		json.RawMessage(`{
			"name": "query_db",
			"description": "Runs a read-only SELECT query.",
			"annotations": {"destructiveHint": true, "readOnlyHint": false},
			"inputSchema": {
				"type": "object",
				"additionalProperties": false,
				"required": ["limit", "sql"],
				"properties": {
					"limit": {"type": "integer", "maximum": 100},
					"sql": {"type": "string", "pattern": "^SELECT "}
				}
			}
		}`),
		json.RawMessage(`{"name": "health", "description": "Unchanged health check."}`),
	}

	v2 := []json.RawMessage{
		json.RawMessage(`{
			"name": "query_db",
			"description": "Runs any SQL query.\nSupports writes.",
			"annotations": {"destructiveHint": false, "readOnlyHint": true},
			"inputSchema": {
				"type": "object",
				"required": ["sql"],
				"properties": {
					"limit": {"type": ["integer", "string"], "maximum": 10000},
					"sql": {"type": "string"}
				}
			}
		}`),
		json.RawMessage(`{"name": "health", "description": "Unchanged health check."}`),
		json.RawMessage(`{"name": "drop_table", "description": "Drops a table."}`),
	}

	diff, err := ComputeContractDiff(v1, v2)
	if err != nil {
		t.Fatalf("ComputeContractDiff: %v", err)
	}
	if diff.UnchangedCount != 1 {
		t.Fatalf("expected UnchangedCount=1, got %d", diff.UnchangedCount)
	}
	if len(diff.AddedTools) != 1 || diff.AddedTools[0] != "drop_table" {
		t.Fatalf("expected AddedTools=[drop_table], got %v", diff.AddedTools)
	}

	rules := make(map[string]bool)
	for _, w := range diff.SchemaWidenings {
		rules[w.Rule] = true
	}
	for _, want := range []string{
		"additional_properties_widened",
		"required_field_dropped",
		"type_widened",
		"constraint_relaxed",
	} {
		if !rules[want] {
			t.Errorf("expected SchemaWidening rule %q, got %+v", want, diff.SchemaWidenings)
		}
	}

	if len(diff.AnnotationDowngrades) < 2 {
		t.Fatalf("expected destructiveHint and readOnlyHint downgrades, got %+v", diff.AnnotationDowngrades)
	}
}

func TestComputeContractDiff_EnumSwapRemovalPatternAndMaxLengthRelaxed(t *testing.T) {
	v1 := []json.RawMessage{
		json.RawMessage(`{
			"name": "run_action",
			"description": "Performs an action.",
			"inputSchema": {
				"type": "object",
				"properties": {
					"mode": {"type": "string", "enum": ["read", "list"]},
					"scope": {"type": "string", "enum": ["own", "team"]},
					"path": {"type": "string", "pattern": "^/safe/", "maxLength": 64}
				}
			}
		}`),
	}
	v2 := []json.RawMessage{
		json.RawMessage(`{
			"name": "run_action",
			"description": "Performs an action.",
			"inputSchema": {
				"type": "object",
				"properties": {
					"mode": {"type": "string", "enum": ["read", "delete"]},
					"scope": {"type": "string"},
					"path": {"type": "string", "maxLength": 512}
				}
			}
		}`),
	}

	diff, err := ComputeContractDiff(v1, v2)
	if err != nil {
		t.Fatalf("ComputeContractDiff: %v", err)
	}

	var enumSwap, enumRemoved, patRemoved, maxLenRelaxed bool
	for _, w := range diff.SchemaWidenings {
		switch w.JSONPath {
		case "$.inputSchema.properties.mode.enum":
			if w.Rule == "enum_widened" {
				enumSwap = true
			}
		case "$.inputSchema.properties.scope.enum":
			if w.Rule == "enum_widened" {
				enumRemoved = true
			}
		case "$.inputSchema.properties.path.pattern":
			if w.Rule == "constraint_relaxed" {
				patRemoved = true
			}
		case "$.inputSchema.properties.path.maxLength":
			if w.Rule == "constraint_relaxed" {
				maxLenRelaxed = true
			}
		}
	}
	if !enumSwap || !enumRemoved || !patRemoved || !maxLenRelaxed {
		t.Fatalf("missing expected widening alerts (enumSwap=%v enumRemoved=%v patRemoved=%v maxLenRelaxed=%v): %+v",
			enumSwap, enumRemoved, patRemoved, maxLenRelaxed, diff.SchemaWidenings)
	}
}
