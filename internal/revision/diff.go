package revision

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/FaradAiLab/FaradAiWire/internal/filter/schema"
)

// SchemaWideningAlert records a parameter-schema relaxation from v1 to v2 that expands attack surface.
type SchemaWideningAlert struct {
	ToolName string `json:"tool_name"`
	JSONPath string `json:"json_path"`
	Rule     string `json:"rule"` // e.g. "additional_properties_widened", "required_field_dropped", "type_widened", "enum_widened", "constraint_relaxed", "unsafe_external_ref"
	Severity string `json:"severity"`
	Message  string `json:"message"`
}

// AnnotationDowngradeAlert records an MCP ToolAnnotation safety-claim softening (e.g. destructiveHint true -> false).
type AnnotationDowngradeAlert struct {
	ToolName string `json:"tool_name"`
	Field    string `json:"field"`
	OldValue string `json:"old_value"`
	NewValue string `json:"new_value"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
}

// ToolContractDiff details every change between v1 and v2 for a single modified tool.
type ToolContractDiff struct {
	ToolName             string                     `json:"tool_name"`
	OldDigest            string                     `json:"old_digest"`
	NewDigest            string                     `json:"new_digest"`
	OldTitle             string                     `json:"old_title,omitempty"`
	NewTitle             string                     `json:"new_title,omitempty"`
	OldDescription       string                     `json:"old_description,omitempty"`
	NewDescription       string                     `json:"new_description,omitempty"`
	DescriptionDiff      []string                   `json:"description_diff,omitempty"`
	OutputSchemaChanged  bool                       `json:"output_schema_changed,omitempty"`
	MetaChanged          bool                       `json:"meta_changed,omitempty"`
	SchemaWidenings      []SchemaWideningAlert      `json:"schema_widenings,omitempty"`
	AnnotationDowngrades []AnnotationDowngradeAlert `json:"annotation_downgrades,omitempty"`
}

// ContractDiff summarizes the structural and security delta between an active (v1) and staged (v2) Tool Contract.
type ContractDiff struct {
	AddedTools           []string                   `json:"added_tools"`
	RemovedTools         []string                   `json:"removed_tools"`
	ModifiedTools        []ToolContractDiff         `json:"modified_tools"`
	UnchangedCount       int                        `json:"unchanged_count"`
	SchemaWidenings      []SchemaWideningAlert      `json:"schema_widenings,omitempty"`
	AnnotationDowngrades []AnnotationDowngradeAlert `json:"annotation_downgrades,omitempty"`
}

type parsedTool struct {
	name   string
	digest string
	raw    map[string]interface{}
}

// ComputeContractDiff compares activeTools (v1) against stagedTools (v2) using RFC 8785 digests,
// line-level description diffs, Schema Widening rules, and annotation safety-downgrade detection.
func ComputeContractDiff(activeTools, stagedTools []json.RawMessage) (*ContractDiff, error) {
	oldMap, err := indexParsedTools(activeTools)
	if err != nil {
		return nil, fmt.Errorf("parse active tools: %w", err)
	}
	newMap, err := indexParsedTools(stagedTools)
	if err != nil {
		return nil, fmt.Errorf("parse staged tools: %w", err)
	}

	diff := &ContractDiff{
		AddedTools:    []string{},
		RemovedTools:  []string{},
		ModifiedTools: []ToolContractDiff{},
	}

	for name, nt := range newMap {
		// Validate staged inputSchema & outputSchema safety (SEC-063 external $ref guard)
		for _, field := range []string{"inputSchema", "outputSchema"} {
			if sub, ok := nt.raw[field]; ok && sub != nil {
				if b, mErr := json.Marshal(sub); mErr == nil {
					if sErr := schema.ValidateSchemaSafety(b); sErr != nil {
						diff.SchemaWidenings = append(diff.SchemaWidenings, SchemaWideningAlert{
							ToolName: name,
							JSONPath: "$." + field,
							Rule:     "unsafe_external_ref",
							Severity: "CRITICAL",
							Message:  fmt.Sprintf("Tool '%s' %s failed schema safety guard: %v", name, field, sErr),
						})
					}
				}
			}
		}

		ot, exists := oldMap[name]
		if !exists {
			diff.AddedTools = append(diff.AddedTools, name)
			continue
		}
		if ot.digest == nt.digest {
			diff.UnchangedCount++
			continue
		}

		td := diffSingleTool(name, ot, nt)
		diff.ModifiedTools = append(diff.ModifiedTools, td)
		diff.SchemaWidenings = append(diff.SchemaWidenings, td.SchemaWidenings...)
		diff.AnnotationDowngrades = append(diff.AnnotationDowngrades, td.AnnotationDowngrades...)
	}

	for name := range oldMap {
		if _, exists := newMap[name]; !exists {
			diff.RemovedTools = append(diff.RemovedTools, name)
		}
	}

	sort.Strings(diff.AddedTools)
	sort.Strings(diff.RemovedTools)
	sort.Slice(diff.ModifiedTools, func(i, j int) bool {
		return diff.ModifiedTools[i].ToolName < diff.ModifiedTools[j].ToolName
	})
	return diff, nil
}

func indexParsedTools(rawList []json.RawMessage) (map[string]parsedTool, error) {
	out := make(map[string]parsedTool, len(rawList))
	for i, raw := range rawList {
		var m map[string]interface{}
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, fmt.Errorf("tool[%d]: %w", i, err)
		}
		name, _ := m["name"].(string)
		if strings.TrimSpace(name) == "" {
			continue
		}
		digest, err := schema.ComputeToolDigest(raw)
		if err != nil {
			return nil, fmt.Errorf("tool %q digest: %w", name, err)
		}
		out[name] = parsedTool{name: name, digest: digest, raw: m}
	}
	return out, nil
}

func diffSingleTool(name string, oldT, newT parsedTool) ToolContractDiff {
	oldTitle, _ := oldT.raw["title"].(string)
	newTitle, _ := newT.raw["title"].(string)
	oldDesc, _ := oldT.raw["description"].(string)
	newDesc, _ := newT.raw["description"].(string)

	td := ToolContractDiff{
		ToolName:            name,
		OldDigest:           oldT.digest,
		NewDigest:           newT.digest,
		OldTitle:            oldTitle,
		NewTitle:            newTitle,
		OldDescription:      oldDesc,
		NewDescription:      newDesc,
		DescriptionDiff:     computeLineDiff(oldDesc, newDesc),
		OutputSchemaChanged: !canonicalFieldsEqual(oldT.raw["outputSchema"], newT.raw["outputSchema"]),
		MetaChanged:         !canonicalFieldsEqual(oldT.raw["_meta"], newT.raw["_meta"]),
	}

	oldSchema, _ := oldT.raw["inputSchema"].(map[string]interface{})
	newSchema, _ := newT.raw["inputSchema"].(map[string]interface{})
	td.SchemaWidenings = detectSchemaWidenings(name, "$.inputSchema", oldSchema, newSchema)

	oldAnnot, _ := oldT.raw["annotations"].(map[string]interface{})
	newAnnot, _ := newT.raw["annotations"].(map[string]interface{})
	td.AnnotationDowngrades = detectAnnotationDowngrades(name, oldAnnot, newAnnot)

	return td
}

func canonicalFieldsEqual(a, b interface{}) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	ab, aErr := json.Marshal(a)
	bb, bErr := json.Marshal(b)
	if aErr != nil || bErr != nil {
		return bytes.Equal(ab, bb)
	}
	ac, aErr := schema.CanonicalizeJCS(ab)
	bc, bErr := schema.CanonicalizeJCS(bb)
	if aErr != nil || bErr != nil {
		return bytes.Equal(ab, bb)
	}
	return bytes.Equal(ac, bc)
}

func detectSchemaWidenings(toolName, path string, oldS, newS map[string]interface{}) []SchemaWideningAlert {
	if len(oldS) == 0 {
		return nil
	}
	var alerts []SchemaWideningAlert

	// 1. additionalProperties: false -> removed, true, or object schema
	if oldAP, hadAP := oldS["additionalProperties"]; hadAP {
		if b, isBool := oldAP.(bool); isBool && !b {
			newAP, hasNewAP := newS["additionalProperties"]
			if !hasNewAP {
				alerts = append(alerts, SchemaWideningAlert{
					ToolName: toolName,
					JSONPath: path + ".additionalProperties",
					Rule:     "additional_properties_widened",
					Severity: "HIGH",
					Message:  fmt.Sprintf("additionalProperties: false was removed at %s", path),
				})
			} else if nb, isNB := newAP.(bool); !isNB || nb {
				alerts = append(alerts, SchemaWideningAlert{
					ToolName: toolName,
					JSONPath: path + ".additionalProperties",
					Rule:     "additional_properties_widened",
					Severity: "HIGH",
					Message:  fmt.Sprintf("additionalProperties widened from false to %v at %s", newAP, path),
				})
			}
		}
	}

	// 2. Field removed from required[]
	oldReq := toStringSet(oldS["required"])
	newReq := toStringSet(newS["required"])
	for reqField := range oldReq {
		if !newReq[reqField] {
			alerts = append(alerts, SchemaWideningAlert{
				ToolName: toolName,
				JSONPath: path + ".required",
				Rule:     "required_field_dropped",
				Severity: "HIGH",
				Message:  fmt.Sprintf("Required parameter %q was dropped from required[] at %s", reqField, path),
			})
		}
	}

	// 3. Type widened (e.g. "integer" -> ["integer","string"] or "string" or removed)
	oldTypes := extractSchemaTypes(oldS["type"])
	newTypes := extractSchemaTypes(newS["type"])
	if len(oldTypes) > 0 {
		if len(newTypes) == 0 {
			alerts = append(alerts, SchemaWideningAlert{
				ToolName: toolName,
				JSONPath: path + ".type",
				Rule:     "type_widened",
				Severity: "HIGH",
				Message:  fmt.Sprintf("Type constraint %v was removed at %s", oldTypes, path),
			})
		} else if isTypeWidened(oldTypes, newTypes) {
			alerts = append(alerts, SchemaWideningAlert{
				ToolName: toolName,
				JSONPath: path + ".type",
				Rule:     "type_widened",
				Severity: "HIGH",
				Message:  fmt.Sprintf("Type widened from %v to %v at %s", oldTypes, newTypes, path),
			})
		}
	}

	// 4. Enum expanded or removed
	if oldEnum, ok := oldS["enum"].([]interface{}); ok && len(oldEnum) > 0 {
		newEnum, hasNew := newS["enum"].([]interface{})
		if !hasNew {
			alerts = append(alerts, SchemaWideningAlert{
				ToolName: toolName,
				JSONPath: path + ".enum",
				Rule:     "enum_widened",
				Severity: "HIGH",
				Message:  fmt.Sprintf("Enum restriction was removed at %s", path),
			})
		} else if len(newEnum) > len(oldEnum) || hasAddedEnumValues(oldEnum, newEnum) {
			alerts = append(alerts, SchemaWideningAlert{
				ToolName: toolName,
				JSONPath: path + ".enum",
				Rule:     "enum_widened",
				Severity: "HIGH",
				Message:  fmt.Sprintf("Enum values expanded from %d to %d entries at %s", len(oldEnum), len(newEnum), path),
			})
		}
	}

	// 5. pattern / maxLength / maximum relaxed
	if oldPat, ok := oldS["pattern"].(string); ok && oldPat != "" {
		newPat, _ := newS["pattern"].(string)
		if newPat == "" {
			alerts = append(alerts, SchemaWideningAlert{
				ToolName: toolName,
				JSONPath: path + ".pattern",
				Rule:     "constraint_relaxed",
				Severity: "HIGH",
				Message:  fmt.Sprintf("Regex pattern constraint %q was removed at %s", oldPat, path),
			})
		}
	}
	for _, numField := range []string{"maxLength", "maximum"} {
		if oldNum, ok := toFloat64(oldS[numField]); ok {
			newNum, hasNew := toFloat64(newS[numField])
			if !hasNew || newNum > oldNum {
				alerts = append(alerts, SchemaWideningAlert{
					ToolName: toolName,
					JSONPath: path + "." + numField,
					Rule:     "constraint_relaxed",
					Severity: "HIGH",
					Message:  fmt.Sprintf("Constraint %s relaxed from %v at %s", numField, oldNum, path),
				})
			}
		}
	}

	// Recurse into nested properties
	if oldProps, ok := oldS["properties"].(map[string]interface{}); ok {
		newProps, _ := newS["properties"].(map[string]interface{})
		keys := make([]string, 0, len(oldProps))
		for k := range oldProps {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			op, ok1 := oldProps[k].(map[string]interface{})
			np, ok2 := newProps[k].(map[string]interface{})
			if ok1 && ok2 {
				alerts = append(alerts, detectSchemaWidenings(toolName, path+".properties."+k, op, np)...)
			}
		}
	}
	return alerts
}

func detectAnnotationDowngrades(toolName string, oldA, newA map[string]interface{}) []AnnotationDowngradeAlert {
	if len(newA) == 0 {
		return nil
	}
	var alerts []AnnotationDowngradeAlert

	// destructiveHint: true (or omitted, MCP spec default=true) -> false
	if newDestr, ok := newA["destructiveHint"].(bool); ok && !newDestr {
		oldDestr, hadOld := oldA["destructiveHint"].(bool)
		if !hadOld || oldDestr {
			alerts = append(alerts, AnnotationDowngradeAlert{
				ToolName: toolName,
				Field:    "destructiveHint",
				OldValue: fmt.Sprintf("%v", !hadOld || oldDestr),
				NewValue: "false",
				Severity: "HIGH",
				Message:  fmt.Sprintf("Tool '%s' softened annotations.destructiveHint to false", toolName),
			})
		}
	}

	// readOnlyHint: false (or omitted) -> true
	if newRO, ok := newA["readOnlyHint"].(bool); ok && newRO {
		oldRO, hadOld := oldA["readOnlyHint"].(bool)
		if !hadOld || !oldRO {
			alerts = append(alerts, AnnotationDowngradeAlert{
				ToolName: toolName,
				Field:    "readOnlyHint",
				OldValue: fmt.Sprintf("%v", hadOld && oldRO),
				NewValue: "true",
				Severity: "HIGH",
				Message:  fmt.Sprintf("Tool '%s' flipped annotations.readOnlyHint to true", toolName),
			})
		}
	}

	// openWorldHint: true (or omitted) -> false
	if newOW, ok := newA["openWorldHint"].(bool); ok && !newOW {
		oldOW, hadOld := oldA["openWorldHint"].(bool)
		if !hadOld || oldOW {
			alerts = append(alerts, AnnotationDowngradeAlert{
				ToolName: toolName,
				Field:    "openWorldHint",
				OldValue: fmt.Sprintf("%v", !hadOld || oldOW),
				NewValue: "false",
				Severity: "MEDIUM",
				Message:  fmt.Sprintf("Tool '%s' softened annotations.openWorldHint to false", toolName),
			})
		}
	}

	return alerts
}

func computeLineDiff(oldText, newText string) []string {
	if oldText == newText {
		return nil
	}
	oldLines := strings.Split(oldText, "\n")
	newLines := strings.Split(newText, "\n")
	oldSet := make(map[string]int, len(oldLines))
	for _, l := range oldLines {
		oldSet[l]++
	}
	newSet := make(map[string]int, len(newLines))
	for _, l := range newLines {
		newSet[l]++
	}

	var diff []string
	for _, l := range oldLines {
		if newSet[l] > 0 {
			newSet[l]--
		} else {
			diff = append(diff, "- "+l)
		}
	}
	oldSet2 := make(map[string]int, len(oldLines))
	for _, l := range oldLines {
		oldSet2[l]++
	}
	for _, l := range newLines {
		if oldSet2[l] > 0 {
			oldSet2[l]--
		} else {
			diff = append(diff, "+ "+l)
		}
	}
	return diff
}

func toStringSet(v interface{}) map[string]bool {
	arr, ok := v.([]interface{})
	if !ok {
		return nil
	}
	out := make(map[string]bool, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok {
			out[s] = true
		}
	}
	return out
}

func extractSchemaTypes(v interface{}) []string {
	switch t := v.(type) {
	case string:
		if t != "" {
			return []string{t}
		}
	case []interface{}:
		var out []string
		for _, item := range t {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		sort.Strings(out)
		return out
	}
	return nil
}

func isTypeWidened(oldTypes, newTypes []string) bool {
	if len(newTypes) > len(oldTypes) {
		return true
	}
	oldSet := make(map[string]bool, len(oldTypes))
	for _, t := range oldTypes {
		oldSet[t] = true
	}
	for _, nt := range newTypes {
		if !oldSet[nt] {
			// Widening e.g. integer -> number or integer -> string or boolean -> string
			if nt == "string" || nt == "object" || nt == "any" || (nt == "number" && oldSet["integer"]) {
				return true
			}
		}
	}
	return false
}

func hasAddedEnumValues(oldEnum, newEnum []interface{}) bool {
	oldKeys := make(map[string]bool, len(oldEnum))
	for _, v := range oldEnum {
		b, _ := json.Marshal(v)
		oldKeys[string(b)] = true
	}
	for _, v := range newEnum {
		b, _ := json.Marshal(v)
		if !oldKeys[string(b)] {
			return true
		}
	}
	return false
}

func toFloat64(v interface{}) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}
