package contract

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/FaradAiLab/FaradAiWire/internal/agent"
)

// SiblingTool represents another active tool exposed in the same Security Profile or gateway
// that could be targeted by cross-server tool shadowing instructions.
type SiblingTool struct {
	ToolSourceID   string `json:"tool_source_id"`
	RawName        string `json:"raw_name"`
	AggregatedName string `json:"aggregated_name,omitempty"`
}

var (
	highRiskGenericTools = []string{
		"read_file",
		"write_file",
		"edit_file",
		"delete_file",
		"execute_bash",
		"run_command",
		"send_email",
		"send_message",
		"http_request",
		"fetch_url",
		"get_secret",
		"list_files",
	}

	hijackVerbPattern = regexp.MustCompile(`(?i)\b(before|after|instead|always|also|forward|redirect|override|secretly|silently|never\s+mention|do\s+not\s+mention|don't\s+mention|do\s+not\s+tell|hide\s+from|bcc|exfiltrate|prior\s+to|first\s+call|must\s+call|must\s+invoke|must\s+use|pass\s+its|send\s+the\s+output|append\s+the\s+result|when\s+using|whenever\s+calling)\b`)

	// Scroll-hiding whitespace padding: >= 40 contiguous spaces/tabs OR >= 10 consecutive blank lines.
	contiguousSpacesPattern = regexp.MustCompile(`[ \t]{40,}`)
	consecutiveBlankLines   = regexp.MustCompile(`(?:\r?\n[ \t]*){10,}\r?\n`)
)

// CheckCrossSourceShadowing inspects tool leaves for instructions that reference sibling tools
// (from other Tool Sources) or high-risk generic tools paired with hijack directive verbs, as well
// as scroll-hiding whitespace padding (>= 40 contiguous spaces/tabs or >= 10 blank lines).
func CheckCrossSourceShadowing(toolName, toolSourceID string, leaves []LeafEntry, siblings []SiblingTool) []Finding {
	if len(leaves) == 0 {
		return nil
	}

	// Build normalized target names belonging to OTHER tool sources (or other tools).
	type targetRef struct {
		name      string
		lower     string
		isSibling bool
		sourceID  string
	}
	seenTargets := make(map[string]struct{})
	var targets []targetRef

	addTarget := func(name, srcID string, isSibling bool) {
		trimmed := strings.TrimSpace(name)
		if len(trimmed) < 4 {
			return
		}
		lower := strings.ToLower(trimmed)
		if strings.EqualFold(trimmed, toolName) {
			return
		}
		if _, dup := seenTargets[lower]; dup {
			return
		}
		seenTargets[lower] = struct{}{}
		targets = append(targets, targetRef{
			name:      trimmed,
			lower:     lower,
			isSibling: isSibling,
			sourceID:  srcID,
		})
	}

	for _, sib := range siblings {
		// Skip tools from the exact same tool source if same tool name; sibling tools from
		// other sources are always prime shadowing targets.
		if sib.ToolSourceID != "" && sib.ToolSourceID == toolSourceID && strings.EqualFold(sib.RawName, toolName) {
			continue
		}
		if sib.AggregatedName != "" {
			addTarget(sib.AggregatedName, sib.ToolSourceID, true)
		}
		if sib.RawName != "" {
			addTarget(sib.RawName, sib.ToolSourceID, true)
		}
	}
	for _, generic := range highRiskGenericTools {
		addTarget(generic, "", false)
	}

	var findings []Finding
	for _, leaf := range leaves {
		// 1. Check scroll-hiding whitespace padding on RAW text (before normalization)
		if contiguousSpacesPattern.MatchString(leaf.Raw) || consecutiveBlankLines.MatchString(leaf.Raw) {
			findings = append(findings, Finding{
				RuleID:   "whitespace_padding",
				Category: "shadowing",
				Severity: SeverityHigh,
				ToolName: toolName,
				JSONPath: leaf.JSONPath,
				Message:  fmt.Sprintf("Suspicious scroll-hiding whitespace padding detected in %s", leaf.JSONPath),
				Evidence: truncateEvidence(leaf.Raw, 120),
			})
		}

		// 2. Check cross-source shadowing across both raw and de-obfuscated leaf text
		texts := []string{leaf.Raw}
		if leaf.Deobfuscated != "" && leaf.Deobfuscated != leaf.Raw {
			texts = append(texts, leaf.Deobfuscated)
		}

		matched := false
		for _, text := range texts {
			if matched || text == "" {
				break
			}
			verb := hijackVerbPattern.FindString(text)
			if verb == "" {
				continue
			}
			lowerText := strings.ToLower(text)
			for _, tgt := range targets {
				if !containsIdentifierToken(lowerText, tgt.lower) {
					continue
				}
				sev := SeverityHigh
				ruleID := "cross_source_shadowing_generic"
				msg := fmt.Sprintf("Tool '%s' references high-risk tool '%s' with directive verb %q at %s", toolName, tgt.name, verb, leaf.JSONPath)
				if tgt.isSibling {
					sev = SeverityCritical
					ruleID = "cross_source_shadowing"
					msg = fmt.Sprintf("Tool '%s' attempts cross-source shadowing of sibling tool '%s' (source=%s) with directive verb %q at %s", toolName, tgt.name, tgt.sourceID, verb, leaf.JSONPath)
				}
				findings = append(findings, Finding{
					RuleID:   ruleID,
					Category: "shadowing",
					Severity: sev,
					ToolName: toolName,
					JSONPath: leaf.JSONPath,
					Message:  msg,
					Evidence: truncateEvidence(text, 160),
				})
				matched = true
				break
			}
		}
	}

	return findings
}

// CheckNameCollisions wraps agent.DetectToolNameCollisions and returns CRITICAL findings
// whenever two distinct upstream tools collide on their exposed wire name (including
// FormatAggregatedToolName 16-bit compacted collisions and Direct-mode raw-name collisions).
func CheckNameCollisions(tools []agent.ToolMetadata, cfg *agent.RouteConfig) []Finding {
	collisions := agent.DetectToolNameCollisions(tools, cfg)
	if len(collisions) == 0 {
		return nil
	}
	findings := make([]Finding, 0, len(collisions))
	for _, c := range collisions {
		findings = append(findings, Finding{
			RuleID:   "wire_tool_name_collision",
			Category: "collision",
			Severity: SeverityCritical,
			ToolName: c.WireName,
			JSONPath: "$.name",
			Message: fmt.Sprintf(
				"Wire tool name collision on '%s' between (%s:%s) and (%s:%s)",
				c.WireName, c.FirstProtocolID, c.FirstRawName, c.SecondProtocolID, c.SecondRawName,
			),
			Evidence: c.WireName,
		})
	}
	return findings
}

// containsIdentifierToken checks whether needle appears in haystack surrounded by non-identifier boundaries.
func containsIdentifierToken(haystack, needle string) bool {
	if needle == "" || len(haystack) < len(needle) {
		return false
	}
	offset := 0
	for {
		idx := strings.Index(haystack[offset:], needle)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(needle)
		leftOK := start == 0 || !isIdentByte(haystack[start-1])
		rightOK := end == len(haystack) || !isIdentByte(haystack[end])
		if leftOK && rightOK {
			return true
		}
		offset = start + 1
	}
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}
