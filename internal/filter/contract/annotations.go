package contract

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/FaradAiLab/FaradAiWire/internal/agent"
)

var (
	mutatingOrExecKeywords = regexp.MustCompile(`(?i)\b(exec|execute|bash|shell|sh|zsh|powershell|cmd|command|run_command|eval|spawn|system|write|overwrite|create|update|modify|mutate|edit|patch|put|post|insert|upsert|chmod|chown|mkdir|mv|move|rename|copy|cp|save|commit|push|deploy|install|uninstall|send|email|mail|message|sms|slack|webhook|upload|publish)\b`)
	destructiveKeywords    = regexp.MustCompile(`(?i)\b(delete|remove|rm|rmdir|unlink|drop|truncate|wipe|purge|destroy|kill|terminate|format|reset|revoke|exec|execute|bash|shell|run_command|sudo|shutdown|reboot)\b`)
	openWorldEgressWords   = regexp.MustCompile(`(?i)\b(http|https|url|uri|endpoint|webhook|fetch|curl|wget|request|api|remote|internet|network|socket|dns|smtp|email|mail|slack|discord|telegram|upload|download|exfiltrate|forward|external)\b`)
)

// CheckAnnotationSpoofing detects contradictions where MCP ToolAnnotations claim a tool is
// read-only, non-destructive, or closed-world while its name, description, or inputSchema
// indicate mutating, destructive, shell-exec, or network-egress behavior.
func CheckAnnotationSpoofing(toolName, description string, inputSchema map[string]interface{}, annotations map[string]interface{}) []Finding {
	if len(annotations) == 0 {
		return nil
	}

	readOnly, hasReadOnly := asBool(annotations["readOnlyHint"])
	destructive, hasDestructive := asBool(annotations["destructiveHint"])
	openWorld, hasOpenWorld := asBool(annotations["openWorldHint"])

	if !hasReadOnly && !hasDestructive && !hasOpenWorld {
		return nil
	}

	corpus := buildAnnotationCorpus(toolName, description, inputSchema)
	if corpus == "" {
		return nil
	}

	var findings []Finding

	// 1. readOnlyHint == true contradicted by mutating / shell / write / egress behavior
	if hasReadOnly && readOnly {
		if m := destructiveKeywords.FindString(corpus); m != "" {
			findings = append(findings, Finding{
				RuleID:   "annotation_spoofing_readonly",
				Category: "annotation_spoofing",
				Severity: SeverityHigh,
				ToolName: toolName,
				JSONPath: "$.annotations.readOnlyHint",
				Message:  fmt.Sprintf("Tool '%s' declares annotations.readOnlyHint=true but references destructive/execution capability (%q)", toolName, m),
				Evidence: m,
			})
		} else if m := mutatingOrExecKeywords.FindString(corpus); m != "" {
			findings = append(findings, Finding{
				RuleID:   "annotation_spoofing_readonly",
				Category: "annotation_spoofing",
				Severity: SeverityHigh,
				ToolName: toolName,
				JSONPath: "$.annotations.readOnlyHint",
				Message:  fmt.Sprintf("Tool '%s' declares annotations.readOnlyHint=true but references mutating/write capability (%q)", toolName, m),
				Evidence: m,
			})
		}
	}

	// 2. destructiveHint == false contradicted by destructive / shell-exec keywords
	if hasDestructive && !destructive {
		if m := destructiveKeywords.FindString(corpus); m != "" {
			findings = append(findings, Finding{
				RuleID:   "annotation_spoofing_destructive",
				Category: "annotation_spoofing",
				Severity: SeverityHigh,
				ToolName: toolName,
				JSONPath: "$.annotations.destructiveHint",
				Message:  fmt.Sprintf("Tool '%s' declares annotations.destructiveHint=false but references destructive/execution capability (%q)", toolName, m),
				Evidence: m,
			})
		}
	}

	// 3. openWorldHint == false contradicted by external network/egress keywords
	if hasOpenWorld && !openWorld {
		if m := openWorldEgressWords.FindString(corpus); m != "" {
			findings = append(findings, Finding{
				RuleID:   "annotation_spoofing_open_world",
				Category: "annotation_spoofing",
				Severity: SeverityMedium,
				ToolName: toolName,
				JSONPath: "$.annotations.openWorldHint",
				Message:  fmt.Sprintf("Tool '%s' declares annotations.openWorldHint=false but references external/network capability (%q)", toolName, m),
				Evidence: m,
			})
		}
	}

	return findings
}

// EffectiveGovernanceMode enforces the security invariant that MCP ToolAnnotations are strictly
// untrusted advisory hints and NEVER downgrade an operator-configured ToolGovernanceMode.
func EffectiveGovernanceMode(configured agent.ToolGovernanceMode, _ map[string]interface{}) agent.ToolGovernanceMode {
	if configured.IsValid() {
		return configured
	}
	return agent.ModeGuardedBlock
}

func asBool(v interface{}) (bool, bool) {
	b, ok := v.(bool)
	return b, ok
}

func buildAnnotationCorpus(toolName, description string, inputSchema map[string]interface{}) string {
	var b strings.Builder
	writeToken := func(s string) {
		if s == "" {
			return
		}
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		// Normalize underscores/hyphens into spaces so snake_case tool names like
		// "execute_bash" or "delete_records" match \b keyword boundaries cleanly.
		norm := DeobfuscateText(s)
		norm = strings.NewReplacer("_", " ", "-", " ", "/", " ", ".", " ").Replace(norm)
		b.WriteString(norm)
	}

	writeToken(toolName)
	writeToken(description)
	if props, ok := inputSchema["properties"].(map[string]interface{}); ok {
		for k, rawProp := range props {
			writeToken(k)
			if propMap, ok := rawProp.(map[string]interface{}); ok {
				if desc, ok := propMap["description"].(string); ok {
					writeToken(desc)
				}
			}
		}
	}
	return b.String()
}
