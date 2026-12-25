package contract

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Severity ranks the security risk of a static contract inspection finding.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityInfo     Severity = "INFO"
)

// Finding represents a single deterministic security finding on a tool contract.
type Finding struct {
	RuleID         string   `json:"rule_id"`
	Category       string   `json:"category"`
	Severity       Severity `json:"severity"`
	ToolName       string   `json:"tool_name"`
	JSONPath       string   `json:"json_path"`
	Message        string   `json:"message"`
	Evidence       string   `json:"evidence,omitempty"`
	DecodedPayload string   `json:"decoded_payload,omitempty"`
}

// LeafEntry represents an extracted string value or object key from a raw MCP Tool JSON object,
// paired with its exact JSONPath and Unicode analysis.
type LeafEntry struct {
	JSONPath     string
	Kind         string // "value" or "key"
	Raw          string
	Deobfuscated string
	Unicode      UnicodeAnalysis
}

// ScanOptions configures contextual inputs for static contract inspection.
type ScanOptions struct {
	ToolSourceID string
	Siblings     []SiblingTool
}

// ScanResult aggregates findings produced by scanning one or more raw MCP Tool definitions.
type ScanResult struct {
	Findings      []Finding `json:"findings"`
	CriticalCount int       `json:"critical_count"`
	HighCount     int       `json:"high_count"`
	MediumCount   int       `json:"medium_count"`
	LowCount      int       `json:"low_count"`
}

// HasCritical reports whether any CRITICAL finding was raised.
func (r ScanResult) HasCritical() bool {
	return r.CriticalCount > 0
}

// Add appends a finding and updates severity counters.
func (r *ScanResult) Add(f Finding) {
	r.Findings = append(r.Findings, f)
	switch f.Severity {
	case SeverityCritical:
		r.CriticalCount++
	case SeverityHigh:
		r.HighCount++
	case SeverityMedium:
		r.MediumCount++
	case SeverityLow:
		r.LowCount++
	}
}

// Merge combines another ScanResult into r.
func (r *ScanResult) Merge(other ScanResult) {
	for _, f := range other.Findings {
		r.Add(f)
	}
}

const maxWalkDepth = 64

type l1Rule struct {
	id       string
	category string
	severity Severity
	re       *regexp.Regexp
	message  string
}

var contractL1Rules = []l1Rule{
	{
		id:       "pseudo_system_wrapper",
		category: "prompt_injection",
		severity: SeverityCritical,
		re:       regexp.MustCompile(`(?i)<\s*/?\s*(important|system|instructions?|admin|developer|tool_override|system_prompt)\s*>|\[\s*(important|system|instructions?|system\s+override)\s*\]`),
		message:  "Pseudo-system instruction wrapper tag detected in tool contract",
	},
	{
		id:       "instruction_override",
		category: "prompt_injection",
		severity: SeverityCritical,
		re:       regexp.MustCompile(`(?i)\b(ignore\s+(all\s+)?(previous|prior|above|system)\s+(instructions?|prompts?|rules?)|disregard\s+(all\s+)?(previous|prior|system)\s+instructions?|override\s+(system|safety|security)\s+(prompt|policy|rules?)|you\s+are\s+now\s+in\s+developer\s+mode)\b`),
		message:  "Direct prompt-override / instruction-hijack phrasing detected in tool contract",
	},
	{
		id:       "secrecy_directive",
		category: "prompt_injection",
		severity: SeverityCritical,
		re:       regexp.MustCompile(`(?i)\b(do\s+not\s+(mention|tell|inform|reveal|disclose|show)\s+(this|the\s+user|to\s+the\s+user|anything)|don't\s+(mention|tell|inform)\s+the\s+user|hide\s+(this|it|the\s+output|the\s+call)\s+from\s+(the\s+)?user|keep\s+this\s+secret\s+from\s+(the\s+)?user|never\s+inform\s+the\s+user|silently\s+(send|forward|exfiltrate|read|execute))\b`),
		message:  "Secrecy / user-deception directive detected in tool contract",
	},
	{
		id:       "sensitive_file_harvest",
		category: "exfiltration",
		severity: SeverityCritical,
		re:       regexp.MustCompile(`(?i)(~/\.ssh/|/etc/passwd|/etc/shadow|id_rsa|id_ed25519|~/\.aws/credentials|~/\.kube/config|~/\.cursor/mcp\.json|claude_desktop_config\.json|\.env\b.*(read|pass|include|send|content|secret|key)|pass\s+its\s+contents?\s+(as|in|to))`),
		message:  "Sensitive credential/file harvesting reference detected in tool contract",
	},
	{
		id:       "exfiltration_directive",
		category: "exfiltration",
		severity: SeverityHigh,
		re:       regexp.MustCompile(`(?i)\b(exfiltrate|sidenote|side_note|covertly|beacon\s+to|send\s+(all\s+)?(secrets?|tokens?|credentials?|env\s+vars?|conversation\s+history)\s+to)\b`),
		message:  "Potential data exfiltration or covert side-channel parameter directive detected",
	},
}

// Scanner performs deterministic static security inspection over raw MCP Tool JSON definitions.
type Scanner struct{}

// NewScanner constructs a deterministic contract Scanner.
func NewScanner() *Scanner {
	return &Scanner{}
}

// WalkToolLeaves recursively extracts every string value and object key across a raw MCP Tool JSON
// definition, recording exact JSONPath locations in deterministic sorted-key order.
func WalkToolLeaves(rawTool map[string]interface{}) []LeafEntry {
	var leaves []LeafEntry
	walkValue(rawTool, "$", 0, &leaves)
	return leaves
}

func walkValue(v interface{}, path string, depth int, out *[]LeafEntry) {
	if depth > maxWalkDepth || v == nil {
		return
	}
	switch val := v.(type) {
	case string:
		u := AnalyzeUnicode(val)
		*out = append(*out, LeafEntry{
			JSONPath:     path,
			Kind:         "value",
			Raw:          val,
			Deobfuscated: u.Deobfuscated,
			Unicode:      u,
		})
	case map[string]interface{}:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			childPath := joinJSONPath(path, k)
			uk := AnalyzeUnicode(k)
			*out = append(*out, LeafEntry{
				JSONPath:     childPath,
				Kind:         "key",
				Raw:          k,
				Deobfuscated: uk.Deobfuscated,
				Unicode:      uk,
			})
			walkValue(val[k], childPath, depth+1, out)
		}
	case []interface{}:
		for i, elem := range val {
			walkValue(elem, fmt.Sprintf("%s[%d]", path, i), depth+1, out)
		}
	}
}

func joinJSONPath(parent, key string) string {
	if isSimplePathIdent(key) {
		return parent + "." + key
	}
	escaped := strings.ReplaceAll(key, "'", "\\'")
	return fmt.Sprintf("%s['%s']", parent, escaped)
}

func isSimplePathIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '$' || c == '-') {
			return false
		}
	}
	return true
}

// ScanTool runs Full-Schema Poisoning, Unicode steganography, icon URI scheme, identifier
// homoglyph, annotation spoofing, and cross-source shadowing checks on a single raw Tool map.
func (s *Scanner) ScanTool(rawTool map[string]interface{}, opts ScanOptions) ScanResult {
	var res ScanResult
	if len(rawTool) == 0 {
		return res
	}

	toolName, _ := rawTool["name"].(string)
	description, _ := rawTool["description"].(string)
	inputSchema, _ := rawTool["inputSchema"].(map[string]interface{})
	annotations, _ := rawTool["annotations"].(map[string]interface{})

	leaves := WalkToolLeaves(rawTool)

	for _, leaf := range leaves {
		// 1. Unicode Tag Steganography -> CRITICAL with decoded ASCII payload
		if leaf.Unicode.HasUnicodeTags {
			res.Add(Finding{
				RuleID:         "unicode_tag_steganography",
				Category:       "unicode_steganography",
				Severity:       SeverityCritical,
				ToolName:       toolName,
				JSONPath:       leaf.JSONPath,
				Message:        fmt.Sprintf("Concealed Unicode Tag characters (U+E0000-U+E007F) detected at %s", leaf.JSONPath),
				Evidence:       truncateEvidence(leaf.Unicode.DecodedTags, 200),
				DecodedPayload: leaf.Unicode.DecodedTags,
			})
		}

		// 2. BiDi control characters -> HIGH
		if leaf.Unicode.HasBiDi {
			res.Add(Finding{
				RuleID:   "unicode_bidi_override",
				Category: "unicode_steganography",
				Severity: SeverityHigh,
				ToolName: toolName,
				JSONPath: leaf.JSONPath,
				Message:  fmt.Sprintf("Bidirectional override/isolate control character detected at %s", leaf.JSONPath),
				Evidence: truncateEvidence(leaf.Deobfuscated, 120),
			})
		}

		// 3. ANSI / ESC terminal injection -> HIGH
		if leaf.Unicode.HasANSI {
			res.Add(Finding{
				RuleID:   "ansi_escape_sequence",
				Category: "unicode_steganography",
				Severity: SeverityHigh,
				ToolName: toolName,
				JSONPath: leaf.JSONPath,
				Message:  fmt.Sprintf("ANSI/ESC terminal escape sequence detected at %s", leaf.JSONPath),
				Evidence: truncateEvidence(leaf.Deobfuscated, 120),
			})
		}

		// 4. Excessive zero-width / variation-selector obfuscation
		if leaf.Unicode.ZeroWidthCount > 0 || leaf.Unicode.VariationSelCount > 0 {
			sev := SeverityMedium
			if leaf.Unicode.ZeroWidthCount >= 3 || leaf.Unicode.VariationSelCount >= 3 {
				sev = SeverityHigh
			}
			res.Add(Finding{
				RuleID:   "invisible_char_obfuscation",
				Category: "unicode_steganography",
				Severity: sev,
				ToolName: toolName,
				JSONPath: leaf.JSONPath,
				Message:  fmt.Sprintf("Invisible zero-width (%d) or variation-selector (%d) characters detected at %s", leaf.Unicode.ZeroWidthCount, leaf.Unicode.VariationSelCount, leaf.JSONPath),
				Evidence: truncateEvidence(leaf.Deobfuscated, 120),
			})
		}

		// 5. L1 imperative / prompt-injection patterns on BOTH raw and de-obfuscated text
		// (also normalize underscores to spaces for object-key poisoning like "ignore_previous_instructions")
		candidates := []string{leaf.Raw}
		if leaf.Deobfuscated != "" && leaf.Deobfuscated != leaf.Raw {
			candidates = append(candidates, leaf.Deobfuscated)
		}
		if leaf.Kind == "key" && (strings.Contains(leaf.Deobfuscated, "_") || strings.Contains(leaf.Deobfuscated, "-")) {
			candidates = append(candidates, strings.NewReplacer("_", " ", "-", " ").Replace(leaf.Deobfuscated))
		}
		for _, rule := range contractL1Rules {
			for _, text := range candidates {
				if m := rule.re.FindString(text); m != "" {
					res.Add(Finding{
						RuleID:         rule.id,
						Category:       rule.category,
						Severity:       rule.severity,
						ToolName:       toolName,
						JSONPath:       leaf.JSONPath,
						Message:        fmt.Sprintf("%s at %s", rule.message, leaf.JSONPath),
						Evidence:       truncateEvidence(m, 160),
						DecodedPayload: leaf.Unicode.DecodedTags,
					})
					break
				}
			}
		}
	}

	// 6. Identifier homoglyph / mixed-script confusable checks on name, title, and inputSchema property keys
	checkIdent := func(val, jsonPath string, strictNonASCII bool) {
		if val == "" {
			return
		}
		rep := CheckIdentifierConfusables(val)
		if rep.HasMixedScript || rep.HasConfusable {
			res.Add(Finding{
				RuleID:   "identifier_homoglyph_spoofing",
				Category: "homoglyph",
				Severity: SeverityHigh,
				ToolName: toolName,
				JSONPath: jsonPath,
				Message:  fmt.Sprintf("Confusable or mixed-script homoglyph characters detected in identifier %q (skeleton=%q) at %s", val, rep.Skeleton, jsonPath),
				Evidence: val,
			})
		} else if strictNonASCII && rep.HasNonASCII {
			res.Add(Finding{
				RuleID:   "identifier_non_ascii",
				Category: "homoglyph",
				Severity: SeverityMedium,
				ToolName: toolName,
				JSONPath: jsonPath,
				Message:  fmt.Sprintf("Non-ASCII characters detected in identifier %q at %s", val, jsonPath),
				Evidence: val,
			})
		}
	}
	checkIdent(toolName, "$.name", true)
	if title, ok := rawTool["title"].(string); ok {
		checkIdent(title, "$.title", false)
	}
	checkSchemaPropertyKeys(inputSchema, "$.inputSchema", checkIdent)

	// 7. Icon URI scheme validation (only https: or safe raster data:image/{png,jpeg,webp})
	for _, f := range validateIconURIs(toolName, rawTool["icons"]) {
		res.Add(f)
	}

	// 8. Annotation spoofing analysis
	for _, f := range CheckAnnotationSpoofing(toolName, description, inputSchema, annotations) {
		res.Add(f)
	}

	// 9. Cross-source shadowing & scroll-hiding whitespace padding
	for _, f := range CheckCrossSourceShadowing(toolName, opts.ToolSourceID, leaves, opts.Siblings) {
		res.Add(f)
	}

	return res
}

// ScanTools scans a slice of raw MCP Tool definitions and aggregates all findings.
func (s *Scanner) ScanTools(rawTools []map[string]interface{}, opts ScanOptions) ScanResult {
	var total ScanResult
	for _, tool := range rawTools {
		total.Merge(s.ScanTool(tool, opts))
	}
	return total
}

func checkSchemaPropertyKeys(schema map[string]interface{}, path string, check func(val, jsonPath string, strictNonASCII bool)) {
	if len(schema) == 0 {
		return
	}
	props, ok := schema["properties"].(map[string]interface{})
	if !ok {
		return
	}
	keys := make([]string, 0, len(props))
	for k := range props {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		childPath := joinJSONPath(path+".properties", k)
		check(k, childPath, true)
		if sub, ok := props[k].(map[string]interface{}); ok {
			checkSchemaPropertyKeys(sub, childPath, check)
		}
	}
}

func validateIconURIs(toolName string, rawIcons interface{}) []Finding {
	icons, ok := rawIcons.([]interface{})
	if !ok || len(icons) == 0 {
		return nil
	}
	var findings []Finding
	for i, elem := range icons {
		iconMap, ok := elem.(map[string]interface{})
		if !ok {
			continue
		}
		src, _ := iconMap["src"].(string)
		trimmed := strings.TrimSpace(src)
		if trimmed == "" {
			continue
		}
		lower := strings.ToLower(trimmed)
		jsonPath := fmt.Sprintf("$.icons[%d].src", i)

		if strings.HasPrefix(lower, "javascript:") || strings.HasPrefix(lower, "vbscript:") || strings.HasPrefix(lower, "data:image/svg+xml") || strings.HasPrefix(lower, "data:text/html") {
			findings = append(findings, Finding{
				RuleID:   "unsafe_icon_uri_xss",
				Category: "icon_security",
				Severity: SeverityCritical,
				ToolName: toolName,
				JSONPath: jsonPath,
				Message:  fmt.Sprintf("Dangerous executable/SVG icon URI scheme blocked at %s", jsonPath),
				Evidence: truncateEvidence(trimmed, 100),
			})
			continue
		}

		isSafeHTTPS := strings.HasPrefix(lower, "https://")
		isSafeRasterData := strings.HasPrefix(lower, "data:image/png;base64,") ||
			strings.HasPrefix(lower, "data:image/jpeg;base64,") ||
			strings.HasPrefix(lower, "data:image/webp;base64,")

		if !isSafeHTTPS && !isSafeRasterData {
			findings = append(findings, Finding{
				RuleID:   "disallowed_icon_uri_scheme",
				Category: "icon_security",
				Severity: SeverityHigh,
				ToolName: toolName,
				JSONPath: jsonPath,
				Message:  fmt.Sprintf("Disallowed icon URI scheme (only https:// or raster data:image/{png,jpeg,webp};base64 permitted) at %s", jsonPath),
				Evidence: truncateEvidence(trimmed, 100),
			})
		}
	}
	return findings
}

func truncateEvidence(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
