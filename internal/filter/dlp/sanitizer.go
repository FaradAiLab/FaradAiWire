package dlp

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/FaradAiLab/FaradAiWire/internal/filter/contract"
	"github.com/FaradAiLab/FaradAiWire/internal/metrics"
)

// ReplaceLiteralPreservingPrefix replaces regex matches with a literal placeholder string
// (without RE2 '$' template expansion). When the regex defines a named capture group "prefix",
// the matched prefix bytes are preserved so delimiters such as quotes, slashes, or spaces stay intact.
func ReplaceLiteralPreservingPrefix(re *regexp.Regexp, input, placeholder string) string {
	out, _ := ReplaceLiteralPreservingPrefixChanged(re, input, placeholder)
	return out
}

// ReplaceLiteralPreservingPrefixChanged replaces regex matches in a single scan pass and reports
// whether any replacement occurred. It never performs RE2 '$' template expansion and preserves a
// named "prefix" capture group when present.
func ReplaceLiteralPreservingPrefixChanged(re *regexp.Regexp, input, placeholder string) (string, bool) {
	return ReplaceLiteralPreservingPrefixFuncChanged(re, input, placeholder, nil)
}

// ReplaceLiteralPreservingPrefixFuncChanged replaces regex matches for which predicate (if non-nil)
// returns true, passing (fullStart, valueStart, fullEnd) byte offsets where valueStart excludes a
// named "prefix" capture group when present.
func ReplaceLiteralPreservingPrefixFuncChanged(
	re *regexp.Regexp,
	input string,
	placeholder string,
	predicate func(fullStart, valueStart, fullEnd int) bool,
) (string, bool) {
	if re == nil || input == "" {
		return input, false
	}
	return replaceLiteralPreservingPrefixIndexed(re, re.SubexpIndex("prefix"), input, placeholder, predicate)
}

func replaceLiteralPreservingPrefixIndexed(
	re *regexp.Regexp,
	prefixIdx int,
	input string,
	placeholder string,
	predicate func(fullStart, valueStart, fullEnd int) bool,
) (string, bool) {
	if re == nil || input == "" {
		return input, false
	}
	matches := re.FindAllStringSubmatchIndex(input, -1)
	if len(matches) == 0 {
		return input, false
	}

	var b strings.Builder
	b.Grow(len(input))
	last := 0
	changed := false
	for _, m := range matches {
		fullStart, fullEnd := m[0], m[1]
		if fullStart < last {
			continue
		}
		replaceStart := fullStart
		if prefixIdx > 0 && 2*prefixIdx+1 < len(m) && m[2*prefixIdx] >= 0 {
			replaceStart = m[2*prefixIdx+1]
		}
		if predicate != nil && !predicate(fullStart, replaceStart, fullEnd) {
			continue
		}
		b.WriteString(input[last:replaceStart])
		b.WriteString(placeholder)
		last = fullEnd
		changed = true
	}
	if !changed {
		return input, false
	}
	b.WriteString(input[last:])
	return b.String(), true
}

// MatchPassesPattern evaluates a candidate match span text[valueStart:fullEnd] against the
// pattern's optional Rule Validator and ±50 rune Context-Window Rule Guard (plus enclosing fieldKey).
func MatchPassesPattern(p *CompiledPattern, text string, valueStart, fullEnd int, fieldKey string) bool {
	if p == nil || valueStart < 0 || fullEnd > len(text) || valueStart >= fullEnd {
		return false
	}
	if p.ValidatorFn != nil && !p.ValidatorFn(text[valueStart:fullEnd]) {
		metrics.Default().IncDLPValidatorRejection(p.Validator)
		return false
	}
	if len(p.ContextKeywords) > 0 && !hasContextKeywordLower(text, valueStart, fullEnd, p.contextKeywordsLower(), fieldKey) {
		return false
	}
	return true
}

// firstValidMatch returns the first match substring satisfying p's validator and context guard.
func firstValidMatch(p *CompiledPattern, text, fieldKey string) (string, bool) {
	if p == nil || p.Regex == nil || text == "" {
		return "", false
	}
	if p.ValidatorFn == nil && len(p.ContextKeywords) == 0 {
		if loc := p.Regex.FindString(text); loc != "" {
			return loc, true
		}
		return "", false
	}
	matches := p.Regex.FindAllStringSubmatchIndex(text, -1)
	if len(matches) == 0 {
		return "", false
	}
	prefixIdx := p.prefixIndex()
	for _, m := range matches {
		fullStart, fullEnd := m[0], m[1]
		valueStart := fullStart
		if prefixIdx > 0 && 2*prefixIdx+1 < len(m) && m[2*prefixIdx] >= 0 {
			valueStart = m[2*prefixIdx+1]
		}
		if MatchPassesPattern(p, text, valueStart, fullEnd, fieldKey) {
			return text[valueStart:fullEnd], true
		}
	}
	return "", false
}

// Match represents a single non-mutating DLP rule detection without modifying input or triggering HITL.
type Match struct {
	RuleName string `json:"rule_name"`
	Action   Action `json:"action"`
	CWE      string `json:"cwe,omitempty"`
	ToolName string `json:"tool_name,omitempty"`
	JSONPath string `json:"json_path,omitempty"`
	Evidence string `json:"evidence,omitempty"`
}

// EvaluateAll runs every compiled DLP pattern against text (plus percent-decoded and
// Unicode-de-obfuscated variants) without mutating text, short-circuiting on the first match,
// or invoking interactive HITL approval. Safe for JSON schema/contract inspection.
func EvaluateAll(text string, patterns []CompiledPattern) []Match {
	if len(patterns) == 0 || text == "" {
		return nil
	}

	targets := CanonicalizePayload(text)
	if deobf := contract.DeobfuscateText(text); deobf != "" && deobf != text {
		seen := false
		for _, t := range targets {
			if t == deobf {
				seen = true
				break
			}
		}
		if !seen {
			targets = append(targets, deobf)
		}
	}

	var matches []Match
	matchedRules := make(map[string]struct{})
	for i := range patterns {
		p := &patterns[i]
		if p.Regex == nil {
			continue
		}
		if _, dup := matchedRules[p.Name]; dup {
			continue
		}
		for _, target := range targets {
			if loc, ok := firstValidMatch(p, target, ""); ok {
				matchedRules[p.Name] = struct{}{}
				evidence := loc
				if len(evidence) > 64 {
					evidence = evidence[:64] + "..."
				}
				matches = append(matches, Match{
					RuleName: p.Name,
					Action:   p.Action,
					CWE:      p.CWE,
					Evidence: evidence,
				})
				break
			}
		}
	}
	return matches
}

// EvaluateToolsList walks every string value and object key of each raw MCP Tool definition
// using contract.WalkToolLeaves and evaluates all DLP patterns without mutating JSON.
func EvaluateToolsList(rawTools []map[string]interface{}, patterns []CompiledPattern) []Match {
	if len(rawTools) == 0 || len(patterns) == 0 {
		return nil
	}
	var all []Match
	for _, rawTool := range rawTools {
		toolName, _ := rawTool["name"].(string)
		leaves := contract.WalkToolLeaves(rawTool)
		for _, leaf := range leaves {
			for _, m := range EvaluateAll(leaf.Raw, patterns) {
				m.ToolName = toolName
				m.JSONPath = leaf.JSONPath
				all = append(all, m)
			}
		}
	}
	return all
}

// RedactedPlaceholder is the default replacement text for masked PII/sensitive data.
const RedactedPlaceholder = "[REDACTED]"

// SanitizeResult encapsulates the outcome of DLP inspection and sanitization.
// Fields are ordered by alignment to eliminate internal struct padding.
type SanitizeResult struct {
	HITLRuleDetail  *CompiledPattern
	BlockingRule    string
	HITLRule        string
	Output          string
	HITLRules       []string
	HITLRuleDetails []CompiledPattern
	MaskedRules     []string
	AuditedRules    []string
	Blocked         bool
	RequiresHITL    bool
	Modified        bool
	Audited         bool
}

// CanonicalizePayload generates normalized variants of input to defeat single and double
// percent-encoding evasion (RFC 3986).
// High-performance fast path: if '%' is not present in input, returns []string{input} with zero decoding overhead.
func CanonicalizePayload(input string) []string {
	if strings.IndexByte(input, '%') == -1 {
		return []string{input}
	}

	targets := make([]string, 1, 4)
	targets[0] = input

	contains := func(s string) bool {
		for _, t := range targets {
			if t == s {
				return true
			}
		}
		return false
	}

	// Pass 1: PathUnescape (preserves '+' characters while decoding hex %xx)
	if p1, err := url.PathUnescape(input); err == nil && p1 != input {
		if !contains(p1) {
			targets = append(targets, p1)
		}
		// Pass 2: Double unescape
		if strings.IndexByte(p1, '%') != -1 {
			if p2, err2 := url.PathUnescape(p1); err2 == nil && p2 != p1 {
				if !contains(p2) {
					targets = append(targets, p2)
				}
			}
		}
	}

	// QueryUnescape (decodes hex %xx and normalizes '+' to space)
	if q1, err := url.QueryUnescape(input); err == nil && q1 != input {
		if !contains(q1) {
			targets = append(targets, q1)
		}
		if strings.IndexByte(q1, '%') != -1 {
			if q2, err2 := url.QueryUnescape(q1); err2 == nil && q2 != q1 {
				if !contains(q2) {
					targets = append(targets, q2)
				}
			}
		}
	}

	return targets
}

// canonicalizeExtraVariants returns only decoded percent-encoding variants, returning nil with
// zero allocations when '%' is absent from input.
func canonicalizeExtraVariants(input string) []string {
	if strings.IndexByte(input, '%') == -1 {
		return nil
	}
	targets := CanonicalizePayload(input)
	if len(targets) <= 1 {
		return nil
	}
	return targets[1:]
}

// FormatPlaceholder returns a standardized semantic placeholder for a DLP pattern.
// If custom is provided and not empty, it is used verbatim.
// If custom is empty and name is provided, it generates "[REDACTED:NORMALIZED_NAME]".
// Otherwise, it returns "[REDACTED]".
func FormatPlaceholder(name, custom string) string {
	if strings.TrimSpace(custom) != "" {
		return strings.TrimSpace(custom)
	}
	cleanName := strings.TrimSpace(name)
	if cleanName == "" {
		return RedactedPlaceholder
	}

	var b strings.Builder
	for _, r := range cleanName {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(unicode.ToUpper(r))
		} else {
			b.WriteRune('_')
		}
	}
	norm := b.String()
	for strings.Contains(norm, "__") {
		norm = strings.ReplaceAll(norm, "__", "_")
	}
	norm = strings.Trim(norm, "_")
	if norm == "" {
		return RedactedPlaceholder
	}
	return fmt.Sprintf("[REDACTED:%s]", norm)
}

// Sanitize executes the ADR-0022, ADR-0033, and ADR-0040 multi-pass DLP algorithm against the provided input:
// Pass 1: Check all 'block' rules first (Absolute Block Precedence on collision).
// Pass 1.5: Check all 'hitl' rules (Interactive human approval before tool execution).
// Pass 2: Check all 'audit' rules (non-mutating dry-run / monitor observation).
// Pass 3: Apply in-place semantic redaction for matching 'mask' rules.
func Sanitize(input string, patterns []CompiledPattern) SanitizeResult {
	return SanitizeForDirection(input, patterns, DirectionBoth)
}

// SanitizeForDirection executes the multi-pass DLP algorithm while skipping rules whose Direction
// does not apply to dir, avoiding per-call slice allocations on the hot path.
func SanitizeForDirection(input string, patterns []CompiledPattern, dir RuleDirection) SanitizeResult {
	if len(patterns) == 0 || input == "" {
		return SanitizeResult{Output: input}
	}

	extraVariants := canonicalizeExtraVariants(input)

	// Pass 1: Block rules take absolute precedence across input and canonicalized variants
	for i := range patterns {
		p := &patterns[i]
		if !p.Direction.AppliesTo(dir) || p.Action != ActionBlock {
			continue
		}
		if _, ok := firstValidMatch(p, input, ""); ok {
			return SanitizeResult{
				Blocked:      true,
				BlockingRule: p.Name,
				Output:       input,
			}
		}
		for _, target := range extraVariants {
			if _, ok := firstValidMatch(p, target, ""); ok {
				return SanitizeResult{
					Blocked:      true,
					BlockingRule: p.Name,
					Output:       input,
				}
			}
		}
	}

	// Pass 1.5: Consolidated HITL escalation — collect all unique matching HITL rules
	// so multi-rule payloads trigger exactly one Approval Grant (ADR-0067 / ADR-0075).
	var hitlRules []string
	var hitlDetails []CompiledPattern
	var hitlSeen map[string]struct{}
	for i := range patterns {
		p := &patterns[i]
		if !p.Direction.AppliesTo(dir) || p.Action != ActionHITL {
			continue
		}
		matched := false
		if _, ok := firstValidMatch(p, input, ""); ok {
			matched = true
		} else {
			for _, target := range extraVariants {
				if _, ok := firstValidMatch(p, target, ""); ok {
					matched = true
					break
				}
			}
		}
		if matched {
			if hitlSeen == nil {
				hitlSeen = make(map[string]struct{})
			}
			if _, dup := hitlSeen[p.Name]; !dup {
				hitlSeen[p.Name] = struct{}{}
				hitlRules = append(hitlRules, p.Name)
				hitlDetails = append(hitlDetails, *p)
			}
		}
	}
	if len(hitlRules) > 0 {
		first := hitlDetails[0]
		return SanitizeResult{
			RequiresHITL:    true,
			HITLRule:        hitlRules[0],
			HITLRuleDetail:  &first,
			HITLRules:       hitlRules,
			HITLRuleDetails: hitlDetails,
			Output:          input,
		}
	}

	if len(extraVariants) == 0 {
		return applyAuditAndMaskForDirection(input, nil, patterns, dir)
	}
	return applyAuditAndMaskForDirection(input, append([]string{input}, extraVariants...), patterns, dir)
}

// MaskForPreview redacts every non-audit rule match (mask, hitl, block) in input using semantic
// placeholders. It is intended for operator-facing previews (e.g. MCP elicitation) where a rule
// that triggered escalation must never leak its matched value. Percent-encoded variants that
// match a rule cause the whole preview to be replaced by the rule placeholder.
func MaskForPreview(input string, patterns []CompiledPattern) string {
	if len(patterns) == 0 || input == "" {
		return input
	}
	targets := CanonicalizePayload(input)
	result := input
	for i := range patterns {
		p := &patterns[i]
		if p.Action == ActionAudit || p.Regex == nil {
			continue
		}
		placeholder := FormatPlaceholder(p.Name, p.Placeholder)
		var pred func(fullStart, valueStart, fullEnd int) bool
		if p.ValidatorFn != nil || len(p.ContextKeywords) > 0 {
			pat := p
			pred = func(_, valueStart, fullEnd int) bool {
				return MatchPassesPattern(pat, result, valueStart, fullEnd, "")
			}
		}
		if updated, changed := ReplaceLiteralPreservingPrefixFuncChanged(p.Regex, result, placeholder, pred); changed {
			result = updated
			continue
		}
		for _, decoded := range targets[1:] {
			if _, ok := firstValidMatch(p, decoded, ""); ok {
				return placeholder
			}
		}
	}
	return result
}

// applyAuditAndMask evaluates non-blocking Pass 2 (Audit) and Pass 3 (Mask) rules against input.
func applyAuditAndMask(input string, targets []string, patterns []CompiledPattern) SanitizeResult {
	return applyAuditAndMaskForDirection(input, targets, patterns, DirectionBoth)
}

// applyAuditAndMaskForDirection evaluates non-blocking Pass 2 (Audit) and Pass 3 (Mask) rules
// matching dir without allocating a filtered pattern slice.
func applyAuditAndMaskForDirection(input string, targets []string, patterns []CompiledPattern, dir RuleDirection) SanitizeResult {
	if len(patterns) == 0 || input == "" {
		return SanitizeResult{Output: input}
	}
	var extraVariants []string
	if len(targets) > 1 {
		extraVariants = targets[1:]
	} else if len(targets) == 0 {
		extraVariants = canonicalizeExtraVariants(input)
	}

	// Pass 2: Audit rules (monitor only, zero payload modification)
	var auditedRules []string
	var auditedSet map[string]struct{}
	for i := range patterns {
		p := &patterns[i]
		if !p.Direction.AppliesTo(dir) || p.Action != ActionAudit {
			continue
		}
		matched := false
		if _, ok := firstValidMatch(p, input, ""); ok {
			matched = true
		} else {
			for _, target := range extraVariants {
				if _, ok := firstValidMatch(p, target, ""); ok {
					matched = true
					break
				}
			}
		}
		if matched {
			if auditedSet == nil {
				auditedSet = make(map[string]struct{})
			}
			if _, seen := auditedSet[p.Name]; !seen {
				auditedSet[p.Name] = struct{}{}
				auditedRules = append(auditedRules, p.Name)
			}
		}
	}
	audited := len(auditedRules) > 0

	// Pass 3: Mask sanitization with semantic placeholders (single regex scan pass per rule)
	result := input
	modified := false
	var maskedRules []string
	for i := range patterns {
		p := &patterns[i]
		if !p.Direction.AppliesTo(dir) {
			continue
		}
		if p.Action != ActionBlock && p.Action != ActionHITL && p.Action != ActionAudit && p.Regex != nil {
			placeholder := p.resolvedPlaceholder()
			var pred func(fullStart, valueStart, fullEnd int) bool
			if p.ValidatorFn != nil || len(p.ContextKeywords) > 0 {
				pat := p
				pred = func(_, valueStart, fullEnd int) bool {
					return MatchPassesPattern(pat, result, valueStart, fullEnd, "")
				}
			}
			if updated, changed := replaceLiteralPreservingPrefixIndexed(p.Regex, p.prefixIndex(), result, placeholder, pred); changed {
				result = updated
				modified = true
				maskedRules = append(maskedRules, p.Name)
			}
		}
	}

	return SanitizeResult{
		Modified:     modified,
		MaskedRules:  maskedRules,
		Audited:      audited,
		AuditedRules: auditedRules,
		Output:       result,
	}
}
