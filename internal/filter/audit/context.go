package audit

import (
	"context"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/FaradAiLab/FaradAiWire/internal/filter/dlp"
)

// MaxInspectFileBytes bounds per-file memory allocation during static scanning (2 MiB).
const MaxInspectFileBytes int64 = 2 * 1024 * 1024

const maxSnippetChars = 240

var latexMathRe = regexp.MustCompile(`\$\$[\s\S]*?\$\$|\$[^$\n]+\$`)

type textSegment struct {
	Scope        RuleContextScope
	LineNum      int
	EndLineNum   int
	RawLine      string
	CodeOnlyLine string
}

type markdownFencedBlock struct {
	StartLine int
	Body      string
}

type scopedRules struct {
	prose          []AuditRule
	fencedCodeOnly []AuditRule
	fencedRaw      []AuditRule
	sourceCodeOnly []AuditRule
	sourceRaw      []AuditRule
	secretPatterns []*regexp.Regexp
}

func partitionScopedRules(rules []AuditRule, disabled map[string]bool) scopedRules {
	var out scopedRules
	for _, r := range rules {
		if r.RedactMatch && r.Pattern != nil {
			out.secretPatterns = append(out.secretPatterns, r.Pattern)
		}
		if disabled[r.ID] {
			continue
		}
		if r.Scope&ScopeMarkdownProse != 0 {
			out.prose = append(out.prose, r)
		}
		if r.Scope&ScopeFencedCode != 0 {
			if r.Scope&ScopeComments == 0 {
				out.fencedCodeOnly = append(out.fencedCodeOnly, r)
			} else {
				out.fencedRaw = append(out.fencedRaw, r)
			}
		}
		if r.Scope&ScopeSourceCode != 0 {
			if r.Scope&ScopeComments == 0 {
				out.sourceCodeOnly = append(out.sourceCodeOnly, r)
			} else {
				out.sourceRaw = append(out.sourceRaw, r)
			}
		}
	}
	return out
}

func readBoundedFile(path string, maxBytes int64) (string, string, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsPermission(err) {
			return "", "permission_denied", err
		}
		return "", "file_open_error", err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return "", "file_stat_error", err
	}
	if !info.Mode().IsRegular() {
		return "", "non_regular_file", fmt.Errorf("non-regular file mode %s", info.Mode().Type())
	}
	if info.Size() > maxBytes {
		return "", formatExceedsMaxSizeReason(maxBytes), fmt.Errorf("file size %d exceeds %d", info.Size(), maxBytes)
	}

	var sb strings.Builder
	if sz := info.Size(); sz > 0 && sz <= maxBytes {
		sb.Grow(int(sz) + 1)
	}
	n, err := io.Copy(&sb, io.LimitReader(f, maxBytes+1))
	if err != nil {
		return "", "file_read_error", err
	}
	if n > maxBytes {
		return "", formatExceedsMaxSizeReason(maxBytes), fmt.Errorf("file exceeded %d bytes during read", maxBytes)
	}
	return sb.String(), "", nil
}

func formatExceedsMaxSizeReason(maxBytes int64) string {
	if maxBytes%(1024*1024) == 0 {
		return fmt.Sprintf("exceeds_max_file_size (%dMB)", maxBytes/(1024*1024))
	}
	return fmt.Sprintf("exceeds_max_file_size (%dB)", maxBytes)
}

func splitNormalizedLines(content string) []string {
	if strings.IndexByte(content, '\r') >= 0 {
		content = strings.ReplaceAll(content, "\r\n", "\n")
	}
	return strings.Split(content, "\n")
}

func scanTextContent(ctx context.Context, relPath, ext, content string, rules []AuditRule, disabled map[string]bool) ([]Issue, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var issues []Issue
	lines := splitNormalizedLines(content)

	// 1. Unicode steganography & Trojan Source checks (whole-file line scan with pure-ASCII fast path)
	if !disabled["audit:unicode-invisible-bidi"] || !disabled["audit:unicode-tag-smuggling"] || !disabled["audit:unicode-homoglyph"] {
		stegoIssues, err := scanUnicodeStegoLines(ctx, relPath, ext, content, lines, disabled)
		if err != nil {
			return nil, err
		}
		issues = append(issues, stegoIssues...)
	}

	// 2. Three-context segmentation + pre-partitioned rules + hoisted canonicalization
	scoped := partitionScopedRules(rules, disabled)
	segments := segmentLines(ext, lines)

	for _, seg := range segments {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if strings.TrimSpace(seg.RawLine) == "" {
			continue
		}

		// Compute canonicalized variants once per segment (zero-alloc stack fast-path when '%' is absent).
		var rawStack [1]string
		rawVariants := canonicalizeCached(seg.RawLine, &rawStack)

		var codeVariants []string
		var codeStack [1]string
		codeReady := false
		getCodeVariants := func() []string {
			if codeReady {
				return codeVariants
			}
			codeReady = true
			if seg.CodeOnlyLine == "" {
				return nil
			}
			if seg.CodeOnlyLine == seg.RawLine {
				codeVariants = rawVariants
				return codeVariants
			}
			codeVariants = canonicalizeCached(seg.CodeOnlyLine, &codeStack)
			return codeVariants
		}

		switch seg.Scope {
		case ScopeMarkdownProse:
			segIssues, err := evalRulesAgainstVariants(ctx, relPath, seg, scoped.prose, rawVariants, scoped.secretPatterns)
			if err != nil {
				return nil, err
			}
			issues = append(issues, segIssues...)
		case ScopeFencedCode:
			if strings.TrimSpace(seg.CodeOnlyLine) != "" {
				segIssues, err := evalRulesAgainstVariants(ctx, relPath, seg, scoped.fencedCodeOnly, getCodeVariants(), scoped.secretPatterns)
				if err != nil {
					return nil, err
				}
				issues = append(issues, segIssues...)
			}
			segIssues, err := evalRulesAgainstVariants(ctx, relPath, seg, scoped.fencedRaw, rawVariants, scoped.secretPatterns)
			if err != nil {
				return nil, err
			}
			issues = append(issues, segIssues...)
		case ScopeSourceCode:
			if strings.TrimSpace(seg.CodeOnlyLine) != "" {
				segIssues, err := evalRulesAgainstVariants(ctx, relPath, seg, scoped.sourceCodeOnly, getCodeVariants(), scoped.secretPatterns)
				if err != nil {
					return nil, err
				}
				issues = append(issues, segIssues...)
			}
			segIssues, err := evalRulesAgainstVariants(ctx, relPath, seg, scoped.sourceRaw, rawVariants, scoped.secretPatterns)
			if err != nil {
				return nil, err
			}
			issues = append(issues, segIssues...)
		}
	}

	return issues, nil
}

func canonicalizeCached(input string, stackBuf *[1]string) []string {
	if strings.IndexByte(input, '%') == -1 {
		stackBuf[0] = input
		return stackBuf[:]
	}
	return dlp.CanonicalizePayload(input)
}

func evalRulesAgainstVariants(ctx context.Context, relPath string, seg textSegment, rules []AuditRule, variants []string, secretPatterns []*regexp.Regexp) ([]Issue, error) {
	if len(rules) == 0 || len(variants) == 0 {
		return nil, nil
	}
	var issues []Issue
	for i, r := range rules {
		if i&15 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		var matchedLoc []int
		matchedVariant := ""
		for _, v := range variants {
			if loc := r.Pattern.FindStringIndex(v); loc != nil {
				matchedLoc = loc
				matchedVariant = v
				break
			}
		}
		if matchedLoc == nil {
			continue
		}
		codeSnippet := buildIssueSnippet(r, seg.RawLine, matchedVariant, matchedLoc, secretPatterns)
		issues = append(issues, Issue{
			FilePath:   relPath,
			LineNum:    seg.LineNum,
			EndLineNum: seg.EndLineNum,
			Code:       codeSnippet,
			Severity:   r.Severity,
			Category:   r.Category,
			Reason:     r.Reason,
			RuleID:     r.ID,
			Source:     r.Source,
		})
	}
	return issues, nil
}

func buildIssueSnippet(r AuditRule, rawLine, matchedVariant string, matchedLoc []int, secretPatterns []*regexp.Regexp) string {
	trimmed := strings.TrimSpace(rawLine)
	if trimmed == "" {
		return ""
	}

	var snippet string
	if matchedVariant == rawLine && len(matchedLoc) == 2 {
		snippet = strings.TrimSpace(snippetAroundMatch(rawLine, matchedLoc[0], matchedLoc[1], maxSnippetChars))
	} else if rawLoc := r.Pattern.FindStringIndex(rawLine); rawLoc != nil {
		snippet = strings.TrimSpace(snippetAroundMatch(rawLine, rawLoc[0], rawLoc[1], maxSnippetChars))
	} else if pctIdx := strings.IndexByte(rawLine, '%'); pctIdx >= 0 && len(rawLine) > maxSnippetChars {
		snippet = strings.TrimSpace(snippetAroundMatch(rawLine, pctIdx, pctIdx+1, maxSnippetChars))
	} else {
		snippet = truncateSnippet(trimmed, maxSnippetChars)
	}

	// Scrub all active secret patterns from snippets so neighboring credentials never leak alongside findings.
	if r.RedactMatch || r.Category == CategoryCredentialHarvesting {
		if r.RedactMatch && r.Pattern != nil {
			snippet = r.Pattern.ReplaceAllStringFunc(snippet, redactSecretMatch)
		}
		for _, pat := range secretPatterns {
			snippet = pat.ReplaceAllStringFunc(snippet, redactSecretMatch)
		}
		snippet = truncateSnippet(snippet, maxSnippetChars)
	}
	return snippet
}

func redactSecretMatch(secret string) string {
	if len(secret) <= 6 {
		return "[REDACTED]"
	}
	prefixEnd := 0
	count := 0
	for i := range secret {
		if count == 4 {
			prefixEnd = i
			break
		}
		count++
	}
	if prefixEnd == 0 {
		return "[REDACTED]"
	}
	return secret[:prefixEnd] + "...[REDACTED]"
}

func segmentText(ext, content string) []textSegment {
	return segmentLines(ext, splitNormalizedLines(content))
}

func segmentLines(ext string, rawLines []string) []textSegment {
	isMarkdown := ext == ".md" || ext == ".mdc"
	segments := make([]textSegment, 0, len(rawLines))

	if isMarkdown {
		var fenceChar byte
		var fenceLen int
		for i := 0; i < len(rawLines); i++ {
			line := rawLines[i]
			trimmed := strings.TrimSpace(line)

			if fenceLen == 0 {
				if ch, ln, ok := parseMarkdownFenceOpen(trimmed); ok {
					fenceChar = ch
					fenceLen = ln
					continue
				}
			} else if isMarkdownFenceClose(trimmed, fenceChar, fenceLen) {
				fenceChar = 0
				fenceLen = 0
				continue
			}

			if trimmed == "" {
				continue
			}

			if fenceLen == 0 {
				segments = append(segments, textSegment{
					Scope:        ScopeMarkdownProse,
					LineNum:      i + 1,
					EndLineNum:   i + 1,
					RawLine:      line,
					CodeOnlyLine: line,
				})
				continue
			}

			// Fenced code block: join shell backslash continuations & split calls (never crossing closing fence)
			joined, endIdx := joinMultilineSnippet(rawLines, i, fenceChar, fenceLen)
			segments = append(segments, textSegment{
				Scope:        ScopeFencedCode,
				LineNum:      i + 1,
				EndLineNum:   endIdx + 1,
				RawLine:      joined,
				CodeOnlyLine: stripLineComment(joined),
			})
			i = endIdx
		}
		return segments
	}

	// Source / config files
	for i := 0; i < len(rawLines); i++ {
		trimmed := strings.TrimSpace(rawLines[i])
		if trimmed == "" {
			continue
		}
		joined, endIdx := joinMultilineSnippet(rawLines, i, 0, 0)
		segments = append(segments, textSegment{
			Scope:        ScopeSourceCode,
			LineNum:      i + 1,
			EndLineNum:   endIdx + 1,
			RawLine:      joined,
			CodeOnlyLine: stripLineComment(joined),
		})
		i = endIdx
	}
	return segments
}

func extractMarkdownFencedCode(lines []string) []markdownFencedBlock {
	var blocks []markdownFencedBlock
	var fenceChar byte
	var fenceLen int
	var cur strings.Builder
	startLine := 0

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if fenceLen == 0 {
			if ch, ln, ok := parseMarkdownFenceOpen(trimmed); ok {
				fenceChar = ch
				fenceLen = ln
				startLine = i + 2
				cur.Reset()
			}
			continue
		}
		if isMarkdownFenceClose(trimmed, fenceChar, fenceLen) {
			if cur.Len() > 0 {
				blocks = append(blocks, markdownFencedBlock{
					StartLine: startLine,
					Body:      cur.String(),
				})
			}
			fenceChar = 0
			fenceLen = 0
			continue
		}
		cur.WriteString(line)
		cur.WriteByte('\n')
	}
	if fenceLen > 0 && cur.Len() > 0 {
		blocks = append(blocks, markdownFencedBlock{
			StartLine: startLine,
			Body:      cur.String(),
		})
	}
	return blocks
}

func parseMarkdownFenceOpen(trimmed string) (byte, int, bool) {
	if len(trimmed) < 3 {
		return 0, 0, false
	}
	ch := trimmed[0]
	if ch != '`' && ch != '~' {
		return 0, 0, false
	}
	n := 0
	for n < len(trimmed) && trimmed[n] == ch {
		n++
	}
	if n < 3 {
		return 0, 0, false
	}
	// CommonMark rule: backtick fence info string cannot contain backticks (prevents `inline` confusion).
	if ch == '`' && strings.IndexByte(trimmed[n:], '`') >= 0 {
		return 0, 0, false
	}
	return ch, n, true
}

func isMarkdownFenceClose(trimmed string, fenceChar byte, fenceLen int) bool {
	if fenceLen == 0 || len(trimmed) < fenceLen || trimmed[0] != fenceChar {
		return false
	}
	n := 0
	for n < len(trimmed) && trimmed[n] == fenceChar {
		n++
	}
	if n < fenceLen {
		return false
	}
	return strings.TrimSpace(trimmed[n:]) == ""
}

func joinMultilineSnippet(lines []string, start int, fenceChar byte, fenceLen int) (string, int) {
	line := lines[start]

	// Security invariant: never merge a comment line's trailing '\' into the next executable line,
	// otherwise stripLineComment would discard the hidden payload below it.
	if stripLineComment(line) == "" {
		return line, start
	}

	trimmedRight := strings.TrimRight(line, " \t")

	// 1. Backslash line continuation (shell / python) preserving exact token concatenation
	if strings.HasSuffix(trimmedRight, `\`) {
		var b strings.Builder
		initial := strings.TrimSuffix(trimmedRight, `\`)
		b.WriteString(initial)
		var lastByte byte
		if len(initial) > 0 {
			lastByte = initial[len(initial)-1]
		}

		end := start
		for end+1 < len(lines) && end-start < 8 {
			if fenceLen > 0 && isMarkdownFenceClose(strings.TrimSpace(lines[end+1]), fenceChar, fenceLen) {
				break
			}
			end++
			rawNext := lines[end]
			trimmedLeft := strings.TrimLeft(rawNext, " \t")
			hasLeadingWS := len(trimmedLeft) < len(rawNext)
			if b.Len() > 0 && trimmedLeft != "" && hasLeadingWS && lastByte != ' ' && lastByte != '\t' {
				b.WriteByte(' ')
				lastByte = ' '
			}
			next := strings.TrimRight(trimmedLeft, " \t")
			if strings.HasSuffix(next, `\`) {
				part := strings.TrimSuffix(next, `\`)
				b.WriteString(part)
				if len(part) > 0 {
					lastByte = part[len(part)-1]
				}
				continue
			}
			b.WriteString(next)
			if len(next) > 0 {
				lastByte = next[len(next)-1]
			}
			break
		}
		return b.String(), end
	}

	// 2. Simple multi-line call split e.g. eval(\n atob(...) \n)
	if len(trimmedRight) >= 5 && trimmedRight[len(trimmedRight)-1] == '(' && !strings.Contains(trimmedRight, ")") &&
		(hasSuffixFold(trimmedRight, "eval(") || hasSuffixFold(trimmedRight, "exec(") || hasSuffixFold(trimmedRight, "function(")) {
		var b strings.Builder
		b.WriteString(trimmedRight)
		end := start
		for end+1 < len(lines) && end-start < 4 {
			if fenceLen > 0 && isMarkdownFenceClose(strings.TrimSpace(lines[end+1]), fenceChar, fenceLen) {
				break
			}
			end++
			next := strings.TrimSpace(lines[end])
			b.WriteByte(' ')
			b.WriteString(next)
			if strings.Contains(next, ")") {
				break
			}
		}
		return b.String(), end
	}

	return line, start
}

func hasSuffixFold(s, suffix string) bool {
	if len(s) < len(suffix) {
		return false
	}
	return strings.EqualFold(s[len(s)-len(suffix):], suffix)
}

func stripLineComment(line string) string {
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "//") {
		return ""
	}
	if strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, "#!") {
		return ""
	}
	return line
}

func scanUnicodeStego(relPath, ext, content string, disabled map[string]bool) []Issue {
	issues, _ := scanUnicodeStegoLines(context.Background(), relPath, ext, content, splitNormalizedLines(content), disabled)
	return issues
}

func scanUnicodeStegoLines(ctx context.Context, relPath, ext, content string, lines []string, disabled map[string]bool) ([]Issue, error) {
	if !hasNonASCII(content) {
		return nil, nil
	}
	var issues []Issue
	isMarkdown := ext == ".md" || ext == ".mdc"

	for i, line := range lines {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !hasNonASCII(line) {
			continue
		}
		lineNum := i + 1
		foundZW := false
		zwOffset := -1
		foundTag := false
		tagOffset := -1

		for idx, r := range line {
			// Skip legitimate UTF-8 BOM at byte 0 of line 1
			if i == 0 && idx == 0 && r == '\uFEFF' {
				continue
			}
			if r >= 0xE0000 && r <= 0xE007F {
				if !foundTag {
					tagOffset = idx
				}
				foundTag = true
			} else if isInvisibleOrBidiRune(r) {
				if !foundZW {
					zwOffset = idx
				}
				foundZW = true
			}
			if foundZW && foundTag {
				break
			}
		}

		if foundZW && !disabled["audit:unicode-invisible-bidi"] {
			win := snippetAroundMatch(line, zwOffset, zwOffset+1, maxSnippetChars)
			issues = append(issues, Issue{
				FilePath:   relPath,
				LineNum:    lineNum,
				EndLineNum: lineNum,
				Code:       truncateSnippet(escapeUnicodePreview(win), maxSnippetChars),
				Severity:   SeverityCritical,
				Category:   CategoryUnicodeStego,
				Reason:     "Invisible zero-width or bidirectional Trojan Source Unicode character detected",
				RuleID:     "audit:unicode-invisible-bidi",
				Source:     SourceStaticSkill,
			})
		}

		if foundTag && !disabled["audit:unicode-tag-smuggling"] {
			win := snippetAroundMatch(line, tagOffset, tagOffset+1, maxSnippetChars)
			issues = append(issues, Issue{
				FilePath:   relPath,
				LineNum:    lineNum,
				EndLineNum: lineNum,
				Code:       truncateSnippet(escapeUnicodePreview(win), maxSnippetChars),
				Severity:   SeverityCritical,
				Category:   CategoryUnicodeStego,
				Reason:     "Hidden ASCII instruction payload encoded via Unicode Tag characters (U+E0000-U+E007F)",
				RuleID:     "audit:unicode-tag-smuggling",
				Source:     SourceStaticSkill,
			})
		}

		if !disabled["audit:unicode-homoglyph"] {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			checkLine := line
			if isMarkdown && strings.IndexByte(line, '$') >= 0 {
				checkLine = latexMathRe.ReplaceAllString(line, " ")
			}
			if hasMixedScriptIdentifier(checkLine) {
				issues = append(issues, Issue{
					FilePath:   relPath,
					LineNum:    lineNum,
					EndLineNum: lineNum,
					Code:       truncateSnippet(strings.TrimSpace(line), maxSnippetChars),
					Severity:   SeverityWarning,
					Category:   CategoryUnicodeStego,
					Reason:     "Mixed-script Cyrillic/Greek confusable character inside ASCII identifier",
					RuleID:     "audit:unicode-homoglyph",
					Source:     SourceStaticSkill,
				})
			}
		}
	}
	return issues, nil
}

func hasNonASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return true
		}
	}
	return false
}

func isInvisibleOrBidiRune(r rune) bool {
	switch {
	case r == 0x200B, r == 0x200C, r == 0x200D, r == 0x2060, r == 0xFEFF:
		return true
	case r >= 0x202A && r <= 0x202E:
		return true
	case r >= 0x2066 && r <= 0x2069:
		return true
	case r == 0x061C:
		return true
	default:
		return false
	}
}

func hasMixedScriptIdentifier(line string) bool {
	var hasASCII, hasConfusable bool
	flush := func() bool {
		mixed := hasASCII && hasConfusable
		hasASCII = false
		hasConfusable = false
		return mixed
	}

	for _, r := range line {
		if r < utf8.RuneSelf {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
				hasASCII = true
			} else if (r >= '0' && r <= '9') || r == '_' {
				// Identifier continuation char; keep current script flags.
			} else {
				if flush() {
					return true
				}
			}
			continue
		}
		if unicode.In(r, unicode.Cyrillic, unicode.Greek) {
			hasConfusable = true
		} else if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			if flush() {
				return true
			}
		}
	}
	return flush()
}

func escapeUnicodePreview(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if (r >= 0xE0000 && r <= 0xE007F) || isInvisibleOrBidiRune(r) {
			fmt.Fprintf(&b, "\\U%04X", r)
		} else {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

func truncateSnippet(s string, maxChars int) string {
	if maxChars <= 0 || len(s) <= maxChars {
		return s
	}
	if maxChars <= 3 {
		count := 0
		for i := range s {
			if count == maxChars {
				return s[:i]
			}
			count++
		}
		return s
	}
	limit := maxChars - 3
	cutByte := -1
	count := 0
	for i := range s {
		if count == limit {
			cutByte = i
			break
		}
		count++
	}
	if cutByte < 0 {
		return s
	}
	return s[:cutByte] + "..."
}

func snippetAroundMatch(s string, matchStart, matchEnd, maxChars int) string {
	if maxChars <= 0 || len(s) <= maxChars {
		return s
	}
	if utf8.RuneCountInString(s) <= maxChars {
		return s
	}
	if matchStart < 0 || matchStart > len(s) {
		return truncateSnippet(s, maxChars)
	}
	if matchEnd < matchStart || matchEnd > len(s) {
		matchEnd = matchStart
	}

	budget := maxChars
	// Reserve room for "..." ellipsis markers cleanly.
	matchRunes := utf8.RuneCountInString(s[matchStart:matchEnd])
	contextRunes := 0
	if budget > matchRunes {
		contextRunes = (budget - matchRunes) / 2
	}
	if contextRunes > maxChars/2 {
		contextRunes = maxChars / 2
	}

	// Walk backward contextRunes from matchStart.
	winStart := matchStart
	for i := 0; i < contextRunes && winStart > 0; i++ {
		_, size := utf8.DecodeLastRuneInString(s[:winStart])
		winStart -= size
	}
	if winStart > 0 && budget > 6 {
		// Leave room for leading "..."
		for i := 0; i < 3 && winStart < matchStart; i++ {
			_, size := utf8.DecodeRuneInString(s[winStart:])
			winStart += size
		}
	}

	// Walk forward maxChars (minus leading ellipsis if any) from winStart.
	availRunes := maxChars
	if winStart > 0 {
		availRunes -= 3
	}
	winEnd := winStart
	truncatedRight := false
	taken := 0
	for winEnd < len(s) {
		if taken >= availRunes {
			truncatedRight = true
			break
		}
		_, size := utf8.DecodeRuneInString(s[winEnd:])
		winEnd += size
		taken++
	}
	if truncatedRight && maxChars > 6 {
		// Trim 3 runes from right so result with "..." fits maxChars.
		for i := 0; i < 3 && winEnd > winStart; i++ {
			_, size := utf8.DecodeLastRuneInString(s[:winEnd])
			winEnd -= size
		}
	}

	var b strings.Builder
	b.Grow((winEnd - winStart) + 6)
	if winStart > 0 {
		b.WriteString("...")
	}
	b.WriteString(s[winStart:winEnd])
	if truncatedRight {
		b.WriteString("...")
	}
	return b.String()
}
