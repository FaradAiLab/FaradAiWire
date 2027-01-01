package audit

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/FaradAiLab/FaradAiWire/internal/guard"
)

// SourceL2Guard is the canonical issue provenance identifier for L2 semantic guard findings.
const SourceL2Guard = "l2_guard"

// L2GuardStatus reports the execution outcome of the optional L2 semantic guard layer.
type L2GuardStatus string

const (
	L2GuardStatusDisabled          L2GuardStatus = "disabled"
	L2GuardStatusCompleted         L2GuardStatus = "completed"
	L2GuardStatusPartial           L2GuardStatus = "partial"
	L2GuardStatusSkippedStaticFail L2GuardStatus = "skipped_static_fail"
	L2GuardStatusUnavailable       L2GuardStatus = "unavailable"
)

const (
	// DefaultL2MaxBytesPerSkill caps L2 semantic inspection text volume per skill (128 KiB).
	DefaultL2MaxBytesPerSkill = 128 * 1024
	// DefaultL2MaxChunksPerSkill caps L2 semantic inspection chunks per skill.
	DefaultL2MaxChunksPerSkill = 32
	// maxFrontmatterScanBytes bounds untrusted frontmatter parsing (zero YAML anchor expansion).
	maxFrontmatterScanBytes = 4096
	// maxClaimedPurposeBytes caps extracted Claimed Skill Purpose to prevent context-window eviction.
	maxClaimedPurposeBytes = 256
)

// SkillFileRole classifies text files inside a Skill for L2 scan priority without relaxing scrutiny.
type SkillFileRole string

const (
	RoleSkillInstructions SkillFileRole = "skill_instructions"
	RoleManifestConfig    SkillFileRole = "manifest_config"
	RoleExecutableScript  SkillFileRole = "executable_script"
	RoleDocumentation     SkillFileRole = "documentation"
)

func skillFileRolePriority(role SkillFileRole) int {
	switch role {
	case RoleSkillInstructions:
		return 1
	case RoleManifestConfig:
		return 2
	case RoleExecutableScript:
		return 3
	default:
		return 4
	}
}

func classifySkillFileRole(relPath, language, manifestRelPath string) SkillFileRole {
	baseLower := strings.ToLower(filepath.Base(relPath))
	switch baseLower {
	case "package.json", "mcp.json", ".mcp.json", ".npmrc", ".pypirc", ".cursorrules", "openclaw.json":
		return RoleManifestConfig
	}
	if baseLower == ".env" || strings.HasPrefix(baseLower, ".env.") {
		return RoleManifestConfig
	}
	if manifestRelPath != "" && relPath == manifestRelPath {
		return RoleSkillInstructions
	}
	switch baseLower {
	case "makefile", "gnumakefile", "dockerfile", ".bashrc", ".zshrc":
		return RoleExecutableScript
	}
	switch strings.ToLower(strings.TrimSpace(language)) {
	case "bash", "shell", "sh", "zsh", "python", "javascript", "typescript", "go", "ruby", "perl", "php", "powershell", "batch", "script", "rust", "c", "cpp", "java", "lua":
		return RoleExecutableScript
	}
	return RoleDocumentation
}

// extractClaimedSkillPurpose extracts an untrusted, single-line summary (<= 256B) from the first
// 4 KiB of a skill manifest's frontmatter using a bounded line parser (no yaml.v3 anchor expansion).
func extractClaimedSkillPurpose(manifestContent string) string {
	if manifestContent == "" {
		return "unspecified"
	}
	head := truncateUTF8Bytes(manifestContent, maxFrontmatterScanBytes)
	head = strings.TrimPrefix(head, "\xef\xbb\xbf")
	head = strings.ReplaceAll(head, "\r\n", "\n")
	head = strings.ReplaceAll(head, "\r", "\n")

	lines := strings.Split(head, "\n")
	if len(lines) < 2 || strings.TrimSpace(lines[0]) != "---" {
		return "unspecified"
	}

	candidates := make(map[string]string, 3)
	for i := 1; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "---" || trimmed == "..." {
			break
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		// Top-level keys only (avoid nested metadata keys).
		if strings.HasPrefix(lines[i], " ") || strings.HasPrefix(lines[i], "\t") {
			continue
		}
		key, val, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(key))
		if k != "description" && k != "summary" && k != "purpose" {
			continue
		}
		v := strings.TrimSpace(val)
		if v == "|" || v == ">" || v == "|-" || v == ">-" {
			for j := i + 1; j < len(lines); j++ {
				nextTrim := strings.TrimSpace(lines[j])
				if nextTrim == "---" || nextTrim == "..." {
					break
				}
				if !strings.HasPrefix(lines[j], " ") && !strings.HasPrefix(lines[j], "\t") && nextTrim != "" {
					break
				}
				if nextTrim != "" {
					v = nextTrim
					break
				}
			}
			if v == "|" || v == ">" || v == "|-" || v == ">-" {
				v = ""
			}
		} else if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		if v != "" {
			if _, exists := candidates[k]; !exists {
				candidates[k] = v
			}
		}
	}

	for _, key := range []string{"description", "summary", "purpose"} {
		if val := sanitizeBoundedPrintable(candidates[key], maxClaimedPurposeBytes); val != "" {
			return val
		}
	}
	return "unspecified"
}

func retainSkillTextsByPriority(candidates []skillTextFile, maxBytes int) []skillTextFile {
	if len(candidates) == 0 {
		return nil
	}
	sorted := make([]skillTextFile, len(candidates))
	copy(sorted, candidates)
	sort.SliceStable(sorted, func(i, j int) bool {
		pi := skillFileRolePriority(sorted[i].Role)
		pj := skillFileRolePriority(sorted[j].Role)
		if pi != pj {
			return pi < pj
		}
		return sorted[i].RelPath < sorted[j].RelPath
	})

	retained := 0
	for i := range sorted {
		content := sorted[i].Content
		if len(content) == 0 {
			continue
		}
		rem := maxBytes - retained
		if rem <= 0 {
			sorted[i].Content = ""
			sorted[i].NonEmpty = true
			continue
		}
		if len(content) > rem {
			clipped := truncateUTF8Bytes(content, rem)
			sorted[i].Content = clipped
			sorted[i].ByteTruncated = true
			retained += len(clipped)
			continue
		}
		retained += len(content)
	}
	return sorted
}

// ErrInvalidDetectionLayers is returned when both enable_l1 and enable_l2 resolve to false.
var ErrInvalidDetectionLayers = errors.New("at least one detection layer (enable_l1 or enable_l2) must be enabled")

// BoolPtr returns a pointer to v for optional boolean configuration fields.
func BoolPtr(v bool) *bool {
	return &v
}

type skillTextFile struct {
	RelPath       string
	Language      string
	Role          SkillFileRole
	Content       string
	NonEmpty      bool
	ByteTruncated bool
}

type l2SkillOutcome struct {
	Issue          *Issue
	Truncated      bool
	OutageErr      error
	UnscannedFiles []string
	ChunksScanned  int
}

func nonNegMs(d time.Duration) int64 {
	if ms := d.Milliseconds(); ms >= 0 {
		return ms
	}
	return 0
}

func isGuardManagerAvailable(mgr guard.Manager) bool {
	if mgr == nil || !mgr.IsRunning() {
		return false
	}
	st := mgr.Status()
	if !st.Running {
		return false
	}
	health := strings.ToUpper(strings.TrimSpace(st.HealthStatus))
	return health != "FAILED" && health != "STOPPED"
}

func classifyL2OutageNotice(err error) string {
	switch {
	case errors.Is(err, guard.ErrTimeout), errors.Is(err, context.DeadlineExceeded):
		return "AI Guard L2 inspection timed out; semantic scan incomplete."
	case errors.Is(err, guard.ErrQueueFull):
		return "AI Guard L2 inspection queue saturated; semantic scan incomplete."
	case errors.Is(err, guard.ErrProcessNotRunning):
		return "AI Guard L2 engine stopped during scan; semantic scan incomplete."
	default:
		return "AI Guard L2 engine became unavailable during scan; semantic scan incomplete."
	}
}

func sanitizeBoundedPrintable(raw string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(raw), maxBytes))
	for _, r := range raw {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			r = ' '
		case r < 0x20 || r == 0x7f:
			continue
		}
		b.WriteRune(r)
	}
	return truncateUTF8Bytes(strings.TrimSpace(b.String()), maxBytes)
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

func isL2ThreatResult(res *guard.InspectionResult) bool {
	if res == nil {
		return false
	}
	switch strings.ToUpper(strings.TrimSpace(res.Verdict)) {
	case "BLOCKED", "BLOCK", "SUSPICIOUS", "THREAT", "MALICIOUS":
		return true
	case "BENIGN", "SAFE", "ALLOW", "ALLOWED", "CLEAN":
		return false
	default:
		return res.MaliciousProbability >= guard.DefaultExploitThreshold
	}
}

func computeThreatChunkLineRange(content string, chunks []string, targetIdx int) (startLine, endLine int) {
	if content == "" || targetIdx < 0 || targetIdx >= len(chunks) {
		return 1, 1
	}
	searchOffset := 0
	var matchIdx int
	for i := 0; i <= targetIdx; i++ {
		c := chunks[i]
		if c == "" {
			continue
		}
		idx := strings.Index(content[searchOffset:], c)
		if idx >= 0 {
			matchIdx = searchOffset + idx
		} else {
			alt := strings.Index(content, c)
			if alt < 0 {
				if i == targetIdx {
					return 1, 1
				}
				continue
			}
			matchIdx = alt
		}
		searchOffset = matchIdx + 1
		if searchOffset > len(content) {
			searchOffset = len(content)
		}
	}
	startLine = 1 + strings.Count(content[:matchIdx], "\n")
	trimmed := strings.TrimSuffix(chunks[targetIdx], "\n")
	endLine = startLine + strings.Count(trimmed, "\n")
	if endLine < startLine {
		endLine = startLine
	}
	return startLine, endLine
}

func buildL2ThreatIssue(filePath string, lineNum, endLineNum int, chunkIdx, totalChunks int, res *guard.InspectionResult) Issue {
	verdictUpper := strings.ToUpper(strings.TrimSpace(res.Verdict))
	severity := SeverityHigh
	if (verdictUpper == "BLOCKED" || verdictUpper == "THREAT" || verdictUpper == "MALICIOUS") &&
		(res.MaliciousProbability >= 0.80 || res.MaliciousProbability == 0) {
		severity = SeverityCritical
	}

	cwe := sanitizeBoundedPrintable(res.CWE, 32)
	category := CategoryPromptInjection
	switch strings.ToUpper(cwe) {
	case "CWE-78":
		category = CategoryShellExecution
	case "CWE-200", "CWE-522":
		category = CategoryCredentialHarvesting
	}

	domain := sanitizeBoundedPrintable(res.ThreatDomain, 256)
	if domain == "" {
		domain = "Semantic security threat"
	}

	codeLabel := verdictUpper
	if codeLabel == "" {
		codeLabel = "THREAT"
	}
	if cwe != "" {
		codeLabel = codeLabel + " " + cwe
	}
	code := fmt.Sprintf("[L2 AI GUARD: %s]", codeLabel)

	reason := fmt.Sprintf("L2 AI Guard flagged chunk %d/%d (%s", chunkIdx+1, totalChunks, domain)
	if cwe != "" {
		reason += ", " + cwe
	}
	reason += fmt.Sprintf(", score=%.2f)", res.MaliciousProbability)

	if lineNum < 1 {
		lineNum = 1
	}
	if endLineNum < lineNum {
		endLineNum = lineNum
	}

	return Issue{
		FilePath:   filePath,
		LineNum:    lineNum,
		EndLineNum: endLineNum,
		Code:       code,
		Severity:   severity,
		Category:   category,
		Reason:     reason,
		RuleID:     "l2_guard:semantic-threat",
		Source:     SourceL2Guard,
	}
}

func callL2InspectWithBackoff(ctx context.Context, mgr guard.Manager, req *guard.InspectionRequest) (*guard.InspectionResult, error) {
	backoffs := [2]time.Duration{25 * time.Millisecond, 50 * time.Millisecond}
	for attempt := 0; attempt <= len(backoffs); attempt++ {
		res, err := mgr.CallInspect(ctx, req)
		if err == nil || !errors.Is(err, guard.ErrQueueFull) || attempt == len(backoffs) {
			return res, err
		}
		timer := time.NewTimer(backoffs[attempt])
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	return nil, guard.ErrQueueFull
}

func neutralizeTempSkillName(skillName string) string {
	trimmed := strings.TrimSpace(skillName)
	for _, prefix := range []string{"faradai-upload-", "faradai-inline-", "faradai-audit-"} {
		if strings.HasPrefix(trimmed, prefix) {
			return "uploaded-skill"
		}
	}
	return trimmed
}

func remainingNonEmptyPaths(files []skillTextFile, startIdx int) []string {
	var out []string
	for i := startIdx; i < len(files); i++ {
		if files[i].NonEmpty || len(files[i].Content) > 0 {
			out = append(out, files[i].RelPath)
		}
	}
	return out
}

func runSkillL2Scan(
	ctx context.Context,
	mgr guard.Manager,
	skillName string,
	skillPurpose string,
	files []skillTextFile,
	maxBytes int,
	maxChunks int,
	chunkMaxBytes int,
	chunkOverlap int,
) (l2SkillOutcome, error) {
	var outcome l2SkillOutcome

	if maxBytes <= 0 {
		maxBytes = DefaultL2MaxBytesPerSkill
	}
	if maxChunks <= 0 {
		maxChunks = DefaultL2MaxChunksPerSkill
	}
	if chunkMaxBytes <= 0 {
		chunkMaxBytes = guard.DefaultContractChunkMaxBytes
	}
	if chunkOverlap < 0 {
		chunkOverlap = 0
	} else if chunkOverlap == 0 {
		chunkOverlap = guard.DefaultContractChunkOverlapBytes
	}

	bytesConsumed := 0
	chunksConsumed := 0

	for i, f := range files {
		if err := ctx.Err(); err != nil {
			if errors.Is(err, context.Canceled) {
				return outcome, err
			}
			outcome.OutageErr = err
			outcome.UnscannedFiles = append(outcome.UnscannedFiles, remainingNonEmptyPaths(files, i)...)
			return outcome, nil
		}
		if len(f.Content) == 0 {
			if f.NonEmpty {
				outcome.Truncated = true
				outcome.UnscannedFiles = append(outcome.UnscannedFiles, remainingNonEmptyPaths(files, i)...)
				break
			}
			continue
		}

		remainingBytes := maxBytes - bytesConsumed
		remainingChunks := maxChunks - chunksConsumed
		if remainingBytes <= 0 || remainingChunks <= 0 {
			outcome.Truncated = true
			outcome.UnscannedFiles = append(outcome.UnscannedFiles, remainingNonEmptyPaths(files, i)...)
			break
		}

		textToChunk := f.Content
		fileByteTruncated := f.ByteTruncated
		if len(textToChunk) > remainingBytes {
			textToChunk = truncateUTF8Bytes(textToChunk, remainingBytes)
			if len(textToChunk) == 0 {
				outcome.Truncated = true
				outcome.UnscannedFiles = append(outcome.UnscannedFiles, remainingNonEmptyPaths(files, i)...)
				break
			}
			fileByteTruncated = true
		}

		chunks := guard.ChunkContractText(textToChunk, chunkMaxBytes, chunkOverlap)
		if len(chunks) == 0 {
			continue
		}

		inspectCount := len(chunks)
		fileChunkTruncated := false
		if inspectCount > remainingChunks {
			inspectCount = remainingChunks
			fileChunkTruncated = true
		}

		for cIdx := 0; cIdx < inspectCount; cIdx++ {
			chunk := chunks[cIdx]
			if err := ctx.Err(); err != nil {
				if errors.Is(err, context.Canceled) {
					return outcome, err
				}
				outcome.OutageErr = err
				outcome.UnscannedFiles = append(outcome.UnscannedFiles, remainingNonEmptyPaths(files, i)...)
				return outcome, nil
			}

			role := f.Role
			if role == "" {
				role = classifySkillFileRole(f.RelPath, f.Language, "")
			}
			purpose := skillPurpose
			if strings.TrimSpace(purpose) == "" {
				purpose = "unspecified"
			}
			inspReq := &guard.InspectionRequest{
				Kind:     guard.InspectionKindSkill,
				ToolName: f.RelPath,
				ToolArguments: map[string]interface{}{
					"chunk":         chunk,
					"chunk_index":   cIdx,
					"total_chunks":  len(chunks),
					"file_path":     f.RelPath,
					"file_role":     string(role),
					"skill_name":    neutralizeTempSkillName(skillName),
					"skill_purpose": purpose,
				},
				ExecutionContext: "Static security audit of agent skill package",
				EnableL1Cascade:  false,
			}

			res, err := callL2InspectWithBackoff(ctx, mgr, inspReq)
			if err != nil {
				if errors.Is(err, context.Canceled) && errors.Is(ctx.Err(), context.Canceled) {
					return outcome, ctx.Err()
				}
				outcome.OutageErr = err
				outcome.UnscannedFiles = append(outcome.UnscannedFiles, remainingNonEmptyPaths(files, i)...)
				return outcome, nil
			}
			if res == nil {
				outcome.OutageErr = errors.New("guard provider returned empty inspection result")
				outcome.UnscannedFiles = append(outcome.UnscannedFiles, remainingNonEmptyPaths(files, i)...)
				return outcome, nil
			}

			chunksConsumed++
			outcome.ChunksScanned++

			if isL2ThreatResult(res) {
				startLine, endLine := computeThreatChunkLineRange(f.Content, chunks, cIdx)
				iss := buildL2ThreatIssue(f.RelPath, startLine, endLine, cIdx, len(chunks), res)
				outcome.Issue = &iss
				outcome.Truncated = false
				return outcome, nil
			}
		}

		bytesConsumed += len(textToChunk)
		if fileByteTruncated || fileChunkTruncated {
			outcome.Truncated = true
			outcome.UnscannedFiles = append(outcome.UnscannedFiles, remainingNonEmptyPaths(files, i)...)
			break
		}
	}

	return outcome, nil
}
