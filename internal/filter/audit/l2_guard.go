package audit

import (
	"context"
	"errors"
	"fmt"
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
)

// ErrInvalidDetectionLayers is returned when both enable_l1 and enable_l2 resolve to false.
var ErrInvalidDetectionLayers = errors.New("at least one detection layer (enable_l1 or enable_l2) must be enabled")

// BoolPtr returns a pointer to v for optional boolean configuration fields.
func BoolPtr(v bool) *bool {
	return &v
}

type skillTextFile struct {
	RelPath       string
	Language      string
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
	if strings.EqualFold(cwe, "CWE-78") {
		category = CategoryShellExecution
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

			inspReq := &guard.InspectionRequest{
				Kind:     guard.InspectionKindContract,
				ToolName: f.RelPath,
				ToolArguments: map[string]interface{}{
					"contract_chunk": chunk,
					"chunk_index":    cIdx,
					"total_chunks":   len(chunks),
					"file_path":      f.RelPath,
					"skill_name":     skillName,
				},
				ExecutionContext: "Audit agent skill file for malicious instructions, prompt injection, or exploit payloads",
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
