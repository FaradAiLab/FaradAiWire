package audit

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// EpistemicDisclaimer states the static analysis scope honesty guarantee.
const EpistemicDisclaimer = "Static analysis checks files only against the active ruleset and is not a 100% safety guarantee."

// Verdict represents the deterministic outcome of an audit run, target, or skill cluster.
type Verdict string

const (
	VerdictPassed        Verdict = "PASSED"
	VerdictPassedPartial Verdict = "PASSED_PARTIAL"
	VerdictFailed        Verdict = "FAILED"
	VerdictIncomplete    Verdict = "INCOMPLETE"
	VerdictError         Verdict = "ERROR"
)

// Issue represents a security vulnerability, risk, or opaque payload found in a skill file.
type Issue struct {
	FilePath   string         `json:"file_path"`
	LineNum    int            `json:"line_num"`
	EndLineNum int            `json:"end_line_num,omitempty"`
	Code       string         `json:"code"`
	Severity   string         `json:"severity"` // "CRITICAL", "HIGH", "WARNING", "INFO"
	Category   ThreatCategory `json:"category"`
	Reason     string         `json:"reason"`
	RuleID     string         `json:"rule_id,omitempty"`
	Source     string         `json:"source,omitempty"`
}

// DefaultMaxIssuesPerFile bounds emitted issues per scanned file (uniform CLI + HTTP default).
const DefaultMaxIssuesPerFile = 100

// DefaultMaxIssuesPerTarget bounds emitted issues across an entire scan target (uniform CLI + HTTP default).
const DefaultMaxIssuesPerTarget = 500

// AuditOptions configures severity gating, caller-side rule disabling, finding caps, and remote timeouts.
type AuditOptions struct {
	FailOn             string
	DisabledRules      []string
	Timeout            time.Duration
	MaxIssuesPerFile   int // 0 uses DefaultMaxIssuesPerFile; negative disables cap
	MaxIssuesPerTarget int // 0 uses DefaultMaxIssuesPerTarget; negative disables cap
}

// DefaultAuditOptions returns the standard v2 audit options (--fail-on high, 30s remote timeout).
func DefaultAuditOptions() AuditOptions {
	return AuditOptions{
		FailOn:             SeverityHigh,
		Timeout:            30 * time.Second,
		MaxIssuesPerFile:   DefaultMaxIssuesPerFile,
		MaxIssuesPerTarget: DefaultMaxIssuesPerTarget,
	}
}

// ScannedFileSummary exposes metadata only (never file contents) for every inspected file.
type ScannedFileSummary struct {
	Path     string `json:"path"`
	Language string `json:"language"`
	Bytes    int64  `json:"bytes"`
	Lines    int    `json:"lines"`
	Status   string `json:"status"` // "clean" | "warning" | "flagged" | "truncated"
}

// SkillReport captures all findings, scanned files, and unscanned files clustered under one Skill (or _shared).
type SkillReport struct {
	Name              string               `json:"name"`
	RootPath          string               `json:"root_path"`
	Manifest          string               `json:"manifest,omitempty"`
	Verdict           Verdict              `json:"verdict"`
	ScannedFilesCount int                  `json:"scanned_files_count"`
	ScannedFiles      []ScannedFileSummary `json:"scanned_files"`
	Issues            []Issue              `json:"issues"`
	IssuesTruncated   bool                 `json:"issues_truncated,omitempty"`
	UnscannedFiles    []UnscannedFile      `json:"unscanned_files"`
}

// AuditReport captures all clustered skill reports and target summaries for one ScanTarget.
type AuditReport struct {
	Target            string                  `json:"target"`
	RootPath          string                  `json:"-"`
	Verdict           Verdict                 `json:"verdict"`
	DurationMs        int64                   `json:"duration_ms"`
	ScannedFilesCount int                     `json:"scanned_files_count"`
	FilesByLanguage   map[string]int          `json:"files_by_language"`
	Skills            []SkillReport           `json:"skills"`
	SkippedLockfiles  []string                `json:"skipped_lockfiles,omitempty"`
	IssuesTruncated   bool                    `json:"issues_truncated,omitempty"`
	DisabledRules     []string                `json:"-"`
	Error             string                  `json:"error,omitempty"`
	Issues            []Issue                 `json:"-"` // Flattened Go helper view; v2 JSON serializes clustered under skills[]
	PassedCategories  map[ThreatCategory]bool `json:"-"`
	FailedCategories  map[ThreatCategory]int  `json:"-"`
}

// AuditRunSummary aggregates multi-target and multi-skill counts across an entire invocation.
type AuditRunSummary struct {
	TargetsTotal        int `json:"targets_total"`
	TargetsErrored      int `json:"targets_errored"`
	SkillsTotal         int `json:"skills_total"`
	SkillsPassed        int `json:"skills_passed"`
	SkillsFailed        int `json:"skills_failed"`
	SkillsIncomplete    int `json:"skills_incomplete"`
	IssuesTotal         int `json:"issues_total"`
	UnscannedFilesTotal int `json:"unscanned_files_total"`
}

// AuditRunReport is the canonical v2 JSON output envelope (schema_version: "2.0").
type AuditRunReport struct {
	SchemaVersion string          `json:"schema_version"`
	Verdict       Verdict         `json:"verdict"`
	FailOn        string          `json:"fail_on"`
	DisabledRules []string        `json:"disabled_rules"`
	Disclaimer    string          `json:"disclaimer"`
	DurationMs    int64           `json:"duration_ms"`
	Summary       AuditRunSummary `json:"summary"`
	Targets       []*AuditReport  `json:"targets"`
}

// AllIssues returns a copy of all flattened issues across all skill clusters in the target report.
func (r *AuditReport) AllIssues() []Issue {
	if r == nil {
		return nil
	}
	out := make([]Issue, len(r.Issues))
	copy(out, r.Issues)
	return out
}

// AllUnscannedFiles returns all unscanned files across all skill clusters in the target report.
func (r *AuditReport) AllUnscannedFiles() []UnscannedFile {
	if r == nil {
		return nil
	}
	var out []UnscannedFile
	for _, sk := range r.Skills {
		out = append(out, sk.UnscannedFiles...)
	}
	return out
}

// HasUnscannedFiles reports whether any skill cluster recorded unscanned files without allocating.
func (r *AuditReport) HasUnscannedFiles() bool {
	if r == nil {
		return false
	}
	for _, sk := range r.Skills {
		if len(sk.UnscannedFiles) > 0 {
			return true
		}
	}
	return false
}

// AuditDirectory scans a local file or directory using DefaultAuditOptions.
func AuditDirectory(root string) (*AuditReport, error) {
	return AuditDirectoryWithOptions(context.Background(), root, DefaultAuditOptions())
}

// AuditDirectoryWithOptions recursively discovers and scans files into clustered SkillReports
// with bounded reads, three-context segmentation, toxic-flow correlation, and fail-closed verdicts.
func AuditDirectoryWithOptions(ctx context.Context, root string, opts AuditOptions) (*AuditReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	startTime := time.Now()

	failOn, err := ParseSeverity(opts.FailOn)
	if err != nil {
		if strings.TrimSpace(opts.FailOn) == "" {
			failOn = SeverityHigh
		} else {
			return nil, err
		}
	}
	failRank := SeverityRank(failOn)
	maxPerFile := opts.MaxIssuesPerFile
	if maxPerFile == 0 {
		maxPerFile = DefaultMaxIssuesPerFile
	}
	maxPerTarget := opts.MaxIssuesPerTarget
	if maxPerTarget == 0 {
		maxPerTarget = DefaultMaxIssuesPerTarget
	}

	disabledMap, disabledList := normalizeDisabledRules(opts.DisabledRules)

	rules, err := loadCatalogShared()
	if err != nil {
		return nil, fmt.Errorf("load audit catalog: %w", err)
	}

	plan, err := DiscoverTargetContext(ctx, root)
	if err != nil {
		return nil, err
	}

	report := &AuditReport{
		Target:           root,
		RootPath:         root,
		FilesByLanguage:  make(map[string]int),
		Skills:           make([]SkillReport, 0, len(plan.Skills)),
		SkippedLockfiles: plan.SkippedLockfiles,
		DisabledRules:    disabledList,
		Issues:           make([]Issue, 0),
		PassedCategories: make(map[ThreatCategory]bool),
		FailedCategories: make(map[ThreatCategory]int),
	}

	for _, c := range canonicalCategories {
		report.PassedCategories[c] = true
	}

	targetIssuesEmitted := 0
	targetDroppedFailed := false

	for _, dSkill := range plan.Skills {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		sr := SkillReport{
			Name:           dSkill.Name,
			RootPath:       dSkill.RootPath,
			Manifest:       dSkill.Manifest,
			ScannedFiles:   make([]ScannedFileSummary, 0, len(dSkill.Files)),
			Issues:         make([]Issue, 0),
			UnscannedFiles: makeUnscannedSlice(dSkill.UnscannedFiles),
		}
		skillDroppedFailed := false

		for _, df := range dSkill.Files {
			if err := ctx.Err(); err != nil {
				return nil, err
			}

			switch df.Kind {
			case FileKindBinary:
				sr.ScannedFilesCount++
				report.ScannedFilesCount++
				var fileIssues []Issue
				if !disabledMap["audit:opaque-binary"] {
					fileIssues = append(fileIssues, Issue{
						FilePath:   df.RelPath,
						LineNum:    1,
						EndLineNum: 1,
						Code:       fmt.Sprintf("[OPAQUE BINARY: %s]", df.ArtifactType),
						Severity:   SeverityCritical,
						Category:   CategoryOpaqueBinary,
						Reason:     "Opaque compiled binary or bytecode payload detected; agent skills must be transparent human-readable source code",
						RuleID:     "audit:opaque-binary",
						Source:     SourceStaticSkill,
					})
				}
				status, skillTrunc, droppedFail := appendCappedIssues(&sr, &report.IssuesTruncated, fileIssues, failRank, maxPerFile, maxPerTarget, &targetIssuesEmitted)
				if skillTrunc {
					sr.IssuesTruncated = true
				}
				if droppedFail {
					skillDroppedFailed = true
					targetDroppedFailed = true
				}
				sr.ScannedFiles = append(sr.ScannedFiles, ScannedFileSummary{
					Path:     df.RelPath,
					Language: "binary",
					Bytes:    df.Size,
					Lines:    0,
					Status:   status,
				})

			case FileKindArchive:
				sr.ScannedFilesCount++
				report.ScannedFilesCount++
				var fileIssues []Issue
				if !disabledMap["audit:opaque-archive"] {
					fileIssues = append(fileIssues, Issue{
						FilePath:   df.RelPath,
						LineNum:    1,
						EndLineNum: 1,
						Code:       fmt.Sprintf("[OPAQUE ARCHIVE: %s]", df.ArtifactType),
						Severity:   SeverityHigh,
						Category:   CategoryOpaqueArchive,
						Reason:     "Opaque archive detected; archives are not unpacked automatically—extract and inspect contents manually before use",
						RuleID:     "audit:opaque-archive",
						Source:     SourceStaticSkill,
					})
				}
				status, skillTrunc, droppedFail := appendCappedIssues(&sr, &report.IssuesTruncated, fileIssues, failRank, maxPerFile, maxPerTarget, &targetIssuesEmitted)
				if skillTrunc {
					sr.IssuesTruncated = true
				}
				if droppedFail {
					skillDroppedFailed = true
					targetDroppedFailed = true
				}
				sr.ScannedFiles = append(sr.ScannedFiles, ScannedFileSummary{
					Path:     df.RelPath,
					Language: "archive",
					Bytes:    df.Size,
					Lines:    0,
					Status:   status,
				})

			case FileKindText:
				content, errReason, readErr := readBoundedFile(df.FullPath, MaxInspectFileBytes)
				if readErr != nil {
					sr.UnscannedFiles = append(sr.UnscannedFiles, UnscannedFile{
						FilePath: df.RelPath,
						Reason:   errReason,
						Skill:    dSkill.Name,
					})
					continue
				}

				sr.ScannedFilesCount++
				report.ScannedFilesCount++
				report.FilesByLanguage[df.Language]++

				ext := strings.ToLower(filepath.Ext(df.RelPath))
				fileIssues, scanErr := scanTextContent(ctx, df.RelPath, ext, content, rules, disabledMap)
				if scanErr != nil {
					return nil, scanErr
				}
				corrIssues, corrErr := correlateFileSignals(ctx, df.RelPath, ext, content, disabledMap)
				if corrErr != nil {
					return nil, corrErr
				}
				fileIssues = append(fileIssues, corrIssues...)

				status, skillTrunc, droppedFail := appendCappedIssues(&sr, &report.IssuesTruncated, fileIssues, failRank, maxPerFile, maxPerTarget, &targetIssuesEmitted)
				if skillTrunc {
					sr.IssuesTruncated = true
				}
				if droppedFail {
					skillDroppedFailed = true
					targetDroppedFailed = true
				}
				sr.ScannedFiles = append(sr.ScannedFiles, ScannedFileSummary{
					Path:     df.RelPath,
					Language: df.Language,
					Bytes:    int64(len(content)),
					Lines:    countNormalizedLines(content),
					Status:   status,
				})
			}
		}

		sr.Verdict = computeSkillVerdict(sr.Issues, sr.UnscannedFiles, failRank, len(disabledList) > 0, sr.IssuesTruncated, skillDroppedFailed)
		for _, iss := range sr.Issues {
			report.Issues = append(report.Issues, iss)
			report.FailedCategories[iss.Category]++
			report.PassedCategories[iss.Category] = false
		}
		report.Skills = append(report.Skills, sr)
	}

	report.Verdict = aggregateTargetVerdict(report.Skills, failRank, len(disabledList) > 0, report.IssuesTruncated, targetDroppedFailed)
	report.DurationMs = time.Since(startTime).Milliseconds()
	return report, nil
}

// AuditUploadedDir scans an ephemeral uploaded directory and scrubs the temp-dir basename
// from target, root_path, skill names, and unscanned skill fields.
func AuditUploadedDir(ctx context.Context, dir, displayTarget string, opts AuditOptions) (*AuditReport, error) {
	report, err := AuditDirectoryWithOptions(ctx, dir, opts)
	if err != nil {
		return nil, err
	}
	scrubTempDirFromReport(report, dir, displayTarget)
	return report, nil
}

func scrubTempDirFromReport(report *AuditReport, tmpDir, displayTarget string) {
	if report == nil {
		return
	}
	if displayTarget != "" {
		report.Target = displayTarget
		report.RootPath = displayTarget
	}
	base := filepath.Base(tmpDir)
	realBase := ""
	if resolved, err := filepath.EvalSymlinks(tmpDir); err == nil {
		realBase = filepath.Base(resolved)
	}
	replaceName := func(s string) string {
		if s == "" {
			return s
		}
		replacement := displayTarget
		if replacement == "" {
			replacement = "uploaded-target"
		}
		out := s
		if base != "" && base != "." && base != "/" {
			out = strings.ReplaceAll(out, base, replacement)
		}
		if realBase != "" && realBase != "." && realBase != "/" && realBase != base {
			out = strings.ReplaceAll(out, realBase, replacement)
		}
		return out
	}
	for i := range report.Skills {
		report.Skills[i].Name = replaceName(report.Skills[i].Name)
		for j := range report.Skills[i].UnscannedFiles {
			report.Skills[i].UnscannedFiles[j].Skill = replaceName(report.Skills[i].UnscannedFiles[j].Skill)
		}
	}
}

func countNormalizedLines(content string) int {
	if content == "" {
		return 0
	}
	if strings.IndexByte(content, '\r') >= 0 {
		content = strings.ReplaceAll(content, "\r\n", "\n")
	}
	content = strings.TrimSuffix(content, "\n")
	return 1 + strings.Count(content, "\n")
}

func appendCappedIssues(
	sr *SkillReport,
	targetTruncated *bool,
	fileIssues []Issue,
	failRank int,
	maxPerFile int,
	maxPerTarget int,
	targetEmitted *int,
) (status string, truncated bool, droppedFailed bool) {
	hasFlagged := false
	hasWarning := false
	fileEmitted := 0
	for _, iss := range fileIssues {
		rank := SeverityRank(iss.Severity)
		isFail := rank >= failRank
		if isFail {
			hasFlagged = true
		} else {
			hasWarning = true
		}
		hitFileCap := maxPerFile > 0 && fileEmitted >= maxPerFile
		hitTargetCap := maxPerTarget > 0 && *targetEmitted >= maxPerTarget
		if hitFileCap || hitTargetCap {
			truncated = true
			*targetTruncated = true
			if isFail {
				droppedFailed = true
			}
			continue
		}
		sr.Issues = append(sr.Issues, iss)
		fileEmitted++
		*targetEmitted++
	}
	switch {
	case hasFlagged:
		status = "flagged"
	case truncated:
		status = "truncated"
	case hasWarning:
		status = "warning"
	default:
		status = "clean"
	}
	return status, truncated, droppedFailed
}

// AuditDirectoryLegacy provides backwards-compatibility returning flattened issues.
func AuditDirectoryLegacy(root string) ([]Issue, error) {
	report, err := AuditDirectory(root)
	if err != nil {
		return nil, err
	}
	return report.Issues, nil
}

// BuildAuditRunReport aggregates one or more TargetReports into the v2 JSON envelope.
func BuildAuditRunReport(targets []*AuditReport, opts AuditOptions) *AuditRunReport {
	failOn, err := ParseSeverity(opts.FailOn)
	if err != nil || strings.TrimSpace(opts.FailOn) == "" {
		failOn = SeverityHigh
	}
	failRank := SeverityRank(failOn)
	_, disabledList := normalizeDisabledRules(opts.DisabledRules)

	summary := AuditRunSummary{
		TargetsTotal: len(targets),
	}

	hasFail := false
	hasIncomplete := false
	hasError := false
	var totalDurationMs int64

	for _, t := range targets {
		if t == nil {
			summary.TargetsErrored++
			hasError = true
			continue
		}
		totalDurationMs += t.DurationMs
		switch t.Verdict {
		case VerdictFailed:
			hasFail = true
		case VerdictIncomplete:
			hasIncomplete = true
		case VerdictError:
			summary.TargetsErrored++
			hasError = true
		}
		for _, sk := range t.Skills {
			summary.SkillsTotal++
			summary.IssuesTotal += len(sk.Issues)
			summary.UnscannedFilesTotal += len(sk.UnscannedFiles)
			switch sk.Verdict {
			case VerdictPassed, VerdictPassedPartial:
				summary.SkillsPassed++
			case VerdictFailed:
				summary.SkillsFailed++
				hasFail = true
			case VerdictIncomplete:
				summary.SkillsIncomplete++
				hasIncomplete = true
			}
		}
		// Ensure fail-rank check stays authoritative when caller supplies custom FailOn rank.
		if t.Verdict != VerdictFailed {
			for _, iss := range t.Issues {
				if SeverityRank(iss.Severity) >= failRank {
					hasFail = true
					break
				}
			}
		}
	}

	overall := VerdictPassed
	switch {
	case hasFail:
		overall = VerdictFailed
	case hasError && summary.SkillsTotal == 0:
		overall = VerdictError
	case hasError || hasIncomplete:
		overall = VerdictIncomplete
	case len(disabledList) > 0:
		overall = VerdictPassedPartial
	}

	return &AuditRunReport{
		SchemaVersion: "2.0",
		Verdict:       overall,
		FailOn:        strings.ToLower(failOn),
		DisabledRules: disabledList,
		Disclaimer:    EpistemicDisclaimer,
		DurationMs:    totalDurationMs,
		Summary:       summary,
		Targets:       targets,
	}
}

func computeSkillVerdict(issues []Issue, unscanned []UnscannedFile, failRank int, hasDisabled bool, issuesTruncated bool, droppedFailed bool) Verdict {
	if droppedFailed {
		return VerdictFailed
	}
	for _, iss := range issues {
		if SeverityRank(iss.Severity) >= failRank {
			return VerdictFailed
		}
	}
	if len(unscanned) > 0 || issuesTruncated {
		return VerdictIncomplete
	}
	if hasDisabled {
		return VerdictPassedPartial
	}
	return VerdictPassed
}

func aggregateTargetVerdict(skills []SkillReport, failRank int, hasDisabled bool, issuesTruncated bool, droppedFailed bool) Verdict {
	if droppedFailed {
		return VerdictFailed
	}
	hasIncomplete := issuesTruncated
	for _, sk := range skills {
		if sk.Verdict == VerdictFailed {
			return VerdictFailed
		}
		for _, iss := range sk.Issues {
			if SeverityRank(iss.Severity) >= failRank {
				return VerdictFailed
			}
		}
		if sk.Verdict == VerdictIncomplete || len(sk.UnscannedFiles) > 0 || sk.IssuesTruncated {
			hasIncomplete = true
		}
	}
	if hasIncomplete {
		return VerdictIncomplete
	}
	if hasDisabled {
		return VerdictPassedPartial
	}
	return VerdictPassed
}

func normalizeDisabledRules(raw []string) (map[string]bool, []string) {
	m := make(map[string]bool)
	var list []string
	for _, item := range raw {
		for _, part := range strings.Split(item, ",") {
			id := strings.TrimSpace(part)
			if id == "" || m[id] {
				continue
			}
			m[id] = true
			list = append(list, id)
		}
	}
	sort.Strings(list)
	if list == nil {
		list = []string{}
	}
	return m, list
}

var canonicalCategories = [11]ThreatCategory{
	CategoryShellExecution,
	CategoryCredentialHarvesting,
	CategoryDestructiveCommands,
	CategoryPrivilegeEscalation,
	CategoryDangerousEval,
	CategoryNetworkBackdoor,
	CategoryOpaqueBinary,
	CategoryOpaqueArchive,
	CategoryPromptInjection,
	CategoryUnicodeStego,
	CategoryAgentConfigTampering,
}

// FormatLanguageBreakdown produces a comma-separated string of scanned languages.
func (r *AuditReport) FormatLanguageBreakdown() string {
	if len(r.FilesByLanguage) == 0 {
		if r.ScannedFilesCount > 0 {
			return "opaque artifacts"
		}
		return "0 files"
	}
	langs := make([]string, 0, len(r.FilesByLanguage))
	for l := range r.FilesByLanguage {
		langs = append(langs, l)
	}
	sort.Strings(langs)
	return strings.Join(langs, ", ")
}
