package audit

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/guard"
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

// AuditOptions configures severity gating, caller-side rule disabling, finding caps, remote timeouts, and optional L2 AI Guard inspection.
type AuditOptions struct {
	FailOn              string
	DisabledRules       []string
	Timeout             time.Duration
	MaxIssuesPerFile    int           // 0 uses DefaultMaxIssuesPerFile; negative disables cap
	MaxIssuesPerTarget  int           // 0 uses DefaultMaxIssuesPerTarget; negative disables cap
	EnableL1            *bool         // nil defaults to true (offline CLI backwards compatibility)
	EnableL2            *bool         // nil defaults to false (offline CLI backwards compatibility)
	GuardManager        guard.Manager // Optional L2 AI Guard provider; nil treated as unavailable when EnableL2 is true
	L2MaxBytes          int           // <= 0 uses DefaultL2MaxBytesPerSkill (128 KiB)
	L2MaxChunks         int           // <= 0 uses DefaultL2MaxChunksPerSkill (32)
	L2ChunkMaxBytes     int           // <= 0 uses guard.DefaultContractChunkMaxBytes
	L2ChunkOverlapBytes int           // <= 0 uses guard.DefaultContractChunkOverlapBytes
}

func (o AuditOptions) l1Enabled() bool {
	if o.EnableL1 == nil {
		return true
	}
	return *o.EnableL1
}

func (o AuditOptions) l2Enabled() bool {
	if o.EnableL2 == nil {
		return false
	}
	return *o.EnableL2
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
	L1DurationMs      int64                   `json:"l1_duration_ms"`
	L2DurationMs      int64                   `json:"l2_duration_ms"`
	LayersRequested   []string                `json:"layers_requested"`
	LayersExecuted    []string                `json:"layers_executed"`
	L2GuardStatus     L2GuardStatus           `json:"l2_guard_status"`
	L2Notice          string                  `json:"l2_notice,omitempty"`
	L2Truncated       bool                    `json:"l2_truncated"`
	L2UnscannedFiles  []string                `json:"l2_unscanned_files"`
	L2ChunksScanned   int                     `json:"-"`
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
	SchemaVersion    string          `json:"schema_version"`
	Verdict          Verdict         `json:"verdict"`
	FailOn           string          `json:"fail_on"`
	DisabledRules    []string        `json:"disabled_rules"`
	Disclaimer       string          `json:"disclaimer"`
	DurationMs       int64           `json:"duration_ms"`
	L1DurationMs     int64           `json:"l1_duration_ms"`
	L2DurationMs     int64           `json:"l2_duration_ms"`
	LayersRequested  []string        `json:"layers_requested"`
	LayersExecuted   []string        `json:"layers_executed"`
	L2GuardStatus    L2GuardStatus   `json:"l2_guard_status"`
	L2Notice         string          `json:"l2_notice,omitempty"`
	L2Truncated      bool            `json:"l2_truncated"`
	L2UnscannedFiles []string        `json:"l2_unscanned_files"`
	Summary          AuditRunSummary `json:"summary"`
	Targets          []*AuditReport  `json:"targets"`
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

// NewErrorAuditReport constructs an AuditReport representing a target-level failure with non-nil slices.
func NewErrorAuditReport(target, errMsg string, opts AuditOptions) *AuditReport {
	layersRequested := make([]string, 0, 2)
	if opts.l1Enabled() {
		layersRequested = append(layersRequested, "l1")
	}
	if opts.l2Enabled() {
		layersRequested = append(layersRequested, "l2")
	}
	l2Status := L2GuardStatusDisabled
	if opts.l2Enabled() {
		l2Status = L2GuardStatusUnavailable
	}
	return &AuditReport{
		Target:           target,
		RootPath:         target,
		Verdict:          VerdictError,
		LayersRequested:  layersRequested,
		LayersExecuted:   []string{},
		L2GuardStatus:    l2Status,
		L2UnscannedFiles: []string{},
		FilesByLanguage:  map[string]int{},
		Skills:           []SkillReport{},
		Error:            errMsg,
		PassedCategories: map[ThreatCategory]bool{},
		FailedCategories: map[ThreatCategory]int{},
	}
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

	enableL1 := opts.l1Enabled()
	enableL2 := opts.l2Enabled()
	if !enableL1 && !enableL2 {
		return nil, ErrInvalidDetectionLayers
	}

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

	var rules []AuditRule
	if enableL1 {
		rules, err = loadCatalogShared()
		if err != nil {
			return nil, fmt.Errorf("load audit catalog: %w", err)
		}
	}

	plan, err := DiscoverTargetContext(ctx, root)
	if err != nil {
		return nil, err
	}

	layersRequested := make([]string, 0, 2)
	if enableL1 {
		layersRequested = append(layersRequested, "l1")
	}
	if enableL2 {
		layersRequested = append(layersRequested, "l2")
	}
	layersExecuted := make([]string, 0, 2)

	report := &AuditReport{
		Target:           root,
		RootPath:         root,
		LayersRequested:  layersRequested,
		LayersExecuted:   layersExecuted,
		L2GuardStatus:    L2GuardStatusDisabled,
		L2UnscannedFiles: []string{},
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

	var skillTexts [][]skillTextFile
	var skillRoleBytes [][4]int
	var skillPurposes []string
	l2MaxBytes := opts.L2MaxBytes
	if l2MaxBytes <= 0 {
		l2MaxBytes = DefaultL2MaxBytesPerSkill
	}
	l1Failed := false
	if enableL2 {
		skillTexts = make([][]skillTextFile, len(plan.Skills))
		skillRoleBytes = make([][4]int, len(plan.Skills))
		skillPurposes = make([]string, len(plan.Skills))
		for i := range skillPurposes {
			skillPurposes[i] = "unspecified"
		}
	}

	targetIssuesEmitted := 0
	targetDroppedFailed := false

	var l1Start time.Time
	if enableL1 {
		l1Start = time.Now()
	}

	for sIdx, dSkill := range plan.Skills {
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
				if !enableL1 {
					continue
				}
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
				if !enableL1 {
					continue
				}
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

				if enableL2 && !l1Failed && len(content) > 0 {
					// Extract Claimed Skill Purpose BEFORE the 128 KiB cutoff so large alphabetical
					// files (e.g., CHANGELOG.md) never starve SKILL.md / lowercase skill.md.
					if dSkill.Manifest != "" && df.RelPath == dSkill.Manifest {
						skillPurposes[sIdx] = extractClaimedSkillPurpose(content)
					}
					role := classifySkillFileRole(df.RelPath, df.Language, dSkill.Manifest)
					roleIdx := skillFileRolePriority(role) - 1
					if roleIdx < 0 {
						roleIdx = 0
					} else if roleIdx > 3 {
						roleIdx = 3
					}
					used := 0
					for k := 0; k <= roleIdx; k++ {
						used += skillRoleBytes[sIdx][k]
					}
					rem := l2MaxBytes - used
					switch {
					case rem <= 0:
						skillTexts[sIdx] = append(skillTexts[sIdx], skillTextFile{
							RelPath:  df.RelPath,
							Language: df.Language,
							Role:     role,
							NonEmpty: true,
						})
					case len(content) > rem:
						clipped := truncateUTF8Bytes(content, rem)
						skillRoleBytes[sIdx][roleIdx] += len(clipped)
						skillTexts[sIdx] = append(skillTexts[sIdx], skillTextFile{
							RelPath:       df.RelPath,
							Language:      df.Language,
							Role:          role,
							Content:       clipped,
							NonEmpty:      true,
							ByteTruncated: true,
						})
					default:
						skillRoleBytes[sIdx][roleIdx] += len(content)
						skillTexts[sIdx] = append(skillTexts[sIdx], skillTextFile{
							RelPath:  df.RelPath,
							Language: df.Language,
							Role:     role,
							Content:  content,
							NonEmpty: true,
						})
					}
				}

				if !enableL1 {
					sr.ScannedFiles = append(sr.ScannedFiles, ScannedFileSummary{
						Path:     df.RelPath,
						Language: df.Language,
						Bytes:    int64(len(content)),
						Lines:    countNormalizedLines(content),
						Status:   "clean",
					})
					continue
				}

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

		if enableL2 && !l1Failed && len(skillTexts[sIdx]) > 0 {
			skillTexts[sIdx] = retainSkillTextsByPriority(skillTexts[sIdx], l2MaxBytes)
		}
		if enableL1 {
			sr.Verdict = computeSkillVerdict(sr.Issues, sr.UnscannedFiles, failRank, len(disabledList) > 0, sr.IssuesTruncated, skillDroppedFailed)
			if sr.Verdict == VerdictFailed || skillDroppedFailed {
				l1Failed = true
				skillTexts = nil
			}
		} else if len(sr.UnscannedFiles) > 0 {
			sr.Verdict = VerdictIncomplete
		} else {
			sr.Verdict = VerdictPassed
		}
		for _, iss := range sr.Issues {
			report.Issues = append(report.Issues, iss)
			report.FailedCategories[iss.Category]++
			report.PassedCategories[iss.Category] = false
		}
		report.Skills = append(report.Skills, sr)
	}

	if enableL1 {
		report.L1DurationMs = nonNegMs(time.Since(l1Start))
		report.LayersExecuted = append(report.LayersExecuted, "l1")
	}

	l1TargetVerdict := aggregateTargetVerdict(report.Skills, failRank, len(disabledList) > 0, report.IssuesTruncated, targetDroppedFailed)

	switch {
	case !enableL2:
		report.L2GuardStatus = L2GuardStatusDisabled
		report.Verdict = l1TargetVerdict

	case !isGuardManagerAvailable(opts.GuardManager):
		report.L2GuardStatus = L2GuardStatusUnavailable
		report.L2Notice = "AI Guard L2 engine is unavailable or not running."
		if enableL1 {
			report.Verdict = l1TargetVerdict
		} else {
			for sIdx := range report.Skills {
				report.L2UnscannedFiles = append(report.L2UnscannedFiles, remainingNonEmptyPaths(skillTexts[sIdx], 0)...)
				report.Skills[sIdx].Verdict = VerdictIncomplete
			}
			report.Error = report.L2Notice
			report.Verdict = VerdictError
		}

	case enableL1 && l1TargetVerdict == VerdictFailed:
		report.L2GuardStatus = L2GuardStatusSkippedStaticFail
		report.Verdict = l1TargetVerdict

	default:
		l2Start := time.Now()
		anyL2Threat := false
		anyL2Truncated := false
		l2Outage := false
		var l2OutageErr error

		for sIdx := range report.Skills {
			outcome, l2Err := runSkillL2Scan(
				ctx,
				opts.GuardManager,
				report.Skills[sIdx].Name,
				skillPurposes[sIdx],
				skillTexts[sIdx],
				opts.L2MaxBytes,
				opts.L2MaxChunks,
				opts.L2ChunkMaxBytes,
				opts.L2ChunkOverlapBytes,
			)
			if l2Err != nil {
				return nil, l2Err
			}
			report.L2ChunksScanned += outcome.ChunksScanned

			if outcome.Issue != nil {
				anyL2Threat = true
				iss := *outcome.Issue
				report.Skills[sIdx].Issues = append(report.Skills[sIdx].Issues, iss)
				report.Issues = append(report.Issues, iss)
				report.FailedCategories[iss.Category]++
				report.PassedCategories[iss.Category] = false
				for fIdx := range report.Skills[sIdx].ScannedFiles {
					if report.Skills[sIdx].ScannedFiles[fIdx].Path == iss.FilePath {
						report.Skills[sIdx].ScannedFiles[fIdx].Status = "flagged"
						break
					}
				}
				report.Skills[sIdx].Verdict = VerdictFailed
				break
			}

			if outcome.OutageErr != nil {
				l2Outage = true
				l2OutageErr = outcome.OutageErr
				report.L2UnscannedFiles = append(report.L2UnscannedFiles, outcome.UnscannedFiles...)
				for remIdx := sIdx + 1; remIdx < len(report.Skills); remIdx++ {
					report.L2UnscannedFiles = append(report.L2UnscannedFiles, remainingNonEmptyPaths(skillTexts[remIdx], 0)...)
				}
				if !enableL1 {
					for remIdx := sIdx; remIdx < len(report.Skills); remIdx++ {
						if report.Skills[remIdx].Verdict != VerdictFailed {
							report.Skills[remIdx].Verdict = VerdictIncomplete
						}
					}
				}
				break
			}

			if outcome.Truncated {
				anyL2Truncated = true
				report.L2UnscannedFiles = append(report.L2UnscannedFiles, outcome.UnscannedFiles...)
				if report.Skills[sIdx].Verdict == VerdictPassed {
					report.Skills[sIdx].Verdict = VerdictPassedPartial
				}
			}
		}

		report.L2DurationMs = nonNegMs(time.Since(l2Start))

		if l2Outage {
			slog.WarnContext(ctx, "skill audit L2 guard unavailable",
				slog.Int("unscanned_files", len(report.L2UnscannedFiles)),
				slog.String("error", RedactCredentialsInText(l2OutageErr.Error())),
			)
			report.L2GuardStatus = L2GuardStatusUnavailable
			report.L2Notice = classifyL2OutageNotice(l2OutageErr)
			if enableL1 {
				if anyL2Threat {
					report.Verdict = VerdictFailed
				} else {
					report.Verdict = l1TargetVerdict
				}
			} else {
				if anyL2Threat {
					report.Verdict = VerdictFailed
				} else if report.L2ChunksScanned == 0 {
					report.Error = report.L2Notice
					report.Verdict = VerdictError
				} else {
					report.Verdict = VerdictIncomplete
				}
			}
		} else {
			report.LayersExecuted = append(report.LayersExecuted, "l2")
			if anyL2Truncated {
				report.L2GuardStatus = L2GuardStatusPartial
				report.L2Truncated = true
				report.L2Notice = "L2 semantic scan reached per-skill budget cap (128 KiB or 32 chunks); some files were partially or not inspected."
			} else {
				report.L2GuardStatus = L2GuardStatusCompleted
			}
			report.Verdict = aggregateTargetVerdict(report.Skills, failRank, len(disabledList) > 0, report.IssuesTruncated, targetDroppedFailed)
		}
	}

	report.DurationMs = nonNegMs(time.Since(startTime))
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

func isEphemeralTempBase(name string) bool {
	for _, prefix := range []string{"faradai-upload-", "faradai-inline-", "faradai-audit-"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func scrubTempDirFromReport(report *AuditReport, tmpDir, displayTarget string) {
	if report == nil {
		return
	}
	if displayTarget != "" {
		report.Target = displayTarget
		report.RootPath = displayTarget
	}
	replacement := displayTarget
	if replacement == "" {
		replacement = "uploaded-target"
	}
	base := filepath.Base(tmpDir)
	realDir := ""
	realBase := ""
	if resolved, err := filepath.EvalSymlinks(tmpDir); err == nil {
		realDir = resolved
		realBase = filepath.Base(resolved)
	}
	replaceName := func(s string) string {
		if s == "" {
			return s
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
	replaceReason := func(s string) string {
		if s == "" {
			return s
		}
		out := s
		if tmpDir != "" && tmpDir != "." && tmpDir != "/" {
			out = strings.ReplaceAll(out, tmpDir, replacement)
		}
		if realDir != "" && realDir != "." && realDir != "/" && realDir != tmpDir {
			out = strings.ReplaceAll(out, realDir, replacement)
		}
		if isEphemeralTempBase(base) {
			out = strings.ReplaceAll(out, base, replacement)
		}
		if realBase != "" && realBase != base && isEphemeralTempBase(realBase) {
			out = strings.ReplaceAll(out, realBase, replacement)
		}
		return out
	}
	for i := range report.Issues {
		report.Issues[i].Reason = replaceReason(report.Issues[i].Reason)
	}
	for i := range report.Skills {
		report.Skills[i].Name = replaceName(report.Skills[i].Name)
		for j := range report.Skills[i].Issues {
			report.Skills[i].Issues[j].Reason = replaceReason(report.Skills[i].Issues[j].Reason)
		}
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
	hasL2OnlyError := false
	hasPartial := false
	var totalDurationMs int64
	var l1DurationMs int64
	var l2DurationMs int64
	reqSet := make(map[string]bool, 2)
	execSet := make(map[string]bool, 2)
	l2Truncated := false
	l2UnscannedSeen := make(map[string]bool)
	l2UnscannedFiles := []string{}
	var l2Notice string
	l2Status := L2GuardStatusDisabled
	l2StatusSeen := false
	enableL1 := opts.l1Enabled()
	enableL2 := opts.l2Enabled()

	for _, t := range targets {
		if t == nil {
			summary.TargetsErrored++
			hasError = true
			continue
		}
		totalDurationMs += t.DurationMs
		l1DurationMs += t.L1DurationMs
		l2DurationMs += t.L2DurationMs
		for _, lr := range t.LayersRequested {
			reqSet[lr] = true
		}
		for _, le := range t.LayersExecuted {
			execSet[le] = true
		}
		if t.L2Truncated {
			l2Truncated = true
			hasPartial = true
		}
		for _, uf := range t.L2UnscannedFiles {
			if !l2UnscannedSeen[uf] {
				l2UnscannedSeen[uf] = true
				l2UnscannedFiles = append(l2UnscannedFiles, uf)
			}
		}
		if l2Notice == "" && t.L2Notice != "" {
			l2Notice = t.L2Notice
		}
		if t.L2GuardStatus != "" {
			l2Status = mergeL2GuardStatus(l2Status, t.L2GuardStatus, l2StatusSeen)
			l2StatusSeen = true
		}

		switch t.Verdict {
		case VerdictFailed:
			hasFail = true
		case VerdictIncomplete:
			hasIncomplete = true
		case VerdictPassedPartial:
			hasPartial = true
		case VerdictError:
			summary.TargetsErrored++
			hasError = true
			if !enableL1 && t.L2ChunksScanned == 0 {
				hasL2OnlyError = true
			}
		}
		for _, sk := range t.Skills {
			summary.SkillsTotal++
			summary.IssuesTotal += len(sk.Issues)
			summary.UnscannedFilesTotal += len(sk.UnscannedFiles)
			switch sk.Verdict {
			case VerdictPassed:
				summary.SkillsPassed++
			case VerdictPassedPartial:
				summary.SkillsPassed++
				hasPartial = true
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

	if len(reqSet) == 0 {
		if enableL1 {
			reqSet["l1"] = true
		}
		if enableL2 {
			reqSet["l2"] = true
		}
	}
	layersRequested := make([]string, 0, 2)
	if reqSet["l1"] {
		layersRequested = append(layersRequested, "l1")
	}
	if reqSet["l2"] {
		layersRequested = append(layersRequested, "l2")
	}
	layersExecuted := make([]string, 0, 2)
	if execSet["l1"] {
		layersExecuted = append(layersExecuted, "l1")
	}
	if execSet["l2"] {
		layersExecuted = append(layersExecuted, "l2")
	}
	if !l2StatusSeen {
		if enableL2 {
			l2Status = L2GuardStatusUnavailable
		} else {
			l2Status = L2GuardStatusDisabled
		}
	}

	overall := VerdictPassed
	switch {
	case hasFail:
		overall = VerdictFailed
	case (hasError && summary.SkillsTotal == 0) || hasL2OnlyError:
		overall = VerdictError
	case hasError || hasIncomplete:
		overall = VerdictIncomplete
	case len(disabledList) > 0 || hasPartial:
		overall = VerdictPassedPartial
	}

	return &AuditRunReport{
		SchemaVersion:    "2.0",
		Verdict:          overall,
		FailOn:           strings.ToLower(failOn),
		DisabledRules:    disabledList,
		Disclaimer:       EpistemicDisclaimer,
		DurationMs:       totalDurationMs,
		L1DurationMs:     l1DurationMs,
		L2DurationMs:     l2DurationMs,
		LayersRequested:  layersRequested,
		LayersExecuted:   layersExecuted,
		L2GuardStatus:    l2Status,
		L2Notice:         l2Notice,
		L2Truncated:      l2Truncated,
		L2UnscannedFiles: l2UnscannedFiles,
		Summary:          summary,
		Targets:          targets,
	}
}

func l2StatusPriority(s L2GuardStatus) int {
	switch s {
	case L2GuardStatusUnavailable:
		return 5
	case L2GuardStatusPartial:
		return 4
	case L2GuardStatusCompleted:
		return 3
	case L2GuardStatusSkippedStaticFail:
		return 2
	case L2GuardStatusDisabled:
		return 1
	default:
		return 0
	}
}

func mergeL2GuardStatus(cur, next L2GuardStatus, curSet bool) L2GuardStatus {
	if !curSet || l2StatusPriority(next) > l2StatusPriority(cur) {
		return next
	}
	return cur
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
	hasPartial := false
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
		if sk.Verdict == VerdictPassedPartial {
			hasPartial = true
		}
	}
	if hasIncomplete {
		return VerdictIncomplete
	}
	if hasDisabled || hasPartial {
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
