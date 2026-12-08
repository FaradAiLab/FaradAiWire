package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/filter/audit"
)

const (
	sarifSchemaURI = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion   = "2.1.0"
	sarifInfoURI   = "https://github.com/FaradAiLab/FaradAiWire"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Results     []sarifResult     `json:"results"`
	Invocations []sarifInvocation `json:"invocations"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string                     `json:"name"`
	Version        string                     `json:"version,omitempty"`
	InformationURI string                     `json:"informationUri"`
	Rules          []sarifReportingDescriptor `json:"rules"`
}

type sarifReportingDescriptor struct {
	ID                   string               `json:"id"`
	ShortDescription     sarifMessage         `json:"shortDescription"`
	DefaultConfiguration sarifDefaultConfig   `json:"defaultConfiguration"`
	Properties           *sarifRuleProperties `json:"properties,omitempty"`
}

type sarifRuleProperties struct {
	Category string `json:"category"`
	Source   string `json:"source,omitempty"`
	Engine   string `json:"engine,omitempty"`
	Severity string `json:"severity,omitempty"`
}

type sarifDefaultConfig struct {
	Level string `json:"level"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string                 `json:"ruleId"`
	Level               string                 `json:"level"`
	Message             sarifMessage           `json:"message"`
	Locations           []sarifLocation        `json:"locations"`
	PartialFingerprints map[string]string      `json:"partialFingerprints,omitempty"`
	Properties          *sarifResultProperties `json:"properties,omitempty"`
}

type sarifResultProperties struct {
	Skill          string `json:"skill"`
	Target         string `json:"target"`
	Severity       string `json:"severity"`
	Category       string `json:"category"`
	Source         string `json:"source,omitempty"`
	MatchedSnippet string `json:"matched_snippet,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
	EndLine   int `json:"endLine,omitempty"`
}

type sarifInvocation struct {
	ExecutionSuccessful        bool                       `json:"executionSuccessful"`
	StartTimeUTC               string                     `json:"startTimeUtc,omitempty"`
	EndTimeUTC                 string                     `json:"endTimeUtc,omitempty"`
	ToolExecutionNotifications []sarifNotification        `json:"toolExecutionNotifications"`
	Properties                 *sarifInvocationProperties `json:"properties,omitempty"`
}

type sarifInvocationProperties struct {
	Verdict       string                `json:"verdict"`
	FailOn        string                `json:"fail_on"`
	Disclaimer    string                `json:"disclaimer"`
	DurationMs    int64                 `json:"duration_ms"`
	DisabledRules []string              `json:"disabled_rules"`
	Summary       audit.AuditRunSummary `json:"summary"`
}

type sarifNotification struct {
	Level      string                       `json:"level"`
	Message    sarifMessage                 `json:"message"`
	Locations  []sarifLocation              `json:"locations,omitempty"`
	Properties *sarifNotificationProperties `json:"properties,omitempty"`
}

type sarifNotificationProperties struct {
	Kind   string `json:"kind"`
	RuleID string `json:"rule_id,omitempty"`
	Target string `json:"target,omitempty"`
	Skill  string `json:"skill,omitempty"`
	Reason string `json:"reason,omitempty"`
	Error  string `json:"error,omitempty"`
}

// writeAuditSARIF serializes an AuditRunReport as a SARIF v2.1.0 document using Go stdlib encoding/json.
func writeAuditSARIF(out io.Writer, run *audit.AuditRunReport, catalog audit.RuleCatalogSummary, startUTC, endUTC time.Time) error {
	if out == nil {
		return fmt.Errorf("sarif output writer is nil")
	}
	if run == nil {
		return fmt.Errorf("audit run report is nil")
	}

	rules := make([]sarifReportingDescriptor, 0, len(catalog.ActiveRules))
	seenRuleIDs := make(map[string]bool, len(catalog.ActiveRules))
	for _, r := range catalog.ActiveRules {
		rules = append(rules, sarifReportingDescriptor{
			ID:               r.ID,
			ShortDescription: sarifMessage{Text: r.Description},
			DefaultConfiguration: sarifDefaultConfig{
				Level: sarifLevelForSeverity(r.Severity),
			},
			Properties: &sarifRuleProperties{
				Category: string(r.Category),
				Source:   r.Source,
				Engine:   r.Engine,
				Severity: r.Severity,
			},
		})
		seenRuleIDs[r.ID] = true
	}

	results := make([]sarifResult, 0, run.Summary.IssuesTotal)
	notifications := make([]sarifNotification, 0, len(run.DisabledRules)+run.Summary.UnscannedFilesTotal)

	for _, ruleID := range run.DisabledRules {
		notifications = append(notifications, sarifNotification{
			Level:   "note",
			Message: sarifMessage{Text: fmt.Sprintf("Static audit rule disabled by caller: %s", ruleID)},
			Properties: &sarifNotificationProperties{
				Kind:   "disabled_rule",
				RuleID: ruleID,
			},
		})
	}

	executionOK := run.Verdict != audit.VerdictError && run.Verdict != audit.VerdictIncomplete

	for _, targetReport := range run.Targets {
		if targetReport == nil {
			executionOK = false
			continue
		}
		safeTarget := audit.RedactRemoteURL(targetReport.Target)
		if targetReport.Error != "" {
			executionOK = false
			safeErr := audit.RedactRemoteURL(targetReport.Error)
			notifications = append(notifications, sarifNotification{
				Level:   "error",
				Message: sarifMessage{Text: fmt.Sprintf("Target scan failed (%s): %s", safeTarget, safeErr)},
				Properties: &sarifNotificationProperties{
					Kind:   "target_error",
					Target: safeTarget,
					Error:  safeErr,
				},
			})
		}

		for _, sk := range targetReport.Skills {
			for _, iss := range sk.Issues {
				ruleID := iss.RuleID
				if ruleID == "" {
					ruleID = string(iss.Category)
				}
				if !seenRuleIDs[ruleID] {
					rules = append(rules, sarifReportingDescriptor{
						ID:               ruleID,
						ShortDescription: sarifMessage{Text: iss.Reason},
						DefaultConfiguration: sarifDefaultConfig{
							Level: sarifLevelForSeverity(iss.Severity),
						},
						Properties: &sarifRuleProperties{
							Category: string(iss.Category),
							Source:   iss.Source,
							Severity: iss.Severity,
						},
					})
					seenRuleIDs[ruleID] = true
				}

				uri := normalizeSARIFURI(iss.FilePath)
				if uri == "" {
					uri = normalizeSARIFURI(safeTarget)
				}
				var region *sarifRegion
				if iss.LineNum >= 1 {
					region = &sarifRegion{StartLine: iss.LineNum}
					if iss.EndLineNum > iss.LineNum {
						region.EndLine = iss.EndLineNum
					}
				}

				results = append(results, sarifResult{
					RuleID:  ruleID,
					Level:   sarifLevelForSeverity(iss.Severity),
					Message: sarifMessage{Text: iss.Reason},
					Locations: []sarifLocation{
						{
							PhysicalLocation: sarifPhysicalLocation{
								ArtifactLocation: sarifArtifactLocation{URI: uri},
								Region:           region,
							},
						},
					},
					PartialFingerprints: map[string]string{
						"primaryLocationLineHash": computeSARIFLineHash(ruleID, uri, sk.Name, iss.LineNum, iss.Code),
					},
					Properties: &sarifResultProperties{
						Skill:          sk.Name,
						Target:         safeTarget,
						Severity:       iss.Severity,
						Category:       string(iss.Category),
						Source:         iss.Source,
						MatchedSnippet: iss.Code,
					},
				})
			}

			for _, uf := range sk.UnscannedFiles {
				executionOK = false
				skillName := uf.Skill
				if skillName == "" {
					skillName = sk.Name
				}
				uri := normalizeSARIFURI(uf.FilePath)
				notifications = append(notifications, sarifNotification{
					Level:   "warning",
					Message: sarifMessage{Text: fmt.Sprintf("Unscanned file (%s): %s", uf.Reason, uri)},
					Locations: []sarifLocation{
						{
							PhysicalLocation: sarifPhysicalLocation{
								ArtifactLocation: sarifArtifactLocation{URI: uri},
							},
						},
					},
					Properties: &sarifNotificationProperties{
						Kind:   "unscanned_file",
						Target: safeTarget,
						Skill:  skillName,
						Reason: uf.Reason,
					},
				})
			}
		}
	}

	disabledRules := make([]string, len(run.DisabledRules))
	copy(disabledRules, run.DisabledRules)

	toolVersion := strings.TrimSpace(version)
	startStr := ""
	endStr := ""
	if !startUTC.IsZero() {
		startStr = startUTC.UTC().Format(time.RFC3339)
	}
	if !endUTC.IsZero() {
		endStr = endUTC.UTC().Format(time.RFC3339)
	}

	logDoc := sarifLog{
		Schema:  sarifSchemaURI,
		Version: sarifVersion,
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "FaradAiWire",
						Version:        toolVersion,
						InformationURI: sarifInfoURI,
						Rules:          rules,
					},
				},
				Results: results,
				Invocations: []sarifInvocation{
					{
						ExecutionSuccessful:        executionOK,
						StartTimeUTC:               startStr,
						EndTimeUTC:                 endStr,
						ToolExecutionNotifications: notifications,
						Properties: &sarifInvocationProperties{
							Verdict:       string(run.Verdict),
							FailOn:        run.FailOn,
							Disclaimer:    run.Disclaimer,
							DurationMs:    run.DurationMs,
							DisabledRules: disabledRules,
							Summary:       run.Summary,
						},
					},
				},
			},
		},
	}

	data, err := json.MarshalIndent(logDoc, "", "  ")
	if err != nil {
		return fmt.Errorf("encode sarif log: %w", err)
	}
	if _, err := out.Write(append(data, '\n')); err != nil {
		return fmt.Errorf("write sarif log: %w", err)
	}
	return nil
}

func computeSARIFLineHash(ruleID, uri, skill string, lineNum int, code string) string {
	h := sha256.New()
	_, _ = io.WriteString(h, ruleID)
	_, _ = h.Write([]byte{0})
	_, _ = io.WriteString(h, uri)
	_, _ = h.Write([]byte{0})
	_, _ = io.WriteString(h, skill)
	_, _ = h.Write([]byte{0})
	_, _ = io.WriteString(h, strconv.Itoa(lineNum))
	_, _ = h.Write([]byte{0})
	_, _ = io.WriteString(h, code)
	return hex.EncodeToString(h.Sum(nil))
}

func sarifLevelForSeverity(sev string) string {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case audit.SeverityCritical, audit.SeverityHigh:
		return "error"
	case audit.SeverityWarning:
		return "warning"
	default:
		return "note"
	}
}

func normalizeSARIFURI(p string) string {
	cleaned := filepath.ToSlash(strings.TrimSpace(audit.RedactRemoteURL(p)))
	cleaned = strings.TrimPrefix(cleaned, "./")
	if cleaned == "" || (!strings.ContainsAny(cleaned, " #%?") && !strings.Contains(cleaned, "..")) {
		return cleaned
	}
	if strings.Contains(cleaned, "://") {
		return cleaned
	}
	var b strings.Builder
	b.Grow(len(cleaned))
	for i := 0; i < len(cleaned); i++ {
		switch cleaned[i] {
		case '%':
			b.WriteString("%25")
		case ' ':
			b.WriteString("%20")
		case '#':
			b.WriteString("%23")
		case '?':
			b.WriteString("%3F")
		default:
			b.WriteByte(cleaned[i])
		}
	}
	return b.String()
}
