package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"github.com/FaradAiLab/FaradAiWire/internal/filter/audit"
)

func hasJSONFlag(args []string) bool {
	res := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		switch {
		case a == "-json" || a == "--json" || a == "-json=true" || a == "--json=true":
			res = true
		case a == "-json=false" || a == "--json=false":
			res = false
		case (a == "-format" || a == "--format") && i+1 < len(args):
			i++
			res = strings.EqualFold(strings.TrimSpace(args[i]), "json")
		case strings.HasPrefix(a, "-format=") || strings.HasPrefix(a, "--format="):
			val := strings.SplitN(a, "=", 2)[1]
			res = strings.EqualFold(strings.TrimSpace(val), "json")
		case a == "-fail-on" || a == "--fail-on" || a == "-disable-rule" || a == "--disable-rule" || a == "-timeout" || a == "--timeout":
			if i+1 < len(args) {
				i++
			}
		}
	}
	return res
}

func emitAuditJSONError(out io.Writer, target, errMsg string) {
	if out == nil {
		out = os.Stdout
	}
	payload := map[string]string{
		"schema_version": "2.0",
		"verdict":        string(audit.VerdictError),
		"status":         "ERROR",
		"error":          errMsg,
	}
	if strings.TrimSpace(target) != "" {
		payload["target"] = audit.RedactRemoteURL(target)
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return
	}
	_, _ = out.Write(append(data, '\n'))
}

func executeSkillAudit(opts auditCLIOptions, out, errOut io.Writer) int {
	if out == nil {
		out = os.Stdout
	}
	if errOut == nil {
		errOut = os.Stderr
	}

	catalog, catErr := audit.ListRuleCatalog()
	if catErr != nil {
		if opts.Format == "json" {
			emitAuditJSONError(out, "", catErr.Error())
		} else {
			fmt.Fprintf(errOut, "Error: failed to load rule catalog: %v\n", catErr)
		}
		return 1
	}

	if opts.ListRules {
		return executeListRulesWithCatalog(catalog, opts.Format == "json", out)
	}

	if err := validateDisabledRuleIDs(opts.DisabledRules, catalog); err != nil {
		if opts.Format == "json" {
			emitAuditJSONError(out, "", err.Error())
		} else {
			fmt.Fprintf(errOut, "Error: %v\n", err)
		}
		return 1
	}

	auditOpts := audit.AuditOptions{
		FailOn:        opts.FailOn,
		DisabledRules: opts.DisabledRules,
		Timeout:       opts.Timeout,
	}

	sigCtx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()
	// Restore default signal disposition after the first signal so a second Ctrl-C terminates immediately.
	stopAfter := context.AfterFunc(sigCtx, stopSignals)
	defer stopAfter()

	scanStart := time.Now().UTC()
	targetReports := make([]*audit.AuditReport, 0, len(opts.Targets))
	for _, target := range opts.Targets {
		if sigCtx.Err() != nil {
			break
		}
		var rep *audit.AuditReport
		var err error
		if audit.IsRemoteTarget(target) {
			rep, err = audit.AuditRemoteTargetWithOptions(sigCtx, target, auditOpts)
		} else if audit.IsFileSchemeTarget(target) {
			err = fmt.Errorf("file:// URLs are not supported in remote sandbox mode; pass local path %q directly", strings.TrimPrefix(target, "file://"))
		} else {
			rep, err = audit.AuditDirectoryWithOptions(sigCtx, target, auditOpts)
		}
		if err != nil {
			safeTarget := audit.RedactRemoteURL(target)
			targetReports = append(targetReports, &audit.AuditReport{
				Target:          safeTarget,
				RootPath:        safeTarget,
				Verdict:         audit.VerdictError,
				FilesByLanguage: map[string]int{},
				Skills:          []audit.SkillReport{},
				Error:           audit.RedactRemoteURL(err.Error()),
			})
			continue
		}
		targetReports = append(targetReports, rep)
	}
	scanEnd := time.Now().UTC()

	runReport := audit.BuildAuditRunReport(targetReports, auditOpts)
	runReport.DurationMs = scanEnd.Sub(scanStart).Milliseconds()
	exitCode := computeExitCode(runReport)

	switch opts.Format {
	case "json":
		data, err := json.MarshalIndent(runReport, "", "  ")
		if err != nil {
			emitAuditJSONError(out, "", fmt.Sprintf("failed to encode json: %v", err))
			return 1
		}
		if _, wErr := out.Write(append(data, '\n')); wErr != nil {
			fmt.Fprintf(errOut, "Error: failed to write JSON output: %v\n", wErr)
			return 1
		}
		return exitCode

	case "sarif":
		if err := writeAuditSARIF(out, runReport, catalog, scanStart, scanEnd); err != nil {
			fmt.Fprintf(errOut, "Error: failed to encode SARIF: %v\n", err)
			return 1
		}
		return exitCode

	default:
		renderClusteredTextReport(out, errOut, runReport, exitCode)
		return exitCode
	}
}

func validateDisabledRuleIDs(disabled []string, catalog audit.RuleCatalogSummary) error {
	if len(disabled) == 0 {
		return nil
	}
	known := make(map[string]bool, len(catalog.ActiveRules))
	for _, r := range catalog.ActiveRules {
		known[r.ID] = true
	}
	var unknown []string
	seen := make(map[string]bool)
	for _, item := range disabled {
		for _, part := range strings.Split(item, ",") {
			id := strings.TrimSpace(part)
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			if !known[id] {
				unknown = append(unknown, id)
			}
		}
	}
	if len(unknown) > 0 {
		return fmt.Errorf("unknown rule ID(s) in --disable-rule: %s (run --list-rules to view valid IDs)", strings.Join(unknown, ", "))
	}
	return nil
}

func executeListRulesWithCatalog(summary audit.RuleCatalogSummary, jsonOut bool, out io.Writer) int {
	if jsonOut {
		data, err := json.MarshalIndent(summary, "", "  ")
		if err != nil {
			emitAuditJSONError(out, "", fmt.Sprintf("failed to encode json: %v", err))
			return 1
		}
		_, _ = out.Write(append(data, '\n'))
		return 0
	}

	bw := bufio.NewWriterSize(out, 16*1024)
	defer bw.Flush()

	fmt.Fprintf(bw, "Active Static Skill Audit Rules (%d rules):\n\n", len(summary.ActiveRules))
	w := tabwriter.NewWriter(bw, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "RULE ID\tSOURCE\tCATEGORY\tSEVERITY\tENGINE\tDESCRIPTION")
	for _, r := range summary.ActiveRules {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", r.ID, r.Source, r.Category, r.Severity, r.Engine, r.Description)
	}
	_ = w.Flush()

	fmt.Fprintln(bw)
	fmt.Fprintln(bw, "Intentionally Excluded Policy Packs & Rules:")
	w2 := tabwriter.NewWriter(bw, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w2, "ID\tNAME\tREASON")
	for _, ex := range summary.ExcludedCategories {
		fmt.Fprintf(w2, "%s\t%s\t%s\n", ex.ID, ex.Name, ex.Reason)
	}
	_ = w2.Flush()
	fmt.Fprintln(bw)
	fmt.Fprintln(bw, audit.EpistemicDisclaimer)
	return 0
}

func computeExitCode(run *audit.AuditRunReport) int {
	if run == nil {
		return 1
	}
	failRank := audit.SeverityRank(run.FailOn)
	hasErrorOrIncomplete := false
	for _, t := range run.Targets {
		if t == nil {
			hasErrorOrIncomplete = true
			continue
		}
		if t.Verdict == audit.VerdictFailed {
			return 2
		}
		for _, iss := range t.Issues {
			if audit.SeverityRank(iss.Severity) >= failRank {
				return 2
			}
		}
		if t.Verdict == audit.VerdictError || t.Verdict == audit.VerdictIncomplete || t.Error != "" || t.HasUnscannedFiles() {
			hasErrorOrIncomplete = true
		}
	}
	if hasErrorOrIncomplete || run.Verdict == audit.VerdictError || run.Verdict == audit.VerdictIncomplete {
		return 1
	}
	return 0
}

func renderClusteredTextReport(out, errOut io.Writer, run *audit.AuditRunReport, exitCode int) {
	bw := bufio.NewWriterSize(out, 32*1024)
	defer bw.Flush()

	if len(run.DisabledRules) > 0 {
		fmt.Fprintf(bw, "Caller-disabled rules: %s\n", sanitizeTerminalText(strings.Join(run.DisabledRules, ", ")))
	}

	for _, t := range run.Targets {
		if t == nil {
			continue
		}
		safeTarget := sanitizeTerminalText(t.Target)
		if t.Error != "" {
			fmt.Fprintf(errOut, "Scanning skill target: %s\n", safeTarget)
			fmt.Fprintf(errOut, "Error: Audit scan failed: %s\n", sanitizeTerminalText(t.Error))
			continue
		}

		fmt.Fprintf(bw, "Scanning skill target: %s\n", safeTarget)
		fileWord := "files"
		if t.ScannedFilesCount == 1 {
			fileWord = "file"
		}
		fmt.Fprintf(bw, "Scanned %d %s across %s (%d skill cluster(s)).\n",
			t.ScannedFilesCount, fileWord, t.FormatLanguageBreakdown(), len(t.Skills))
		if len(t.SkippedLockfiles) > 0 {
			fmt.Fprintf(bw, "Skipped lockfiles (recorded): %s\n", sanitizeTerminalText(strings.Join(t.SkippedLockfiles, ", ")))
		}

		for _, sk := range t.Skills {
			manifestSuffix := ""
			if sk.Manifest != "" {
				manifestSuffix = fmt.Sprintf(" [%s]", sanitizeTerminalText(sk.Manifest))
			}
			fmt.Fprintf(bw, "\n  [SKILL: %s]%s — %s (%d files scanned, %d findings, %d unscanned)\n",
				sanitizeTerminalText(sk.Name), manifestSuffix, sk.Verdict, sk.ScannedFilesCount, len(sk.Issues), len(sk.UnscannedFiles))

			for _, iss := range sk.Issues {
				sev := strings.ToUpper(iss.Severity)
				lineRange := fmt.Sprintf("%d", iss.LineNum)
				if iss.EndLineNum > iss.LineNum {
					lineRange = fmt.Sprintf("%d-%d", iss.LineNum, iss.EndLineNum)
				}
				fmt.Fprintf(bw, "    [ALERT: %s] (%s) %s in %s:%s\n",
					sev, iss.RuleID, sanitizeTerminalText(iss.Reason), sanitizeTerminalText(iss.FilePath), lineRange)
				if iss.Code != "" {
					fmt.Fprintf(bw, "      ↳ Matched: '%s'\n", sanitizeTerminalText(iss.Code))
				}
			}

			for _, uf := range sk.UnscannedFiles {
				fmt.Fprintf(bw, "    [UNSCANNED] %s (%s)\n", sanitizeTerminalText(uf.FilePath), sanitizeTerminalText(uf.Reason))
			}
		}
	}

	fmt.Fprintln(bw)
	fmt.Fprintf(bw, "Disclaimer: %s\n", run.Disclaimer)

	switch run.Verdict {
	case audit.VerdictPassed:
		fmt.Fprintf(bw, "Audit Result: PASSED (No findings matched active static rules >= %s; %d/%d skills clean)\n",
			run.FailOn, run.Summary.SkillsPassed, run.Summary.SkillsTotal)
	case audit.VerdictPassedPartial:
		fmt.Fprintf(bw, "Audit Result: PASSED_PARTIAL (No findings >= %s, but %d rule(s) disabled by caller: %s)\n",
			run.FailOn, len(run.DisabledRules), sanitizeTerminalText(strings.Join(run.DisabledRules, ", ")))
	case audit.VerdictFailed:
		fmt.Fprintf(bw, "Audit Result: FAILED (%d findings across %d failed skill(s); fail-on: %s)\n",
			run.Summary.IssuesTotal, run.Summary.SkillsFailed, run.FailOn)
	case audit.VerdictIncomplete:
		if run.Summary.TargetsErrored > 0 && run.Summary.UnscannedFilesTotal > 0 {
			fmt.Fprintf(bw, "Audit Result: INCOMPLETE (%d target error(s), %d unscanned file(s) prevented full static inspection)\n",
				run.Summary.TargetsErrored, run.Summary.UnscannedFilesTotal)
		} else if run.Summary.TargetsErrored > 0 {
			fmt.Fprintf(bw, "Audit Result: INCOMPLETE (%d target(s) failed to scan; partial results reported)\n",
				run.Summary.TargetsErrored)
		} else {
			fmt.Fprintf(bw, "Audit Result: INCOMPLETE (%d unscanned file(s) prevented full static inspection)\n",
				run.Summary.UnscannedFilesTotal)
		}
	default:
		fmt.Fprintln(bw, "Audit Result: ERROR (Scan aborted)")
	}
	fmt.Fprintf(bw, "Exit Code: %d\n", exitCode)
}

func sanitizeTerminalText(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f || s[i] >= utf8.RuneSelf {
			goto slow
		}
	}
	return s

slow:
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			fmt.Fprintf(&b, "\\x%02x", r)
		case r == 0x200B, r == 0x200C, r == 0x200D, r == 0x2060, r == 0xFEFF,
			(r >= 0x202A && r <= 0x202E), (r >= 0x2066 && r <= 0x2069), r == 0x061C,
			(r >= 0xE0000 && r <= 0xE007F):
			fmt.Fprintf(&b, "\\U%04X", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
