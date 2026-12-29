package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/filter/audit"
	"github.com/FaradAiLab/FaradAiWire/internal/guard"
	"github.com/FaradAiLab/FaradAiWire/internal/metrics"
)

const (
	skillAuditMaxActive        = 4
	skillAuditMaxWaiting       = 8
	skillAuditWaitTimeout      = 2 * time.Second
	skillAuditBodyReadDeadline = 15 * time.Second
	skillAuditMaxJSONWireBytes = 4 << 20 // 4 MiB
	skillAuditDefaultTimeoutS  = 30
	skillAuditMaxTimeoutS      = 60
	skillAuditMaxFilenameLen   = 128
)

// skillAuditGate bounds concurrent active scans and waiting callers without unbounded goroutine queuing.
type skillAuditGate struct {
	sem     chan struct{}
	waiting atomic.Int32
	maxWait int32
}

func newSkillAuditGate(maxActive, maxWaiting int) *skillAuditGate {
	return &skillAuditGate{
		sem:     make(chan struct{}, maxActive),
		maxWait: int32(maxWaiting),
	}
}

func (g *skillAuditGate) Acquire(ctx context.Context, waitTimeout time.Duration) (func(), bool) {
	if g == nil {
		return func() {}, true
	}
	// Fast path: non-blocking acquire.
	select {
	case g.sem <- struct{}{}:
		return func() { <-g.sem }, true
	default:
	}

	// Reject immediately when the bounded waiter queue is full.
	if g.waiting.Add(1) > g.maxWait {
		g.waiting.Add(-1)
		return nil, false
	}
	defer g.waiting.Add(-1)

	timer := time.NewTimer(waitTimeout)
	defer timer.Stop()

	select {
	case g.sem <- struct{}{}:
		return func() { <-g.sem }, true
	case <-timer.C:
		return nil, false
	case <-ctx.Done():
		return nil, false
	}
}

// SkillAuditCapabilities advertises runtime scanning capabilities of this FaradAiWire instance.
type SkillAuditCapabilities struct {
	RemoteGit        bool   `json:"remote_git"`
	EncryptedZip     bool   `json:"encrypted_zip"`
	AIGuardAvailable bool   `json:"ai_guard_available"`
	AIGuardModel     string `json:"ai_guard_model,omitempty"`
}

// SkillAuditRuleCatalogResponse extends audit.RuleCatalogSummary with runtime capabilities.
type SkillAuditRuleCatalogResponse struct {
	audit.RuleCatalogSummary
	Capabilities SkillAuditCapabilities `json:"capabilities"`
}

type skillAuditJSONRequest struct {
	URL            string                   `json:"url,omitempty"`
	Files          []audit.InlineUploadFile `json:"files,omitempty"`
	FailOn         string                   `json:"fail_on,omitempty"`
	DisabledRules  []string                 `json:"disabled_rules,omitempty"`
	TimeoutSeconds *int                     `json:"timeout_seconds,omitempty"`
	EnableL1       *bool                    `json:"enable_l1,omitempty"`
	EnableL2       *bool                    `json:"enable_l2,omitempty"`
}

func (a *AdminServer) skillAuditGuardState() (guard.Manager, bool, string) {
	mgr := a.getGuardManager()
	if mgr == nil || !mgr.IsRunning() {
		return nil, false, ""
	}
	st := mgr.Status()
	if !st.Running {
		return nil, false, ""
	}
	health := strings.ToUpper(strings.TrimSpace(st.HealthStatus))
	if health == "FAILED" || health == "STOPPED" {
		return nil, false, ""
	}
	return mgr, true, strings.TrimSpace(st.ModelID)
}

func (a *AdminServer) resolveSkillAuditLayers(reqEnableL1, reqEnableL2 *bool) (enableL1, enableL2 bool, mgr guard.Manager, err error) {
	guardMgr, aiGuardAvail, _ := a.skillAuditGuardState()
	enableL1 = true
	if reqEnableL1 != nil {
		enableL1 = *reqEnableL1
	}
	enableL2 = aiGuardAvail
	if reqEnableL2 != nil {
		enableL2 = *reqEnableL2
	}
	if !enableL1 && !enableL2 {
		return false, false, nil, audit.ErrInvalidDetectionLayers
	}
	if !aiGuardAvail {
		guardMgr = nil
	}
	return enableL1, enableL2, guardMgr, nil
}

func parseOptionalBoolQueryParam(q url.Values, key string) (*bool, error) {
	vals := q[key]
	if len(vals) == 0 {
		return nil, nil
	}
	var parsed *bool
	for _, raw := range vals {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		var v bool
		switch strings.ToLower(trimmed) {
		case "true":
			v = true
		case "false":
			v = false
		default:
			return nil, errors.New(key + " must be 'true' or 'false'")
		}
		if parsed != nil && *parsed != v {
			return nil, errors.New(key + " must not have conflicting duplicate values")
		}
		parsed = audit.BoolPtr(v)
	}
	return parsed, nil
}

func (a *AdminServer) skillAuditMetrics() *metrics.Registry {
	if a != nil && a.metrics != nil {
		return a.metrics
	}
	return metrics.Default()
}

func (a *AdminServer) handleGetSkillAuditRules(w http.ResponseWriter, r *http.Request) {
	catalog, err := audit.ListRuleCatalog()
	if err != nil {
		slog.ErrorContext(r.Context(), "failed to load skill audit rule catalog", "error", err)
		writeError(w, http.StatusInternalServerError, "SKILL_AUDIT_CATALOG_ERROR", "Failed to load skill audit rule catalog")
		return
	}
	_, aiGuardAvail, aiGuardModel := a.skillAuditGuardState()
	writeJSON(w, http.StatusOK, SkillAuditRuleCatalogResponse{
		RuleCatalogSummary: catalog,
		Capabilities: SkillAuditCapabilities{
			RemoteGit:        audit.IsGitAvailable(),
			EncryptedZip:     false,
			AIGuardAvailable: aiGuardAvail,
			AIGuardModel:     aiGuardModel,
		},
	})
}

func (a *AdminServer) acquireSkillAuditSlot(w http.ResponseWriter, r *http.Request) (func(), bool) {
	release, ok := a.skillAuditGate.Acquire(r.Context(), skillAuditWaitTimeout)
	if !ok {
		if r.Context().Err() != nil {
			return nil, false
		}
		a.skillAuditMetrics().IncSkillAuditBusy()
		w.Header().Set("Retry-After", "2")
		writeError(w, http.StatusServiceUnavailable, "SKILL_AUDIT_BUSY", "Skill audit capacity reached; retry shortly")
		return nil, false
	}
	return release, true
}

func setBodyReadDeadline(w http.ResponseWriter, d time.Duration) func() {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(d))
	return func() {
		_ = rc.SetReadDeadline(time.Time{})
	}
}

func isTimeoutNetError(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func checkMediaType(r *http.Request, want string) bool {
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(ct)
	return err == nil && strings.EqualFold(mt, want)
}

func sanitizeArchiveFilename(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "uploaded-archive.zip"
	}
	// Split on both forward and backward slashes and keep only final segment.
	lastSep := strings.LastIndexAny(trimmed, "/\\")
	if lastSep >= 0 {
		trimmed = trimmed[lastSep+1:]
	}
	var b strings.Builder
	b.Grow(len(trimmed))
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c >= 0x20 && c <= 0x7E && c != '/' && c != '\\' {
			b.WriteByte(c)
		}
	}
	clean := strings.TrimSpace(b.String())
	if len(clean) > skillAuditMaxFilenameLen {
		clean = strings.TrimSpace(clean[:skillAuditMaxFilenameLen])
	}
	if clean == "" || clean == "." || clean == ".." {
		return "uploaded-archive.zip"
	}
	withoutExt := strings.TrimSuffix(strings.ToLower(clean), ".zip")
	if strings.Trim(withoutExt, ". ") == "" {
		return "uploaded-archive.zip"
	}
	return clean
}

func parseTimeoutSecondsValue(val int) (time.Duration, error) {
	if val <= 0 || val > skillAuditMaxTimeoutS {
		return 0, errors.New("timeout_seconds must be between 1 and 60")
	}
	return time.Duration(val) * time.Second, nil
}

func validateSkillAuditOpts(failOnRaw string, disabled []string, timeout time.Duration) (audit.AuditOptions, error) {
	failOn := audit.SeverityHigh
	if strings.TrimSpace(failOnRaw) != "" {
		parsed, err := audit.ParseSeverity(failOnRaw)
		if err != nil {
			return audit.AuditOptions{}, err
		}
		failOn = parsed
	}
	if len(disabled) > 0 {
		catalog, err := audit.ListRuleCatalog()
		if err != nil {
			return audit.AuditOptions{}, err
		}
		if err := audit.ValidateDisabledRuleIDs(disabled, catalog); err != nil {
			return audit.AuditOptions{}, err
		}
	}
	return audit.AuditOptions{
		FailOn:        failOn,
		DisabledRules: disabled,
		Timeout:       timeout,
	}, nil
}

func (a *AdminServer) observeAndLogSkillAudit(r *http.Request, inputType, resourceID string, run *audit.AuditRunReport, startedAt time.Time) {
	reg := a.skillAuditMetrics()
	reg.ObserveSkillAudit(inputType, string(run.Verdict), time.Since(startedAt))
	reg.ObserveSkillAuditL2(string(run.L2GuardStatus), time.Duration(run.L2DurationMs)*time.Millisecond)
	reason := ""
	switch {
	case run.L2GuardStatus == audit.L2GuardStatusUnavailable:
		reason = "l2_unavailable"
	case run.L2Truncated:
		reason = "l2_truncated"
	}
	a.emitSkillAuditLog(r, inputType, resourceID, run, "completed", reason)
}

func (a *AdminServer) emitSkillAuditLog(r *http.Request, inputType, resourceID string, run *audit.AuditRunReport, outcome, reason string) {
	meta := map[string]any{
		"input_type": inputType,
	}
	if run != nil {
		meta["verdict"] = string(run.Verdict)
		meta["skills_total"] = run.Summary.SkillsTotal
		meta["issues_total"] = run.Summary.IssuesTotal
		meta["duration_ms"] = run.DurationMs
		meta["l1_duration_ms"] = run.L1DurationMs
		meta["l2_duration_ms"] = run.L2DurationMs
		meta["l2_guard_status"] = string(run.L2GuardStatus)
		meta["l2_truncated"] = run.L2Truncated
		meta["unscanned_files_total"] = run.Summary.UnscannedFilesTotal
	}
	a.logSecurityAudit(r, "skill_audit", "skill_audit", "skill_target", audit.RedactRemoteURL(resourceID), outcome, reason, meta)
}

func (a *AdminServer) writeSkillAuditErr(w http.ResponseWriter, r *http.Request, inputType, resourceID string, startedAt time.Time, err error) {
	dur := time.Since(startedAt)
	var maxBytesErr *http.MaxBytesError
	switch {
	case errors.As(err, &maxBytesErr), errors.Is(err, audit.ErrArchiveTooLarge):
		a.skillAuditMetrics().ObserveSkillAudit(inputType, "REJECTED", dur)
		a.emitSkillAuditLog(r, inputType, resourceID, nil, "denied", "payload_too_large")
		writeError(w, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "Uploaded payload exceeds maximum allowed size")
	case errors.Is(err, audit.ErrArchiveUncompressedLimit):
		a.skillAuditMetrics().ObserveSkillAudit(inputType, "REJECTED", dur)
		a.emitSkillAuditLog(r, inputType, resourceID, nil, "denied", "archive_uncompressed_limit")
		writeError(w, http.StatusRequestEntityTooLarge, "ARCHIVE_UNCOMPRESSED_LIMIT", "Archive decompressed content exceeds maximum allowed size (25 MiB)")
	case errors.Is(err, audit.ErrFileTooLarge):
		a.skillAuditMetrics().ObserveSkillAudit(inputType, "REJECTED", dur)
		a.emitSkillAuditLog(r, inputType, resourceID, nil, "denied", "file_too_large")
		writeError(w, http.StatusRequestEntityTooLarge, "FILE_TOO_LARGE", "Uploaded file exceeds maximum allowed size (2 MiB)")
	case errors.Is(err, audit.ErrRemoteTooLarge):
		a.skillAuditMetrics().ObserveSkillAudit(inputType, "REJECTED", dur)
		a.emitSkillAuditLog(r, inputType, resourceID, nil, "denied", "remote_too_large")
		writeError(w, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "Remote repository exceeds maximum allowed download size (25 MiB)")
	case errors.Is(err, audit.ErrEncryptedArchive):
		a.skillAuditMetrics().ObserveSkillAudit(inputType, "REJECTED", dur)
		a.emitSkillAuditLog(r, inputType, resourceID, nil, "denied", "encrypted_archive_unsupported")
		writeError(w, http.StatusUnprocessableEntity, "ENCRYPTED_ARCHIVE_UNSUPPORTED", err.Error())
	case errors.Is(err, audit.ErrUnsupportedCompression):
		a.skillAuditMetrics().ObserveSkillAudit(inputType, "REJECTED", dur)
		a.emitSkillAuditLog(r, inputType, resourceID, nil, "denied", "unsupported_archive_compression")
		writeError(w, http.StatusUnprocessableEntity, "UNSUPPORTED_ARCHIVE_COMPRESSION", err.Error())
	case errors.Is(err, audit.ErrArchiveFileCountLimit):
		a.skillAuditMetrics().ObserveSkillAudit(inputType, "REJECTED", dur)
		a.emitSkillAuditLog(r, inputType, resourceID, nil, "denied", "archive_file_count_limit")
		writeError(w, http.StatusBadRequest, "ARCHIVE_FILE_COUNT_LIMIT", "Archive or inline upload exceeds maximum allowed entry count")
	case errors.Is(err, audit.ErrEmptyArchive):
		a.skillAuditMetrics().ObserveSkillAudit(inputType, "REJECTED", dur)
		a.emitSkillAuditLog(r, inputType, resourceID, nil, "denied", "empty_archive")
		writeError(w, http.StatusBadRequest, "EMPTY_ARCHIVE", "Upload contains no regular files to audit")
	case errors.Is(err, audit.ErrInvalidArchivePath):
		a.skillAuditMetrics().ObserveSkillAudit(inputType, "REJECTED", dur)
		a.emitSkillAuditLog(r, inputType, resourceID, nil, "denied", "invalid_archive_path")
		writeError(w, http.StatusBadRequest, "INVALID_ARCHIVE_PATH", "Upload contains an invalid, unsafe, or colliding file path")
	case errors.Is(err, audit.ErrInvalidRuleID):
		a.skillAuditMetrics().ObserveSkillAudit(inputType, "REJECTED", dur)
		a.emitSkillAuditLog(r, inputType, resourceID, nil, "denied", "invalid_rule_id")
		writeError(w, http.StatusBadRequest, "INVALID_RULE_ID", err.Error())
	case errors.Is(err, audit.ErrUnsupportedURLScheme):
		a.skillAuditMetrics().ObserveSkillAudit(inputType, "REJECTED", dur)
		a.emitSkillAuditLog(r, inputType, resourceID, nil, "denied", "unsupported_url_scheme")
		writeError(w, http.StatusBadRequest, "UNSUPPORTED_URL_SCHEME", err.Error())
	case errors.Is(err, audit.ErrInvalidRemoteURL):
		a.skillAuditMetrics().ObserveSkillAudit(inputType, "REJECTED", dur)
		a.emitSkillAuditLog(r, inputType, resourceID, nil, "denied", "invalid_url")
		writeError(w, http.StatusBadRequest, "INVALID_URL", "Invalid remote repository URL")
	case errors.Is(err, audit.ErrSSRFBlocked):
		a.skillAuditMetrics().ObserveSkillAudit(inputType, "REJECTED", dur)
		slog.WarnContext(r.Context(), "skill audit remote URL blocked by SSRF protection", "input_type", inputType, "target", audit.RedactRemoteURL(resourceID))
		a.emitSkillAuditLog(r, inputType, resourceID, nil, "denied", "ssrf_blocked")
		writeError(w, http.StatusForbidden, "SSRF_BLOCKED", "Remote URL blocked by SSRF protection")
	case errors.Is(err, audit.ErrRemoteAuditUnavailable):
		a.skillAuditMetrics().ObserveSkillAudit(inputType, "ERROR", dur)
		a.emitSkillAuditLog(r, inputType, resourceID, nil, "error", "remote_audit_unavailable")
		writeError(w, http.StatusNotImplemented, "REMOTE_AUDIT_UNAVAILABLE", "git is not available in this container image; upload a .zip archive or inline files instead")
	case errors.Is(err, context.DeadlineExceeded):
		a.skillAuditMetrics().ObserveSkillAudit(inputType, "ERROR", dur)
		slog.WarnContext(r.Context(), "skill audit timed out", "input_type", inputType, "duration_ms", dur.Milliseconds())
		a.emitSkillAuditLog(r, inputType, resourceID, nil, "error", "audit_timeout")
		writeError(w, http.StatusGatewayTimeout, "AUDIT_TIMEOUT", "Skill audit exceeded the configured timeout")
	case errors.Is(err, context.Canceled):
		return
	default:
		a.skillAuditMetrics().ObserveSkillAudit(inputType, "ERROR", dur)
		slog.ErrorContext(r.Context(), "skill audit internal error", "input_type", inputType, "error", audit.RedactCredentialsInText(err.Error()))
		a.emitSkillAuditLog(r, inputType, resourceID, nil, "error", "audit_failed")
		writeError(w, http.StatusInternalServerError, "SKILL_AUDIT_FAILED", "Skill audit failed due to an internal error")
	}
}

func (a *AdminServer) handlePostSkillAudit(w http.ResponseWriter, r *http.Request) {
	startedAt := time.Now()
	if !checkMediaType(r, "application/json") {
		writeError(w, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/json")
		return
	}

	release, ok := a.acquireSkillAuditSlot(w, r)
	if !ok {
		return
	}
	defer release()

	clearDeadline := setBodyReadDeadline(w, skillAuditBodyReadDeadline)
	r.Body = http.MaxBytesReader(w, r.Body, skillAuditMaxJSONWireBytes)
	rawBody, readErr := io.ReadAll(r.Body)
	clearDeadline()
	if readErr != nil {
		if isTimeoutNetError(readErr) {
			writeError(w, http.StatusRequestTimeout, "REQUEST_TIMEOUT", "Request body read timed out")
			return
		}
		var maxBytesErr *http.MaxBytesError
		if errors.As(readErr, &maxBytesErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "JSON payload exceeds maximum allowed size (4 MiB)")
			return
		}
		writeError(w, http.StatusBadRequest, "INVALID_JSON", "Failed to read JSON request body")
		return
	}

	dec := json.NewDecoder(bytes.NewReader(rawBody))
	dec.DisallowUnknownFields()
	var req skillAuditJSONRequest
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", "Malformed JSON request payload")
		return
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", "Request body must contain a single JSON object")
		return
	}

	urlVal := strings.TrimSpace(req.URL)
	hasURL := urlVal != ""
	hasFiles := req.Files != nil
	if hasURL == hasFiles {
		writeError(w, http.StatusBadRequest, "INVALID_TARGET", "Provide exactly one of 'url' or 'files'")
		return
	}
	if hasFiles && len(req.Files) == 0 {
		writeError(w, http.StatusBadRequest, "EMPTY_ARCHIVE", "files[] must contain at least one file")
		return
	}

	timeout := skillAuditDefaultTimeoutS * time.Second
	if req.TimeoutSeconds != nil {
		parsedTimeout, err := parseTimeoutSecondsValue(*req.TimeoutSeconds)
		if err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_TIMEOUT", err.Error())
			return
		}
		timeout = parsedTimeout
	}

	enableL1, enableL2, guardMgr, layerErr := a.resolveSkillAuditLayers(req.EnableL1, req.EnableL2)
	if layerErr != nil {
		writeError(w, http.StatusBadRequest, "INVALID_DETECTION_LAYERS", layerErr.Error())
		return
	}

	opts, err := validateSkillAuditOpts(req.FailOn, req.DisabledRules, timeout)
	if err != nil {
		if errors.Is(err, audit.ErrInvalidRuleID) {
			writeError(w, http.StatusBadRequest, "INVALID_RULE_ID", err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, "INVALID_FAIL_ON", err.Error())
		return
	}
	opts.EnableL1 = audit.BoolPtr(enableL1)
	opts.EnableL2 = audit.BoolPtr(enableL2)
	opts.GuardManager = guardMgr

	scanCtx, cancel := context.WithTimeout(r.Context(), opts.Timeout)
	defer cancel()

	if hasURL {
		redactedURL := audit.RedactRemoteURL(urlVal)
		report, scanErr := audit.AuditRemoteHTTPTargetWithOptions(scanCtx, urlVal, opts)
		if scanErr != nil {
			if errors.Is(scanErr, audit.ErrRemoteAuditUnavailable) ||
				errors.Is(scanErr, audit.ErrUnsupportedURLScheme) ||
				errors.Is(scanErr, audit.ErrInvalidRemoteURL) ||
				errors.Is(scanErr, audit.ErrSSRFBlocked) ||
				errors.Is(scanErr, audit.ErrRemoteTooLarge) ||
				errors.Is(scanErr, context.DeadlineExceeded) ||
				errors.Is(scanErr, context.Canceled) {
				a.writeSkillAuditErr(w, r, "url", redactedURL, startedAt, scanErr)
				return
			}
			// Completed remote failure (e.g., 404/auth failure) returns 200 OK with VerdictError.
			errReport := audit.NewErrorAuditReport(redactedURL, audit.RedactCredentialsInText(scanErr.Error()), opts)
			run := audit.BuildAuditRunReport([]*audit.AuditReport{errReport}, opts)
			reg := a.skillAuditMetrics()
			reg.ObserveSkillAudit("url", string(run.Verdict), time.Since(startedAt))
			reg.ObserveSkillAuditL2(string(run.L2GuardStatus), time.Duration(run.L2DurationMs)*time.Millisecond)
			a.emitSkillAuditLog(r, "url", redactedURL, run, "error", "remote_fetch_error")
			writeJSON(w, http.StatusOK, run)
			return
		}

		run := audit.BuildAuditRunReport([]*audit.AuditReport{report}, opts)
		a.observeAndLogSkillAudit(r, "url", redactedURL, run, startedAt)
		writeJSON(w, http.StatusOK, run)
		return
	}

	stageDir, cleanup, err := audit.StageInlineFiles(scanCtx, req.Files)
	if err != nil {
		a.writeSkillAuditErr(w, r, "files", "inline-files", startedAt, err)
		return
	}
	defer cleanup()

	report, err := audit.AuditUploadedDir(scanCtx, stageDir, "inline-files", opts)
	if err != nil {
		a.writeSkillAuditErr(w, r, "files", "inline-files", startedAt, err)
		return
	}
	run := audit.BuildAuditRunReport([]*audit.AuditReport{report}, opts)
	a.observeAndLogSkillAudit(r, "files", "inline-files", run, startedAt)
	writeJSON(w, http.StatusOK, run)
}

func (a *AdminServer) handlePostSkillAuditArchive(w http.ResponseWriter, r *http.Request) {
	startedAt := time.Now()
	if !checkMediaType(r, "application/zip") {
		writeError(w, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/zip")
		return
	}

	release, ok := a.acquireSkillAuditSlot(w, r)
	if !ok {
		return
	}
	defer release()

	q := r.URL.Query()
	timeout := skillAuditDefaultTimeoutS * time.Second
	if rawTimeout := strings.TrimSpace(q.Get("timeout_seconds")); rawTimeout != "" {
		val, err := strconv.Atoi(rawTimeout)
		if err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_TIMEOUT", "timeout_seconds must be an integer between 1 and 60")
			return
		}
		parsedTimeout, err := parseTimeoutSecondsValue(val)
		if err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_TIMEOUT", err.Error())
			return
		}
		timeout = parsedTimeout
	}

	reqEnableL1, err := parseOptionalBoolQueryParam(q, "enable_l1")
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_DETECTION_LAYERS", err.Error())
		return
	}
	reqEnableL2, err := parseOptionalBoolQueryParam(q, "enable_l2")
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_DETECTION_LAYERS", err.Error())
		return
	}
	enableL1, enableL2, guardMgr, layerErr := a.resolveSkillAuditLayers(reqEnableL1, reqEnableL2)
	if layerErr != nil {
		writeError(w, http.StatusBadRequest, "INVALID_DETECTION_LAYERS", layerErr.Error())
		return
	}

	opts, err := validateSkillAuditOpts(q.Get("fail_on"), q["disable_rule"], timeout)
	if err != nil {
		if errors.Is(err, audit.ErrInvalidRuleID) {
			writeError(w, http.StatusBadRequest, "INVALID_RULE_ID", err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, "INVALID_FAIL_ON", err.Error())
		return
	}
	opts.EnableL1 = audit.BoolPtr(enableL1)
	opts.EnableL2 = audit.BoolPtr(enableL2)
	opts.GuardManager = guardMgr

	displayName := sanitizeArchiveFilename(r.Header.Get("X-Archive-Filename"))

	clearDeadline := setBodyReadDeadline(w, skillAuditBodyReadDeadline)
	boundedBody := http.MaxBytesReader(w, r.Body, audit.MaxArchiveCompressedBytes)
	scanCtx, cancel := context.WithTimeout(r.Context(), opts.Timeout)
	defer cancel()

	extractDir, cleanup, err := audit.ExtractUploadArchive(
		scanCtx,
		boundedBody,
		audit.MaxArchiveCompressedBytes,
		audit.MaxArchiveUncompressedBytes,
		audit.MaxArchiveEntries,
	)
	clearDeadline()
	if err != nil {
		if isTimeoutNetError(err) {
			a.skillAuditMetrics().ObserveSkillAudit("archive", "REJECTED", time.Since(startedAt))
			writeError(w, http.StatusRequestTimeout, "REQUEST_TIMEOUT", "Archive upload timed out")
			return
		}
		a.writeSkillAuditErr(w, r, "archive", displayName, startedAt, err)
		return
	}
	defer cleanup()

	report, err := audit.AuditUploadedDir(scanCtx, extractDir, displayName, opts)
	if err != nil {
		a.writeSkillAuditErr(w, r, "archive", displayName, startedAt, err)
		return
	}

	run := audit.BuildAuditRunReport([]*audit.AuditReport{report}, opts)
	a.observeAndLogSkillAudit(r, "archive", displayName, run, startedAt)
	writeJSON(w, http.StatusOK, run)
}
