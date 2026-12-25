package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/FaradAiLab/FaradAiWire/internal/pathguard"
	"github.com/FaradAiLab/FaradAiWire/internal/protocol"
	"github.com/FaradAiLab/FaradAiWire/internal/revision"
)

func (a *AdminServer) requireRevisionServices(w http.ResponseWriter) (*revision.Manager, *revision.PromotionGate, bool) {
	if a.revisionManager == nil {
		writeError(w, http.StatusServiceUnavailable, "REVISION_UNAVAILABLE", "Tool Source revision registry is not configured")
		return nil, nil, false
	}
	return a.revisionManager, a.promotionGate, true
}

func requireValidRevisionParams(w http.ResponseWriter, r *http.Request, requireRev bool) (protoID, revID string, ok bool) {
	protoID = strings.TrimSpace(r.PathValue("id"))
	if err := pathguard.ValidateSafeIdentifier(protoID); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_IDENTIFIER", "Invalid protocol id: "+err.Error())
		return "", "", false
	}
	if requireRev {
		revID = strings.TrimSpace(r.PathValue("rev"))
		if err := pathguard.ValidateSafeIdentifier(revID); err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_IDENTIFIER", "Invalid revision id: "+err.Error())
			return "", "", false
		}
	}
	return protoID, revID, true
}

func (a *AdminServer) enforceStdioAllowedForProtocol(w http.ResponseWriter, p *protocol.Protocol) bool {
	if p == nil || !strings.EqualFold(p.Type, "stdio") {
		return true
	}
	cfg := a.Config()
	if cfg != nil && !cfg.IsStdioAllowed() {
		writeError(w, http.StatusBadRequest, "STDIO_DISABLED", "Local stdio Tool Source staging and discovery are disabled when allow_stdio=false (Containerized Security Gateway mode)")
		return false
	}
	return true
}

func (a *AdminServer) lookupProtocolOrError(w http.ResponseWriter, id string) (*protocol.Protocol, bool) {
	if a.protocolStore == nil {
		writeError(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE", "Protocol store is not configured")
		return nil, false
	}
	p, err := a.protocolStore.Get(id)
	if err != nil {
		if errors.Is(err, protocol.ErrProtocolNotFound) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Protocol '%s' not found", id))
			return nil, false
		}
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", fmt.Sprintf("Failed to load protocol '%s': %v", id, err))
		return nil, false
	}
	return p, true
}

// handleListProtocolRevisions (GET /admin/protocols/{id}/revisions)
func (a *AdminServer) handleListProtocolRevisions(w http.ResponseWriter, r *http.Request) {
	protoID, _, ok := requireValidRevisionParams(w, r, false)
	if !ok {
		return
	}
	mgr, _, ok := a.requireRevisionServices(w)
	if !ok {
		return
	}
	p, ok := a.lookupProtocolOrError(w, protoID)
	if !ok {
		return
	}

	revs, err := mgr.Store().ListRevisions(r.Context(), protoID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", fmt.Sprintf("Failed to list revisions: %v", err))
		return
	}
	if revs == nil {
		revs = []*revision.ToolSourceRevision{}
	}
	var warnings []string
	if strings.EqualFold(p.Type, "stdio") && p.PinnedVersion == "" {
		warnings = append(warnings, "UNPINNED_STDIO_SPEC: This stdio Tool Source has no pinned_version configured.")
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"tool_source_id":     protoID,
		"active_revision_id": p.ActiveRevisionID,
		"status":             p.Status,
		"pinned_version":     p.PinnedVersion,
		"revisions":          revs,
		"warnings":           warnings,
	})
}

// handleCheckProtocolUpdates (POST /admin/protocols/{id}/revisions/check)
func (a *AdminServer) handleCheckProtocolUpdates(w http.ResponseWriter, r *http.Request) {
	protoID, _, ok := requireValidRevisionParams(w, r, false)
	if !ok {
		return
	}
	p, ok := a.lookupProtocolOrError(w, protoID)
	if !ok {
		return
	}
	if !a.enforceStdioAllowedForProtocol(w, p) {
		return
	}
	if a.discoveryEngine == nil {
		writeError(w, http.StatusServiceUnavailable, "DISCOVERY_UNAVAILABLE", "Update discovery engine is not configured")
		return
	}

	res, err := a.discoveryEngine.CheckForUpdate(r.Context(), p)
	if err != nil {
		if errors.Is(err, revision.ErrStdioDisabled) {
			writeError(w, http.StatusBadRequest, "STDIO_DISABLED", err.Error())
			return
		}
		if errors.Is(err, revision.ErrFlappingCooldown) {
			writeError(w, http.StatusTooManyRequests, "FLAPPING_COOLDOWN", err.Error())
			return
		}
		writeError(w, http.StatusBadGateway, "DISCOVERY_FAILED", fmt.Sprintf("Update check failed: %v", err))
		return
	}

	a.logSecurityAudit(r, "revision_checked", "check", "tool_source", protoID, "allowed", "On-demand update check completed", map[string]any{
		"update_available": res.UpdateAvailable,
		"latest_version":   res.LatestVersion,
	})
	writeJSON(w, http.StatusOK, res)
}

// handleStageProtocolRevision (POST /admin/protocols/{id}/revisions/stage)
func (a *AdminServer) handleStageProtocolRevision(w http.ResponseWriter, r *http.Request) {
	protoID, _, ok := requireValidRevisionParams(w, r, false)
	if !ok {
		return
	}
	mgr, gate, ok := a.requireRevisionServices(w)
	if !ok {
		return
	}
	p, ok := a.lookupProtocolOrError(w, protoID)
	if !ok {
		return
	}
	if !a.enforceStdioAllowedForProtocol(w, p) {
		return
	}

	var payload struct {
		PinnedVersion   string            `json:"pinned_version,omitempty"`
		ProtocolVersion string            `json:"protocol_version,omitempty"`
		ToolsJSON       []json.RawMessage `json:"tools_json,omitempty"`
		Reason          string            `json:"reason,omitempty"`
	}
	if !decodeOptionalJSON(w, r, maxSmallAdminBodyBytes, &payload) {
		return
	}

	actor := a.resolveAdminActor(r)
	isStdio := strings.EqualFold(p.Type, "stdio")

	// Layer B zero-exec stdio staging flow when ArtifactStager is wired and caller didn't supply pre-probed tools_json.
	if isStdio && len(payload.ToolsJSON) == 0 && mgr.HasStager() {
		kind := "local"
		pkgName := ""
		regURL := ""
		binPath := p.Command
		if p.ArtifactSource != nil {
			if p.ArtifactSource.Kind != "" {
				kind = p.ArtifactSource.Kind
			}
			pkgName = p.ArtifactSource.PackageName
			regURL = p.ArtifactSource.RegistryURL
			if p.ArtifactSource.BinaryPath != "" {
				binPath = p.ArtifactSource.BinaryPath
			}
		}
		pinnedVer := strings.TrimSpace(payload.PinnedVersion)
		if pinnedVer == "" {
			pinnedVer = p.PinnedVersion
		}
		rev, phaseA, phaseB, err := mgr.StageStdioArtifact(r.Context(), revision.StageArtifactRequest{
			ToolSourceID:  protoID,
			ArtifactKind:  kind,
			PackageName:   pkgName,
			PinnedVersion: pinnedVer,
			RegistryURL:   regURL,
			BinaryPath:    binPath,
			ExtraArgs:     append([]string(nil), p.Args...),
		}, actor, payload.Reason)
		if err != nil {
			if errors.Is(err, revision.ErrDigestRevoked) {
				writeError(w, http.StatusConflict, "DIGEST_REVOKED", err.Error())
				return
			}
			writeError(w, http.StatusBadRequest, "STAGE_FAILED", err.Error())
			return
		}

		var eval *revision.GateEvaluation
		if gate != nil && rev.State != revision.StateAwaitingProbeAuth {
			var evalErr error
			eval, evalErr = gate.EvaluateRevision(r.Context(), protoID, rev.RevisionID, phaseA)
			if evalErr != nil {
				slog.WarnContext(r.Context(), "Promotion gate evaluation failed after stdio staging",
					slog.String("tool_source_id", protoID),
					slog.String("revision_id", rev.RevisionID),
					slog.String("error", evalErr.Error()),
				)
			}
			if refreshed, gErr := mgr.Store().GetRevision(r.Context(), protoID, rev.RevisionID); gErr == nil {
				rev = refreshed
			}
		}
		a.logSecurityAudit(r, "revision_staged", "stage", "tool_source_revision", protoID+"/"+rev.RevisionID, "allowed", "Staged stdio Tool Source revision via mcp-store", map[string]any{
			"revision_id":    rev.RevisionID,
			"pinned_version": rev.PinnedVersion,
			"state":          rev.State,
		})
		writeJSON(w, http.StatusCreated, map[string]interface{}{
			"revision":   rev,
			"phase_a":    phaseA,
			"phase_b":    phaseB,
			"evaluation": eval,
		})
		return
	}

	toolsJSON := payload.ToolsJSON
	protoVer := payload.ProtocolVersion
	if len(toolsJSON) == 0 && !isStdio && a.discoveryEngine != nil {
		if checkRes, cErr := a.discoveryEngine.CheckForUpdate(r.Context(), p); cErr == nil && checkRes != nil {
			toolsJSON = checkRes.DiscoveredTools
			if protoVer == "" {
				protoVer = checkRes.ProtocolVersion
			}
		}
	}

	kind := "remote"
	if isStdio {
		kind = "local"
		if p.ArtifactSource != nil && p.ArtifactSource.Kind != "" {
			kind = p.ArtifactSource.Kind
		}
	}
	rev, err := mgr.StageRevision(r.Context(), revision.StageRevisionInput{
		ToolSourceID:    protoID,
		ProtocolVersion: protoVer,
		ToolsJSON:       toolsJSON,
		ArtifactKind:    kind,
		PinnedVersion:   payload.PinnedVersion,
		ActorID:         actor,
		Reason:          payload.Reason,
	})
	if err != nil {
		if errors.Is(err, revision.ErrDigestRevoked) {
			writeError(w, http.StatusConflict, "DIGEST_REVOKED", err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, "STAGE_FAILED", err.Error())
		return
	}

	var eval *revision.GateEvaluation
	if gate != nil {
		var evalErr error
		eval, evalErr = gate.EvaluateRevision(r.Context(), protoID, rev.RevisionID, nil)
		if evalErr != nil {
			slog.WarnContext(r.Context(), "Promotion gate evaluation failed after staging",
				slog.String("tool_source_id", protoID),
				slog.String("revision_id", rev.RevisionID),
				slog.String("error", evalErr.Error()),
			)
		}
		if refreshed, gErr := mgr.Store().GetRevision(r.Context(), protoID, rev.RevisionID); gErr == nil {
			rev = refreshed
		}
	}

	a.logSecurityAudit(r, "revision_staged", "stage", "tool_source_revision", protoID+"/"+rev.RevisionID, "allowed", "Staged Tool Source revision", map[string]any{
		"revision_id":    rev.RevisionID,
		"pinned_version": rev.PinnedVersion,
	})
	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"revision":   rev,
		"evaluation": eval,
	})
}

// handleAuthorizeRevisionProbe (POST /admin/protocols/{id}/revisions/{rev}/authorize-probe)
func (a *AdminServer) handleAuthorizeRevisionProbe(w http.ResponseWriter, r *http.Request) {
	protoID, revID, ok := requireValidRevisionParams(w, r, true)
	if !ok {
		return
	}
	mgr, gate, ok := a.requireRevisionServices(w)
	if !ok {
		return
	}
	p, ok := a.lookupProtocolOrError(w, protoID)
	if !ok {
		return
	}
	if !a.enforceStdioAllowedForProtocol(w, p) {
		return
	}

	actor := a.resolveAdminActor(r)
	rev, phaseB, err := mgr.AuthorizeAndProbe(r.Context(), protoID, revID, actor)
	if err != nil {
		writeRevisionNotFoundOrConflict(w, err, "INVALID_STATE")
		return
	}
	var eval *revision.GateEvaluation
	if gate != nil {
		var evalErr error
		eval, evalErr = gate.EvaluateRevision(r.Context(), protoID, revID, nil)
		if evalErr != nil {
			slog.WarnContext(r.Context(), "Promotion gate evaluation failed after authorize-probe",
				slog.String("tool_source_id", protoID),
				slog.String("revision_id", revID),
				slog.String("error", evalErr.Error()),
			)
		}
	}
	a.logSecurityAudit(r, "revision_probe_authorized", "authorize_probe", "tool_source_revision", protoID+"/"+revID, "allowed", "Tier 2 unsandboxed probe authorized by operator", nil)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"revision":   rev,
		"phase_b":    phaseB,
		"evaluation": eval,
	})
}

// handleGetRevisionReport (GET /admin/protocols/{id}/revisions/{rev}/report)
func (a *AdminServer) handleGetRevisionReport(w http.ResponseWriter, r *http.Request) {
	protoID, revID, ok := requireValidRevisionParams(w, r, true)
	if !ok {
		return
	}
	mgr, _, ok := a.requireRevisionServices(w)
	if !ok {
		return
	}
	rev, err := mgr.Store().GetRevision(r.Context(), protoID, revID)
	if err != nil {
		if errors.Is(err, revision.ErrRevisionNotFound) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	reports, err := mgr.Store().ListScanReports(r.Context(), protoID, revID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	if reports == nil {
		reports = []revision.ScanReport{}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"revision": rev,
		"reports":  reports,
	})
}

// handleGetRevisionDiff (GET /admin/protocols/{id}/revisions/{rev}/diff)
func (a *AdminServer) handleGetRevisionDiff(w http.ResponseWriter, r *http.Request) {
	protoID, revID, ok := requireValidRevisionParams(w, r, true)
	if !ok {
		return
	}
	mgr, _, ok := a.requireRevisionServices(w)
	if !ok {
		return
	}
	staged, err := mgr.Store().GetRevision(r.Context(), protoID, revID)
	if err != nil {
		if errors.Is(err, revision.ErrRevisionNotFound) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	var activeTools []json.RawMessage
	activeID := ""
	if active, err := mgr.Store().GetActiveRevision(r.Context(), protoID); err == nil && active != nil {
		activeTools = active.ToolsJSON
		activeID = active.RevisionID
	}
	diff, err := revision.ComputeContractDiff(activeTools, staged.ToolsJSON)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DIFF_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"tool_source_id":     protoID,
		"active_revision_id": activeID,
		"target_revision_id": revID,
		"diff":               diff,
	})
}

// handlePromoteRevision (POST /admin/protocols/{id}/revisions/{rev}/promote)
func (a *AdminServer) handlePromoteRevision(w http.ResponseWriter, r *http.Request) {
	protoID, revID, ok := requireValidRevisionParams(w, r, true)
	if !ok {
		return
	}
	mgr, gate, ok := a.requireRevisionServices(w)
	if !ok {
		return
	}

	var payload struct {
		AcknowledgePartialScan bool   `json:"acknowledge_partial_scan"`
		Reason                 string `json:"reason,omitempty"`
	}
	if !decodeOptionalJSON(w, r, maxSmallAdminBodyBytes, &payload) {
		return
	}

	actor := a.resolveAdminActor(r)
	var (
		rev  *revision.ToolSourceRevision
		eval *revision.GateEvaluation
		err  error
	)
	if gate != nil {
		rev, eval, err = gate.PromoteWithGate(r.Context(), revision.PromoteRequest{
			ToolSourceID:           protoID,
			RevisionID:             revID,
			ActorID:                actor,
			Reason:                 payload.Reason,
			AcknowledgePartialScan: payload.AcknowledgePartialScan,
		})
	} else {
		rev, err = mgr.Promote(r.Context(), protoID, revID, actor, payload.Reason)
	}
	if err != nil {
		switch {
		case errors.Is(err, revision.ErrRevisionNotFound):
			writeError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		case errors.Is(err, revision.ErrPartialScanAckRequired):
			writeJSON(w, http.StatusPreconditionRequired, map[string]interface{}{
				"error":      "PARTIAL_SCAN_ACK_REQUIRED",
				"message":    err.Error(),
				"evaluation": eval,
			})
		case errors.Is(err, revision.ErrPromotionBlocked):
			writeJSON(w, http.StatusConflict, map[string]interface{}{
				"error":      "PROMOTION_BLOCKED",
				"message":    err.Error(),
				"evaluation": eval,
			})
		default:
			writeError(w, http.StatusConflict, "PROMOTE_FAILED", err.Error())
		}
		return
	}

	a.logSecurityAudit(r, "revision_promoted", "promote", "tool_source_revision", protoID+"/"+revID, "allowed", "Promoted Tool Source revision to active", map[string]any{
		"acknowledge_partial_scan": payload.AcknowledgePartialScan,
	})
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"revision":   rev,
		"evaluation": eval,
	})
}

// handleRejectRevision (POST /admin/protocols/{id}/revisions/{rev}/reject)
func (a *AdminServer) handleRejectRevision(w http.ResponseWriter, r *http.Request) {
	protoID, revID, ok := requireValidRevisionParams(w, r, true)
	if !ok {
		return
	}
	mgr, _, ok := a.requireRevisionServices(w)
	if !ok {
		return
	}
	reason, ok := decodeOptionalReason(w, r)
	if !ok {
		return
	}

	actor := a.resolveAdminActor(r)
	rev, err := mgr.Reject(r.Context(), protoID, revID, actor, reason)
	if err != nil {
		writeRevisionNotFoundOrConflict(w, err, "REJECT_FAILED")
		return
	}
	a.logSecurityAudit(r, "revision_rejected", "reject", "tool_source_revision", protoID+"/"+revID, "allowed", reason, nil)
	writeJSON(w, http.StatusOK, map[string]interface{}{"revision": rev})
}

// handleRollbackRevision (POST /admin/protocols/{id}/revisions/{rev}/rollback)
func (a *AdminServer) handleRollbackRevision(w http.ResponseWriter, r *http.Request) {
	protoID, revID, ok := requireValidRevisionParams(w, r, true)
	if !ok {
		return
	}
	mgr, _, ok := a.requireRevisionServices(w)
	if !ok {
		return
	}
	reason, ok := decodeOptionalReason(w, r)
	if !ok {
		return
	}

	actor := a.resolveAdminActor(r)
	targetID := revID
	if targetID == "latest" {
		targetID = ""
	}
	rev, err := mgr.Rollback(r.Context(), protoID, targetID, actor, reason)
	if err != nil {
		if errors.Is(err, revision.ErrRevisionNotFound) || errors.Is(err, revision.ErrNoHealthyRollbackTarget) {
			writeError(w, http.StatusNotFound, "NO_ROLLBACK_TARGET", err.Error())
			return
		}
		writeError(w, http.StatusConflict, "ROLLBACK_FAILED", err.Error())
		return
	}
	a.logSecurityAudit(r, "revision_rolled_back", "rollback", "tool_source_revision", protoID+"/"+rev.RevisionID, "allowed", reason, nil)
	writeJSON(w, http.StatusOK, map[string]interface{}{"revision": rev})
}

// handleRevokeRevision (POST /admin/protocols/{id}/revisions/{rev}/revoke)
func (a *AdminServer) handleRevokeRevision(w http.ResponseWriter, r *http.Request) {
	protoID, revID, ok := requireValidRevisionParams(w, r, true)
	if !ok {
		return
	}
	mgr, _, ok := a.requireRevisionServices(w)
	if !ok {
		return
	}
	reason, ok := decodeOptionalReason(w, r)
	if !ok {
		return
	}

	actor := a.resolveAdminActor(r)
	res, err := mgr.Revoke(r.Context(), protoID, revID, actor, reason)
	if err != nil {
		writeRevisionNotFoundOrConflict(w, err, "REVOKE_FAILED")
		return
	}
	a.logSecurityAudit(r, "revision_revoked", "revoke", "tool_source_revision", protoID+"/"+revID, "allowed", reason, map[string]any{
		"rolled_back_to":        res.RolledBackToID,
		"tool_source_suspended": res.ToolSourceSuspended,
	})
	writeJSON(w, http.StatusOK, res)
}

func decodeOptionalJSON(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) bool {
	if r == nil || r.Body == nil {
		return true
	}
	err := decodeJSON(w, r, maxBytes, dst)
	if err == nil || errors.Is(err, io.EOF) {
		return true
	}
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		writeError(w, http.StatusRequestEntityTooLarge, "REQUEST_TOO_LARGE", "Request body exceeds allowed size limit")
		return false
	}
	writeError(w, http.StatusBadRequest, "INVALID_JSON", "Malformed JSON request body: "+err.Error())
	return false
}

func decodeOptionalReason(w http.ResponseWriter, r *http.Request) (string, bool) {
	var payload struct {
		Reason string `json:"reason,omitempty"`
	}
	if !decodeOptionalJSON(w, r, maxSmallAdminBodyBytes, &payload) {
		return "", false
	}
	return payload.Reason, true
}

func writeRevisionNotFoundOrConflict(w http.ResponseWriter, err error, conflictCode string) {
	if errors.Is(err, revision.ErrRevisionNotFound) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	writeError(w, http.StatusConflict, conflictCode, err.Error())
}

func (a *AdminServer) resolveAdminActor(r *http.Request) string {
	if r != nil {
		raw := strings.TrimSpace(r.Header.Get("X-FaradAi-Actor"))
		if raw != "" {
			var b strings.Builder
			n := 0
			for _, ru := range raw {
				if ru < 0x20 || ru == 0x7f {
					continue
				}
				b.WriteRune(ru)
				n++
				if n >= 64 {
					break
				}
			}
			if cleaned := strings.TrimSpace(b.String()); cleaned != "" {
				return cleaned
			}
		}
	}
	return "admin-operator"
}
