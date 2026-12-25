package session

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/FaradAiLab/FaradAiWire/internal/agent"
	"github.com/FaradAiLab/FaradAiWire/internal/metrics"
)

const DefaultCutoverDrainTimeout = 30 * time.Second

// CutoverRequest describes a zero-downtime Tool Source revision cutover (Promote, Rollback, or Revoke).
type CutoverRequest struct {
	ToolSourceID      string
	ProtocolName      string
	RevisionID        string
	NewProtocol       *agent.ProtocolConfig // nil when Suspended == true
	AllowedToolNames  []string              // Full raw tool inventory in the new active revision (for server-side v2 enforcement)
	Suspended         bool                  // True when revoking the last healthy revision suspends the Tool Source fail-closed
	DrainTimeout      time.Duration         // Defaults to 30s
	RequireInitialize bool                  // Execute mandatory MCP initialize + notifications/initialized on freshly spawned stdio v2
}

// CutoverResult summarizes the active sessions migrated during CutoverToolSource.
type CutoverResult struct {
	ToolSourceID      string `json:"tool_source_id"`
	RevisionID        string `json:"revision_id"`
	BridgesUpdated    int    `json:"bridges_updated"`
	NotificationsSent int    `json:"notifications_sent"`
	Suspended         bool   `json:"suspended"`
}

// SetDrainTimeout overrides the default 30s drain timeout (primarily for tests).
func (m *Manager) SetDrainTimeout(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.drainTimeout = d
}

// LockToolSource acquires the per-toolSourceID cutover mutex (shared between Aggregated bridges
// and Direct-mode SSE sessions) and returns an unlock function.
func (m *Manager) LockToolSource(toolSourceID string) func() {
	key := strings.ToLower(strings.TrimSpace(toolSourceID))
	m.cutoverLocksMu.Lock()
	if m.cutoverLocks == nil {
		m.cutoverLocks = make(map[string]*sync.Mutex)
	}
	srcMu, ok := m.cutoverLocks[key]
	if !ok {
		srcMu = &sync.Mutex{}
		m.cutoverLocks[key] = srcMu
	}
	m.cutoverLocksMu.Unlock()

	srcMu.Lock()
	return srcMu.Unlock
}

// SetActiveRevisionTools records the active revision ID and its valid raw tool set for server-side
// v2 enforcement (returning -32007 for stale clients like Claude Desktop/Code calling removed tools).
func (m *Manager) SetActiveRevisionTools(toolSourceID, revisionID string, toolNames []string) {
	key := strings.ToLower(strings.TrimSpace(toolSourceID))
	if key == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.activeRevisions == nil {
		m.activeRevisions = make(map[string]string)
	}
	if m.activeRevisionTools == nil {
		m.activeRevisionTools = make(map[string]map[string]bool)
	}
	m.activeRevisions[key] = revisionID
	if toolNames == nil {
		delete(m.activeRevisionTools, key)
		return
	}
	set := make(map[string]bool, len(toolNames))
	for _, n := range toolNames {
		if trimmed := strings.ToLower(strings.TrimSpace(n)); trimmed != "" {
			set[trimmed] = true
		}
	}
	m.activeRevisionTools[key] = set
}

// ValidateToolAvailableInActiveRevision checks whether rawToolName still exists in the Tool Source's
// current active revision. Returns (activeRevID, true) if the tool was removed or the Tool Source
// was suspended, instructing stale clients to reconnect.
func (m *Manager) ValidateToolAvailableInActiveRevision(toolSourceID, rawToolName string) (activeRevID string, removed bool) {
	if m == nil || strings.TrimSpace(toolSourceID) == "" || strings.TrimSpace(rawToolName) == "" {
		return "", false
	}
	key := strings.ToLower(strings.TrimSpace(toolSourceID))
	toolKey := strings.ToLower(strings.TrimSpace(rawToolName))

	m.mu.RLock()
	revID := m.activeRevisions[key]
	toolSet, tracked := m.activeRevisionTools[key]
	m.mu.RUnlock()

	if !tracked {
		return revID, false
	}
	if !toolSet[toolKey] {
		return revID, true
	}
	return revID, false
}

// CutoverToolSource performs a serialized, zero-downtime cutover across all active AgentSessionBridges
// referencing req.ToolSourceID:
//  1. Acquires per-toolSourceID cutover mutex (preventing concurrent promote/rollback races).
//  2. Updates server-side v2 tool inventory for immediate enforcement.
//  3. For each affected bridge: dials + initializes v2 upstream, atomically swaps pointer via
//     SwapUpstreamWithAlias, asynchronously drains+closes old v1 upstream (waiting up to DrainTimeout
//     for in-flight calls to complete cleanly), and broadcasts notifications/tools/list_changed ONCE.
func (m *Manager) CutoverToolSource(ctx context.Context, req CutoverRequest) (*CutoverResult, error) {
	if m == nil {
		return nil, fmt.Errorf("session manager is nil")
	}
	if strings.TrimSpace(req.ToolSourceID) == "" {
		return nil, fmt.Errorf("tool_source_id is required for cutover")
	}
	cutoverStart := time.Now()

	unlock := m.LockToolSource(req.ToolSourceID)
	defer unlock()

	drainTimeout := req.DrainTimeout
	if drainTimeout <= 0 {
		m.mu.RLock()
		drainTimeout = m.drainTimeout
		m.mu.RUnlock()
	}
	if drainTimeout <= 0 {
		drainTimeout = DefaultCutoverDrainTimeout
	}

	if req.Suspended {
		// Empty non-nil slice enforces fail-closed rejection of every tool on suspended source
		m.SetActiveRevisionTools(req.ToolSourceID, req.RevisionID, []string{})
	} else if req.AllowedToolNames != nil {
		m.SetActiveRevisionTools(req.ToolSourceID, req.RevisionID, req.AllowedToolNames)
	}

	// Snapshot affected bridges without holding bridgesMu across slow dial/init operations
	m.bridgesMu.RLock()
	var affected []*AgentSessionBridge
	for _, b := range m.bridges {
		if b == nil {
			continue
		}
		if b.GetUpstream(req.ToolSourceID) != nil || (req.ProtocolName != "" && b.GetUpstream(req.ProtocolName) != nil) {
			affected = append(affected, b)
		}
	}
	m.bridgesMu.RUnlock()

	res := &CutoverResult{
		ToolSourceID: req.ToolSourceID,
		RevisionID:   req.RevisionID,
		Suspended:    req.Suspended,
	}

	drainCtx := m.drainContext()
	var bridgeErrs []error

	for _, bridge := range affected {
		var newUp *UpstreamSession
		if !req.Suspended && req.NewProtocol != nil {
			protoCfg := req.NewProtocol.Clone()
			// Preserve per-profile ExtraArgs/Env overrides if agent repo has binding config
			if m.repo != nil && bridge.AgentName != "" {
				if agCfg, err := m.repo.GetAgentConfig(bridge.AgentName); err == nil && agCfg != nil {
					if binding := agCfg.FindProtocol(req.ToolSourceID); binding != nil {
						if len(binding.ExtraArgs) > 0 {
							protoCfg.Args = append(append([]string(nil), protoCfg.Args...), binding.ExtraArgs...)
						}
						if len(binding.Env) > 0 && len(protoCfg.Env) == 0 {
							protoCfg.Env = append([]string(nil), binding.Env...)
						}
					}
				}
			}

			dialCtx := bridge.BridgeCtx
			if dialCtx == nil {
				dialCtx = ctx
			}
			newUp = m.dialer.Dial(dialCtx, protoCfg, bridge.EventCh, bridge.ClientSessionID, nil)
			if newUp != nil && req.RequireInitialize && newUp.IsStdio() && newUp.IsHealthy() {
				if initErr := InitializeStdioSession(ctx, newUp, 5*time.Second); initErr != nil {
					newUp.Close()
					bridgeErrs = append(bridgeErrs, fmt.Errorf("cutover v2 initialize failed for bridge %s: %w", bridge.ClientSessionID, initErr))
					continue
				}
			}
		}

		protoName := req.ProtocolName
		if protoName == "" && req.NewProtocol != nil {
			protoName = req.NewProtocol.Name
		}

		oldUp := bridge.SwapUpstreamWithAlias(req.ToolSourceID, protoName, newUp)
		if oldUp != nil && oldUp != newUp {
			m.cleanupWg.Add(1)
			go func(prev *UpstreamSession) {
				defer m.cleanupWg.Done()
				prev.DrainAndClose(drainCtx, drainTimeout)
			}(oldUp)
		}

		res.BridgesUpdated++
		if bridge.SendListChangedNotification() {
			res.NotificationsSent++
		}
	}

	outcome := "ok"
	if len(bridgeErrs) > 0 {
		outcome = "error"
	} else if req.Suspended {
		outcome = "suspended"
	}
	metrics.Default().ObserveCutoverDuration(outcome, time.Since(cutoverStart))
	return res, errors.Join(bridgeErrs...)
}
