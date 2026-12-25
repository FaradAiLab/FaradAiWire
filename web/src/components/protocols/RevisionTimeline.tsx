import React, { useEffect, useState, useCallback } from 'react'
import {
  X,
  RefreshCw,
  GitBranch,
  RotateCcw,
  ShieldOff,
  AlertTriangle,
  Eye,
  Plus,
} from 'lucide-react'
import { api } from '../../api'
import type { ProtocolItem, RevisionListResponse, ToolSourceRevision } from '../../types'
import { Button } from '../ui/Button'
import { Badge } from '../ui/Badge'
import { PromotionReviewDrawer } from './PromotionReviewDrawer'
import { getRevisionBadgeSpec } from './revisionReviewLogic'

export interface RevisionTimelineProps {
  protocol: ProtocolItem | null
  allowStdio: boolean
  onClose: () => void
  onChanged: () => void
}

export const RevisionTimeline: React.FC<RevisionTimelineProps> = ({
  protocol,
  allowStdio,
  onClose,
  onChanged,
}) => {
  const [data, setData] = useState<RevisionListResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [checkMsg, setCheckMsg] = useState<string | null>(null)
  const [stageVersion, setStageVersion] = useState('')
  const [reviewRev, setReviewRev] = useState<ToolSourceRevision | null>(null)

  const fetchRevisions = useCallback(
    async (signal?: AbortSignal) => {
      if (!protocol) return
      try {
        setLoading(true)
        setError(null)
        const res = await api.listProtocolRevisions(protocol.id, signal)
        setData(res)
      } catch (err: unknown) {
        if (signal?.aborted) return
        setError(err instanceof Error ? err.message : String(err))
      } finally {
        if (!signal?.aborted) setLoading(false)
      }
    },
    [protocol]
  )

  useEffect(() => {
    if (!protocol) return
    const ac = new AbortController()
    fetchRevisions(ac.signal)
    return () => ac.abort()
  }, [protocol, fetchRevisions])

  if (!protocol) return null

  const isStdioBlocked = protocol.type === 'stdio' && !allowStdio
  const revisions = data?.revisions || []
  const activeRevision = revisions.find((r) => r.state === 'active') || null

  const handleCheckUpdates = async () => {
    try {
      setBusy(true)
      setError(null)
      setCheckMsg(null)
      const res = await api.checkProtocolUpdates(protocol.id)
      setCheckMsg(
        res.update_available
          ? `Update available (${res.latest_version || res.discovered_digest?.slice(0, 12)}). Stage to review.`
          : 'Tool Source is up to date (digest deduplicated).'
      )
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setBusy(false)
    }
  }

  const handleStage = async () => {
    try {
      setBusy(true)
      setError(null)
      await api.stageProtocolRevision(protocol.id, {
        pinned_version: stageVersion.trim() || undefined,
        reason: 'Staged from Web Console',
      })
      setStageVersion('')
      await fetchRevisions()
      onChanged()
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setBusy(false)
    }
  }

  const handleRollback = async (rev: ToolSourceRevision) => {
    if (!window.confirm(`Roll back ${protocol.name} immediately to archived revision ${rev.revision_id}?`)) {
      return
    }
    try {
      setBusy(true)
      setError(null)
      await api.rollbackRevision(protocol.id, rev.revision_id, 'Operator rollback via Web Console')
      await fetchRevisions()
      onChanged()
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setBusy(false)
    }
  }

  const handleRevoke = async (rev: ToolSourceRevision) => {
    const ok = window.confirm(
      `REVOKE ${rev.revision_id}?\n\nThis will immediately roll back to the newest healthy archived revision (or suspend ${protocol.name} fail-closed), delete its disk artifact, and permanently denylist its digest.`
    )
    if (!ok) return
    try {
      setBusy(true)
      setError(null)
      await api.revokeRevision(protocol.id, rev.revision_id, 'Security revoke via Web Console')
      await fetchRevisions()
      onChanged()
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="fixed inset-0 z-40 bg-black/50 backdrop-blur-sm flex justify-end">
      <div className="w-full max-w-2xl bg-canvas border-l border-subtle h-full flex flex-col shadow-2xl">
        <div className="p-5 border-b border-subtle bg-surface flex items-center justify-between gap-3">
          <div>
            <h3 className="text-base font-bold text-primary font-mono flex items-center gap-2">
              <GitBranch className="w-4 h-4 text-accent-primary" />
              Revisions · {protocol.name}
            </h3>
            <p className="text-xs text-muted font-mono mt-0.5">
              Active: {data?.active_revision_id || 'unversioned'} · Status: {data?.status || 'active'}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close revisions timeline"
            className="p-2 rounded-lg text-muted hover:text-primary"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          {isStdioBlocked && (
            <div className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/30 text-xs font-mono text-amber-800 dark:text-amber-300 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>
                Containerized Security Gateway mode (allow_stdio=false): local stdio staging and
                discovery are disabled.
              </span>
            </div>
          )}

          {data?.warnings && data.warnings.length > 0 && (
            <div className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/30 text-xs font-mono text-amber-800 dark:text-amber-300 space-y-1">
              {data.warnings.map((w, i) => (
                <div key={i} className="flex items-center gap-1.5">
                  <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                  <span>{w}</span>
                </div>
              ))}
            </div>
          )}

          {/* On-demand Zero-Egress actions */}
          <div className="flex flex-wrap items-center gap-2 p-3 rounded-xl bg-surface border border-subtle">
            <Button
              variant="secondary"
              disabled={busy || isStdioBlocked}
              onClick={handleCheckUpdates}
              icon={<RefreshCw className="w-3.5 h-3.5" />}
            >
              Check for Updates
            </Button>
            <input
              type="text"
              placeholder="Optional pinned version (e.g. 1.2.3)"
              value={stageVersion}
              onChange={(e) => setStageVersion(e.target.value)}
              disabled={busy || isStdioBlocked}
              className="flex-1 min-w-[180px] px-3 py-1.5 rounded-lg bg-canvas border border-subtle text-xs font-mono text-primary"
            />
            <Button
              variant="primary"
              disabled={busy || isStdioBlocked}
              onClick={handleStage}
              icon={<Plus className="w-3.5 h-3.5" />}
            >
              Stage Version
            </Button>
          </div>

          {checkMsg && (
            <div className="p-3 rounded-xl bg-cyan-500/10 border border-cyan-500/30 text-xs font-mono text-cyan-800 dark:text-cyan-300">
              {checkMsg}
            </div>
          )}

          {error && (
            <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-xs font-mono text-rose-700 dark:text-rose-300">
              {error}
            </div>
          )}

          {loading ? (
            <div className="p-8 text-center text-xs font-mono text-muted">Loading revisions...</div>
          ) : revisions.length === 0 ? (
            <div className="p-8 text-center text-xs font-mono text-muted border border-dashed border-subtle rounded-xl">
              No immutable revisions recorded yet. Click &quot;Stage Version&quot; to snapshot and scan.
            </div>
          ) : (
            <div className="space-y-3">
              {revisions.map((rev) => {
                const badge = getRevisionBadgeSpec(rev.state)
                const canReview =
                  rev.state === 'staged' ||
                  rev.state === 'phase_a_audited' ||
                  rev.state === 'awaiting_probe_auth' ||
                  rev.state === 'ready_for_review'
                return (
                  <div
                    key={rev.revision_id}
                    className="p-4 rounded-xl bg-surface border border-subtle space-y-2.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="font-mono font-bold text-xs text-primary">
                          {rev.revision_id}
                        </span>
                        <Badge variant={badge.tone === 'emerald' ? 'emerald' : badge.tone === 'amber' ? 'amber' : badge.tone === 'rose' ? 'rose' : 'cyan'}>
                          {badge.label}
                        </Badge>
                      </div>
                      <span className="text-[10px] font-mono text-muted">
                        #{rev.seq_num} · {new Date(rev.created_at).toLocaleString()}
                      </span>
                    </div>

                    <div className="text-[11px] font-mono text-muted flex flex-wrap gap-3">
                      {rev.pinned_version && <span>version: {rev.pinned_version}</span>}
                      {rev.contract_digest && (
                        <span>contract: {rev.contract_digest.slice(0, 12)}</span>
                      )}
                      {rev.artifact_digest && (
                        <span>artifact: {rev.artifact_digest.slice(0, 12)}</span>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      {canReview && (
                        <Button
                          variant="primary"
                          disabled={busy}
                          onClick={() => setReviewRev(rev)}
                          icon={<Eye className="w-3.5 h-3.5" />}
                        >
                          Review &amp; Promote
                        </Button>
                      )}
                      {rev.state === 'archived' && (
                        <Button
                          variant="secondary"
                          disabled={busy}
                          onClick={() => handleRollback(rev)}
                          icon={<RotateCcw className="w-3.5 h-3.5" />}
                        >
                          Rollback
                        </Button>
                      )}
                      {rev.state !== 'revoked' && (
                        <Button
                          variant="secondary"
                          disabled={busy}
                          onClick={() => handleRevoke(rev)}
                          icon={<ShieldOff className="w-3.5 h-3.5 text-rose-500" />}
                        >
                          Revoke
                        </Button>
                      )}
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </div>
      </div>

      <PromotionReviewDrawer
        protocolId={protocol.id}
        revision={reviewRev}
        activeRevision={activeRevision}
        onClose={() => setReviewRev(null)}
        onMutated={() => {
          fetchRevisions()
          onChanged()
        }}
      />
    </div>
  )
}
