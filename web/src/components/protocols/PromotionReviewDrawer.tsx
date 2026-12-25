import React, { useEffect, useState, useCallback } from 'react'
import { X, ShieldCheck, ShieldAlert, AlertTriangle, Package, CheckCircle2, Ban, KeyRound } from 'lucide-react'
import { api } from '../../api'
import type { ContractDiff, RevisionScanReport, ToolSourceRevision } from '../../types'
import { Button } from '../ui/Button'
import { ContractDiffViewer } from './ContractDiffViewer'
import {
  diffBinaryInventory,
  evaluatePromotionButtonState,
  parseReportBinaries,
  parseReportFindings,
  shouldShowAuthorizeProbe,
} from './revisionReviewLogic'

export interface PromotionReviewDrawerProps {
  protocolId: string
  revision: ToolSourceRevision | null
  activeRevision?: ToolSourceRevision | null
  strictPromotion?: boolean
  onClose: () => void
  onMutated: () => void
}

export const PromotionReviewDrawer: React.FC<PromotionReviewDrawerProps> = ({
  protocolId,
  revision,
  activeRevision,
  strictPromotion = false,
  onClose,
  onMutated,
}) => {
  const [loading, setLoading] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [diff, setDiff] = useState<ContractDiff | null>(null)
  const [activeRevId, setActiveRevId] = useState<string | undefined>(activeRevision?.revision_id)
  const [latestReport, setLatestReport] = useState<RevisionScanReport | null>(null)
  const [currentRev, setCurrentRev] = useState<ToolSourceRevision | null>(revision)
  const [ackPartialScan, setAckPartialScan] = useState(false)

  const loadReview = useCallback(
    async (signal?: AbortSignal) => {
      if (!revision) return
      try {
        setLoading(true)
        setError(null)
        const [diffRes, reportRes] = await Promise.all([
          api.getRevisionDiff(protocolId, revision.revision_id, signal),
          api.getRevisionReport(protocolId, revision.revision_id, signal),
        ])
        setDiff(diffRes.diff)
        setActiveRevId(diffRes.active_revision_id)
        setCurrentRev(reportRes.revision || revision)
        setLatestReport(reportRes.reports?.[0] || null)
      } catch (err: unknown) {
        if (signal?.aborted) return
        setError(err instanceof Error ? err.message : String(err))
      } finally {
        if (!signal?.aborted) setLoading(false)
      }
    },
    [protocolId, revision]
  )

  useEffect(() => {
    setAckPartialScan(false)
    if (!revision) return
    const ac = new AbortController()
    loadReview(ac.signal)
    return () => ac.abort()
  }, [revision, loadReview])

  if (!revision) return null

  const findings = parseReportFindings(latestReport)
  const reportBinaries = parseReportBinaries(latestReport)
  const stagedBinaries =
    reportBinaries.length > 0 ? reportBinaries : currentRev?.binary_inventory || []
  const binaryRows = diffBinaryInventory(activeRevision?.binary_inventory || [], stagedBinaries)
  const gateState = evaluatePromotionButtonState(latestReport, strictPromotion, ackPartialScan)
  const showAuthorizeProbe = shouldShowAuthorizeProbe(currentRev)

  const runAction = async (action: () => Promise<void>) => {
    try {
      setSubmitting(true)
      setError(null)
      await action()
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setSubmitting(false)
    }
  }

  const handleAuthorizeProbe = () =>
    runAction(async () => {
      await api.authorizeRevisionProbe(protocolId, revision.revision_id)
      await loadReview()
      onMutated()
    })

  const handlePromote = () =>
    runAction(async () => {
      await api.promoteRevision(protocolId, revision.revision_id, {
        acknowledge_partial_scan: ackPartialScan,
        reason: 'Approved via Web Console Promotion Review Drawer',
      })
      onMutated()
      onClose()
    })

  const handleReject = () =>
    runAction(async () => {
      await api.rejectRevision(
        protocolId,
        revision.revision_id,
        'Rejected via Web Console Promotion Review Drawer'
      )
      onMutated()
      onClose()
    })

  return (
    <div className="fixed inset-0 z-50 bg-black/60 backdrop-blur-sm flex justify-end">
      <div className="w-full max-w-4xl bg-canvas border-l border-subtle h-full flex flex-col shadow-2xl">
        {/* Drawer Header */}
        <div className="p-5 border-b border-subtle flex items-center justify-between gap-4 bg-surface">
          <div>
            <h3 className="text-base font-bold text-primary font-mono flex items-center gap-2">
              <ShieldCheck className="w-5 h-5 text-accent-primary" />
              Promotion Security Review · {revision.revision_id}
            </h3>
            <p className="text-xs text-muted font-mono mt-0.5">
              Tool Source: {protocolId} · State: {currentRev?.state || revision.state}
              {currentRev?.pinned_version ? ` · Version: ${currentRev.pinned_version}` : ''}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close review drawer"
            className="p-2 rounded-lg text-muted hover:text-primary hover:bg-canvas transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Drawer Content */}
        <div className="flex-1 overflow-y-auto p-6 space-y-6">
          {error && (
            <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-xs font-mono text-rose-700 dark:text-rose-300">
              {error}
            </div>
          )}

          {loading ? (
            <div className="p-8 text-center text-xs font-mono text-muted">
              Loading contract diff and unified Phase A + Phase B security report...
            </div>
          ) : (
            <>
              {/* Tier 2 Probe Authorization Banner */}
              {showAuthorizeProbe && (
                <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/30 space-y-3">
                  <div className="flex items-center gap-2 text-xs font-bold text-amber-700 dark:text-amber-300 font-mono">
                    <KeyRound className="w-4 h-4" />
                    <span>Tier 2 Probe Authorization Required (OS Sandbox Unavailable)</span>
                  </div>
                  <p className="text-xs text-primary">
                    Phase A static supply-chain audit passed, but OS-level sandboxing is unavailable
                    on this host. Explicitly authorize probing this staged artifact with zero
                    production credentials to collect its Phase B tool contract.
                  </p>
                  <Button
                    variant="primary"
                    disabled={submitting}
                    onClick={handleAuthorizeProbe}
                  >
                    Authorize Probe
                  </Button>
                </div>
              )}

              {/* L2_SKIPPED_GUARD_OFFLINE Explicit Warning Gate */}
              {latestReport?.l2_status === 'L2_SKIPPED_GUARD_OFFLINE' && (
                <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/40 space-y-2.5">
                  <div className="flex items-center gap-2 text-xs font-bold font-mono text-amber-700 dark:text-amber-300">
                    <AlertTriangle className="w-4 h-4 shrink-0" />
                    <span>AI Guard L2 Offline (L2_SKIPPED_GUARD_OFFLINE)</span>
                  </div>
                  <p className="text-xs text-primary">
                    Deterministic Full-Schema, Unicode, Shadowing, and DLP checks completed, but
                    neural AI Guard L2 inspection did not run.
                  </p>
                  {strictPromotion ? (
                    <p className="text-xs font-mono text-rose-700 dark:text-rose-300 font-semibold">
                      strict_promotion is enabled for this Tool Source — promotion is blocked until
                      AI Guard is online.
                    </p>
                  ) : (
                    <label className="flex items-start gap-2 text-xs text-primary cursor-pointer pt-1">
                      <input
                        type="checkbox"
                        checked={ackPartialScan}
                        onChange={(e) => setAckPartialScan(e.target.checked)}
                        className="mt-0.5 rounded border-subtle"
                      />
                      <span>
                        I understand AI Guard L2 was offline and accept promoting with partial scan
                      </span>
                    </label>
                  )}
                </div>
              )}

              {/* Section 1: Contract Diff & Schema Widening */}
              <div className="space-y-2">
                <h4 className="text-xs font-bold uppercase tracking-wider font-mono text-muted">
                  Phase B · Side-by-Side Contract Diff & Schema Widening
                </h4>
                <ContractDiffViewer
                  activeRevisionId={activeRevId}
                  targetRevisionId={revision.revision_id}
                  diff={diff}
                  findings={findings}
                />
              </div>

              {/* Section 2: Phase A BINARY_ARTIFACT_INVENTORY */}
              {binaryRows.length > 0 && (
                <div className="space-y-2">
                  <h4 className="text-xs font-bold uppercase tracking-wider font-mono text-muted flex items-center gap-1.5">
                    <Package className="w-3.5 h-3.5" />
                    Phase A · BINARY_ARTIFACT_INVENTORY ({binaryRows.length})
                  </h4>
                  <div className="overflow-x-auto rounded-xl border border-subtle">
                    <table className="w-full text-left text-xs font-mono">
                      <thead className="bg-surface text-muted border-b border-subtle text-[10px] uppercase">
                        <tr>
                          <th className="p-2.5">Path</th>
                          <th className="p-2.5">Format</th>
                          <th className="p-2.5">Size</th>
                          <th className="p-2.5">SHA-256</th>
                          <th className="p-2.5">Diff</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-subtle">
                        {binaryRows.map((b) => (
                          <tr key={b.relative_path} className="bg-canvas">
                            <td className="p-2.5 text-primary break-all">{b.relative_path}</td>
                            <td className="p-2.5 text-muted">{b.format}</td>
                            <td className="p-2.5 text-muted">{b.size_bytes} B</td>
                            <td className="p-2.5 text-muted">{b.sha256.slice(0, 16)}…</td>
                            <td className="p-2.5">
                              <span
                                className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                                  b.diff_status === 'UNCHANGED'
                                    ? 'bg-slate-500/15 text-muted'
                                    : 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                                }`}
                              >
                                {b.diff_status}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {/* Section 3: Unified Security Findings */}
              <div className="space-y-2">
                <h4 className="text-xs font-bold uppercase tracking-wider font-mono text-muted flex items-center gap-1.5">
                  <ShieldAlert className="w-3.5 h-3.5" />
                  Unified Security Findings ({findings.length})
                </h4>
                {findings.length === 0 ? (
                  <div className="p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/20 text-xs font-mono text-emerald-700 dark:text-emerald-300 flex items-center gap-2">
                    <CheckCircle2 className="w-4 h-4" />
                    Zero security findings detected across Phase A, Full-Schema, DLP, and Shadowing.
                  </div>
                ) : (
                  <div className="space-y-2">
                    {findings.map((f, idx) => (
                      <div
                        key={`${f.rule_id}-${idx}`}
                        className={`p-3 rounded-xl border text-xs font-mono space-y-1 ${
                          f.severity === 'CRITICAL'
                            ? 'bg-rose-500/10 border-rose-500/30 text-rose-700 dark:text-rose-200'
                            : 'bg-amber-500/10 border-amber-500/30 text-amber-800 dark:text-amber-200'
                        }`}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2 font-bold">
                          <span>
                            [{f.severity}] {f.rule_id} · {f.tool_name || 'package'}
                          </span>
                          <span className="text-[10px] opacity-80">{f.json_path}</span>
                        </div>
                        <div className="break-words">{f.message}</div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </>
          )}
        </div>

        {/* Footer Actions */}
        <div className="p-4 border-t border-subtle bg-surface flex flex-wrap items-center justify-between gap-3">
          <div className="text-xs font-mono text-muted">
            {gateState.reason || 'Ready for operator promotion decision.'}
          </div>
          <div className="flex items-center gap-2">
            <Button
              variant="secondary"
              disabled={submitting}
              onClick={handleReject}
              icon={<Ban className="w-4 h-4 text-rose-500" />}
            >
              Reject & Purge
            </Button>
            {!showAuthorizeProbe && (
              <Button
                variant="primary"
                disabled={submitting || loading || !gateState.canPromote}
                onClick={handlePromote}
                icon={<ShieldCheck className="w-4 h-4" />}
              >
                Approve & Promote
              </Button>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
