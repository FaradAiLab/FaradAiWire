import React from 'react'
import { AlertTriangle, PlusCircle, MinusCircle, FileDiff, ShieldAlert } from 'lucide-react'
import type { ContractDiff, ContractFinding } from '../../types'
import { extractUnicodeTagFindings } from './revisionReviewLogic'

export interface ContractDiffViewerProps {
  activeRevisionId?: string
  targetRevisionId: string
  diff: ContractDiff | null
  findings?: ContractFinding[]
}

export const ContractDiffViewer: React.FC<ContractDiffViewerProps> = ({
  activeRevisionId,
  targetRevisionId,
  diff,
  findings = [],
}) => {
  if (!diff) {
    return (
      <div className="p-4 rounded-xl bg-surface border border-subtle text-xs font-mono text-muted">
        No contract diff available for {targetRevisionId}.
      </div>
    )
  }

  const unicodeTagFindings = extractUnicodeTagFindings(findings)

  return (
    <div className="space-y-4">
      {/* Header Summary */}
      <div className="flex flex-wrap items-center justify-between gap-2 p-3 rounded-xl bg-surface border border-subtle text-xs font-mono">
        <div className="flex items-center gap-2 text-primary font-semibold">
          <FileDiff className="w-4 h-4 text-accent-primary" />
          <span>
            {activeRevisionId || 'none'} → {targetRevisionId}
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-3 text-[11px]">
          <span className="text-emerald-600 dark:text-emerald-400">
            +{diff.added_tools?.length ?? 0} added
          </span>
          <span className="text-rose-600 dark:text-rose-400">
            -{diff.removed_tools?.length ?? 0} removed
          </span>
          <span className="text-amber-600 dark:text-amber-400">
            ~{diff.modified_tools?.length ?? 0} modified
          </span>
          <span className="text-muted">{diff.unchanged_count ?? 0} unchanged</span>
        </div>
      </div>

      {/* Explicit Concealed Unicode Tag Alerts (rendered strictly as escaped literal text) */}
      {unicodeTagFindings.length > 0 && (
        <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 space-y-2">
          <div className="flex items-center gap-2 text-xs font-bold text-rose-700 dark:text-rose-300 font-mono">
            <ShieldAlert className="w-4 h-4 shrink-0" />
            <span>Concealed Unicode Tag Steganography Detected ({unicodeTagFindings.length})</span>
          </div>
          {unicodeTagFindings.map((f, i) => (
            <div
              key={`${f.tool_name}-${f.json_path}-${i}`}
              className="p-2 rounded-lg bg-[#0F172A] border border-rose-500/40 text-[11px] font-mono text-rose-200 break-all"
            >
              <div className="text-rose-400 font-semibold">
                {f.tool_name} · {f.json_path}
              </div>
              <pre className="whitespace-pre-wrap mt-1 text-rose-100">
                {f.decoded_payload || f.evidence || f.message}
              </pre>
            </div>
          ))}
        </div>
      )}

      {/* Added & Removed Tools */}
      {(diff.added_tools?.length > 0 || diff.removed_tools?.length > 0) && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {diff.added_tools?.length > 0 && (
            <div className="p-3 rounded-xl bg-emerald-500/5 border border-emerald-500/20 space-y-1.5">
              <div className="flex items-center gap-1.5 text-xs font-bold font-mono text-emerald-700 dark:text-emerald-400">
                <PlusCircle className="w-3.5 h-3.5" />
                <span>Added Tools (Disabled by Default-Deny)</span>
              </div>
              <ul className="space-y-1 text-xs font-mono text-primary">
                {diff.added_tools.map((t) => (
                  <li key={t} className="break-all">
                    + {t}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {diff.removed_tools?.length > 0 && (
            <div className="p-3 rounded-xl bg-rose-500/5 border border-rose-500/20 space-y-1.5">
              <div className="flex items-center gap-1.5 text-xs font-bold font-mono text-rose-700 dark:text-rose-400">
                <MinusCircle className="w-3.5 h-3.5" />
                <span>Removed Tools</span>
              </div>
              <ul className="space-y-1 text-xs font-mono text-primary">
                {diff.removed_tools.map((t) => (
                  <li key={t} className="break-all">
                    - {t}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}

      {/* Modified Tools Side-by-Side Diff + Widening / Annotation Chips */}
      {diff.modified_tools?.length > 0 && (
        <div className="space-y-3">
          {diff.modified_tools.map((mod) => (
            <div
              key={mod.tool_name}
              className="p-4 rounded-xl bg-surface border border-subtle space-y-3"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono font-bold text-xs text-primary">{mod.tool_name}</span>
                <div className="flex flex-wrap gap-1.5">
                  {mod.schema_widenings?.map((w, idx) => (
                    <span
                      key={`${w.rule}-${idx}`}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-amber-500/15 border border-amber-500/30 text-[10px] font-mono text-amber-700 dark:text-amber-300"
                    >
                      <AlertTriangle className="w-3 h-3" />
                      Widening: {w.rule}
                    </span>
                  ))}
                  {mod.annotation_downgrades?.map((a, idx) => (
                    <span
                      key={`${a.field}-${idx}`}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-rose-500/15 border border-rose-500/30 text-[10px] font-mono text-rose-700 dark:text-rose-300"
                    >
                      Annotation Downgrade: {a.field} ({a.old_value} → {a.new_value})
                    </span>
                  ))}
                </div>
              </div>

              {/* Side-by-side description comparison — plain escaped text only, zero XSS */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[11px] font-mono">
                <div className="p-2.5 rounded-lg bg-[#0F172A] border border-[#1E293B] text-slate-300 overflow-x-auto">
                  <div className="text-[10px] uppercase tracking-wider text-slate-400 mb-1">
                    v1 (Active)
                  </div>
                  <pre className="whitespace-pre-wrap break-words">
                    {mod.old_description || '(empty)'}
                  </pre>
                </div>
                <div className="p-2.5 rounded-lg bg-[#0F172A] border border-amber-500/30 text-amber-100 overflow-x-auto">
                  <div className="text-[10px] uppercase tracking-wider text-amber-400 mb-1">
                    v2 (Staged)
                  </div>
                  <pre className="whitespace-pre-wrap break-words">
                    {mod.new_description || '(empty)'}
                  </pre>
                </div>
              </div>

              {mod.schema_widenings && mod.schema_widenings.length > 0 && (
                <div className="space-y-1 text-[11px] font-mono">
                  {mod.schema_widenings.map((w, idx) => (
                    <div key={idx} className="text-amber-700 dark:text-amber-300">
                      • [{w.severity}] {w.json_path}: {w.message}
                    </div>
                  ))}
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
