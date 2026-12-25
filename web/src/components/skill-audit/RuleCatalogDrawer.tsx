import React, { useMemo, useState } from 'react'
import { X, Search, ShieldAlert, Ban } from 'lucide-react'
import type { SkillAuditRuleCatalogResponse } from '../../api'

interface RuleCatalogDrawerProps {
  open: boolean
  onClose: () => void
  catalog: SkillAuditRuleCatalogResponse | null
  disabledRules: string[]
  onToggleRule: (ruleId: string) => void
  onResetDisabled: () => void
}

const severityStyle: Record<string, string> = {
  CRITICAL: 'bg-rose-50 text-rose-700 border-rose-200 dark:bg-rose-500/15 dark:text-rose-300 dark:border-rose-500/30',
  HIGH: 'bg-orange-50 text-orange-700 border-orange-200 dark:bg-orange-500/15 dark:text-orange-300 dark:border-orange-500/30',
  WARNING: 'bg-amber-50 text-amber-700 border-amber-200 dark:bg-amber-500/15 dark:text-amber-300 dark:border-amber-500/30',
  INFO: 'bg-sky-50 text-sky-700 border-sky-200 dark:bg-sky-500/15 dark:text-sky-300 dark:border-sky-500/30',
}

export const RuleCatalogDrawer: React.FC<RuleCatalogDrawerProps> = ({
  open,
  onClose,
  catalog,
  disabledRules,
  onToggleRule,
  onResetDisabled,
}) => {
  const [query, setQuery] = useState('')
  const [section, setSection] = useState<'active' | 'excluded'>('active')

  const disabledSet = useMemo(() => new Set(disabledRules), [disabledRules])

  const filteredActive = useMemo(() => {
    const list = catalog?.active_rules ?? []
    const q = query.trim().toLowerCase()
    if (!q) return list
    return list.filter(
      (r) =>
        r.id.toLowerCase().includes(q) ||
        r.name.toLowerCase().includes(q) ||
        r.category.toLowerCase().includes(q) ||
        r.description.toLowerCase().includes(q)
    )
  }, [catalog, query])

  const filteredExcluded = useMemo(() => {
    const list = catalog?.excluded_categories ?? []
    const q = query.trim().toLowerCase()
    if (!q) return list
    return list.filter(
      (e) =>
        e.id.toLowerCase().includes(q) ||
        e.name.toLowerCase().includes(q) ||
        e.reason.toLowerCase().includes(q)
    )
  }, [catalog, query])

  if (!open) return null

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-slate-950/40 backdrop-blur-[1px]" role="dialog" aria-modal="true" aria-label="Skill audit rule catalog">
      <div className="h-full w-full max-w-2xl bg-white dark:bg-slate-950 border-l border-gray-200 dark:border-white/10 shadow-2xl flex flex-col">
        <div className="flex items-start justify-between gap-4 px-6 py-4 border-b border-gray-200 dark:border-white/10">
          <div>
            <h2 className="text-base font-semibold text-gray-900 dark:text-gray-100">Rule catalog</h2>
            <p className="text-xs text-gray-600 dark:text-gray-400 mt-0.5">
              Inspect active static rules and policy packs intentionally excluded from skill audits.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close rule catalog"
            className="p-1.5 rounded-lg text-gray-500 hover:text-gray-900 hover:bg-gray-100 dark:text-gray-400 dark:hover:text-white dark:hover:bg-white/10"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="px-6 py-3 border-b border-gray-200 dark:border-white/10 flex flex-wrap items-center gap-3">
          <div className="inline-flex rounded-lg border border-gray-200 dark:border-white/10 p-0.5 bg-gray-50 dark:bg-slate-900">
            <button
              type="button"
              onClick={() => setSection('active')}
              className={`px-3 py-1 text-xs font-medium rounded-md transition-colors ${
                section === 'active'
                  ? 'bg-white dark:bg-slate-800 text-gray-900 dark:text-white shadow-sm'
                  : 'text-gray-600 dark:text-gray-400'
              }`}
            >
              Active rules ({catalog?.active_rules.length ?? 0})
            </button>
            <button
              type="button"
              onClick={() => setSection('excluded')}
              className={`px-3 py-1 text-xs font-medium rounded-md transition-colors ${
                section === 'excluded'
                  ? 'bg-white dark:bg-slate-800 text-gray-900 dark:text-white shadow-sm'
                  : 'text-gray-600 dark:text-gray-400'
              }`}
            >
              Excluded packs ({catalog?.excluded_categories.length ?? 0})
            </button>
          </div>

          <div className="relative flex-1 min-w-[200px]">
            <Search className="w-3.5 h-3.5 text-gray-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter by ID, category, or name"
              className="w-full pl-8 pr-3 py-1.5 text-xs rounded-lg border border-gray-200 dark:border-white/10 bg-white dark:bg-slate-900 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-cyan-500"
            />
          </div>

          {disabledRules.length > 0 && (
            <button
              type="button"
              onClick={onResetDisabled}
              className="text-xs font-medium text-cyan-700 dark:text-cyan-400 hover:underline"
            >
              Re-enable {disabledRules.length}
            </button>
          )}
        </div>

        <div className="flex-1 overflow-y-auto px-6 py-4 space-y-2.5">
          {section === 'active' ? (
            filteredActive.length === 0 ? (
              <div className="py-10 text-center text-xs text-gray-500 dark:text-gray-400">
                No active rules match your filter.
              </div>
            ) : (
              filteredActive.map((rule) => {
                const disabled = disabledSet.has(rule.id)
                const badgeClass = severityStyle[rule.severity.toUpperCase()] ?? severityStyle.INFO
                return (
                  <label
                    key={rule.id}
                    className={`flex items-start gap-3 p-3 rounded-lg border transition-colors cursor-pointer ${
                      disabled
                        ? 'border-gray-200 dark:border-white/10 bg-gray-50/70 dark:bg-slate-900/40 opacity-70'
                        : 'border-gray-200 dark:border-white/10 bg-white dark:bg-slate-900/70'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={!disabled}
                      onChange={() => onToggleRule(rule.id)}
                      className="mt-1 rounded border-gray-300 text-cyan-600 focus:ring-cyan-500"
                    />
                    <div className="flex-1 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-xs font-medium text-gray-900 dark:text-gray-100">{rule.name}</span>
                        <span className={`text-[10px] font-mono px-1.5 py-0.5 rounded border ${badgeClass}`}>
                          {rule.severity}
                        </span>
                        <span className="text-[10px] font-mono text-gray-500 dark:text-gray-400">{rule.source}</span>
                      </div>
                      <p className="text-[11px] font-mono text-cyan-700 dark:text-cyan-400 mt-0.5 break-all">{rule.id}</p>
                      <p className="text-xs text-gray-600 dark:text-gray-400 mt-1">{rule.description}</p>
                    </div>
                  </label>
                )
              })
            )
          ) : filteredExcluded.length === 0 ? (
            <div className="py-10 text-center text-xs text-gray-500 dark:text-gray-400">
              No excluded packs match your filter.
            </div>
          ) : (
            filteredExcluded.map((item) => (
              <div
                key={item.id}
                className="p-3 rounded-lg border border-gray-200 dark:border-white/10 bg-gray-50/70 dark:bg-slate-900/50"
              >
                <div className="flex items-center gap-2">
                  <Ban className="w-3.5 h-3.5 text-gray-500 shrink-0" />
                  <span className="text-xs font-medium text-gray-900 dark:text-gray-100">{item.name}</span>
                </div>
                <p className="text-[11px] font-mono text-gray-500 dark:text-gray-400 mt-0.5">{item.id}</p>
                <p className="text-xs text-gray-600 dark:text-gray-400 mt-1">{item.reason}</p>
              </div>
            ))
          )}
        </div>

        <div className="px-6 py-3 border-t border-gray-200 dark:border-white/10 bg-gray-50/60 dark:bg-slate-900/60 flex items-center gap-2 text-[11px] text-gray-600 dark:text-gray-400">
          <ShieldAlert className="w-3.5 h-3.5 text-amber-500 shrink-0" />
          <span>Disabling any active rule marks clean runs as PASSED_PARTIAL instead of PASSED.</span>
        </div>
      </div>
    </div>
  )
}
