import React from 'react'
import { DlpRule } from '../types'
import { RegexTesterCard } from './policy/RegexTesterCard'
import { RulesCatalogList } from './policy/RulesCatalogList'
import { Button } from './ui/Button'
import { Plus, RefreshCw, AlertCircle } from 'lucide-react'

export interface DlpRulesTabProps {
  rules: DlpRule[]
  isLoading: boolean
  error: string | null
  testRule: DlpRule | null
  sandboxRef: React.RefObject<HTMLDivElement>
  onRefresh: () => void
  onCreateRule: () => void
  onEditRule: (rule: DlpRule) => void
  onDeleteRule: (rule: DlpRule) => void
  onTestRule: (rule: DlpRule) => void
  onClearActiveRule: () => void
}

export const DlpRulesTab: React.FC<DlpRulesTabProps> = ({
  rules,
  isLoading,
  error,
  testRule,
  sandboxRef,
  onRefresh,
  onCreateRule,
  onEditRule,
  onDeleteRule,
  onTestRule,
  onClearActiveRule,
}) => {
  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-bold font-mono tracking-tight text-primary">
            DLP Rules &amp; Live Sandbox
          </h2>
          <p className="text-xs text-muted font-mono mt-0.5">
            Create custom deterministic regex rules, browse built-in detectors, and test payloads against the Go RE2 engine.
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <Button
            variant="secondary"
            size="sm"
            icon={<RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin' : ''}`} />}
            onClick={onRefresh}
            disabled={isLoading}
          >
            Refresh
          </Button>
          <Button
            variant="primary"
            size="sm"
            icon={<Plus className="w-4 h-4" />}
            onClick={onCreateRule}
          >
            New DLP Rule
          </Button>
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="p-4 rounded-xl border border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300 text-xs font-mono flex items-center justify-between gap-2"
        >
          <div className="flex items-center gap-2">
            <AlertCircle className="w-4 h-4 text-rose-500 shrink-0" />
            <span>{error}</span>
          </div>
          <Button variant="ghost" size="sm" onClick={onRefresh}>
            Retry
          </Button>
        </div>
      )}

      {isLoading ? (
        <div className="space-y-6" aria-busy="true" aria-label="Loading DLP rules">
          <div className="bg-surface border border-subtle rounded-2xl p-5 space-y-4 animate-pulse">
            <div className="h-5 w-56 rounded bg-surface-muted" />
            <div className="h-20 w-full rounded-xl bg-surface-elevated" />
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="h-28 rounded-xl bg-surface-elevated" />
              <div className="h-28 rounded-xl bg-surface-elevated" />
            </div>
          </div>

          <div className="bg-surface border border-subtle rounded-2xl p-4 space-y-3 animate-pulse">
            {Array.from({ length: 5 }).map((_, i) => (
              <div key={i} className="h-12 w-full rounded-xl bg-surface-elevated" />
            ))}
          </div>
        </div>
      ) : (
        <div className="space-y-6">
          <div ref={sandboxRef}>
            <RegexTesterCard
              rules={rules}
              activeRule={testRule}
              onClearActiveRule={onClearActiveRule}
            />
          </div>

          <RulesCatalogList
            rules={rules}
            activeRuleId={testRule?.id}
            onEditRule={onEditRule}
            onDeleteRule={onDeleteRule}
            onTestRule={onTestRule}
          />
        </div>
      )}
    </div>
  )
}
