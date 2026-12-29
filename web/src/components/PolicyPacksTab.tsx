import React from 'react'
import { PolicyPack } from '../types'
import { PackCard } from './policy/PackCard'
import { Button } from './ui/Button'
import {
  ShieldCheck,
  Layers,
  Globe2,
  Database,
  Plus,
  RefreshCw,
  AlertCircle,
} from 'lucide-react'

export interface PolicyPacksTabProps {
  packs: PolicyPack[]
  ruleCount: number
  isLoading: boolean
  error: string | null
  onRefresh: () => void
  onCreatePack: () => void
  onViewRules: (pack: PolicyPack) => void
  onEditPack: (pack: PolicyPack) => void
  onDeletePack: (pack: PolicyPack) => void
}

export const PolicyPacksTab: React.FC<PolicyPacksTabProps> = ({
  packs,
  ruleCount,
  isLoading,
  error,
  onRefresh,
  onCreatePack,
  onViewRules,
  onEditPack,
  onDeletePack,
}) => {
  const regionalCount = packs.filter((p) => p.category?.toLowerCase() === 'compliance').length
  const domainCount = packs.filter((p) => p.category?.toLowerCase() !== 'compliance').length

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-bold font-mono tracking-tight text-primary">
            Policy Packs
          </h2>
          <p className="text-xs text-muted font-mono mt-0.5">
            Pre-configured regional compliance sets, domain sanitizers, and custom bundles.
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
            onClick={onCreatePack}
          >
            New Policy Pack
          </Button>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 font-mono">
        <div className="bg-surface border border-subtle rounded-2xl p-4 shadow-xs">
          <div className="flex items-center gap-2 text-xs text-muted">
            <Layers className="w-4 h-4 text-accent-primary" />
            <span>Active Policy Packs</span>
          </div>
          <div className="text-2xl font-bold text-primary mt-2">{packs.length}</div>
          <p className="text-[10px] text-muted mt-0.5">Enforceable packages</p>
        </div>

        <div className="bg-surface border border-subtle rounded-2xl p-4 shadow-xs">
          <div className="flex items-center gap-2 text-xs text-muted">
            <ShieldCheck className="w-4 h-4 text-emerald-500" />
            <span>Catalog DLP Rules</span>
          </div>
          <div className="text-2xl font-bold text-primary mt-2">{ruleCount}</div>
          <p className="text-[10px] text-muted mt-0.5">Pattern regex rules</p>
        </div>

        <div className="bg-surface border border-subtle rounded-2xl p-4 shadow-xs">
          <div className="flex items-center gap-2 text-xs text-muted">
            <Globe2 className="w-4 h-4 text-indigo-500" />
            <span>Regional Sets</span>
          </div>
          <div className="text-2xl font-bold text-primary mt-2">{regionalCount}</div>
          <p className="text-[10px] text-muted mt-0.5">KVKK, QCB, GDPR</p>
        </div>

        <div className="bg-surface border border-subtle rounded-2xl p-4 shadow-xs">
          <div className="flex items-center gap-2 text-xs text-muted">
            <Database className="w-4 h-4 text-amber-500" />
            <span>Domain Sanitizers</span>
          </div>
          <div className="text-2xl font-bold text-primary mt-2">{domainCount}</div>
          <p className="text-[10px] text-muted mt-0.5">Cloud Infra &amp; Database</p>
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
        <div
          className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4"
          aria-busy="true"
          aria-label="Loading policy packs"
        >
          {Array.from({ length: 3 }).map((_, i) => (
            <div
              key={i}
              className="bg-surface border border-subtle rounded-2xl p-5 space-y-4 animate-pulse"
            >
              <div className="flex items-center justify-between gap-3">
                <div className="h-9 w-40 rounded-xl bg-surface-elevated" />
                <div className="h-5 w-16 rounded-full bg-surface-muted" />
              </div>
              <div className="h-8 w-full rounded bg-surface-elevated" />
              <div className="h-9 w-full rounded-xl bg-surface-elevated" />
            </div>
          ))}
        </div>
      ) : !error && packs.length === 0 ? (
        <div
          role="status"
          className="bg-surface border border-dashed border-subtle rounded-2xl p-12 text-center"
        >
          <Layers className="w-10 h-10 text-muted mx-auto" />
          <h3 className="mt-3 text-sm font-bold font-mono text-primary">
            No policy packs found
          </h3>
          <p className="mt-1 text-xs text-muted font-mono max-w-md mx-auto">
            Bundle built-in or custom DLP rules into a reusable policy pack to attach across profiles.
          </p>
          <Button
            variant="primary"
            size="sm"
            className="mt-4"
            icon={<Plus className="w-4 h-4" />}
            onClick={onCreatePack}
          >
            Create Policy Pack
          </Button>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {packs.map((pack) => (
            <PackCard
              key={pack.id}
              pack={pack}
              onViewRules={onViewRules}
              onEdit={onEditPack}
              onDelete={onDeletePack}
            />
          ))}
        </div>
      )}
    </div>
  )
}
