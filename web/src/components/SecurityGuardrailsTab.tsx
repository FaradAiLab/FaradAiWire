import React, { useState, useEffect, useCallback, useRef } from 'react'
import { ShieldCheck, Sparkles, Layers, FileCode } from 'lucide-react'
import { PolicyPack, DlpRule } from '../types'
import { DlpRulesTab } from './DlpRulesTab'
import { PolicyPacksTab } from './PolicyPacksTab'
import { GuardsTab } from './GuardsTab'
import { PackRulesViewModal } from './policy/PackRulesViewModal'
import { PackEditorModal } from './policy/PackEditorModal'
import { RuleEditorModal } from './policy/RuleEditorModal'
import { usePolicyCatalog, PolicyCatalogCounts } from './policy/usePolicyCatalog'

export type GuardrailSubTab = 'packs' | 'rules' | 'guard'

const TAB_ORDER: readonly GuardrailSubTab[] = ['rules', 'packs', 'guard']

export interface SecurityGuardrailsTabProps {
  initialSubTab?: GuardrailSubTab
  onSubTabChange?: (subTab: GuardrailSubTab) => void
  onPolicyPackCountChange?: (count: number) => void
}

export const SecurityGuardrailsTab: React.FC<SecurityGuardrailsTabProps> = ({
  initialSubTab = 'packs',
  onSubTabChange,
  onPolicyPackCountChange,
}) => {
  const [activeSubTab, setActiveSubTab] = useState<GuardrailSubTab>(initialSubTab)
  const [dlpCounts, setDlpCounts] = useState<PolicyCatalogCounts | null>(null)

  const [selectedPackForRules, setSelectedPackForRules] = useState<PolicyPack | null>(null)
  const [isPackEditorOpen, setIsPackEditorOpen] = useState(false)
  const [packToEdit, setPackToEdit] = useState<PolicyPack | null>(null)
  const [isRuleEditorOpen, setIsRuleEditorOpen] = useState(false)
  const [ruleToEdit, setRuleToEdit] = useState<DlpRule | null>(null)

  const tabRefs = useRef<Partial<Record<GuardrailSubTab, HTMLButtonElement | null>>>({})
  const sandboxRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    setActiveSubTab(initialSubTab)
  }, [initialSubTab])

  const handleSelectSubTab = useCallback(
    (tab: GuardrailSubTab) => {
      setActiveSubTab(tab)
      onSubTabChange?.(tab)
    },
    [onSubTabChange]
  )

  const handleDlpCountsChange = useCallback(
    (counts: PolicyCatalogCounts) => {
      setDlpCounts(counts)
      onPolicyPackCountChange?.(counts.packs)
    },
    [onPolicyPackCountChange]
  )

  const {
    packs,
    rules,
    validators,
    isLoading,
    error,
    testRule,
    setTestRule,
    fetchData,
    saveRule,
    deleteRule,
    savePack,
    deletePack,
  } = usePolicyCatalog({ onCountsChange: handleDlpCountsChange })

  const handleKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const idx = TAB_ORDER.indexOf(activeSubTab)
    let nextTab: GuardrailSubTab | null = null

    if (e.key === 'ArrowRight') {
      nextTab = TAB_ORDER[(idx + 1) % TAB_ORDER.length]
    } else if (e.key === 'ArrowLeft') {
      nextTab = TAB_ORDER[(idx - 1 + TAB_ORDER.length) % TAB_ORDER.length]
    } else if (e.key === 'Home') {
      nextTab = TAB_ORDER[0]
    } else if (e.key === 'End') {
      nextTab = TAB_ORDER[TAB_ORDER.length - 1]
    }

    if (nextTab) {
      e.preventDefault()
      handleSelectSubTab(nextTab)
      tabRefs.current[nextTab]?.focus()
    }
  }

  const handleTestRuleInSandbox = useCallback(
    (rule: DlpRule) => {
      setTestRule(rule)
      handleSelectSubTab('rules')
      setTimeout(() => {
        sandboxRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' })
      }, 50)
    },
    [handleSelectSubTab, setTestRule]
  )

  const tabClassName = (isSelected: boolean) =>
    `flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-medium transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent whitespace-nowrap shrink-0 ${
      isSelected
        ? 'bg-surface text-primary shadow-sm border border-subtle font-semibold'
        : 'text-muted hover:text-primary hover:bg-surface/60 border border-transparent'
    }`

  return (
    <div className="space-y-6">
      {/* Header & Segmented Controller */}
      <div className="bg-surface/90 backdrop-blur-md border border-subtle rounded-2xl p-5 shadow-sm transition-all">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <span className="p-2 rounded-xl bg-cyan-50 dark:bg-cyan-500/10 border border-cyan-200 dark:border-cyan-500/20 text-accent shrink-0">
              <ShieldCheck className="w-5 h-5" />
            </span>
            <div>
              <h1 className="text-lg font-bold text-primary tracking-tight flex items-center gap-2 flex-wrap">
                <span>Security Guardrails</span>
                <span className="text-[11px] font-mono uppercase px-2 py-0.5 rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200 dark:bg-emerald-500/10 dark:text-emerald-300 dark:border-emerald-500/20 font-medium">
                  Defense-In-Depth
                </span>
              </h1>
              <p className="text-xs text-muted mt-0.5">
                Multi-tier inspection pipeline pairing sub-millisecond regex &amp; DLP policy packs with local neural semantic security guards.
              </p>
            </div>
          </div>

          {/* Segmented Switcher Control */}
          <div
            role="tablist"
            aria-label="Security Guardrails Modes"
            onKeyDown={handleKeyDown}
            className="flex flex-nowrap items-center gap-1 overflow-x-auto max-w-full p-1 bg-canvas rounded-xl border border-subtle self-start lg:self-auto shrink-0"
          >
            <button
              ref={(el) => {
                tabRefs.current.rules = el
              }}
              type="button"
              role="tab"
              id="tab-guardrails-rules"
              aria-selected={activeSubTab === 'rules'}
              aria-controls="panel-guardrails-rules"
              tabIndex={activeSubTab === 'rules' ? 0 : -1}
              onClick={() => handleSelectSubTab('rules')}
              className={tabClassName(activeSubTab === 'rules')}
            >
              <FileCode
                className={`w-3.5 h-3.5 ${
                  activeSubTab === 'rules' ? 'text-accent' : 'text-muted'
                }`}
              />
              <span>DLP Rules</span>
              {dlpCounts !== null && (
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-surface-elevated text-secondary">
                  {dlpCounts.rules}
                </span>
              )}
            </button>

            <button
              ref={(el) => {
                tabRefs.current.packs = el
              }}
              type="button"
              role="tab"
              id="tab-guardrails-packs"
              aria-selected={activeSubTab === 'packs'}
              aria-controls="panel-guardrails-packs"
              tabIndex={activeSubTab === 'packs' ? 0 : -1}
              onClick={() => handleSelectSubTab('packs')}
              className={tabClassName(activeSubTab === 'packs')}
            >
              <Layers
                className={`w-3.5 h-3.5 ${
                  activeSubTab === 'packs' ? 'text-accent' : 'text-muted'
                }`}
              />
              <span>Policy Packs</span>
              {dlpCounts !== null && (
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-surface-elevated text-secondary">
                  {dlpCounts.packs}
                </span>
              )}
            </button>

            <button
              ref={(el) => {
                tabRefs.current.guard = el
              }}
              type="button"
              role="tab"
              id="tab-guardrails-guard"
              aria-selected={activeSubTab === 'guard'}
              aria-controls="panel-guardrails-guard"
              tabIndex={activeSubTab === 'guard' ? 0 : -1}
              onClick={() => handleSelectSubTab('guard')}
              className={tabClassName(activeSubTab === 'guard')}
            >
              <Sparkles
                className={`w-3.5 h-3.5 ${
                  activeSubTab === 'guard'
                    ? 'text-indigo-600 dark:text-indigo-400'
                    : 'text-muted'
                }`}
              />
              <span>Semantic Security Guard</span>
              <span className="hidden sm:inline-block text-[10px] font-mono px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 dark:bg-indigo-500/20 dark:text-indigo-300 ml-1">
                Neural
              </span>
            </button>
          </div>
        </div>
      </div>

      {/* Three distinct tabpanels matching every tab's aria-controls */}
      <div
        id="panel-guardrails-rules"
        role="tabpanel"
        aria-labelledby="tab-guardrails-rules"
        hidden={activeSubTab !== 'rules'}
      >
        <DlpRulesTab
          rules={rules}
          isLoading={isLoading}
          error={error}
          testRule={testRule}
          sandboxRef={sandboxRef}
          onRefresh={() => void fetchData()}
          onCreateRule={() => {
            setRuleToEdit(null)
            setIsRuleEditorOpen(true)
          }}
          onEditRule={(r) => {
            setRuleToEdit(r)
            setIsRuleEditorOpen(true)
          }}
          onDeleteRule={(r) => void deleteRule(r)}
          onTestRule={handleTestRuleInSandbox}
          onClearActiveRule={() => setTestRule(null)}
        />
      </div>

      <div
        id="panel-guardrails-packs"
        role="tabpanel"
        aria-labelledby="tab-guardrails-packs"
        hidden={activeSubTab !== 'packs'}
      >
        <PolicyPacksTab
          packs={packs}
          ruleCount={rules.length}
          isLoading={isLoading}
          error={error}
          onRefresh={() => void fetchData()}
          onCreatePack={() => {
            setPackToEdit(null)
            setIsPackEditorOpen(true)
          }}
          onViewRules={(p) => setSelectedPackForRules(p)}
          onEditPack={(p) => {
            setPackToEdit(p)
            setIsPackEditorOpen(true)
          }}
          onDeletePack={(p) => void deletePack(p)}
        />
      </div>

      <div
        id="panel-guardrails-guard"
        role="tabpanel"
        aria-labelledby="tab-guardrails-guard"
        hidden={activeSubTab !== 'guard'}
      >
        {activeSubTab === 'guard' && <GuardsTab />}
      </div>

      {/* Shared Governance Modals */}
      <PackRulesViewModal
        isOpen={!!selectedPackForRules}
        onClose={() => setSelectedPackForRules(null)}
        pack={selectedPackForRules}
        catalogRules={rules}
        onTestRule={handleTestRuleInSandbox}
      />

      <PackEditorModal
        isOpen={isPackEditorOpen}
        onClose={() => setIsPackEditorOpen(false)}
        packToEdit={packToEdit}
        availableRules={rules}
        onSave={(data) => savePack(data, packToEdit)}
      />

      <RuleEditorModal
        isOpen={isRuleEditorOpen}
        onClose={() => setIsRuleEditorOpen(false)}
        ruleToEdit={ruleToEdit}
        validators={validators}
        onSave={(data) => saveRule(data, ruleToEdit)}
      />
    </div>
  )
}
