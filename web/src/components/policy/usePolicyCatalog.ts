import { useState, useEffect, useCallback, useRef } from 'react'
import { PolicyPack, DlpRule, DlpValidatorMeta } from '../../types'
import { api } from '../../api'

export interface PolicyCatalogCounts {
  packs: number
  rules: number
}

export interface UsePolicyCatalogOptions {
  onCountsChange?: (counts: PolicyCatalogCounts) => void
}

export function usePolicyCatalog({ onCountsChange }: UsePolicyCatalogOptions = {}) {
  const [packs, setPacks] = useState<PolicyPack[]>([])
  const [rules, setRules] = useState<DlpRule[]>([])
  const [validators, setValidators] = useState<DlpValidatorMeta[]>([])
  const [isLoading, setIsLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [testRule, setTestRule] = useState<DlpRule | null>(null)

  const onCountsChangeRef = useRef(onCountsChange)
  onCountsChangeRef.current = onCountsChange

  const clearError = useCallback(() => setError(null), [])

  const fetchData = useCallback(async (signal?: AbortSignal) => {
    try {
      setIsLoading(true)
      setError(null)
      const [packsRes, rulesRes, validatorsRes] = await Promise.all([
        api.getPolicyPacks(signal),
        api.getDlpRules(undefined, signal),
        api.getDlpValidators(signal).catch(() => ({ validators: [] as DlpValidatorMeta[] })),
      ])
      if (signal?.aborted) return

      const nextPacks = packsRes.packs || []
      const nextRules = rulesRes.rules || []
      setPacks(nextPacks)
      setRules(nextRules)
      setValidators(validatorsRes.validators || [])
      setTestRule((prev) => (prev ? nextRules.find((r) => r.id === prev.id) ?? null : null))
      onCountsChangeRef.current?.({ packs: nextPacks.length, rules: nextRules.length })
    } catch (err: unknown) {
      if (signal?.aborted || (err instanceof DOMException && err.name === 'AbortError')) {
        return
      }
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      if (!signal?.aborted) {
        setIsLoading(false)
      }
    }
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    void fetchData(controller.signal)
    return () => controller.abort()
  }, [fetchData])

  const saveRule = useCallback(
    async (ruleData: Partial<DlpRule>, ruleToEdit?: DlpRule | null) => {
      if (ruleToEdit) {
        await api.updateDlpRule(ruleToEdit.id, ruleData)
      } else {
        await api.createDlpRule(ruleData)
      }
      await fetchData()
    },
    [fetchData]
  )

  const deleteRule = useCallback(
    async (rule: DlpRule) => {
      if (!window.confirm(`Are you sure you want to delete custom rule "${rule.name}" (${rule.id})?`)) {
        return
      }
      try {
        setError(null)
        await api.deleteDlpRule(rule.id)
        setTestRule((prev) => (prev?.id === rule.id ? null : prev))
        await fetchData()
      } catch (err: unknown) {
        setError(`Failed to delete rule: ${err instanceof Error ? err.message : String(err)}`)
      }
    },
    [fetchData]
  )

  const savePack = useCallback(
    async (packData: Partial<PolicyPack>, packToEdit?: PolicyPack | null) => {
      if (packToEdit) {
        await api.updatePolicyPack(packToEdit.id, packData)
      } else {
        await api.createPolicyPack(packData)
      }
      await fetchData()
    },
    [fetchData]
  )

  const deletePack = useCallback(
    async (pack: PolicyPack) => {
      if (!window.confirm(`Are you sure you want to delete custom pack "${pack.name}" (${pack.id})?`)) {
        return
      }
      try {
        setError(null)
        await api.deletePolicyPack(pack.id)
        await fetchData()
      } catch (err: unknown) {
        setError(`Failed to delete pack: ${err instanceof Error ? err.message : String(err)}`)
      }
    },
    [fetchData]
  )

  return {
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
    clearError,
  }
}
