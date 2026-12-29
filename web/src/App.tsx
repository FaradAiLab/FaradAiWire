import React, { useState, useEffect, useCallback, useRef, Suspense } from 'react'
import { Header } from './components/Header'
import { Navigation, TabId } from './components/Navigation'
import { HITLModal } from './components/HITLModal'
import { SecurityAlertToasts } from './components/SecurityAlertToasts'
import {
  SECURITY_ALERT_TTL_MS,
  dismissSecurityAlert,
  pushSecurityAlert,
  type SecurityAlertTargetFragment,
} from './components/securityAlertLogic'
import { GatewayStatus, SecurityAlertEvent, ThemeMode } from './types'
import { api, ADMIN_UNAUTHORIZED_EVENT } from './api'
import { getAdminConsoleHost } from './constants'
import type { GuardrailSubTab } from './components/SecurityGuardrailsTab'
import type { AuditSubTab } from './components/AuditLogsTab'
import { AuthGateModal } from './components/AuthGateModal'

// Lazy-loaded domain tabs for code-splitting and faster initial page paint
const OverviewTab = React.lazy(() =>
  import('./components/OverviewTab').then((m) => ({ default: m.OverviewTab }))
)
const ProtocolsTab = React.lazy(() =>
  import('./components/ProtocolsTab').then((m) => ({ default: m.ProtocolsTab }))
)
const AgentsTab = React.lazy(() =>
  import('./components/AgentsTab').then((m) => ({ default: m.AgentsTab }))
)
const SecurityGuardrailsTab = React.lazy(() =>
  import('./components/SecurityGuardrailsTab').then((m) => ({ default: m.SecurityGuardrailsTab }))
)
const AuditLogsTab = React.lazy(() =>
  import('./components/AuditLogsTab').then((m) => ({ default: m.AuditLogsTab }))
)
const SkillAuditTab = React.lazy(() =>
  import('./components/skill-audit/SkillAuditTab').then((m) => ({ default: m.SkillAuditTab }))
)

import { SettingsModal } from './components/SettingsModal'

const VALID_TABS: readonly TabId[] = [
  'overview',
  'protocols',
  'agents',
  'guardrails',
  'skill-audit',
  'audit',
]

// Normalizes legacy or aliased hash routes to canonical tabs
const resolveCanonicalTab = (rawHash: string): TabId => {
  const clean = rawHash.replace('#', '')
  if (clean === 'tools') return 'protocols'
  if (clean === 'policy-packs' || clean === 'dlp-rules' || clean === 'policies' || clean === 'guards') return 'guardrails'
  if (clean === 'audit' || clean.startsWith('audit/')) return 'audit'
  if (VALID_TABS.includes(clean as TabId)) return clean as TabId
  return 'overview'
}

const resolveAuditSubTab = (rawHash: string): AuditSubTab => {
  const clean = rawHash.replace('#', '')
  if (clean === 'audit/sessions') return 'sessions'
  if (clean === 'audit/security') return 'security'
  return 'invocations'
}

const resolveGuardrailSubTab = (rawHash: string): GuardrailSubTab | null => {
  const clean = rawHash.replace('#', '')
  if (clean === 'guards') return 'guard'
  if (clean === 'dlp-rules' || clean === 'policies') return 'rules'
  if (clean === 'policy-packs') return 'packs'
  return null
}

const getInitialTab = (): TabId => {
  if (typeof window !== 'undefined') {
    return resolveCanonicalTab(window.location.hash)
  }
  return 'overview'
}

const getInitialGuardrailSubTab = (): GuardrailSubTab => {
  if (typeof window !== 'undefined') {
    return resolveGuardrailSubTab(window.location.hash) ?? 'packs'
  }
  return 'packs'
}

const getInitialAuditSubTab = (): AuditSubTab => {
  if (typeof window !== 'undefined') {
    return resolveAuditSubTab(window.location.hash)
  }
  return 'invocations'
}

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<TabId>(getInitialTab)
  const [guardrailSubTab, setGuardrailSubTab] = useState<GuardrailSubTab>(getInitialGuardrailSubTab)
  const [auditSubTab, setAuditSubTab] = useState<AuditSubTab>(getInitialAuditSubTab)
  const [status, setStatus] = useState<GatewayStatus | null>(null)
  const [isReloading, setIsReloading] = useState(false)
  const [isSettingsOpen, setIsSettingsOpen] = useState(false)
  const [settingsInitialTab, setSettingsInitialTab] = useState<'keys' | 'filters' | 'operational'>('keys')
  const [isAuthLocked, setIsAuthLocked] = useState(false)
  const [authEpoch, setAuthEpoch] = useState(0)
  const [securityAlerts, setSecurityAlerts] = useState<SecurityAlertEvent[]>([])
  const alertTimersRef = useRef<Map<string, ReturnType<typeof setTimeout>>>(new Map())

  const clearAllAlertTimers = useCallback(() => {
    for (const timer of alertTimersRef.current.values()) {
      clearTimeout(timer)
    }
    alertTimersRef.current.clear()
  }, [])

  const handleDismissSecurityAlert = useCallback((eventId: string) => {
    const existing = alertTimersRef.current.get(eventId)
    if (existing) {
      clearTimeout(existing)
      alertTimersRef.current.delete(eventId)
    }
    setSecurityAlerts((prev) => dismissSecurityAlert(prev, eventId))
  }, [])

  const handleSecurityAlert = useCallback(
    (alert: SecurityAlertEvent) => {
      setSecurityAlerts((prev) => {
        const next = pushSecurityAlert(prev, alert)
        const nextIds = new Set(next.map((item) => item.event_id))
        for (const [id, timer] of alertTimersRef.current.entries()) {
          if (!nextIds.has(id)) {
            clearTimeout(timer)
            alertTimersRef.current.delete(id)
          }
        }
        return next
      })

      const prevTimer = alertTimersRef.current.get(alert.event_id)
      if (prevTimer) {
        clearTimeout(prevTimer)
      }
      const timer = setTimeout(() => {
        alertTimersRef.current.delete(alert.event_id)
        setSecurityAlerts((prev) => dismissSecurityAlert(prev, alert.event_id))
      }, SECURITY_ALERT_TTL_MS)
      alertTimersRef.current.set(alert.event_id, timer)
    },
    []
  )

  const handleNavigateSecurityAlert = useCallback((fragment: SecurityAlertTargetFragment) => {
    if (typeof window !== 'undefined') {
      window.location.hash = fragment
    }
  }, [])

  useEffect(() => {
    if (isAuthLocked) {
      clearAllAlertTimers()
      setSecurityAlerts([])
    }
  }, [isAuthLocked, clearAllAlertTimers])

  useEffect(() => {
    return () => {
      clearAllAlertTimers()
    }
  }, [clearAllAlertTimers])

  // Theme state with localStorage and OS preference sync
  const [themeMode, setThemeMode] = useState<ThemeMode>(() => {
    if (typeof window !== 'undefined') {
      const saved = localStorage.getItem('faradaiwire_theme') as ThemeMode
      if (saved === 'light' || saved === 'dark' || saved === 'system') return saved
    }
    return 'system'
  })

  const applyTheme = useCallback((mode: ThemeMode) => {
    if (typeof window === 'undefined') return
    const isDark =
      mode === 'dark' ||
      (mode === 'system' && window.matchMedia('(prefers-color-scheme: dark)').matches)

    if (isDark) {
      document.documentElement.classList.add('dark')
      document.documentElement.classList.remove('light')
    } else {
      document.documentElement.classList.add('light')
      document.documentElement.classList.remove('dark')
    }
  }, [])

  const handleThemeChange = useCallback((mode: ThemeMode) => {
    setThemeMode(mode)
    if (typeof window !== 'undefined') {
      localStorage.setItem('faradaiwire_theme', mode)
    }
    applyTheme(mode)
  }, [applyTheme])

  useEffect(() => {
    applyTheme(themeMode)

    if (typeof window === 'undefined') return
    const mediaQuery = window.matchMedia('(prefers-color-scheme: dark)')
    const onMediaChange = () => {
      const current = localStorage.getItem('faradaiwire_theme')
      if (!current || current === 'system') {
        applyTheme('system')
      }
    }

    mediaQuery.addEventListener('change', onMediaChange)
    return () => mediaQuery.removeEventListener('change', onMediaChange)
  }, [themeMode, applyTheme])

  // Badge counts
  const [agentCount, setAgentCount] = useState(0)
  const [protocolCount, setProtocolCount] = useState(0)
  const [policyPackCount, setPolicyPackCount] = useState(0)

  // Sync hash with browser history and deep linking
  const handleTabChange = useCallback((tab: TabId) => {
    setActiveTab(tab)
    if (typeof window !== 'undefined') {
      window.location.hash = tab
    }
  }, [])

  const handleGuardrailSubTabChange = useCallback((subTab: GuardrailSubTab) => {
    setGuardrailSubTab(subTab)
    if (typeof window !== 'undefined') {
      window.location.hash =
        subTab === 'guard' ? 'guards' : subTab === 'rules' ? 'dlp-rules' : 'policy-packs'
    }
  }, [])

  const handleAuditSubTabChange = useCallback((subTab: AuditSubTab) => {
    setAuditSubTab(subTab)
    if (typeof window !== 'undefined') {
      window.location.hash = subTab === 'security' ? 'audit/security' : 'audit'
    }
  }, [])

  useEffect(() => {
    const onHashChange = () => {
      const raw = window.location.hash.replace('#', '')
      if (raw === 'api-keys') {
        setSettingsInitialTab('keys')
        setIsSettingsOpen(true)
        return
      }
      if (raw === 'filters') {
        setSettingsInitialTab('filters')
        setIsSettingsOpen(true)
        return
      }
      if (raw === 'settings' || raw === 'operational' || raw === 'system-settings') {
        setSettingsInitialTab('operational')
        setIsSettingsOpen(true)
        return
      }
      const nextSubTab = resolveGuardrailSubTab(raw)
      if (nextSubTab !== null) {
        setGuardrailSubTab(nextSubTab)
      }
      if (raw === 'audit' || raw.startsWith('audit/')) {
        setAuditSubTab(resolveAuditSubTab(raw))
      }
      const canonical = resolveCanonicalTab(raw)
      setActiveTab(canonical)
    }
    window.addEventListener('hashchange', onHashChange)
    return () => window.removeEventListener('hashchange', onHashChange)
  }, [])

  const fetchStatus = useCallback(async (signal?: AbortSignal) => {
    try {
      const s = await api.getStatus(signal)
      setStatus(s)
    } catch {
      // ignore aborted or network failure
    }
  }, [])

  const fetchCounts = useCallback(async (signal?: AbortSignal) => {
    try {
      const [aRes, pRes, packRes] = await Promise.all([
        api.getAgents(signal).catch(() => ({ agents: [] })),
        api.getProtocols(signal).catch(() => ({ protocols: [] })),
        api.getPolicyPacks(signal).catch(() => ({ packs: [] })),
      ])
      setAgentCount(aRes.agents?.length || 0)
      setProtocolCount(pRes.protocols?.length || 0)
      setPolicyPackCount(packRes.packs?.length || 0)
    } catch {
      // ignore
    }
  }, [])

  useEffect(() => {
    const onUnauthorized = () => {
      setIsAuthLocked(true)
    }
    window.addEventListener(ADMIN_UNAUTHORIZED_EVENT, onUnauthorized)
    return () => window.removeEventListener(ADMIN_UNAUTHORIZED_EVENT, onUnauthorized)
  }, [])

  const handleAuthenticated = useCallback(() => {
    setIsAuthLocked(false)
    setAuthEpoch((prev) => prev + 1)
    void fetchStatus()
    void fetchCounts()
  }, [fetchStatus, fetchCounts])

  const handleLockSession = useCallback(async () => {
    try {
      await api.logoutAdminSession()
    } catch {
      // ignore
    }
    setIsAuthLocked(true)
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    fetchStatus(controller.signal)
    fetchCounts(controller.signal)

    const timer = setInterval(() => {
      fetchStatus()
    }, 10000)

    return () => {
      controller.abort()
      clearInterval(timer)
    }
  }, [fetchStatus, fetchCounts])

  const handleReload = async () => {
    try {
      setIsReloading(true)
      await api.reloadGateway()
      await Promise.all([fetchStatus(), fetchCounts()])
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err)
      alert(`Reload failed: ${msg}`)
    } finally {
      setIsReloading(false)
    }
  }

  const renderActiveTab = () => {
    switch (activeTab) {
      case 'overview':
        return <OverviewTab status={status} onRefresh={fetchStatus} />
      case 'protocols':
        return <ProtocolsTab status={status} />
      case 'agents':
        return <AgentsTab status={status} />
      case 'guardrails':
        return (
          <SecurityGuardrailsTab
            initialSubTab={guardrailSubTab}
            onSubTabChange={handleGuardrailSubTabChange}
            onPolicyPackCountChange={setPolicyPackCount}
          />
        )
      case 'skill-audit':
        return <SkillAuditTab />
      case 'audit':
        return (
          <AuditLogsTab
            initialSubTab={auditSubTab}
            onSubTabChange={handleAuditSubTabChange}
          />
        )
      default:
        return <OverviewTab status={status} onRefresh={fetchStatus} />
    }
  }

  return (
    <div className="min-h-screen flex flex-col bg-canvas text-primary selection:bg-cyan-500/20 selection:text-cyan-600 dark:selection:text-cyan-300 transition-colors duration-150">
      <Header
        status={status}
        onReload={handleReload}
        isReloading={isReloading}
        themeMode={themeMode}
        onThemeChange={handleThemeChange}
        onLockSession={status?.admin_auth_required ? handleLockSession : undefined}
        onOpenSettings={() => {
          setSettingsInitialTab('keys')
          setIsSettingsOpen(true)
        }}
      />

      <Navigation
        activeTab={activeTab}
        onTabChange={handleTabChange}
        agentCount={agentCount}
        protocolCount={protocolCount}
        activeFilterCount={
          (status?.active_filters || []).filter((f) =>
            ['prefill_block', 'dlp', 'rate_limiting', 'loop_protection', 'guard', 'hitl', 'schema_validation'].includes(f)
          ).length
        }
        policyPackCount={policyPackCount}
      />

      <main key={authEpoch} className="flex-1 max-w-7xl w-full mx-auto p-6">
        <Suspense
          fallback={
            <div className="glass-card p-12 text-center text-xs text-muted font-mono animate-pulse rounded-2xl flex flex-col items-center justify-center gap-3">
              <div className="w-5 h-5 border-2 border-cyan-500 border-t-transparent rounded-full animate-spin" />
              <span>Loading interface view...</span>
            </div>
          }
        >
          {renderActiveTab()}
        </Suspense>
      </main>

      <footer className="border-t border-subtle py-4 px-6 text-center text-xs text-muted font-mono flex flex-wrap items-center justify-between gap-4">
        <div>FaradAiWire Open Core · Hexagonal MCP AI Gateway</div>
        <div className="flex items-center gap-4">
          <span>Zero-Egress Guaranteed</span>
          <span>{getAdminConsoleHost()}</span>
        </div>
      </footer>

      <SettingsModal
        isOpen={isSettingsOpen}
        onClose={() => setIsSettingsOpen(false)}
        status={status}
        onStatusChange={fetchStatus}
        initialTab={settingsInitialTab}
      />

      <HITLModal
        key={`hitl-${authEpoch}`}
        enabled={!isAuthLocked}
        onSecurityAlert={handleSecurityAlert}
      />

      <SecurityAlertToasts
        alerts={isAuthLocked ? [] : securityAlerts}
        onDismiss={handleDismissSecurityAlert}
        onNavigate={handleNavigateSecurityAlert}
      />

      <AuthGateModal isOpen={isAuthLocked} onAuthenticated={handleAuthenticated} />
    </div>
  )
}
