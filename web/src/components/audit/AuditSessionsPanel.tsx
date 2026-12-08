import React, { useState, useEffect, useCallback } from 'react'
import { Activity, ArrowRight, ChevronLeft, ChevronRight, Search, X } from 'lucide-react'
import type { AuditSessionSummary } from '../../types'
import { api } from '../../api'
import { PAGE_SIZE, formatSmartDate, toRFC3339LocalInput } from './formatters'

interface AuditSessionsPanelProps {
  refreshSignal: number
  onError: (msg: string | null) => void
  onSelectSession: (sessionId: string) => void
}

export const AuditSessionsPanel: React.FC<AuditSessionsPanelProps> = ({
  refreshSignal,
  onError,
  onSelectSession,
}) => {
  const [sessions, setSessions] = useState<AuditSessionSummary[]>([])
  const [total, setTotal] = useState(0)
  const [offset, setOffset] = useState(0)
  const [searchQuery, setSearchQuery] = useState('')
  const [agentName, setAgentName] = useState('')
  const [clientName, setClientName] = useState('')
  const [sinceInput, setSinceInput] = useState('')
  const [untilInput, setUntilInput] = useState('')
  const [telemetryEnabled, setTelemetryEnabled] = useState(true)
  const [loading, setLoading] = useState(false)

  const hasFilters = Boolean(
    searchQuery.trim() || agentName.trim() || clientName.trim() || sinceInput || untilInput
  )

  const clearFilters = () => {
    setOffset(0)
    setSearchQuery('')
    setAgentName('')
    setClientName('')
    setSinceInput('')
    setUntilInput('')
  }

  const fetchSessions = useCallback(
    (signal?: AbortSignal) => {
      setLoading(true)
      onError(null)
      api
        .getAuditSessions(
          {
            limit: PAGE_SIZE,
            offset,
            agent_name: agentName.trim() || undefined,
            client_name: clientName.trim() || undefined,
            q: searchQuery.trim() || undefined,
            since: toRFC3339LocalInput(sinceInput),
            until: toRFC3339LocalInput(untilInput),
          },
          signal
        )
        .then((res) => {
          if (signal?.aborted) return
          setTelemetryEnabled(res?.enabled !== false)
          setSessions(Array.isArray(res?.sessions) ? res.sessions : [])
          setTotal(typeof res?.total === 'number' ? res.total : 0)
        })
        .catch((err: unknown) => {
          if (signal?.aborted || (err instanceof Error && err.name === 'AbortError')) return
          setSessions([])
          onError(err instanceof Error ? err.message : 'Failed to query audit sessions')
        })
        .finally(() => {
          if (!signal?.aborted) setLoading(false)
        })
    },
    [offset, agentName, clientName, searchQuery, sinceInput, untilInput, onError]
  )

  useEffect(() => {
    const controller = new AbortController()
    const timer = window.setTimeout(() => {
      fetchSessions(controller.signal)
    }, 150)
    return () => {
      window.clearTimeout(timer)
      controller.abort()
    }
  }, [fetchSessions, refreshSignal])

  return (
    <div
      id="audit-panel-sessions"
      role="tabpanel"
      aria-labelledby="audit-tab-sessions"
      className="space-y-4"
    >
      <div className="flex flex-wrap items-center gap-2.5 bg-surface p-3 rounded-xl border border-subtle shadow-sm">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-muted" />
          <input
            type="text"
            aria-label="Search sessions by ID, agent profile, or client app"
            placeholder="Search session_id, agent profile, or client app..."
            value={searchQuery}
            onChange={(e) => {
              setOffset(0)
              setSearchQuery(e.target.value)
            }}
            className="w-full pl-9 pr-3 py-1.5 rounded-lg bg-canvas border border-subtle text-xs text-primary placeholder:text-muted focus:outline-none focus:border-accent focus-visible:ring-2 focus-visible:ring-accent/40 font-mono transition-colors"
          />
        </div>

        <input
          type="text"
          aria-label="Filter sessions by agent profile"
          placeholder="Agent profile (e.g. cursor)"
          value={agentName}
          onChange={(e) => {
            setOffset(0)
            setAgentName(e.target.value)
          }}
          className="w-44 px-3 py-1.5 rounded-lg bg-canvas border border-subtle text-xs text-primary placeholder:text-muted focus:outline-none focus:border-accent focus-visible:ring-2 focus-visible:ring-accent/40 font-mono transition-colors"
        />

        <input
          type="text"
          aria-label="Filter sessions by MCP client app"
          placeholder="Client App (e.g. claude-code)"
          value={clientName}
          onChange={(e) => {
            setOffset(0)
            setClientName(e.target.value)
          }}
          className="w-44 px-3 py-1.5 rounded-lg bg-canvas border border-subtle text-xs text-primary placeholder:text-muted focus:outline-none focus:border-accent focus-visible:ring-2 focus-visible:ring-accent/40 font-mono transition-colors"
        />

        <div className="flex items-center gap-1.5">
          <label htmlFor="sessions-since-input" className="text-[11px] font-medium text-secondary">
            From
          </label>
          <input
            id="sessions-since-input"
            type="datetime-local"
            value={sinceInput}
            onChange={(e) => {
              setOffset(0)
              setSinceInput(e.target.value)
            }}
            className="px-2.5 py-1.5 rounded-lg bg-canvas border border-subtle text-xs text-primary focus:outline-none focus:border-accent focus-visible:ring-2 focus-visible:ring-accent/40 font-mono"
          />
        </div>

        <div className="flex items-center gap-1.5">
          <label htmlFor="sessions-until-input" className="text-[11px] font-medium text-secondary">
            To
          </label>
          <input
            id="sessions-until-input"
            type="datetime-local"
            value={untilInput}
            onChange={(e) => {
              setOffset(0)
              setUntilInput(e.target.value)
            }}
            className="px-2.5 py-1.5 rounded-lg bg-canvas border border-subtle text-xs text-primary focus:outline-none focus:border-accent focus-visible:ring-2 focus-visible:ring-accent/40 font-mono"
          />
        </div>

        {hasFilters && (
          <button
            type="button"
            onClick={clearFilters}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium text-secondary hover:text-primary bg-canvas hover:bg-surface-elevated border border-subtle transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/50"
          >
            <X className="w-3.5 h-3.5" />
            <span>Reset</span>
          </button>
        )}
      </div>

      <div className="bg-surface rounded-2xl border border-subtle shadow-sm flex flex-col h-[calc(100vh-300px)] min-h-[420px] max-h-[720px] overflow-hidden">
        <div className="flex-1 overflow-y-auto p-3 space-y-2" aria-busy={loading}>
          {loading ? (
            <div className="space-y-2.5" aria-label="Loading MCP sessions">
              {Array.from({ length: 5 }).map((_, idx) => (
                <div
                  key={idx}
                  className="h-16 rounded-xl border border-subtle bg-canvas/70 animate-pulse motion-reduce:animate-none"
                />
              ))}
            </div>
          ) : !telemetryEnabled ? (
            <div className="h-full min-h-[240px] flex flex-col items-center justify-center text-secondary gap-2 text-center px-4">
              <Activity className="w-8 h-8 text-muted" />
              <div className="text-sm font-medium text-primary">DuckDB Telemetry Disabled</div>
              <p className="text-xs text-muted max-w-sm">
                Enable DuckDB telemetry in configuration to aggregate stateful MCP sessions.
              </p>
            </div>
          ) : sessions.length === 0 ? (
            <div className="h-full min-h-[240px] flex flex-col items-center justify-center text-secondary gap-2 text-center px-4">
              <Activity className="w-8 h-8 text-muted" />
              <div className="text-sm font-medium text-primary">No MCP sessions found</div>
              <p className="text-xs text-muted max-w-sm">
                {hasFilters
                  ? 'No sessions match the active profile, search, or time range filters.'
                  : 'Stateful MCP sessions (SSE, Streamable HTTP, and stdio proxy connections) will appear here automatically.'}
              </p>
              {hasFilters && (
                <button
                  type="button"
                  onClick={clearFilters}
                  className="mt-1 px-3 py-1.5 rounded-lg text-xs font-semibold bg-sky-50 text-sky-800 border border-sky-300 hover:bg-sky-100 dark:bg-sky-500/15 dark:hover:bg-sky-500/25 dark:text-sky-200 dark:border-sky-400/40 transition-colors"
                >
                  Clear filters
                </button>
              )}
            </div>
          ) : (
            sessions.map((sess) => {
              const first = formatSmartDate(sess.first_seen)
              const last = formatSmartDate(sess.last_seen)
              return (
                <button
                  key={sess.session_id}
                  type="button"
                  onClick={() => onSelectSession(sess.session_id)}
                  className="w-full text-left p-3.5 rounded-xl border border-subtle bg-canvas/70 hover:bg-surface-elevated/70 hover:border-sky-300 dark:hover:border-sky-500/50 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/50"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0 flex-wrap">
                      <span className="font-mono text-xs font-bold text-primary break-all">
                        {sess.session_id}
                      </span>
                      <span className="px-2 py-0.5 rounded-md bg-surface border border-subtle text-[11px] font-mono text-secondary">
                        @{sess.agent_name || 'unknown'}
                      </span>
                      {sess.client_name && (
                        <span
                          className="px-2 py-0.5 rounded-md bg-indigo-50/80 text-indigo-800 border border-indigo-200 dark:bg-indigo-950/40 dark:text-indigo-200 dark:border-indigo-800/50 text-[11px] font-mono font-semibold"
                          title={sess.client_version ? `${sess.client_name} v${sess.client_version}` : sess.client_name}
                        >
                          {sess.client_name}
                          {sess.client_version ? ` v${sess.client_version}` : ''}
                        </span>
                      )}
                    </div>

                    <div className="inline-flex items-center gap-1 text-xs font-semibold text-sky-700 dark:text-cyan-300 shrink-0">
                      <span>View invocations</span>
                      <ArrowRight className="w-3.5 h-3.5" />
                    </div>
                  </div>

                  <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                    <div className="flex flex-wrap items-center gap-2 tabular-nums">
                      <span className="px-1.5 py-0.5 rounded bg-surface border border-subtle text-primary font-semibold">
                        {sess.total_calls} {sess.total_calls === 1 ? 'call' : 'calls'}
                      </span>
                      <span className="px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-800 border border-emerald-200 dark:bg-emerald-950/50 dark:text-emerald-200 dark:border-emerald-700/50">
                        allowed: {sess.allowed_count}
                      </span>
                      {sess.masked_count > 0 && (
                        <span className="px-1.5 py-0.5 rounded bg-amber-50 text-amber-900 border border-amber-200 dark:bg-amber-950/50 dark:text-amber-200 dark:border-amber-700/50">
                          masked: {sess.masked_count}
                        </span>
                      )}
                      {sess.audit_count > 0 && (
                        <span className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-800 border border-indigo-200 dark:bg-indigo-950/50 dark:text-indigo-200 dark:border-indigo-700/50">
                          audit: {sess.audit_count}
                        </span>
                      )}
                      {sess.blocked_count > 0 && (
                        <span className="px-1.5 py-0.5 rounded bg-rose-50 text-rose-800 border border-rose-200 dark:bg-rose-950/50 dark:text-rose-200 dark:border-rose-700/50">
                          blocked: {sess.blocked_count}
                        </span>
                      )}
                      <span className="text-muted">
                        avg {sess.avg_latency_ms.toFixed(sess.avg_latency_ms < 10 ? 2 : 0)}ms
                      </span>
                    </div>

                    <div className="flex flex-wrap items-center gap-3 text-muted tabular-nums">
                      <span title={`First seen: ${first.iso}`}>First: {first.display}</span>
                      <span title={`Last seen: ${last.iso}`}>Last: {last.display}</span>
                    </div>
                  </div>
                </button>
              )
            })
          )}
        </div>

        <div className="shrink-0 flex items-center justify-between text-xs font-mono tabular-nums text-secondary bg-canvas/80 px-4 py-2.5 border-t border-subtle">
          <span>
            Showing {sessions.length} of {total} session(s) (offset {offset})
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={offset === 0}
              onClick={() => setOffset((prev) => Math.max(0, prev - PAGE_SIZE))}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-subtle bg-surface hover:bg-surface-elevated text-primary disabled:opacity-40"
            >
              <ChevronLeft className="w-3.5 h-3.5" />
              <span>Prev</span>
            </button>
            <button
              type="button"
              disabled={offset + PAGE_SIZE >= total}
              onClick={() => setOffset((prev) => prev + PAGE_SIZE)}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-subtle bg-surface hover:bg-surface-elevated text-primary disabled:opacity-40"
            >
              <span>Next</span>
              <ChevronRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
