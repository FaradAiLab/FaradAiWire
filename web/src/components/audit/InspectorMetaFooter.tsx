import React from 'react'
import type { AuditEvent } from '../../types'

interface InspectorMetaFooterProps {
  event: AuditEvent
  onFilterSession?: (sessionId: string) => void
}

export const InspectorMetaFooter: React.FC<InspectorMetaFooterProps> = ({
  event,
  onFilterSession,
}) => {
  return (
    <div className="shrink-0 grid grid-cols-2 sm:grid-cols-4 gap-2 px-4 py-2.5 border-t border-subtle bg-canvas/80 text-[11px] font-mono text-secondary">
      <div className="truncate">
        <span className="text-muted">Layer:</span> {event.layer || 'pipeline'}
      </div>
      <div className="truncate">
        <span className="text-muted">Client IP:</span>{' '}
        {event.client_ip || 'localhost'}
      </div>
      {event.client_name && (
        <div
          className="truncate"
          title={event.client_version ? `${event.client_name} v${event.client_version}` : event.client_name}
        >
          <span className="text-muted">Client App:</span>{' '}
          {event.client_name}
          {event.client_version ? ` v${event.client_version}` : ''}
        </div>
      )}
      <div className="truncate" title={event.trace_id || ''}>
        <span className="text-muted">Trace:</span>{' '}
        {event.trace_id ? `${event.trace_id.substring(0, 14)}…` : 'none'}
      </div>
      <div className="tabular-nums">
        <span className="text-muted">Latency:</span>{' '}
        {event.latency_ms !== undefined ? `${event.latency_ms}ms` : '0ms'}
      </div>
      {event.session_id && (
        <div className="truncate col-span-2 sm:col-span-2" title={event.session_id}>
          <span className="text-muted">Session:</span>{' '}
          {onFilterSession ? (
            <button
              type="button"
              onClick={() => onFilterSession(event.session_id!)}
              aria-label={`Filter invocations by session ${event.session_id}`}
              className="inline-flex items-center px-1.5 py-0.5 rounded bg-sky-50 text-sky-800 border border-sky-200 hover:bg-sky-100 dark:bg-sky-950/50 dark:text-cyan-300 dark:border-sky-700/60 dark:hover:bg-sky-900/60 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/50"
            >
              {event.session_id}
            </button>
          ) : (
            <span>{event.session_id}</span>
          )}
        </div>
      )}
      {event.api_key_id && (
        <div className="truncate">
          <span className="text-muted">Key:</span> {event.api_key_id}
        </div>
      )}
      {event.approved_by && (
        <div className="truncate">
          <span className="text-muted">Approved:</span> {event.approved_by} ({event.approval_channel || 'hitl'})
        </div>
      )}
      {event.hash_version && (
        <div>
          <span className="text-muted">Hash:</span> {event.hash_version}
        </div>
      )}
    </div>
  )
}
