import React from 'react'
import { ShieldAlert, AlertTriangle, X } from 'lucide-react'
import type { SecurityAlertEvent } from '../types'
import {
  resolveAlertTargetFragment,
  type SecurityAlertTargetFragment,
} from './securityAlertLogic'

interface SecurityAlertToastsProps {
  alerts: SecurityAlertEvent[]
  onDismiss: (eventId: string) => void
  onNavigate: (fragment: SecurityAlertTargetFragment) => void
}

export const SecurityAlertToasts: React.FC<SecurityAlertToastsProps> = ({
  alerts,
  onDismiss,
  onNavigate,
}) => {
  if (alerts.length === 0) {
    return null
  }

  return (
    <div
      aria-live="polite"
      aria-label="Security alerts"
      className="fixed bottom-4 right-4 z-40 flex flex-col gap-2.5 max-w-sm w-full pointer-events-none"
    >
      {alerts.map((alert) => {
        const isGuardOffline = alert.category === 'guard_offline'
        const target = resolveAlertTargetFragment(alert.target_fragment)
        const targetLabel = target === 'guards' ? 'Open Guards' : 'View Audit Log'

        return (
          <div
            key={alert.event_id}
            role="status"
            className={`pointer-events-auto rounded-xl border shadow-lg p-3.5 bg-surface text-primary transition-all flex items-start gap-3 ${
              isGuardOffline
                ? 'border-amber-300 dark:border-amber-500/40'
                : 'border-rose-300 dark:border-rose-500/40'
            }`}
          >
            <div
              className={`p-1.5 rounded-lg shrink-0 ${
                isGuardOffline
                  ? 'bg-amber-50 dark:bg-amber-500/15 text-amber-600 dark:text-amber-300'
                  : 'bg-rose-50 dark:bg-rose-500/15 text-rose-600 dark:text-rose-300'
              }`}
            >
              {isGuardOffline ? (
                <AlertTriangle className="w-4 h-4" />
              ) : (
                <ShieldAlert className="w-4 h-4" />
              )}
            </div>

            <button
              type="button"
              onClick={() => {
                onNavigate(target)
                onDismiss(alert.event_id)
              }}
              className="flex-1 text-left min-w-0 cursor-pointer group"
            >
              <div className="text-xs font-semibold text-primary truncate group-hover:text-accent transition-colors">
                {alert.title}
              </div>
              <div className="text-[11px] text-muted mt-0.5 line-clamp-2 break-words">
                {alert.message}
              </div>
              <div className="text-[10px] font-mono text-accent mt-1">
                {targetLabel} → #{target}
              </div>
            </button>

            <button
              type="button"
              aria-label="Dismiss alert"
              onClick={() => onDismiss(alert.event_id)}
              className="p-1 rounded-md text-muted hover:text-primary hover:bg-canvas transition-colors shrink-0"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        )
      })}
    </div>
  )
}
