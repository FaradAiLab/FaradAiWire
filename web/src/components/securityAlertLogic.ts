import type { SecurityAlertEvent } from '../types'

export const MAX_VISIBLE_SECURITY_ALERTS = 4
export const SECURITY_ALERT_TTL_MS = 8000

export type SecurityAlertTargetFragment = 'audit' | 'guards'

/**
 * Gates opening and reconnecting the Admin Console WebSocket on auth state.
 */
export function shouldConnectAdminWebSocket(isAuthLocked: boolean): boolean {
  return !isAuthLocked
}

function asNonEmptyString(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined
  const trimmed = value.trim()
  return trimmed.length > 0 ? trimmed : undefined
}

export function resolveAlertTargetFragment(raw: unknown): SecurityAlertTargetFragment {
  if (typeof raw === 'string' && raw.trim().toLowerCase() === 'guards') {
    return 'guards'
  }
  return 'audit'
}

/**
 * Validates and extracts strictly allowlisted metadata fields from a SECURITY_ALERT frame.
 * Never copies raw payload previews, arguments, or responses.
 */
export function normalizeSecurityAlert(raw: unknown): SecurityAlertEvent | null {
  if (!raw || typeof raw !== 'object') return null
  const record = raw as Record<string, unknown>
  if (record.type !== 'SECURITY_ALERT') return null

  const category = asNonEmptyString(record.category) ?? 'block'
  const target_fragment = resolveAlertTargetFragment(record.target_fragment)
  const title =
    asNonEmptyString(record.title) ??
    (category === 'guard_offline'
      ? 'Semantic Guard Offline'
      : category === 'critical'
        ? 'Critical Security Threat Blocked'
        : 'Security Policy Blocked Request')
  const message =
    asNonEmptyString(record.message) ??
    (category === 'guard_offline'
      ? 'Semantic Security Guard is offline; L1 regex fallback active.'
      : 'A security policy blocked a tool request.')
  const timestamp = asNonEmptyString(record.timestamp) ?? new Date().toISOString()
  const event_id = asNonEmptyString(record.event_id) ?? `${category}-${timestamp}`

  const normalized: SecurityAlertEvent = {
    type: 'SECURITY_ALERT',
    category,
    title,
    message,
    target_fragment,
    event_id,
    timestamp,
  }

  const toolName = asNonEmptyString(record.tool_name)
  if (toolName) normalized.tool_name = toolName

  const filterName = asNonEmptyString(record.filter_name)
  if (filterName) normalized.filter_name = filterName

  const decision = asNonEmptyString(record.decision)
  if (decision) normalized.decision = decision

  return normalized
}

/**
 * Prepends an alert while deduplicating by event_id and capping visible toast count.
 */
export function pushSecurityAlert(
  current: SecurityAlertEvent[],
  incoming: SecurityAlertEvent,
  maxVisible: number = MAX_VISIBLE_SECURITY_ALERTS
): SecurityAlertEvent[] {
  const limit = Math.max(1, maxVisible)
  const deduped = current.filter((item) => item.event_id !== incoming.event_id)
  return [incoming, ...deduped].slice(0, limit)
}

export function dismissSecurityAlert(
  current: SecurityAlertEvent[],
  eventId: string
): SecurityAlertEvent[] {
  return current.filter((item) => item.event_id !== eventId)
}
