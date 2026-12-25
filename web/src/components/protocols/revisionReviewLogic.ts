import type {
  BinaryArtifactEntry,
  ContractFinding,
  RevisionScanReport,
  RevisionState,
  ToolSourceRevision,
} from '../../types'

export interface RevisionBadgeSpec {
  label: string
  tone: 'emerald' | 'amber' | 'rose' | 'cyan' | 'slate'
}

export function getRevisionBadgeSpec(state: RevisionState): RevisionBadgeSpec {
  switch (state) {
    case 'active':
      return { label: 'Active', tone: 'emerald' }
    case 'staged':
    case 'phase_a_audited':
    case 'ready_for_review':
      return { label: 'Staged · Pending Review', tone: 'amber' }
    case 'awaiting_probe_auth':
      return { label: 'Probe Auth Required', tone: 'amber' }
    case 'archived':
      return { label: 'Archived', tone: 'slate' }
    case 'rejected':
      return { label: 'Rejected', tone: 'rose' }
    case 'revoked':
      return { label: 'Revoked', tone: 'rose' }
    case 'failed':
      return { label: 'Failed', tone: 'rose' }
    default:
      return { label: String(state), tone: 'slate' }
  }
}

export function shouldShowAuthorizeProbe(rev: Pick<ToolSourceRevision, 'state'> | null | undefined): boolean {
  return rev?.state === 'awaiting_probe_auth'
}

export function parseReportFindings(report: RevisionScanReport | null | undefined): ContractFinding[] {
  if (!report || !report.findings_json) return []
  if (Array.isArray(report.findings_json)) return report.findings_json
  try {
    const parsed = JSON.parse(report.findings_json)
    return Array.isArray(parsed) ? parsed : []
  } catch {
    return []
  }
}

export function parseReportBinaries(report: RevisionScanReport | null | undefined): BinaryArtifactEntry[] {
  if (!report || !report.binary_inventory_json) return []
  if (Array.isArray(report.binary_inventory_json)) return report.binary_inventory_json
  try {
    const parsed = JSON.parse(report.binary_inventory_json)
    return Array.isArray(parsed) ? parsed : []
  } catch {
    return []
  }
}

export interface PromotionGateState {
  canPromote: boolean
  blockedByCritical: boolean
  requiresPartialAck: boolean
  blockedByStrictOffline: boolean
  reason?: string
}

export function evaluatePromotionButtonState(
  report: RevisionScanReport | null | undefined,
  strictPromotion: boolean,
  acknowledgedPartialScan: boolean
): PromotionGateState {
  if (!report) {
    return {
      canPromote: false,
      blockedByCritical: false,
      requiresPartialAck: false,
      blockedByStrictOffline: false,
      reason: 'Scan report not loaded yet.',
    }
  }
  const findings = parseReportFindings(report)
  const hasCritical =
    report.verdict === 'BLOCKED_PROMOTION' ||
    findings.some((f) => String(f.severity).toUpperCase() === 'CRITICAL')
  if (hasCritical) {
    return {
      canPromote: false,
      blockedByCritical: true,
      requiresPartialAck: false,
      blockedByStrictOffline: false,
      reason: 'Promotion blocked fail-closed by CRITICAL security findings.',
    }
  }

  const l2Offline = report.l2_status === 'L2_SKIPPED_GUARD_OFFLINE'
  if (l2Offline) {
    if (strictPromotion) {
      return {
        canPromote: false,
        blockedByCritical: false,
        requiresPartialAck: true,
        blockedByStrictOffline: true,
        reason: 'strict_promotion is enabled and AI Guard L2 was offline.',
      }
    }
    if (!acknowledgedPartialScan) {
      return {
        canPromote: false,
        blockedByCritical: false,
        requiresPartialAck: true,
        blockedByStrictOffline: false,
        reason: 'Explicit acknowledgment required because AI Guard L2 was offline.',
      }
    }
  }

  return {
    canPromote: true,
    blockedByCritical: false,
    requiresPartialAck: l2Offline,
    blockedByStrictOffline: false,
  }
}

export function extractUnicodeTagFindings(findings: ContractFinding[]): ContractFinding[] {
  return findings.filter(
    (f) => f.rule_id === 'unicode_tag_steganography' || Boolean(f.decoded_payload)
  )
}

export interface BinaryDiffRow extends BinaryArtifactEntry {
  diff_status: 'NEW' | 'CHANGED' | 'UNCHANGED'
}

export function diffBinaryInventory(
  previous: BinaryArtifactEntry[],
  current: BinaryArtifactEntry[]
): BinaryDiffRow[] {
  const prevByPath = new Map<string, BinaryArtifactEntry>()
  for (const item of previous) {
    prevByPath.set(item.relative_path, item)
  }
  return current.map((item) => {
    const old = prevByPath.get(item.relative_path)
    if (!old) {
      return { ...item, diff_status: 'NEW' }
    }
    if (old.sha256 !== item.sha256) {
      return { ...item, diff_status: 'CHANGED' }
    }
    return { ...item, diff_status: 'UNCHANGED' }
  })
}

/**
 * Escapes HTML entities explicitly for raw string previews/export utilities while React JSX
 * text nodes also automatically escape all untrusted tool descriptions and schema leaves.
 */
export function escapeUntrustedText(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}
