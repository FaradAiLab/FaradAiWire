export type DlpActionBadgeVariant = 'rose' | 'indigo' | 'amber' | 'cyan'

export function dlpActionBadgeVariant(action?: string): DlpActionBadgeVariant {
  switch (action?.toLowerCase()) {
    case 'block':
      return 'rose'
    case 'hitl':
      return 'indigo'
    case 'mask':
      return 'amber'
    case 'audit':
    default:
      return 'cyan'
  }
}
