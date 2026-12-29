import React from 'react'
import { ArrowLeft, ArrowLeftRight, ArrowRight } from 'lucide-react'
import { RuleDirection } from '../../types'
import { Badge } from './Badge'

export interface DirectionBadgeProps {
  direction?: RuleDirection
  size?: 'sm' | 'md'
}

const DIRECTION_META: Record<
  RuleDirection,
  {
    label: string
    variant: 'cyan' | 'amber' | 'neutral'
    title: string
    icon: React.ReactNode
  }
> = {
  request: {
    label: 'Request',
    variant: 'cyan',
    title: 'Evaluated on incoming tool call arguments (Request)',
    icon: <ArrowRight className="w-2.5 h-2.5" aria-hidden="true" />,
  },
  response: {
    label: 'Response',
    variant: 'amber',
    title: 'Evaluated on outgoing tool results (Response)',
    icon: <ArrowLeft className="w-2.5 h-2.5" aria-hidden="true" />,
  },
  both: {
    label: 'Both',
    variant: 'neutral',
    title: 'Evaluated on both tool arguments and tool outputs',
    icon: <ArrowLeftRight className="w-2.5 h-2.5" aria-hidden="true" />,
  },
}

export const DirectionBadge: React.FC<DirectionBadgeProps> = ({
  direction = 'both',
  size = 'sm',
}) => {
  const normalized: RuleDirection =
    direction === 'request' || direction === 'response' ? direction : 'both'
  const meta = DIRECTION_META[normalized]

  return (
    <Badge variant={meta.variant} size={size} icon={meta.icon} title={meta.title}>
      {meta.label}
    </Badge>
  )
}
