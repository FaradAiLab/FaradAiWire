import React, { useState } from 'react'
import { CustomPattern, DlpAction, DlpValidatorMeta, RuleDirection } from '../../types'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { DirectionBadge } from '../ui/DirectionBadge'
import { dlpActionBadgeVariant } from '../policy/actionStyles'
import { ValidatorBadges } from '../policy/ValidatorBadges'
import { ValidatorSelect } from '../policy/ValidatorSelect'
import { Plus, Trash2 } from 'lucide-react'

export interface DlpCustomPatternsViewProps {
  patterns: CustomPattern[]
  validators: DlpValidatorMeta[]
  onAdd: (pattern: CustomPattern) => void
  onRemove: (index: number) => void
  onValidationError: (msg: string) => void
}

export const DlpCustomPatternsView: React.FC<DlpCustomPatternsViewProps> = ({
  patterns,
  validators,
  onAdd,
  onRemove,
  onValidationError,
}) => {
  const [name, setName] = useState('')
  const [regex, setRegex] = useState('')
  const [action, setAction] = useState<DlpAction>('mask')
  const [direction, setDirection] = useState<RuleDirection>('both')
  const [validator, setValidator] = useState('')
  const [contextKeywords, setContextKeywords] = useState('')

  const handleAdd = () => {
    if (!name.trim() || !regex.trim()) return
    try {
      new RegExp(regex)
    } catch {
      onValidationError('Custom pattern regex is invalid')
      return
    }

    const parsedKeywords = Array.from(
      new Set(
        contextKeywords
          .split(',')
          .map((kw) => kw.trim())
          .filter(Boolean)
      )
    )
    onAdd({
      name: name.trim(),
      regex: regex.trim(),
      action,
      direction,
      ...(validator.trim() ? { validator: validator.trim() } : {}),
      ...(parsedKeywords.length > 0 ? { context_keywords: parsedKeywords } : {}),
    })
    setName('')
    setRegex('')
    setDirection('both')
    setValidator('')
    setContextKeywords('')
  }

  return (
    <div className="space-y-4">
      <div className="p-4 rounded-xl border border-subtle bg-surface/30">
        <span className="font-semibold text-primary text-sm font-sans block mb-1">
          Custom Agent Regex Patterns
        </span>
        <p className="text-xs text-muted font-sans">
          Add proprietary regex patterns specific to this agent (e.g., internal project IDs or specialized customer tokens).
        </p>
      </div>

      <div className="p-4 rounded-xl border border-subtle bg-surface/40 space-y-3">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
          <input
            type="text"
            placeholder="Pattern Name (e.g. Org Project Code)"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="px-3 py-1.5 rounded-lg bg-surface border border-subtle text-xs text-primary placeholder:text-muted focus:ring-1 focus:ring-accent focus:outline-none font-sans"
          />
          <input
            type="text"
            placeholder="Regex (e.g. (?i)PROJ-[0-9]{4})"
            value={regex}
            onChange={(e) => setRegex(e.target.value)}
            className="px-3 py-1.5 rounded-lg bg-surface border border-subtle text-xs text-accent placeholder:text-muted focus:ring-1 focus:ring-accent focus:outline-none font-mono"
          />
          <select
            aria-label="Custom pattern direction"
            value={direction}
            onChange={(e) => setDirection(e.target.value as RuleDirection)}
            className="px-3 py-1.5 rounded-lg bg-surface border border-subtle text-xs text-primary focus:ring-1 focus:ring-accent focus:outline-none font-mono cursor-pointer"
          >
            <option value="both">BOTH (Request & Response)</option>
            <option value="request">REQUEST (Tool Arguments)</option>
            <option value="response">RESPONSE (Tool Output)</option>
          </select>
          <div className="flex items-center gap-2">
            <select
              aria-label="Custom pattern action"
              value={action}
              onChange={(e) => setAction(e.target.value as DlpAction)}
              className="flex-1 px-3 py-1.5 rounded-lg bg-surface border border-subtle text-xs text-primary focus:ring-1 focus:ring-accent focus:outline-none font-mono cursor-pointer"
            >
              <option value="mask">MASK</option>
              <option value="hitl">HITL</option>
              <option value="block">BLOCK</option>
              <option value="audit">AUDIT</option>
            </select>
            <Button
              type="button"
              variant="primary"
              size="sm"
              onClick={handleAdd}
              disabled={!name.trim() || !regex.trim()}
              icon={<Plus className="w-3.5 h-3.5" />}
            >
              Add
            </Button>
          </div>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
          <ValidatorSelect
            ariaLabel="Custom pattern validator"
            value={validator}
            onChange={setValidator}
            validators={validators}
            emptyLabel="Validator: None (Regex Only)"
            className="px-3 py-1.5 rounded-lg bg-surface border border-subtle text-xs text-primary focus:ring-1 focus:ring-accent focus:outline-none font-mono cursor-pointer"
          />
          <input
            type="text"
            aria-label="Custom pattern context keywords"
            placeholder="Context Keywords ±50 char (comma-separated, e.g. tax, tin, vkn)"
            value={contextKeywords}
            onChange={(e) => setContextKeywords(e.target.value)}
            className="px-3 py-1.5 rounded-lg bg-surface border border-subtle text-xs text-primary placeholder:text-muted focus:ring-1 focus:ring-accent focus:outline-none font-mono"
          />
        </div>
      </div>

      {patterns.length === 0 ? (
        <div className="p-6 rounded-xl border border-dashed border-subtle text-center text-muted text-xs">
          No custom regex patterns defined for this agent yet.
        </div>
      ) : (
        <div className="space-y-2 max-h-[420px] overflow-y-auto pr-1">
          {patterns.map((pat, idx) => (
            <div
              key={idx}
              className="flex items-center justify-between p-3 rounded-xl bg-surface/70 border border-subtle text-xs font-sans shadow-xs"
            >
              <div className="flex items-center gap-2.5 truncate flex-wrap">
                <span className="font-bold text-primary">{pat.name}</span>
                <code className="text-accent font-mono text-xs truncate bg-accent/10 px-2 py-0.5 rounded">
                  {pat.regex}
                </code>
                <DirectionBadge direction={pat.direction} />
                <ValidatorBadges validator={pat.validator} contextKeywords={pat.context_keywords} />
                <Badge variant={dlpActionBadgeVariant(pat.action)} size="sm">
                  {pat.action.toUpperCase()}
                </Badge>
              </div>
              <button
                type="button"
                aria-label={`Remove custom pattern ${pat.name}`}
                onClick={() => onRemove(idx)}
                className="p-1 text-muted hover:text-rose-500 transition-colors"
              >
                <Trash2 className="w-4 h-4" />
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
