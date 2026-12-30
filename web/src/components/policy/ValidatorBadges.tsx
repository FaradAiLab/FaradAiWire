import React from 'react'

export interface ValidatorBadgesProps {
  validator?: string
  contextKeywords?: string[]
  showKeywordPreview?: boolean
  tone?: 'surface' | 'dark'
}

export const ValidatorBadges: React.FC<ValidatorBadgesProps> = ({
  validator,
  contextKeywords,
  showKeywordPreview = false,
  tone = 'surface',
}) => {
  const hasKeywords = Boolean(contextKeywords && contextKeywords.length > 0)
  if (!validator && !hasKeywords) {
    return null
  }

  const validatorCls =
    tone === 'dark'
      ? 'bg-emerald-950/80 text-emerald-300 border-emerald-700/60'
      : 'bg-emerald-50 dark:bg-emerald-950/60 text-emerald-700 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800/40'

  const ctxCls =
    'bg-sky-50 dark:bg-sky-950/60 text-sky-700 dark:text-sky-300 border-sky-200 dark:border-sky-800/40'

  return (
    <>
      {validator && (
        <span
          title={`Deterministic Validator: ${validator}`}
          className={`text-[10px] px-1.5 py-0.5 rounded border font-mono font-semibold ${validatorCls}`}
        >
          ✓ {validator}
        </span>
      )}
      {hasKeywords && contextKeywords && (
        <span
          title={`Context keywords (±50 chars): ${contextKeywords.join(', ')}`}
          className={`text-[10px] px-1.5 py-0.5 rounded border font-mono font-semibold cursor-help ${ctxCls}`}
        >
          {showKeywordPreview
            ? `ctx: ${contextKeywords.slice(0, 3).join(', ')}${
                contextKeywords.length > 3 ? ` +${contextKeywords.length - 3}` : ''
              }`
            : `ctx (${contextKeywords.length})`}
        </span>
      )}
    </>
  )
}
