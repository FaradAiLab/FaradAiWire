import React, { useMemo } from 'react'
import { DlpValidatorMeta } from '../../types'

export interface ValidatorSelectProps {
  id?: string
  ariaLabel?: string
  value: string
  onChange: (value: string) => void
  validators: DlpValidatorMeta[]
  emptyLabel?: string
  showDescription?: boolean
  className?: string
}

export const ValidatorSelect: React.FC<ValidatorSelectProps> = ({
  id,
  ariaLabel,
  value,
  onChange,
  validators,
  emptyLabel = 'None (Regex Only)',
  showDescription = false,
  className = 'w-full px-3 py-2 rounded-xl bg-surface border border-subtle text-xs font-mono text-primary focus:outline-none focus-visible:ring-2 focus-visible:ring-accent-primary',
}) => {
  const coreValidators = useMemo(
    () => validators.filter((v) => v.category === 'core'),
    [validators]
  )
  const regionalValidators = useMemo(
    () => validators.filter((v) => v.category === 'regional_pii'),
    [validators]
  )
  const selectedMeta = useMemo(
    () => validators.find((v) => v.id === value) ?? null,
    [validators, value]
  )

  return (
    <>
      <select
        id={id}
        aria-label={ariaLabel}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className={className}
      >
        <option value="">{emptyLabel}</option>
        {coreValidators.length > 0 && (
          <optgroup label="Core Global">
            {coreValidators.map((v) => (
              <option key={v.id} value={v.id}>
                {v.label} ({v.id})
              </option>
            ))}
          </optgroup>
        )}
        {regionalValidators.length > 0 && (
          <optgroup label="Regional PII">
            {regionalValidators.map((v) => (
              <option key={v.id} value={v.id}>
                {v.label} ({v.id})
              </option>
            ))}
          </optgroup>
        )}
      </select>
      {showDescription &&
        (selectedMeta ? (
          <p className="text-[10px] text-emerald-700 dark:text-emerald-300 font-sans mt-1">
            {selectedMeta.description}
          </p>
        ) : (
          <p className="text-[10px] text-muted font-sans mt-1">
            Optional pure-Go checksum/structure check run after regex match.
          </p>
        ))}
    </>
  )
}
