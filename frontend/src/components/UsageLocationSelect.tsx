import { USAGE_LOCATIONS, USAGE_LOCATION_MAP } from '../data/usageLocations'
import { Select } from '../ui'

export interface UsageLocationSelectProps {
  value: string
  onChange: (value: string) => void
  allowEmpty?: boolean
  emptyLabel?: string
  disabled?: boolean
  invalid?: boolean
  id?: string
  name?: string
  className?: string
  'aria-label'?: string
}

export function UsageLocationSelect({
  value,
  onChange,
  allowEmpty = true,
  emptyLabel = '自动（读取组织地区）',
  disabled,
  invalid,
  id,
  name,
  className,
  'aria-label': ariaLabel,
}: UsageLocationSelectProps) {
  const normalized = (value || '').trim().toUpperCase()
  const hasUnknownCurrent = Boolean(normalized && !USAGE_LOCATION_MAP.has(normalized))

  return (
    <Select
      id={id}
      name={name}
      value={normalized}
      onChange={(e) => onChange(e.target.value)}
      disabled={disabled}
      invalid={invalid}
      className={className}
      aria-label={ariaLabel}
    >
      {allowEmpty ? (
        <option value="" data-search="自动 auto default empty">
          {emptyLabel}
        </option>
      ) : !normalized ? (
        <option value="" disabled>
          {emptyLabel}
        </option>
      ) : null}
      {hasUnknownCurrent && (
        <option value={normalized}>
          {normalized} · 当前值
        </option>
      )}
      {USAGE_LOCATIONS.map((loc) => (
        <option
          key={loc.code}
          value={loc.code}
          data-search={`${loc.code} ${loc.zh} ${loc.en}${loc.aliases ? ` ${loc.aliases}` : ''}`}
        >
          {loc.code} · {loc.zh}
        </option>
      ))}
    </Select>
  )
}
