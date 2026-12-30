import React from 'react'
import { cn } from './cn'

export interface TabItem<T extends string = string> {
  key: T
  label: React.ReactNode
  count?: number
  icon?: React.ReactNode
}

export function Tabs<T extends string>({
  items,
  value,
  onChange,
  className,
}: {
  items: TabItem<T>[]
  value: T
  onChange: (key: T) => void
  className?: string
}) {
  return (
    <div
      className={cn('flex items-center gap-1 border-b border-slate-200 overflow-x-auto overflow-y-hidden no-scrollbar', className)}
      role="tablist"
      onKeyDown={event => {
        if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return
        const tabs = Array.from(event.currentTarget.querySelectorAll<HTMLButtonElement>('[role="tab"]'))
        const index = tabs.indexOf(event.target as HTMLButtonElement)
        if (index < 0) return
        event.preventDefault()
        const target = event.key === 'Home' ? 0 : event.key === 'End' ? tabs.length - 1 :
          (index + tabs.length + (event.key === 'ArrowLeft' ? -1 : 1)) % tabs.length
        tabs[target]?.focus()
      }}
    >
      {items.map((item) => {
        const active = item.key === value
        return (
          <button
            key={item.key}
            type="button"
            role="tab"
            tabIndex={active ? 0 : -1}
            aria-selected={active}
            onClick={() => onChange(item.key)}
            className={cn(
              'relative inline-flex items-center gap-1.5 px-3 sm:px-4 py-2.5 text-sm font-medium whitespace-nowrap transition-colors cursor-pointer shrink-0',
              active ? 'text-blue-600' : 'text-slate-500 hover:text-slate-800',
            )}
          >
            {item.icon}
            <span>{item.label}</span>
            {item.count !== undefined && (
              <span
                className={cn(
                  'inline-flex items-center justify-center min-w-[20px] h-[20px] px-1.5 text-[12px] font-medium rounded-full tabular-nums',
                  active ? 'bg-blue-50 text-blue-700' : 'bg-slate-100 text-slate-600',
                )}
              >
                {item.count}
              </span>
            )}
            {active && (
              <span
                aria-hidden="true"
                className="absolute left-2 right-2 bottom-0 h-[3px] rounded-t-full bg-[var(--primary)]"
              />
            )}
          </button>
        )
      })}
    </div>
  )
}

export function Segmented<T extends string>({
  options,
  value,
  onChange,
  size = 'md',
  className,
}: {
  options: { value: T; label: React.ReactNode }[]
  value: T
  onChange: (val: T) => void
  size?: 'sm' | 'md'
  className?: string
}) {
  return (
    <div
      className={cn(
        'inline-flex p-0.5 bg-slate-100 border border-slate-200/70 rounded-lg shrink-0',
        className,
      )}
      role="group"
    >
      {options.map((opt) => {
        const active = opt.value === value
        return (
          <button
            key={opt.value}
            type="button"
            aria-pressed={active}
            onClick={() => onChange(opt.value)}
            className={cn(
              'font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer',
              size === 'sm' ? 'px-3 py-1.5 text-xs' : 'px-3 py-1.5 text-xs',
              active ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-500 hover:text-slate-800',
            )}
          >
            {opt.label}
          </button>
        )
      })}
    </div>
  )
}
