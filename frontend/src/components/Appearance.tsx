import React, { useEffect, useState } from 'react'
import { Monitor, Moon, Sun } from 'lucide-react'
import { cn } from '../ui'

export function Brand({ compact = false }: { compact?: boolean }) {
  return (
    <span className="inline-flex items-center gap-2.5 min-w-0">
      <img src="/mark.svg" alt="" width="26" height="26" className="w-[38px] h-[38px] rounded-md shrink-0" />
      {!compact && (
        <span className="flex flex-col leading-none min-w-0">
          <span className="text-[18px] font-semibold text-slate-900 tracking-tight truncate">Office365</span>
          <span className="text-xs font-medium text-slate-500 mt-0.5">Manager</span>
        </span>
      )}
    </span>
  )
}

const modes = [
  { key: 'auto', icon: Monitor, label: '跟随系统' },
  { key: 'light', icon: Sun, label: '浅色' },
  { key: 'dark', icon: Moon, label: '深色' },
]
const storageKey = 'office365.theme'

export function Appearance() {
  const [value, setValue] = useState(() => document.documentElement.dataset.theme || 'auto')
  const apply = (key: string) => {
    if (key === 'dark' || key === 'light') document.documentElement.dataset.theme = key
    else delete document.documentElement.dataset.theme
    setValue(document.documentElement.dataset.theme || 'auto')
  }
  useEffect(() => {
    const update = (event: StorageEvent) => {
      if (event.key === storageKey || event.key === null) apply(event.newValue || 'auto')
    }
    window.addEventListener('storage', update)
    return () => window.removeEventListener('storage', update)
  }, [])
  return (
    <div
      className="inline-flex items-center p-0.5 bg-slate-100 border border-slate-200 rounded-lg"
      role="group"
      aria-label="外观"
    >
      {modes.map(({ key, icon: Icon, label }) => {
        const active = value === key
        return (
          <button
            type="button"
            key={key}
            title={label}
            aria-label={label}
            aria-pressed={active}
            onClick={() => {
              apply(key)
              try {
                localStorage.setItem(storageKey, key)
              } catch {
                // ignore
              }
            }}
            className={cn(
              'w-8 h-8 inline-flex items-center justify-center rounded-md transition-colors cursor-pointer',
              active ? 'bg-white text-blue-600 shadow-xs' : 'text-slate-500 hover:text-slate-800',
            )}
          >
            <Icon className="w-4 h-4" />
          </button>
        )
      })}
    </div>
  )
}
