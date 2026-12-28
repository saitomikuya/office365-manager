import React, { useState } from 'react'
import { ChevronDown, ChevronRight } from 'lucide-react'
import { cn } from '../ui'

export function CollapsibleSection({
  title,
  summary,
  defaultOpen = false,
  onExpand,
  tone = 'default',
  children,
}: {
  title: React.ReactNode
  summary?: string
  defaultOpen?: boolean
  onExpand?: () => void
  tone?: 'default' | 'danger'
  children: React.ReactNode
}) {
  const [open, setOpen] = useState(defaultOpen)
  return (
    <div
      className={cn(
        'border rounded-xl overflow-hidden',
        tone === 'danger' ? 'border-rose-200 bg-rose-50/30' : 'border-slate-200 bg-slate-50/40',
      )}
    >
      <button
        type="button"
        onClick={() => { if (!open) onExpand?.(); setOpen(!open) }}
        aria-expanded={open}
        className={cn(
          'w-full flex items-center justify-between gap-2 px-3.5 py-2.5 text-left transition-colors cursor-pointer',
          tone === 'danger' ? 'hover:bg-rose-50/70' : 'hover:bg-slate-100/60',
        )}
      >
        <span
          className={cn(
            'inline-flex items-center gap-1.5 text-xs font-medium',
            tone === 'danger' ? 'text-rose-700' : 'text-slate-700',
          )}
        >
          {open ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
          {title}
        </span>
        {!open && summary && <span className="text-[12.5px] text-slate-500 truncate">{summary}</span>}
      </button>
      {open && (
        <div
          className={cn(
            'px-3.5 py-3 border-t bg-white space-y-3',
            tone === 'danger' ? 'border-rose-200' : 'border-slate-200',
          )}
        >
          {children}
        </div>
      )}
    </div>
  )
}
