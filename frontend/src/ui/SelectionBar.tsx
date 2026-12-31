import React from 'react'
import { X } from 'lucide-react'
import { IconButton } from './Button'

export function SelectionBar({
  count,
  onClear,
  children,
  dangerAction,
}: {
  count: number
  onClear: () => void
  children: React.ReactNode
  dangerAction?: React.ReactNode
}) {
  if (count <= 0) return null
  return (
    <div
      role="region"
      aria-label="批量操作"
      className="fixed bottom-[calc(0.85rem+env(safe-area-inset-bottom,0px))] left-1/2 -translate-x-1/2 z-40 w-[calc(100vw-1rem)] sm:w-max max-w-[calc(100vw-1rem)] animate-selection-in"
    >
      <div className="selection-items flex items-center gap-1.5 px-2.5 py-1.5 bg-white/95 backdrop-blur-md border border-slate-200 rounded-xl shadow-lg overflow-x-auto no-scrollbar flex-nowrap">
        <span className="text-xs font-semibold text-blue-700 bg-blue-50 border border-blue-200 px-2.5 py-1 rounded-lg tabular-nums whitespace-nowrap shrink-0">
          已选 {count}
        </span>
        <div className="h-4 w-px bg-slate-200 shrink-0" />
        <div className="selection-commands flex items-center gap-1.5 flex-nowrap shrink-0">{children}</div>
        {dangerAction && (
          <>
            <div className="h-4 w-px bg-slate-200 shrink-0" />
            <div className="shrink-0">{dangerAction}</div>
          </>
        )}
        <IconButton label="取消选择" size="sm" onClick={onClear}>
          <X className="w-4 h-4" />
        </IconButton>
      </div>
    </div>
  )
}
