import React, { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { ChevronDown } from 'lucide-react'
import { cn } from './cn'

export interface MenuItem {
  label?: React.ReactNode
  hint?: string
  icon?: React.ReactNode
  onClick?: () => void
  danger?: boolean
  disabled?: boolean
  divider?: boolean
  header?: string
}

export function Menu({
  trigger,
  ariaLabel,
  label,
  icon,
  items,
  align = 'right',
  disabled,
  size = 'md',
  className,
}: {
  trigger?: React.ReactNode
  ariaLabel?: string | null
  label?: React.ReactNode
  icon?: React.ReactNode
  items: MenuItem[]
  align?: 'left' | 'right'
  disabled?: boolean
  size?: 'sm' | 'md'
  className?: string
}) {
  const [open, setOpen] = useState(false)
  const [coords, setCoords] = useState<{ top: number; left: number; ready: boolean }>({
    top: 0,
    left: 0,
    ready: false,
  })
  const [focusIdx, setFocusIdx] = useState(-1)
  const triggerRef = useRef<HTMLButtonElement>(null)
  const panelRef = useRef<HTMLDivElement>(null)

  const close = useCallback(() => {
    setOpen(false)
    setFocusIdx(-1)
  }, [])

  useLayoutEffect(() => {
    if (!open || !triggerRef.current) return
    const rect = triggerRef.current.getBoundingClientRect()
    const panel = panelRef.current
    const pw = panel?.offsetWidth || 200
    const ph = panel?.offsetHeight || 160
    const gap = 6
    const vw = window.innerWidth
    const vh = window.innerHeight

    let left = align === 'right' ? rect.right - pw : rect.left
    left = Math.max(8, Math.min(left, vw - pw - 8))

    let top = rect.bottom + gap
    if (top + ph > vh - 8 && rect.top - ph - gap > 8) {
      top = rect.top - ph - gap
    } else if (top + ph > vh - 8) {
      top = Math.max(8, vh - ph - 8)
    }

    setCoords({ top, left, ready: true })
  }, [open, align, items.length])

  useEffect(() => {
    if (!open) return
    const onPointerDown = (e: MouseEvent) => {
      const target = e.target as Node
      if (triggerRef.current?.contains(target) || panelRef.current?.contains(target)) return
      close()
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Tab') { close(); return }
      if (e.key === 'Escape') {
        e.preventDefault()
        close()
        triggerRef.current?.focus()
        return
      }
      const actionable = items
        .map((it, idx) => (!it.disabled && !it.header && it.onClick ? idx : -1))
        .filter((idx) => idx >= 0)
      if (!actionable.length) return
      if (e.key === 'ArrowDown') {
        e.preventDefault()
        const curPos = actionable.indexOf(focusIdx)
        setFocusIdx(actionable[(curPos + 1) % actionable.length])
      } else if (e.key === 'ArrowUp') {
        e.preventDefault()
        const curPos = actionable.indexOf(focusIdx)
        setFocusIdx(actionable[curPos < 0 ? actionable.length - 1 : (curPos - 1 + actionable.length) % actionable.length])
      } else if (e.key === 'Home' || e.key === 'End') {
        e.preventDefault()
        setFocusIdx(actionable[e.key === 'Home' ? 0 : actionable.length - 1])
      } else if ((e.key === 'Enter' || e.key === ' ') && focusIdx >= 0) {
        e.preventDefault()
        const item = items[focusIdx]
        if (item && !item.disabled && item.onClick) {
          close()
          item.onClick()
        }
      }
    }
    const onScroll = (e: Event) => {
      if (panelRef.current?.contains(e.target as Node)) return
      close()
    }
    window.addEventListener('mousedown', onPointerDown)
    window.addEventListener('keydown', onKeyDown)
    window.addEventListener('scroll', onScroll, true)
    window.addEventListener('resize', close)
    return () => {
      window.removeEventListener('mousedown', onPointerDown)
      window.removeEventListener('keydown', onKeyDown)
      window.removeEventListener('scroll', onScroll, true)
      window.removeEventListener('resize', close)
    }
  }, [open, close, items, focusIdx])

  useLayoutEffect(() => {
    if (open && focusIdx >= 0) {
      const item = panelRef.current?.querySelector<HTMLButtonElement>(`[data-menu-index="${focusIdx}"]`)
      item?.focus({ preventScroll: true })
      item?.scrollIntoView({ block: 'nearest' })
    }
  }, [focusIdx, open])

  const host =
    open && typeof document !== 'undefined'
      ? ([...document.querySelectorAll('dialog[open]')].pop() as HTMLElement | undefined) || document.body
      : null

  return (
    <>
      <button
        ref={triggerRef}
        type="button"
        disabled={disabled}
        aria-label={ariaLabel === null ? undefined : ariaLabel || (React.isValidElement<{ label?: string }>(trigger) ? trigger.props.label || '更多操作' : undefined)}
        aria-haspopup="menu"
        onKeyDown={e => {
          if (!open && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) {
            e.preventDefault()
            // Avoid handling the opening key twice when the window listener mounts.
            e.stopPropagation()
            const choices = items.map((it, i) => !it.disabled && it.onClick ? i : -1).filter(i => i >= 0)
            setOpen(true)
            setFocusIdx(choices[e.key === 'ArrowUp' ? choices.length - 1 : 0] ?? -1)
          }
        }}
        aria-expanded={open}
        onClick={(e) => {
          e.stopPropagation()
          setOpen((v) => !v)
        }}
        className={cn(
          trigger
            ? 'inline-flex items-center justify-center rounded-lg transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed'
            : cn(
                'inline-flex items-center justify-center gap-1.5 font-medium bg-white text-slate-700 border border-slate-200 rounded-lg hover:bg-slate-50 hover:border-slate-300 shadow-xs transition-colors whitespace-nowrap cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed',
                size === 'sm' ? 'h-10 px-3 text-sm' : 'h-11 px-3.5 text-sm',
              ),
          className,
        )}
      >
        {React.isValidElement<{ label?: string; children?: React.ReactNode }>(trigger) && trigger.props.label
          ? <span className="inline-flex w-9 h-9 items-center justify-center rounded-lg hover:bg-slate-100 text-slate-500" title={trigger.props.label}>{trigger.props.children}</span>
          : trigger || (
          <>
            {icon}
            {label && <span>{label}</span>}
            <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
          </>
        )}
      </button>

      {open &&
        host &&
        createPortal(
          <div
            ref={panelRef}
            role="menu"
            style={{ top: coords.top, left: coords.left, opacity: coords.ready ? 1 : 0 }}
            onClick={(e) => e.stopPropagation()}
            className="fixed z-[160] min-w-[180px] max-w-[280px] max-h-[70vh] overflow-y-auto scrollbar-thin bg-white border border-slate-200 rounded-xl shadow-lg p-1.5"
          >
            {items.map((item, idx) => {
              if (item.header) {
                return (
                  <div key={`h-${idx}`}>
                    {item.divider && <div className="my-1 border-t border-slate-100" />}
                    <div className="px-2.5 py-1 text-[12.5px] font-medium text-slate-400 select-none">{item.header}</div>
                  </div>
                )
              }
              return (
                <React.Fragment key={idx}>
                  {item.divider && <div className="my-1 border-t border-slate-100" />}
                  <button
                    type="button"
                    role="menuitem"
                    data-menu-index={idx}
                    tabIndex={-1}
                    disabled={item.disabled}
                    title={item.hint}
                    onMouseMove={() => !item.disabled && setFocusIdx(idx)}
                    onClick={() => {
                      if (item.disabled) return
                      close()
                      item.onClick?.()
                    }}
                    className={cn(
                      'w-full flex items-center gap-2 px-2.5 py-2 text-left text-sm rounded-lg transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed',
                      focusIdx === idx
                        ? item.danger
                          ? 'bg-rose-50 text-rose-700'
                          : 'bg-slate-100 text-slate-900'
                        : item.danger
                          ? 'text-rose-600 hover:bg-rose-50'
                          : 'text-slate-700 hover:bg-slate-100',
                    )}
                  >
                    {item.icon && <span className="shrink-0 opacity-80">{item.icon}</span>}
                    <div className="min-w-0 flex-1">
                      <div className="truncate">{item.label}</div>
                      {item.hint && <div className="text-[12.5px] text-slate-400 truncate mt-0.5">{item.hint}</div>}
                    </div>
                  </button>
                </React.Fragment>
              )
            })}
          </div>,
          host,
        )}
    </>
  )
}
