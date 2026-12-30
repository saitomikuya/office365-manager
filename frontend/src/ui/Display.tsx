import React, { useEffect, useState } from 'react'
import { Check, Copy, Loader2 } from 'lucide-react'
import { subscribeInflight } from '../api/client'
import { useDelayedFlag } from '../lib/hooks'
import { copyToClipboard } from '../utils/format'
import { cn } from './cn'

export type BadgeTone = 'neutral' | 'primary' | 'success' | 'warning' | 'danger'

const BADGE_STYLES: Record<BadgeTone, string> = {
  neutral: 'bg-slate-100 text-slate-700 border-slate-200',
  primary: 'bg-blue-50 text-blue-700 border-blue-200',
  success: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  warning: 'bg-amber-50 text-amber-800 border-amber-200',
  danger: 'bg-rose-50 text-rose-700 border-rose-200',
}

export function Badge({
  tone = 'neutral',
  className,
  title,
  children,
}: {
  tone?: BadgeTone
  className?: string
  title?: string
  children: React.ReactNode
}) {
  return (
    <span
      title={title}
      className={cn(
        'inline-flex items-center gap-1 px-1.5 py-0.5 text-[12px] font-medium rounded-lg border leading-[17px] whitespace-nowrap',
        BADGE_STYLES[tone],
        className,
      )}
    >
      {children}
    </span>
  )
}

export function StatusDot({
  status,
  className,
}: {
  status: 'ok' | 'error' | 'untested' | 'running' | string | undefined
  className?: string
}) {
  const color =
    status === 'ok'
      ? 'bg-emerald-500'
      : status === 'error'
        ? 'bg-rose-500'
        : status === 'warning'
          ? 'bg-amber-500'
        : status === 'running'
          ? 'bg-blue-500 animate-pulse'
          : 'bg-slate-300'
  return <span className={cn('inline-block w-2 h-2 rounded-full shrink-0', color, className)} aria-hidden="true" />
}

export function CopyButton({
  value,
  label = '复制',
  onCopied,
  className,
}: {
  value: string
  label?: string
  onCopied?: (ok: boolean) => void
  className?: string
}) {
  const [copied, setCopied] = useState(false)
  const handle = async (e: React.MouseEvent) => {
    e.stopPropagation()
    const ok = await copyToClipboard(value)
    if (ok) {
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1500)
    }
    onCopied?.(ok)
  }
  return (
    <button
      type="button"
      onClick={handle}
      aria-label={label}
      title={copied ? '已复制' : label}
      className={cn(
        'inline-flex items-center justify-center w-6 h-6 rounded-md text-slate-400 hover:text-slate-700 hover:bg-slate-100 transition-colors cursor-pointer shrink-0',
        copied && 'text-emerald-600 hover:text-emerald-600',
        className,
      )}
    >
      {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
    </button>
  )
}

export function EmptyState({
  icon,
  title,
  description,
  actions,
}: {
  icon?: React.ReactNode
  title: string
  description?: string
  actions?: React.ReactNode
}) {
  return (
    <div className="flex flex-col items-center justify-center text-center py-8 px-4">
      {icon && (
        <div className="w-10 h-10 rounded-xl bg-slate-100 text-slate-400 flex items-center justify-center mb-2.5">
          {icon}
        </div>
      )}
      <h3 className="text-base font-semibold text-slate-800">{title}</h3>
      {description && <p className="text-xs text-slate-500 mt-1 max-w-sm leading-relaxed">{description}</p>}
      {actions && <div className="flex flex-wrap items-center justify-center gap-2 mt-3">{actions}</div>}
    </div>
  )
}

export function TableSkeleton({ rows = 6, cols = 5 }: { rows?: number; cols?: number }) {
  return (
    <div className="p-4 space-y-3 animate-pulse" aria-busy="true">
      <div className="h-4 bg-slate-100 rounded w-1/3 mb-4" />
      {Array.from({ length: rows }).map((_, r) => (
        <div key={r} className="grid gap-3" style={{ gridTemplateColumns: `repeat(${cols}, minmax(0, 1fr))` }}>
          {Array.from({ length: cols }).map((_, c) => (
            <div key={c} className="h-4 bg-slate-100 rounded" />
          ))}
        </div>
      ))}
    </div>
  )
}

export function CardGridSkeleton({ count = 3 }: { count?: number }) {
  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 animate-pulse" aria-busy="true">
      {Array.from({ length: count }).map((_, i) => (
        <div key={i} className="bg-white border border-slate-200 rounded-xl p-3.5 space-y-2.5">
          <div className="flex items-center justify-between">
            <div className="h-4 w-28 bg-slate-100 rounded" />
            <div className="h-4 w-12 bg-slate-100 rounded-full" />
          </div>
          <div className="h-6 w-20 bg-slate-100 rounded" />
          <div className="h-1.5 w-full bg-slate-100 rounded-full" />
        </div>
      ))}
    </div>
  )
}

export function DetailSkeleton() {
  return (
    <div className="space-y-4 animate-pulse" aria-busy="true">
      <div className="flex items-center gap-3">
        <div className="h-5 w-40 bg-slate-100 rounded" />
        <div className="h-5 w-14 bg-slate-100 rounded-full" />
      </div>
      <div className="grid grid-cols-2 gap-3">
        <div className="h-16 bg-slate-100 rounded-xl" />
        <div className="h-16 bg-slate-100 rounded-xl" />
      </div>
      <div className="space-y-2.5 pt-2">
        <div className="h-9 bg-slate-100 rounded-lg" />
        <div className="h-9 bg-slate-100 rounded-lg" />
        <div className="h-9 bg-slate-100 rounded-lg w-2/3" />
      </div>
    </div>
  )
}

export function InlineProgress({ active }: { active: boolean }) {
  if (!active) return null
  return <div className="inline-progress-bar" aria-hidden="true" />
}

export function TopProgress() {
  const [count, setCount] = useState(0)
  useEffect(() => subscribeInflight(setCount), [])
  const visible = useDelayedFlag(count > 0, 250)
  if (!visible) return null
  return <div className="top-progress-bar" aria-hidden="true" />
}

export function LoadingSpinner({ text }: { text?: string }) {
  return (
    <div className="inline-flex items-center gap-2 text-sm text-slate-500">
      <Loader2 className="w-4 h-4 animate-spin text-blue-600" />
      {text && <span>{text}</span>}
    </div>
  )
}

const AVATAR_TONES = [
  'bg-blue-50 text-blue-700 border-blue-200/70',
  'bg-emerald-50 text-emerald-700 border-emerald-200/70',
  'bg-amber-50 text-amber-800 border-amber-200/70',
  'bg-rose-50 text-rose-700 border-rose-200/70',
  'bg-slate-100 text-slate-700 border-slate-200/80',
]

function computeInitials(name: string, upn?: string): string {
  const clean = (name || '').trim()
  if (clean) {
    if (/[\u4e00-\u9fff]/.test(clean)) {
      const chars = clean.replace(/\s+/g, '')
      return chars.length <= 2 ? chars : chars.slice(-2)
    }
    const parts = clean.split(/[\s._-]+/).filter(Boolean)
    if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase()
    return clean.slice(0, 2).toUpperCase()
  }
  const local = (upn || '?').split('@')[0]
  return local.slice(0, 2).toUpperCase()
}

function hashTone(seed: string): string {
  let h = 0
  for (let i = 0; i < seed.length; i++) h = (h * 31 + seed.charCodeAt(i)) | 0
  return AVATAR_TONES[Math.abs(h) % AVATAR_TONES.length]
}

export function UserAvatar({
  name,
  upn,
  size = 'md',
  className,
}: {
  name?: string | null
  upn?: string | null
  size?: 'sm' | 'md' | 'lg'
  className?: string
}) {
  const label = computeInitials(name || '', upn || '')
  const tone = hashTone((upn || name || 'u').toLowerCase())
  const sizeCls =
    size === 'sm'
      ? 'w-8 h-8 text-xs'
      : size === 'lg'
        ? 'w-9 h-9 text-xs'
        : 'w-10 h-10 text-xs'
  return (
    <span
      aria-hidden="true"
      className={cn(
        'inline-flex items-center justify-center rounded-lg border font-semibold shrink-0 select-none tracking-tight',
        sizeCls,
        tone,
        className,
      )}
    >
      {label}
    </span>
  )
}
