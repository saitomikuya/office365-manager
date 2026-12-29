import React from 'react'
import { AlertCircle, AlertTriangle, CheckCircle2, Info } from 'lucide-react'
import { cn } from './cn'

export function Card({
  className,
  padding = true,
  children,
}: {
  className?: string
  padding?: boolean
  children: React.ReactNode
}) {
  return (
    <div
      className={cn(
        'panel bg-white border border-slate-200 rounded-2xl',
        padding && 'p-3.5 sm:p-5',
        className,
      )}
    >
      {children}
    </div>
  )
}

export function PageHeader({
  title,
  meta,
  actions,
  className,
}: {
  title: React.ReactNode
  meta?: React.ReactNode
  actions?: React.ReactNode
  className?: string
}) {
  return (
    <div className={cn('flex flex-wrap items-center justify-between gap-2', className)}>
      <div className="min-w-0 flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
        <h1 className="text-[19px] sm:text-[22px] leading-tight font-semibold text-slate-900 tracking-tight">{title}</h1>
        {meta && <span className="text-xs text-slate-500">{meta}</span>}
      </div>
      {actions && <div className="page-actions flex flex-wrap items-center gap-2 sm:gap-3">{actions}</div>}
    </div>
  )
}

export function Toolbar({ className, children }: { className?: string; children: React.ReactNode }) {
  return (
    <div
      className={cn(
        'bg-white border border-slate-200 rounded-xl p-2.5 flex flex-wrap items-center gap-2 shadow-xs',
        className,
      )}
    >
      {children}
    </div>
  )
}

export function ProgressBar({
  value,
  tone = 'primary',
  className,
}: {
  value: number
  tone?: 'primary' | 'success' | 'warning' | 'danger'
  className?: string
}) {
  const pct = Math.max(0, Math.min(100, Number.isFinite(value) ? value : 0))
  const barTone =
    tone === 'success'
      ? 'bg-emerald-500'
      : tone === 'warning'
        ? 'bg-amber-500'
        : tone === 'danger'
          ? 'bg-rose-500'
          : 'bg-blue-600'
  return (
    <div className={cn('h-1.5 w-full bg-slate-100 rounded-full overflow-hidden', className)}>
      <div className={cn('h-full rounded-full transition-all duration-300', barTone)} style={{ width: `${pct}%` }} />
    </div>
  )
}

export function Notice({
  tone = 'info',
  action,
  className,
  children,
}: {
  tone?: 'info' | 'success' | 'warning' | 'danger'
  action?: React.ReactNode
  className?: string
  children: React.ReactNode
}) {
  const styles = {
    info: 'bg-blue-50 border-blue-200 text-blue-900',
    success: 'bg-emerald-50 border-emerald-200 text-emerald-900',
    warning: 'bg-amber-50 border-amber-200 text-amber-900',
    danger: 'bg-rose-50 border-rose-200 text-rose-900',
  }
  const Icon =
    tone === 'success'
      ? CheckCircle2
      : tone === 'warning'
        ? AlertTriangle
        : tone === 'danger'
          ? AlertCircle
          : Info
  const iconColor =
    tone === 'success'
      ? 'text-emerald-600'
      : tone === 'warning'
        ? 'text-amber-600'
        : tone === 'danger'
          ? 'text-rose-600'
          : 'text-blue-600'
  return (
    <div
      role={tone === 'danger' ? 'alert' : 'status'}
      className={cn(
        'flex flex-wrap items-center gap-2.5 px-3.5 py-2.5 rounded-xl border text-sm',
        styles[tone],
        className,
      )}
    >
      <Icon className={cn('w-4 h-4 shrink-0', iconColor)} />
      <div className="flex-1 min-w-0 leading-snug">{children}</div>
      {action && <div className="shrink-0 flex items-center gap-2">{action}</div>}
    </div>
  )
}
