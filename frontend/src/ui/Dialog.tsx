import React, { useEffect, useId, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { AlertCircle, AlertTriangle, CheckCircle2, Copy, Info, RotateCcw, X } from 'lucide-react'
import { copyToClipboard } from '../utils/format'
import { Button } from './Button'
import { cn } from './cn'
import { Badge } from './Display'
import { Checkbox, Field, Input } from './Field'

const MODAL_WIDTHS = {
  sm: 'w-[min(474px,calc(100vw-1rem))]',
  md: 'w-[min(600px,calc(100vw-1rem))]',
  lg: 'w-[min(740px,calc(100vw-1rem))]',
  xl: 'w-[min(920px,calc(100vw-1rem))]',
}

const DRAWER_WIDTHS = {
  md: 'w-[min(480px,100vw)]',
  lg: 'w-[min(680px,100vw)]',
  xl: 'w-[min(760px,100vw)]',
}

export function Modal({
  open,
  title,
  subtitle,
  onClose,
  onRequestClose,
  size = 'md',
  busy = false,
  closeOnBackdrop = true,
  footer,
  children,
}: {
  open: boolean
  title: React.ReactNode
  subtitle?: React.ReactNode
  onClose: () => void
  onRequestClose?: () => void
  size?: keyof typeof MODAL_WIDTHS
  busy?: boolean
  closeOnBackdrop?: boolean
  footer?: React.ReactNode
  children: React.ReactNode
}) {
  const ref = useRef<HTMLDialogElement>(null)
  const pressed = useRef(false)
  const titleId = useId()

  useEffect(() => {
    const el = ref.current
    if (!el) return
    if (open) {
      if (!el.open) el.showModal()
    } else if (el.open) {
      el.close()
    }
  }, [open])

  const requestClose = () => {
    if (busy) return
    if (onRequestClose) onRequestClose()
    else onClose()
  }

  if (!open) return null

  return createPortal(
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      className={cn('ui-dialog rounded-2xl', MODAL_WIDTHS[size])}
      onCancel={(e) => {
        e.preventDefault()
        requestClose()
      }}
      onPointerDown={(e) => {
        pressed.current = e.target === e.currentTarget
      }}
      onClick={(e) => {
        e.stopPropagation()
        if (pressed.current && e.target === e.currentTarget && closeOnBackdrop) requestClose()
      }}
    >
      <div className="flex items-start justify-between gap-3 px-4 sm:px-6 py-3.5 sm:py-5 border-b border-slate-200 shrink-0">
        <div className="min-w-0">
          <h3 id={titleId} className="text-lg font-semibold text-slate-900 break-words">
            {title}
          </h3>
          {subtitle && <div className="text-xs text-slate-500 mt-0.5 break-all">{subtitle}</div>}
        </div>
        <button
          type="button"
          onClick={requestClose}
          disabled={busy}
          aria-label="关闭"
          title="关闭 (Esc)"
          className="w-8 h-8 inline-flex items-center justify-center rounded-lg text-slate-400 hover:text-slate-700 hover:bg-slate-100 transition-colors cursor-pointer shrink-0 disabled:opacity-40"
        >
          <X className="w-4 h-4" />
        </button>
      </div>
      <div className="px-4 sm:px-6 py-4 sm:py-5 overflow-y-auto overscroll-contain scrollbar-thin min-h-0 flex-1">{children}</div>
      {footer && (
        <div className="px-4 sm:px-6 py-3 pb-[calc(0.75rem+env(safe-area-inset-bottom,0px))] sm:py-4 border-t border-slate-200 bg-slate-50/70 rounded-b-2xl flex flex-wrap items-center justify-end gap-2 shrink-0">
          {footer}
        </div>
      )}
    </dialog>,
    document.body,
  )
}

export function Drawer({
  open,
  title,
  subtitle,
  headerExtra,
  onClose,
  onRequestClose,
  size = 'lg',
  busy = false,
  closeOnBackdrop = true,
  footer,
  children,
}: {
  open: boolean
  title: React.ReactNode
  subtitle?: React.ReactNode
  headerExtra?: React.ReactNode
  onClose: () => void
  onRequestClose?: () => void
  size?: keyof typeof DRAWER_WIDTHS
  busy?: boolean
  closeOnBackdrop?: boolean
  footer?: React.ReactNode
  children: React.ReactNode
}) {
  const ref = useRef<HTMLDialogElement>(null)
  const pressed = useRef(false)
  const titleId = useId()

  useEffect(() => {
    const el = ref.current
    if (!el) return
    if (open) {
      if (!el.open) el.showModal()
    } else if (el.open) {
      el.close()
    }
  }, [open])

  const requestClose = () => {
    if (busy) return
    if (onRequestClose) onRequestClose()
    else onClose()
  }

  if (!open) return null

  return createPortal(
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      className={cn('ui-drawer', DRAWER_WIDTHS[size])}
      onCancel={(e) => {
        e.preventDefault()
        requestClose()
      }}
      onPointerDown={(e) => {
        pressed.current = e.target === e.currentTarget
      }}
      onClick={(e) => {
        e.stopPropagation()
        if (pressed.current && e.target === e.currentTarget && closeOnBackdrop) requestClose()
      }}
    >
      <div className="px-4 sm:px-6 py-3.5 sm:py-5 border-b border-slate-200 shrink-0 space-y-2.5">
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0 flex-1">
            <h3 id={titleId} className="text-lg font-semibold text-slate-900 break-words">
              {title}
            </h3>
            {subtitle && <div className="text-xs text-slate-500 mt-0.5 break-all">{subtitle}</div>}
          </div>
          <button
            type="button"
            onClick={requestClose}
            disabled={busy}
            aria-label="关闭"
            title="关闭 (Esc)"
            className="w-8 h-8 inline-flex items-center justify-center rounded-lg text-slate-400 hover:text-slate-700 hover:bg-slate-100 transition-colors cursor-pointer shrink-0 disabled:opacity-40"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
        {headerExtra}
      </div>
      <div className="px-4 sm:px-6 py-4 sm:py-5 overflow-y-auto overscroll-contain scrollbar-thin min-h-0 flex-1">{children}</div>
      {footer && (
        <div className="px-4 sm:px-6 py-3 pb-[calc(0.75rem+env(safe-area-inset-bottom,0px))] sm:py-4 border-t border-slate-200 bg-slate-50/80 flex flex-wrap items-center justify-between gap-2 shrink-0">
          {footer}
        </div>
      )}
    </dialog>,
    document.body,
  )
}

export function ConfirmDialog({
  open,
  title,
  message,
  confirmText = '确认',
  cancelText = '取消',
  danger = false,
  loading = false,
  loadingMessage,
  disabled = false,
  requireText,
  requireCheckLabel,
  extra,
  onConfirm,
  onCancel,
}: {
  open: boolean
  title: string
  message: React.ReactNode
  confirmText?: string
  cancelText?: string
  danger?: boolean
  loading?: boolean
  disabled?: boolean
  loadingMessage?: string
  requireText?: string
  requireCheckLabel?: string
  extra?: React.ReactNode
  onConfirm: () => void
  onCancel: () => void
}) {
  const [typed, setTyped] = useState('')
  const [checked, setChecked] = useState(false)
  const [elapsed, setElapsed] = useState(0)

  useEffect(() => {
    if (open) {
      setTyped('')
      setChecked(false)
    }
  }, [open, requireText, requireCheckLabel])

  useEffect(() => {
    if (!loading || !open) {
      setElapsed(0)
      return
    }
    const startedAt = Date.now()
    const timer = window.setInterval(() => {
      setElapsed(Math.floor((Date.now() - startedAt) / 1000))
    }, 1000)
    return () => window.clearInterval(timer)
  }, [loading, open])

  const textOk = !requireText || typed.trim() === requireText
  const checkOk = !requireCheckLabel || checked
  const canConfirm = !disabled && !loading && textOk && checkOk

  return (
    <Modal
      open={open}
      title={title}
      onClose={onCancel}
      size="sm"
      busy={loading}
      closeOnBackdrop={!loading}
      footer={
        <>
          <Button variant="secondary" onClick={onCancel} disabled={loading}>
            {cancelText}
          </Button>
          <Button variant={danger ? 'danger' : 'primary'} onClick={onConfirm} disabled={!canConfirm} loading={loading}>
            {confirmText}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <div
          className={cn(
            'flex items-start gap-3 p-3.5 rounded-xl border text-sm leading-relaxed',
            danger
              ? 'bg-rose-50 border-rose-200 text-rose-900'
              : 'bg-blue-50 border-blue-200 text-slate-700',
          )}
        >
          {danger ? (
            <AlertTriangle className="w-5 h-5 text-rose-600 shrink-0 mt-0.5" />
          ) : (
            <Info className="w-5 h-5 text-blue-600 shrink-0 mt-0.5" />
          )}
          <div className="min-w-0 flex-1 break-words [overflow-wrap:anywhere]">{message}</div>
        </div>

        {extra}

        {requireCheckLabel && (
          <Checkbox checked={checked} onChange={(e) => setChecked(e.target.checked)} label={requireCheckLabel} />
        )}

        {requireText && (
          <Field
            label={
              <>
                输入 <span className="font-mono font-semibold text-rose-700">{requireText}</span> 以确认
              </>
            }
          >
            <Input
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
              autoComplete="off"
              aria-label="输入确认内容"
              placeholder={requireText}
              className="font-mono"
            />
          </Field>
        )}

        {loading && elapsed >= 1 && (
          <div className="flex items-center gap-2 rounded-lg bg-slate-50 border border-slate-200 px-3 py-2 text-xs text-slate-600">
            <span className="w-2 h-2 rounded-full bg-blue-500 animate-pulse shrink-0" />
            <span>
              {loadingMessage || '正在与 Microsoft 365 同步处理，请稍候…'}
              <span className="tabular-nums text-slate-400 ml-1">（已耗时 {elapsed} 秒）</span>
            </span>
          </div>
        )}
      </div>
    </Modal>
  )
}

export interface ResultItem {
  id: string
  label: string
  ok: boolean
  pending?: boolean
  completedStep?: boolean
  message?: string
}

export function ResultDialog({
  open,
  title,
  items,
  onClose,
  onRetryFailed,
  retrying = false,
}: {
  open: boolean
  title: string
  items: ResultItem[]
  onClose: () => void
  onRetryFailed?: (failedIds: string[]) => void
  retrying?: boolean
}) {
  const [copied, setCopied] = useState(false)
  const okCount = items.filter((i) => i.ok).length
  const failed = items.filter(i => !i.ok && !i.pending)
  const retryable = failed.filter(i => !i.completedStep)
  const pending = items.filter(i => i.pending)
  const unresolved = [...pending, ...failed]

  const handleCopyFailed = async () => {
    const ok = await copyToClipboard(unresolved.map((f) => f.label).join('\n'))
    if (ok) {
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1500)
    }
  }

  return (
    <Modal
      open={open}
      title={title}
      onClose={onClose}
      size="md"
      footer={
        <>
          {unresolved.length > 0 && (
            <Button variant="secondary" icon={<Copy className="w-3.5 h-3.5" />} onClick={handleCopyFailed}>
              {copied ? '已复制' : '复制待处理账号'}
            </Button>
          )}
          {retryable.length > 0 && onRetryFailed && (
            <Button
              variant="secondary"
              loading={retrying}
              icon={<RotateCcw className="w-3.5 h-3.5" />}
              onClick={() => onRetryFailed(retryable.map((f) => f.id))}
            >
              重试失败项 ({retryable.length})
            </Button>
          )}
          <Button variant="primary" onClick={onClose}>
            完成
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <div className="flex flex-wrap items-center gap-2">
          <Badge tone="success">
            <CheckCircle2 className="w-3 h-3" /> 成功 {okCount}
          </Badge>
          {failed.length > 0 && (
            <Badge tone="danger">
              <AlertCircle className="w-3 h-3" /> 失败 {failed.length}
            </Badge>
          )}
          {pending.length > 0 && <Badge tone="warning">待核实 {pending.length}</Badge>}
        </div>
        {!!pending.length && <p className="text-sm text-amber-800">结果未返回，请先核对目录。重试会跳过待核实项和已部分完成项。</p>}
        {unresolved.length > 0 && (
          <div className="border border-rose-200 rounded-xl overflow-hidden">
            <div className="max-h-64 overflow-y-auto divide-y divide-rose-100 scrollbar-thin">
              {unresolved.map((item) => (
                <div key={item.id} className="px-3.5 py-2.5 bg-rose-50/40 text-xs space-y-0.5">
                  <div className="font-mono font-medium text-slate-900 break-all">{item.label}</div>
                  <div className={item.pending ? 'text-amber-800 break-all' : 'text-rose-700 break-all'}>
                    {item.pending ? '待核实 · ' : item.completedStep ? '部分完成 · ' : ''}{item.message || '执行失败'}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </Modal>
  )
}
