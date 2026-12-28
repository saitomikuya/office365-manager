import { createPortal } from 'react-dom'
import React, { createContext, useCallback, useContext, useRef, useState } from 'react'
import { AlertCircle, AlertTriangle, CheckCircle2, Info, X } from 'lucide-react'

type ToastType = 'success' | 'error' | 'info' | 'warning'

interface ToastItem {
  id: number
  type: ToastType
  message: string
}

interface ToastContextValue {
  showToast: (message: string, type?: ToastType) => void
}

const ToastContext = createContext<ToastContextValue | null>(null)
let nextId = 1
const MAX_TOASTS = 3

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [toasts, setToasts] = useState<ToastItem[]>([])
  const timersRef = useRef<Map<number, number>>(new Map())

  const remove = useCallback((id: number) => {
    const t = timersRef.current.get(id)
    if (t) {
      window.clearTimeout(t)
      timersRef.current.delete(id)
    }
    setToasts((prev) => prev.filter((item) => item.id !== id))
  }, [])

  const scheduleRemove = useCallback(
    (id: number, delayMs = 3800) => {
      const existing = timersRef.current.get(id)
      if (existing) window.clearTimeout(existing)
      const timer = window.setTimeout(() => remove(id), delayMs)
      timersRef.current.set(id, timer)
    },
    [remove],
  )

  const pauseRemove = (id: number) => {
    const existing = timersRef.current.get(id)
    if (existing) {
      window.clearTimeout(existing)
      timersRef.current.delete(id)
    }
  }

  const showToast = useCallback(
    (message: string, type: ToastType = 'info') => {
      const id = nextId++
      setToasts((prev) => {
        const next = [...prev, { id, type, message }]
        return next.length > MAX_TOASTS ? next.slice(next.length - MAX_TOASTS) : next
      })
      scheduleRemove(id, type === 'error' ? 5000 : 3500)
    },
    [scheduleRemove],
  )

  const styles: Record<ToastType, string> = {
    success: 'bg-white border-emerald-200 text-slate-800 shadow-emerald-900/5',
    error: 'bg-white border-rose-200 text-slate-800 shadow-rose-900/10',
    warning: 'bg-white border-amber-200 text-slate-800 shadow-amber-900/5',
    info: 'bg-white border-blue-200 text-slate-800 shadow-blue-900/5',
  }

  return (
    <ToastContext.Provider value={{ showToast }}>
      {children}
      {createPortal(
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-4 right-4 z-[100] flex flex-col gap-2 max-w-sm w-[calc(100vw-2rem)] sm:w-full pointer-events-none"
        >
          {toasts.map((t) => (
            <div
              key={t.id}
              onMouseEnter={() => pauseRemove(t.id)}
              onMouseLeave={() => scheduleRemove(t.id, 2000)}
              className={`pointer-events-auto animate-toast-in flex items-start gap-2.5 px-4 py-3 rounded-xl border shadow-lg text-sm ${styles[t.type]}`}
            >
              {t.type === 'success' && <CheckCircle2 className="w-4 h-4 mt-0.5 text-emerald-500 shrink-0" />}
              {t.type === 'error' && <AlertCircle className="w-4 h-4 mt-0.5 text-rose-500 shrink-0" />}
              {t.type === 'warning' && <AlertTriangle className="w-4 h-4 mt-0.5 text-amber-500 shrink-0" />}
              {t.type === 'info' && <Info className="w-4 h-4 mt-0.5 text-blue-500 shrink-0" />}
              <span className="flex-1 break-words leading-snug">{t.message}</span>
              <button
                type="button"
                onClick={() => remove(t.id)}
                className="text-slate-400 hover:text-slate-700 transition-colors shrink-0"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          ))}
        </div>,
        [...document.querySelectorAll('dialog[open]')].pop() || document.body,
      )}
    </ToastContext.Provider>
  )
}

export function useToast() {
  const ctx = useContext(ToastContext)
  if (!ctx) throw new Error('useToast must be used within ToastProvider')
  return ctx
}
