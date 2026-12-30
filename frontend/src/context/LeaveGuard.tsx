import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react'
import { useBlocker, type BlockerFunction } from 'react-router-dom'
import { ConfirmDialog } from '../ui'

type Deferred = () => void
const Context = createContext<{
  track: () => Deferred
  leave: (next: Deferred, manual?: boolean) => void
}>({ track: () => () => {}, leave: next => next() })

/** One blocker for the router, even when a form is open above another editor. */
export function LeaveGuard({ children }: { children: React.ReactNode }) {
  const editing = useRef(0)
  const bypass = useRef(false)
  const [next, setNext] = useState<Deferred | null>(null)
  const blocker = useBlocker(useCallback<BlockerFunction>(({ currentLocation, nextLocation }) =>
    !bypass.current && editing.current > 0 && currentLocation.pathname !== nextLocation.pathname, []))
  const track = useCallback(() => {
    editing.current++
    return () => { editing.current-- }
  }, [])
  const leave = useCallback((action: Deferred, manual = false) => {
    if (manual || editing.current > 0) setNext(() => action)
    else action()
  }, [])
  const open = !!next || blocker.state === 'blocked'
  const cancel = () => {
    setNext(null)
    if (blocker.state === 'blocked') blocker.reset()
  }
  useEffect(() => {
    const beforeUnload = (event: BeforeUnloadEvent) => {
      if (!editing.current) return
      event.preventDefault()
      event.returnValue = ''
    }
    window.addEventListener('beforeunload', beforeUnload)
    return () => window.removeEventListener('beforeunload', beforeUnload)
  }, [])
  return <Context.Provider value={{ track, leave }}>
    {children}
    <ConfirmDialog open={open} title="放弃未保存的修改？" message="离开后，本次修改将丢失。"
      confirmText="放弃修改" cancelText="继续编辑" danger onCancel={cancel} onConfirm={() => {
        setNext(null)
        if (blocker.state === 'blocked') blocker.proceed()
        else {
          bypass.current = true
          try { next?.() } finally { queueMicrotask(() => { bypass.current = false }) }
        }
      }} />
  </Context.Provider>
}

export function useLeaveGuard() {
  return useContext(Context).leave
}

export function useUnsaved(dirty: boolean, onClose?: () => void) {
  const { track, leave } = useContext(Context)
  useEffect(() => dirty ? track() : undefined, [dirty, track])
  return useCallback(() => {
    if (!onClose) return
    if (dirty) leave(onClose, true)
    else onClose()
  }, [dirty, leave, onClose])
}
