import React, { createContext, useCallback, useContext, useEffect, useRef, useState, useMemo } from 'react'
import { api } from '../api/client'
import type { Organization } from '../api/types'
import { prefetchRoute } from '../lib/routes'
import { invalidate, prefetchQuery } from '../lib/query'
import { useAuth } from './AuthContext'

const STORAGE_KEY = 'o365_active_org_id'

function remember(key: string, value?: string) {
  try {
    if (value) localStorage.setItem(key, value)
    else localStorage.removeItem(key)
  } catch { /* Storage may be unavailable in a private browsing context. */ }
}

interface OrgContextValue {
  orgs: Organization[]
  shortcuts: Organization[]
  pinned: string[]
  togglePin: (id: string) => void
  activeOrgId: string
  activeOrg: Organization | null
  loading: boolean
  error: string
  setActiveOrgId: (id: string) => void
  refreshOrgs: () => Promise<Organization[]>
  mergeOrgStatus: (updated: Organization) => void
}

const OrgContext = createContext<OrgContextValue | null>(null)

export function OrgProvider({ children }: { children: React.ReactNode }) {
  const { user, loading: checkingSession } = useAuth()
  const bootstrap = useRef<{ request: Promise<Organization[]>; abort: AbortController }>()
  // On protected routes the index and session checks are independent authenticated reads.
  // Neither the index nor the route is rendered until the session has been accepted.
  useEffect(() => {
    if (!checkingSession) {
      if (!user) {
        if (bootstrap.current) invalidate('')
        bootstrap.current?.abort.abort()
        bootstrap.current = undefined
      }
      return
    }
    const path = window.location.pathname
    if (path === '/login' || path.startsWith('/r/') || bootstrap.current) return
    let hasSessionHint = false
    try { hasSessionHint = localStorage.getItem('o365_session_hint') === '1' } catch { hasSessionHint = false }
    if (!hasSessionHint) return
    const abort = new AbortController()
    const request = api.listOrgs(abort.signal)
    // This promise may be discarded if the session expires.
    void request.catch(() => {})
    bootstrap.current = { request, abort }
    const route = path === '/' ? '/dashboard' : path
    prefetchRoute(route)
    // This endpoint uses local snapshots only. The mounted page reuses the same promise.
    if (route === '/dashboard') void prefetchQuery('dashboard:data', api.dashboard, 15_000)
  }, [checkingSession, user])
  const [orgs, setOrgs] = useState<Organization[]>([])
  const [activeOrgId, setActiveOrgIdState] = useState('')
  const key = STORAGE_KEY + ':' + (user?.username || '')
  const [recent, setRecent] = useState<string[]>([])
  const [pinned, setPinned] = useState<string[]>([])
  useEffect(() => {
    const read = (suffix: string): string[] => {
      try {
        const data = JSON.parse(localStorage.getItem(key + suffix) || '[]')
        return Array.isArray(data) ? data.filter(v => typeof v === 'string') : []
      } catch { return [] }
    }
    setPinned(read(':pinned'))
    setRecent(read(':recent'))
  }, [key])
  const togglePin = useCallback((id: string) => {
    setPinned(old => {
      const next = old.includes(id) ? old.filter(k => k !== id) : [id, ...old]
      remember(key + ':pinned', JSON.stringify(next))
      return next
    })
  }, [key])
  const shortcuts = useMemo(() => {
    const byId = new Map(orgs.map(org => [org.id, org]))
    return [...new Set([...pinned, activeOrgId, ...recent])].flatMap(id => byId.get(id) || [])
  }, [activeOrgId, pinned, recent, orgs])
  const [error, setError] = useState('')
  const seq = useRef(0)
  const [loading, setLoading] = useState(true)

  const setActiveOrgId = useCallback(
    (id: string) => {
      setActiveOrgIdState(id)
      if (id) {
        remember(key, id)
        setRecent(old => {
          const next = [id, ...old.filter(o => o !== id)].slice(0, 12)
          remember(key + ':recent', JSON.stringify(next))
          return next
        })
      }
      else remember(key)
    },
    [key],
  )

  const refreshOrgs = useCallback(async () => {
    if (!user) return []
    const n = ++seq.current
    setLoading(true)
    try {
      const initial = bootstrap.current
      bootstrap.current = undefined
      const list = await (initial?.request || api.listOrgs())
      if (n !== seq.current) return []
      setError('')
      setOrgs(list)
      setActiveOrgIdState((prev) => {
        try { prev = prev || localStorage.getItem(key) || '' } catch { /* in-memory selection */ }
        if (prev && list.some((o) => o.id === prev)) return prev
        const fallback = list[0]?.id || ''
        remember(key, fallback)
        return fallback
      })
      return list
    } catch (e: any) {
      if (n === seq.current) setError(e.message || '组织加载失败')
      return []
    } finally {
      if (n === seq.current) setLoading(false)
    }
  }, [key, user?.username])

  useEffect(() => {
    if (user) refreshOrgs()
    else {
      ++seq.current
      setError('')
      setLoading(true)
      setOrgs([])
      setActiveOrgIdState('')
    }
  }, [refreshOrgs])

  const mergeOrgStatus = useCallback((updated: Organization) => {
    setOrgs((prev) => {
      const idx = prev.findIndex((o) => o.id === updated.id)
      if (idx === -1) return prev
      const cur = prev[idx]
      const nextChecked = updated.api_checked_at || ''
      const curChecked = cur.api_checked_at || ''
      if (nextChecked < curChecked || updated.cloud_env !== cur.cloud_env || updated.client_id !== cur.client_id ||
          updated.tenant_id !== cur.tenant_id || (updated.updated_at || '') < (cur.updated_at || '')) return prev
      if (
        cur.api_status === updated.api_status &&
        cur.permission_checked_at === updated.permission_checked_at &&
        cur.api_latency_ms === updated.api_latency_ms &&
        cur.api_checked_at === updated.api_checked_at &&
        cur.default_domain === updated.default_domain
      ) {
        return prev
      }
      const next = [...prev]
      next[idx] = { ...cur, ...updated, default_domain: updated.default_domain ?? cur.default_domain }
      return next
    })
  }, [])

  const activeOrg = orgs.find((o) => o.id === activeOrgId) || null

  return (
    <OrgContext.Provider value={{ orgs, shortcuts, pinned, togglePin, activeOrgId, activeOrg, loading, error, setActiveOrgId, refreshOrgs, mergeOrgStatus }}>
      {children}
    </OrgContext.Provider>
  )
}

export function useOrg() {
  const ctx = useContext(OrgContext)
  if (!ctx) throw new Error('useOrg must be used within OrgProvider')
  return ctx
}
