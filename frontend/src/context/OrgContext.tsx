import React, { createContext, useCallback, useContext, useEffect, useRef, useState, useMemo } from 'react'
import { api } from '../api/client'
import type { Organization } from '../api/types'
import { useAuth } from './AuthContext'

const STORAGE_KEY = 'o365_active_org_id'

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
  const { user } = useAuth()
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
      localStorage.setItem(key + ':pinned', JSON.stringify(next))
      return next
    })
  }, [key])
  const shortcuts = useMemo(() => {
    const byId = new Map(orgs.map(org => [org.id, org]))
    return [...new Set([...pinned, activeOrgId, ...recent])].flatMap(id => byId.get(id) || [])
  }, [activeOrgId, pinned, recent, orgs])
  const [error, setError] = useState('')
  const seq = useRef(0)
  const [loading, setLoading] = useState(false)

  const setActiveOrgId = useCallback(
    (id: string) => {
      setActiveOrgIdState(id)
      if (id) {
        localStorage.setItem(key, id)
        setRecent(old => {
          const next = [id, ...old.filter(o => o !== id)].slice(0, 12)
          localStorage.setItem(key + ':recent', JSON.stringify(next))
          return next
        })
      }
      else localStorage.removeItem(key)
    },
    [key],
  )

  const refreshOrgs = useCallback(async () => {
    if (!user) return []
    const n = ++seq.current
    setLoading(true)
    try {
      const list = await api.listOrgs()
      if (n !== seq.current) return []
      setError('')
      setOrgs(list)
      setActiveOrgIdState((prev) => {
        prev = prev || localStorage.getItem(key) || ''
        if (prev && list.some((o) => o.id === prev)) return prev
        const fallback = list[0]?.id || ''
        if (fallback) localStorage.setItem(key, fallback)
        else localStorage.removeItem(key)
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
      setLoading(false)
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
