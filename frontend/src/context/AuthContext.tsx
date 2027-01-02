import React, { createContext, useCallback, useContext, useEffect, useState } from 'react'
import { api, getAuthRevision, setUnauthorizedHandler } from '../api/client'
import type { AuthUser } from '../api/types'
import { invalidate } from '../lib/query'
import { setDefaultTimeZone } from '../utils/format'

interface AuthContextValue {
  user: AuthUser | null
  loading: boolean
  expired: boolean
  login: (username: string, password: string) => Promise<void>
  logout: () => Promise<void>
  refreshMe: () => Promise<void>
  setDefaultPasswordFlag: (flag: boolean) => void
}

function setSessionHint(active: boolean) {
  try {
    if (active) localStorage.setItem('o365_session_hint', '1')
    else localStorage.removeItem('o365_session_hint')
  } catch { /* ignore */ }
}

const AuthContext = createContext<AuthContextValue | null>(null)

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null)
  const [loading, setLoading] = useState(true)
  const [expired, setExpired] = useState(false)

  const refreshMe = useCallback(async () => {
    const revision = getAuthRevision()
    try {
      const me = await api.me()
      if (revision !== getAuthRevision()) return
      if (me.timezone) setDefaultTimeZone(me.timezone)
      setSessionHint(true)
      setUser(me)
    } catch {
      if (revision === getAuthRevision()) {
        setSessionHint(false)
        setUser(null)
      }
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => setUnauthorizedHandler(() => {
    invalidate('')
    setSessionHint(false)
    if (user) setExpired(true)
    setUser(null)
  }), [user])

  useEffect(() => {
    if (typeof window !== 'undefined' && window.location.pathname.startsWith('/r/')) {
      setLoading(false)
      return
    }
    refreshMe()
  }, [refreshMe])

  const login = async (username: string, password: string) => {
    const res = await api.login(username, password)
    if (res.timezone) setDefaultTimeZone(res.timezone)
    setSessionHint(true)
    setExpired(false)
    setUser(res)
  }

  const logout = async () => {
    const request = api.logout()
    const revision = getAuthRevision()
    try {
      await request
    } finally {
      if (revision === getAuthRevision()) {
        invalidate('')
        setSessionHint(false)
        setExpired(false)
        setUser(null)
      }
    }
  }

  const setDefaultPasswordFlag = (flag: boolean) => {
    setUser((prev) => (prev ? { ...prev, is_default_password: flag } : prev))
  }

  return (
    <AuthContext.Provider value={{ user, loading, expired, login, logout, refreshMe, setDefaultPasswordFlag }}>
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth() {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth must be used within AuthProvider')
  return ctx
}
