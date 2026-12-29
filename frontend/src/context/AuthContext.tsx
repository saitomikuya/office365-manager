import React, { createContext, useCallback, useContext, useEffect, useState } from 'react'
import { api, setUnauthorizedHandler } from '../api/client'
import type { AuthUser } from '../api/types'
import { invalidate } from '../lib/query'
import { setDefaultTimeZone } from '../utils/format'

interface AuthContextValue {
  user: AuthUser | null
  loading: boolean
  login: (username: string, password: string) => Promise<void>
  logout: () => Promise<void>
  refreshMe: () => Promise<void>
  setDefaultPasswordFlag: (flag: boolean) => void
}

const AuthContext = createContext<AuthContextValue | null>(null)

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null)
  const [loading, setLoading] = useState(true)

  const refreshMe = useCallback(async () => {
    try {
      const me = await api.me()
      if (me.timezone) setDefaultTimeZone(me.timezone)
      setUser(me)
    } catch {
      setUser(null)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    setUnauthorizedHandler(() => {
      invalidate('')
      setUser(null)
    })
    if (typeof window !== 'undefined' && window.location.pathname.startsWith('/r/')) {
      setLoading(false)
      return
    }
    refreshMe()
  }, [refreshMe])

  const login = async (username: string, password: string) => {
    const res = await api.login(username, password)
    if (res.timezone) setDefaultTimeZone(res.timezone)
    setUser(res)
  }

  const logout = async () => {
    try {
      await api.logout()
    } finally {
      invalidate('')
      setUser(null)
    }
  }

  const setDefaultPasswordFlag = (flag: boolean) => {
    setUser((prev) => (prev ? { ...prev, is_default_password: flag } : prev))
  }

  return (
    <AuthContext.Provider value={{ user, loading, login, logout, refreshMe, setDefaultPasswordFlag }}>
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth() {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth must be used within AuthProvider')
  return ctx
}
