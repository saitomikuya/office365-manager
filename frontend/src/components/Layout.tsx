import React, { useEffect, useMemo, useRef, useState } from 'react'
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom'
import {
  Building2,
  Check,
  ChevronDown,
  KeyRound,
  LayoutGrid,
  ListChecks,
  LogOut,
  Menu as MenuIcon,
  PanelLeft,
  Search,
  Settings2,
  UserPlus,
  Users,
  X,
} from 'lucide-react'
import { api } from '../api/client'
import { useAuth } from '../context/AuthContext'
import { useOrg } from '../context/OrgContext'
import { prefetchQuery } from '../lib/query'
import { prefetchAllRoutes, prefetchRoute } from '../lib/routes'
import { Button, cn, IconButton, Input, Menu, Notice, StatusDot, TopProgress } from '../ui'
import { OrgMark } from './OrgMark'
import { Appearance, Brand } from './Appearance'

const MAIN_NAV = [
  { to: '/dashboard', name: '工作台', icon: LayoutGrid },
  { to: '/users', name: '用户管理', icon: Users },
  { to: '/tasks', name: '批量任务', icon: ListChecks },
  { to: '/self-register', name: '自助注册', icon: UserPlus },
  { to: '/orgs', name: '组织管理', icon: Building2 },
]

function OrgSwitcher() {
  const { orgs, activeOrgId, activeOrg, setActiveOrgId, loading } = useOrg()
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const [q, setQ] = useState('')
  const wrapRef = useRef<HTMLDivElement>(null)
  const hoverTimerRef = useRef<number | null>(null)
  const clearHover = () => {
    if (hoverTimerRef.current !== null) {
      window.clearTimeout(hoverTimerRef.current)
      hoverTimerRef.current = null
    }
  }
  const scheduleMetaPrefetch = (orgId: string) => {
    clearHover()
    hoverTimerRef.current = window.setTimeout(() => {
      hoverTimerRef.current = null
      prefetchQuery(`meta:${orgId}`, () => api.getOrgMeta(orgId, false), 300_000)
    }, 280)
  }
  useEffect(() => clearHover, [])

  useEffect(() => {
    if (!open) return
    const onDown = (e: MouseEvent) => {
      if (!wrapRef.current?.contains(e.target as Node)) setOpen(false)
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false)
    }
    window.addEventListener('mousedown', onDown)
    window.addEventListener('keydown', onKey)
    return () => {
      window.removeEventListener('mousedown', onDown)
      window.removeEventListener('keydown', onKey)
    }
  }, [open])

  const filtered = useMemo(() => {
    const term = q.trim().toLowerCase()
    if (!term) return orgs
    return orgs.filter((o) => o.name.toLowerCase().includes(term) || o.cloud_env_label.includes(term))
  }, [orgs, q])

  if (loading && !orgs.length) return <div className="h-9 w-36 rounded-lg bg-slate-100 animate-pulse" />
  if (orgs.length === 0) {
    return (
      <Link
        to="/orgs?add=1"
        className="text-xs font-medium text-blue-600 hover:underline whitespace-nowrap"
      >
        + 新增组织
      </Link>
    )
  }

  return (
    <div ref={wrapRef} className="relative min-w-0 flex">
      <button
        type="button"
        onClick={() => {
          setOpen((v) => !v)
          setQ('')
        }}
        aria-haspopup="listbox"
        aria-expanded={open}
        className="inline-flex items-center gap-2.5 h-10 px-3 bg-white border border-slate-200 hover:border-slate-300 rounded-lg text-sm transition-colors w-full sm:w-auto max-w-full sm:max-w-[320px] cursor-pointer shadow-xs"
      >
        <StatusDot status={activeOrg?.api_status} />
        <span className="font-medium text-slate-900 truncate">{activeOrg?.name || '选择组织'}</span>
        <span className="text-[12.5px] text-slate-400 shrink-0 hidden sm:inline">
          {activeOrg?.cloud_env === 'china' ? '世纪互联' : '国际版'}
        </span>
        <ChevronDown className="w-3.5 h-3.5 text-slate-400 shrink-0" />
      </button>

      {open && (
        <div
          role="listbox"
          className="absolute left-0 top-[calc(100%+6px)] z-50 w-[min(340px,calc(100vw-4.5rem))] bg-white border border-slate-200 rounded-2xl shadow-lg p-1.5"
        >
          {orgs.length > 5 && (
            <div className="relative mb-1.5 px-1 pt-0.5">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
              <Input
                autoFocus
                value={q}
                onChange={(e) => setQ(e.target.value)}
                placeholder="搜索组织…"
                className="h-8 pl-8 text-xs"
              />
            </div>
          )}
          <div className="max-h-64 overflow-y-auto scrollbar-thin space-y-1">
            {filtered.length === 0 ? (
              <div className="px-3 py-4 text-xs text-slate-400 text-center">无匹配组织</div>
            ) : (
              filtered.map((o) => {
                const selected = o.id === activeOrgId
                return (
                  <button
                    key={o.id}
                    type="button"
                    role="option"
                    aria-selected={selected}
                    onMouseEnter={() => scheduleMetaPrefetch(o.id)}
                    onMouseLeave={clearHover}
                    onClick={() => {
                      clearHover()
                      setActiveOrgId(o.id)
                      setOpen(false)
                    }}
                    className={cn(
                      'w-full flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-left text-sm transition-colors cursor-pointer',
                      selected ? 'bg-blue-50 text-blue-700' : 'text-slate-700 hover:bg-slate-100',
                    )}
                  >
                    <StatusDot status={o.api_status} />
                    <div className="min-w-0 flex-1">
                      <div className="truncate font-medium">{o.name}</div>
                      <div className="text-[12.5px] text-slate-400">
                        {o.cloud_env === 'china' ? '世纪互联' : '国际版'}
                        {o.api_status === 'ok' && o.api_latency_ms ? ` · ${o.api_latency_ms}ms` : ''}
                        {o.api_status === 'error' ? ' · 连接异常' : ''}
                      </div>
                    </div>
                    {selected && <Check className="w-4 h-4 shrink-0 text-blue-600" />}
                  </button>
                )
              })
            )}
          </div>
          <div className="mt-1 pt-1 border-t border-slate-100">
            <button
              type="button"
              onClick={() => {
                setOpen(false)
                navigate('/orgs')
              }}
              className="w-full px-2.5 py-1.5 text-left text-xs font-medium text-blue-600 hover:bg-blue-50 rounded-lg cursor-pointer"
            >
              管理组织 →
            </button>
          </div>
        </div>
      )}
    </div>
  )
}

export function Layout() {
  const { user, logout } = useAuth()
  const { orgs, activeOrgId, setActiveOrgId, error, refreshOrgs } = useOrg()
  const navigate = useNavigate()
  const { pathname } = useLocation()
  useEffect(() => { window.scrollTo(0, 0) }, [pathname])
  const drawerRef = useRef<HTMLDialogElement>(null)
  const hoverTimerRef = useRef<number | null>(null)
  const clearHover = () => {
    if (hoverTimerRef.current !== null) {
      window.clearTimeout(hoverTimerRef.current)
      hoverTimerRef.current = null
    }
  }
  useEffect(() => clearHover, [])

  const [folded, setFolded] = useState(() => {
    try {
      return localStorage.getItem('office365.folded') === '1'
    } catch {
      return false
    }
  })

  const prefetchNavData = (to: string) => {
    prefetchRoute(to)
    clearHover()
    hoverTimerRef.current = window.setTimeout(() => {
      hoverTimerRef.current = null
      if (to === '/users' && activeOrgId) {
        prefetchQuery(`meta:${activeOrgId}`, () => api.getOrgMeta(activeOrgId, false), 300_000)
        prefetchQuery(
          `users:${activeOrgId}:::::1:50`,
          (sig) => api.listUsers(activeOrgId, { page: 1, page_size: 50 }, sig),
          60_000,
        )
      } else if (to === '/tasks') {
        prefetchQuery('tasks:1::::', (sig) => api.listTasks({ page: 1 }, sig), 30_000)
      } else if (to === '/self-register') {
        prefetchQuery('sr:campaigns', (sig) => api.selfRegister.listCampaigns(sig), 30_000)
      } else if (to === '/settings') {
        prefetchQuery('settings', () => api.getSettings(), 300_000)
      }
    }, 280)
  }

  const scheduleOrgMetaPrefetch = (orgId: string) => {
    clearHover()
    hoverTimerRef.current = window.setTimeout(() => {
      hoverTimerRef.current = null
      prefetchQuery(`meta:${orgId}`, () => api.getOrgMeta(orgId, false), 300_000)
    }, 280)
  }

  useEffect(() => {
    prefetchAllRoutes()
  }, [])

  // Global "/" shortcut to focus the page's visible search input
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== '/' || e.metaKey || e.ctrlKey || e.altKey) return
      const target = e.target as HTMLElement | null
      const tag = target?.tagName
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || target?.isContentEditable) return
      if (document.querySelector('dialog[open]')) return
      const input = [...document.querySelectorAll<HTMLInputElement>(
        'main input[data-search-input="true"], main input[placeholder*="搜索"], main input[placeholder*="筛选"]',
      )].find(el => el.offsetParent !== null)
      if (input) {
        e.preventDefault()
        input.focus()
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  useEffect(() => {
    const mq = window.matchMedia('(min-width: 1024px)')
    const onChange = () => drawerRef.current?.close()
    mq.addEventListener('change', onChange)
    return () => mq.removeEventListener('change', onChange)
  }, [])

  const toggleFold = () => {
    setFolded((prev) => {
      const next = !prev
      try {
        localStorage.setItem('office365.folded', next ? '1' : '0')
      } catch {
        // ignore
      }
      return next
    })
  }

  const closeMobile = () => drawerRef.current?.close()

  const signOut = async () => {
    closeMobile()
    try {
      await logout()
    } finally {
      navigate('/login', { replace: true })
    }
  }

  const renderSidebar = (mobile = false) => {
    const compact = !mobile && folded
    return (
      <div className="flex flex-col h-full bg-white">
        <div
          className={cn(
            'h-[var(--topbar-h)] flex items-center shrink-0 border-b border-slate-100',
            compact ? 'justify-center px-2' : 'justify-between px-5',
          )}
        >
          <Link to="/dashboard" onClick={closeMobile} aria-label="Office365 工作台">
            <Brand compact={compact} />
          </Link>
          {mobile && (
            <IconButton label="关闭导航" size="sm" onClick={closeMobile}>
              <X className="w-4 h-4" />
            </IconButton>
          )}
        </div>

        <nav aria-label="主导航" className="flex-1 overflow-y-auto px-3.5 py-6 space-y-2">
          {MAIN_NAV.map(({ to, name, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              aria-label={name}
              title={compact ? name : undefined}
              onClick={closeMobile}
              onMouseEnter={() => prefetchNavData(to)}
              onMouseLeave={clearHover}
              className={({ isActive }) =>
                cn(
                  'flex items-center nav-link gap-3.5 h-12 rounded-xl text-base font-medium transition-colors',
                  compact ? 'justify-center px-0' : 'px-4',
                  isActive
                    ? 'nav-active'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900',
                )
              }
            >
              <Icon className="w-5 h-5 shrink-0" />
              {!compact && <span className="truncate">{name}</span>}
            </NavLink>
          ))}
          {!compact && orgs.length > 0 && (
            <section className="pt-5">
              <div className="mx-2 border-t border-slate-100 pt-5 pb-3 px-1.5 text-xs font-medium text-slate-500">
                组织快捷入口
              </div>
              <div className="space-y-1">
                {orgs.slice(0, 6).map(org => (
                  <button type="button" key={org.id} title={org.name} onClick={() => {
                    clearHover()
                    setActiveOrgId(org.id)
                    closeMobile()
                    navigate('/users')
                  }} onMouseEnter={() => scheduleOrgMetaPrefetch(org.id)} onMouseLeave={clearHover} className={cn(
                    'flex items-center gap-2.5 w-full text-left rounded-xl px-2.5 py-2 text-sm hover:bg-slate-100/80 transition-colors',
                    activeOrgId === org.id ? 'bg-slate-100/80 text-slate-900 font-semibold' : 'text-slate-600',
                  )}>
                    <OrgMark org={org} small />
                    <span className="truncate flex-1">{org.name}</span>
                    <StatusDot status={org.api_status} />
                  </button>
                ))}
              </div>
            </section>
          )}
        </nav>

        <div className="shrink-0 border-t border-slate-100 px-3.5 py-4 space-y-2">
          {mobile && <div className="flex items-center justify-between px-3 sm:hidden text-sm text-slate-600">外观 <Appearance /></div>}
          <NavLink
            to="/settings"
            aria-label="设置"
            title={compact ? '设置' : undefined}
            onClick={closeMobile}
            onMouseEnter={() => prefetchNavData('/settings')}
            onMouseLeave={clearHover}
            className={({ isActive }) =>
              cn(
                'flex items-center nav-link gap-3.5 h-12 rounded-xl text-base font-medium transition-colors',
                compact ? 'justify-center px-0' : 'px-4',
                isActive
                  ? 'nav-active'
                  : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900',
              )
            }
          >
            <Settings2 className="w-5 h-5 shrink-0" />
            {!compact && <span className="truncate">设置</span>}
          </NavLink>

          <Menu
            align="left"
            className={cn(
              'w-full flex items-center gap-2.5 p-1.5 rounded-lg hover:bg-slate-100 transition-colors',
              compact && 'justify-center',
            )}
            trigger={
              <span className={cn('w-full flex items-center gap-2.5 min-w-0', compact && 'justify-center')}>
                <span className="relative w-10 h-10 rounded-full bg-[var(--primary)] text-white text-xs font-semibold flex items-center justify-center shrink-0">
                  {(user?.username || 'A').slice(0, 1).toUpperCase()}
                  {user?.is_default_password && (
                    <span
                      title="仍在使用默认密码"
                      className="absolute -top-0.5 -right-0.5 w-2.5 h-2.5 rounded-full bg-amber-400 ring-2 ring-white"
                    />
                  )}
                </span>
                {!compact && (
                  <span className="flex flex-col text-left min-w-0 flex-1 leading-tight">
                    <span className="text-sm font-semibold text-slate-900 truncate">{user?.username}</span>
                    <span className="text-[12.5px] text-slate-400">
                      {user?.is_default_password ? '待改密 · 管理员' : '管理员'}
                    </span>
                  </span>
                )}
              </span>
            }
            items={[
              {
                label: '修改密码',
                icon: <KeyRound className="w-4 h-4" />,
                onClick: () => {
                  closeMobile()
                  navigate('/settings?tab=security')
                },
              },
              {
                label: `版本 v${user?.version || '2.6.5'}`,
                disabled: true,
                divider: true,
              },
              {
                label: '退出登录',
                icon: <LogOut className="w-4 h-4" />,
                danger: true,
                divider: true,
                onClick: signOut,
              },
            ]}
          />
        </div>
      </div>
    )
  }

  return (
    <div className="min-h-screen flex bg-canvas">
      <TopProgress />

      {/* Desktop Sidebar */}
      <aside
        className={cn(
          'hidden lg:flex flex-col fixed inset-y-0 left-0 z-30 border-r border-slate-200 bg-white transition-[width] duration-150',
          folded ? 'w-[var(--sidebar-collapsed-w)]' : 'w-[var(--sidebar-w)]',
        )}
      >
        {renderSidebar(false)}
      </aside>

      {/* Mobile Drawer */}
      <dialog
        ref={drawerRef}
        className="mobile-nav-dialog"
        aria-label="导航"
        onClick={(e) => {
          if (e.target === e.currentTarget) closeMobile()
        }}
      >
        {renderSidebar(true)}
      </dialog>

      {/* Workspace */}
      <div
        className={cn(
          'flex-1 flex flex-col min-w-0 transition-[padding] duration-150',
          folded ? 'lg:pl-[var(--sidebar-collapsed-w)]' : 'lg:pl-[var(--sidebar-w)]',
        )}
      >
        <header className="sticky top-0 z-20 h-[var(--topbar-h)] bg-white/95 backdrop-blur border-b border-slate-200 px-3 sm:px-6 flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 min-w-0 flex-1">
            <IconButton
              label={folded ? '展开侧栏' : '收起侧栏'}
              size="sm"
              className="hidden lg:inline-flex"
              onClick={toggleFold}
            >
              <PanelLeft className="w-5 h-5" />
            </IconButton>
            <IconButton
              label="打开导航"
              size="sm"
              className="lg:hidden"
              onClick={() => drawerRef.current?.showModal()}
            >
              <MenuIcon className="w-[18px] h-[18px]" />
            </IconButton>
            <div className="h-6 w-px bg-slate-200 mx-3 hidden sm:block" />
            <span className="hidden md:block text-xs text-slate-500 mr-1 shrink-0">当前组织</span>
            <OrgSwitcher />
          </div>
          <div className="flex items-center gap-1.5 shrink-0">
            <div className="hidden sm:flex"><Appearance /></div>
          </div>
        </header>

        <main className="flex-1 w-full max-w-[2000px] mx-auto px-4 sm:px-6 xl:px-8 2xl:px-10 py-5 sm:py-7 xl:py-8 space-y-5">
          {error && (
            <Notice
              tone="danger"
              action={
                <Button size="sm" variant="secondary" onClick={() => refreshOrgs()}>
                  重新加载
                </Button>
              }
            >
              组织加载失败：{error}
            </Notice>
          )}

          <Outlet />
        </main>
      </div>
    </div>
  )
}
