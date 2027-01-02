import { useEffect, useMemo, useRef, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Check, ChevronDown, Pin, Search } from 'lucide-react'
import type { Organization } from '../api/types'
import { useLeaveGuard } from '../context/LeaveGuard'
import { useOrg } from '../context/OrgContext'
import { StatusDot, cn } from '../ui'

export function findOrganizations(orgs: Organization[], query: string) {
  const term = query.trim().toLowerCase()
  if (!term) return orgs
  const groups: Organization[][] = [[], [], []]
  for (const org of orgs) {
    const labels = [org.name, org.default_domain, org.notes, org.cloud_env_label].map(v => v?.toLowerCase() || '')
    if (labels.includes(term)) groups[0].push(org)
    else if (labels.some(s => s.includes(term))) groups[1].push(org)
    else if ([org.id, org.tenant_id, org.client_id].some(s => s.toLowerCase().includes(term))) groups[2].push(org)
  }
  return groups.flat()
}

export function OrgSwitcher({ global = false }: { global?: boolean }) {
  const { orgs, activeOrgId, activeOrg, setActiveOrgId, loading, pinned, shortcuts } = useOrg()
  const navigate = useNavigate()
  const leave = useLeaveGuard()
  const [open, setOpen] = useState(false)
  const [q, setQ] = useState('')
  const [cursor, setCursor] = useState(0)
  const [limit, setLimit] = useState(40)
  const wrap = useRef<HTMLDivElement>(null)
  const button = useRef<HTMLButtonElement>(null)
  const list = useRef<HTMLDivElement>(null)
  const filtered = useMemo(() => {
    if (!open) return []
    const preferred = new Set(shortcuts.map(o => o.id))
    return findOrganizations([...shortcuts, ...orgs.filter(o => !preferred.has(o.id))], q)
  }, [open, orgs, shortcuts, q])
  const close = () => {
    setOpen(false)
    button.current?.focus()
  }
  const choose = (org?: Organization) => {
    if (!org) return
    close()
    if (!global && activeOrgId === org.id) return
    leave(() => {
      setActiveOrgId(org.id)
      if (global) navigate('/users')
    })
  }

  useEffect(() => {
    if (!open) return
    const outside = (event: Event) => {
      if (!wrap.current?.contains(event.target as Node)) setOpen(false)
    }
    window.addEventListener('pointerdown', outside)
    window.addEventListener('focusin', outside)
    return () => {
      window.removeEventListener('pointerdown', outside)
      window.removeEventListener('focusin', outside)
    }
  }, [open])
  useEffect(() => {
    if (!open) return
    list.current?.querySelector<HTMLElement>('[data-focused="true"]')?.scrollIntoView({ block: 'nearest' })
  }, [cursor, open, q])

  if (loading && !orgs.length) return <div className="h-9 w-36 rounded-lg bg-slate-100 animate-pulse" />
  if (!orgs.length && global) return null
  if (!orgs.length) return <Link to="/orgs?add=1" className="text-sm text-blue-600">新增组织</Link>
  return (
    <div ref={wrap} className="relative min-w-0 flex">
      <button
        ref={button} type="button" aria-haspopup="listbox" aria-expanded={open}
        aria-label={global ? '快速进入组织' : `切换组织，当前 ${activeOrg?.name || '选择组织'} ${activeOrg?.cloud_env_label || ''}`.trim()}
        onClick={() => {
          setOpen(!open)
          setCursor(0)
          setLimit(40)
          setQ('')
        }}
        className="inline-flex items-center gap-2 h-9 px-2.5 bg-white border border-slate-200 hover:border-slate-300 rounded-lg text-sm transition-colors w-full sm:w-auto max-w-full sm:max-w-[300px] cursor-pointer shadow-xs"
      >
        {global ? <><Search size={15} className="text-slate-500" /><span className="text-slate-600 truncate">快速进入</span></> : <>
          <StatusDot status={activeOrg?.api_status} />
          <span className="font-medium text-slate-900 truncate">{activeOrg?.name || '选择组织'}</span>
          <span className="text-xs text-slate-500 shrink-0 hidden sm:inline">{activeOrg?.cloud_env_label}</span>
        </>}
        <ChevronDown className="w-3.5 h-3.5 text-slate-500 shrink-0" />
      </button>
      {open && (
        <div className="fixed left-3 right-3 top-[calc(var(--topbar-h)+env(safe-area-inset-top,0px)+6px)] sm:absolute sm:left-0 sm:right-auto sm:top-[calc(100%+6px)] sm:w-[348px] z-50 bg-white border border-slate-200 rounded-xl shadow-lg p-1.5">
          <div className="flex items-center gap-2 px-2.5 my-1 h-10 border-b border-slate-100">
            <Search className="w-4 h-4 text-slate-500" />
            <input
              autoFocus role="combobox" aria-expanded aria-controls="org-options" aria-label="搜索组织" autoComplete="off"
              aria-activedescendant={filtered[cursor] ? `org-option-${cursor}` : undefined}
              className="min-w-0 flex-1 bg-transparent text-sm focus:outline-none"
              value={q} onChange={e => { setQ(e.target.value); setCursor(0); setLimit(40) }}
              placeholder="名称、域名、备注或 ID"
              onKeyDown={e => {
                if (e.nativeEvent.isComposing || e.keyCode === 229) return
                if (e.key === 'Escape' || e.key === 'Enter') {
                  e.preventDefault()
                  e.stopPropagation()
                  if (e.key === 'Escape') close()
                  else choose(filtered[cursor])
                }
                else if (['ArrowDown', 'ArrowUp'].includes(e.key) && filtered.length) {
                  e.preventDefault()
                  const index = Math.max(0, Math.min(filtered.length - 1, cursor + (e.key === 'ArrowDown' ? 1 : -1)))
                  if (index >= limit) setLimit(n => n + 40)
                  setCursor(index)
                }
              }}
            />
            <span className="text-xs text-slate-500 tabular-nums">{filtered.length}</span>
          </div>
          <div ref={list} id="org-options" role="listbox" aria-label="组织列表"
            className="max-h-[min(56dvh,360px)] sm:max-h-[min(42vh,300px)] overflow-y-auto overscroll-contain scrollbar-thin"
            onScroll={e => {
              const t = e.currentTarget
              if (limit < filtered.length && t.scrollHeight - t.scrollTop - t.clientHeight < 60) setLimit(n => n + 40)
            }}>
            {!filtered.length && <div className="p-4 text-sm text-slate-500 text-center">未找到组织</div>}
            {filtered.slice(0, limit).map((org, index) => (
              <button key={org.id} id={`org-option-${index}`} data-focused={index === cursor} type="button"
                role="option" tabIndex={-1} aria-selected={!global && org.id === activeOrgId} onClick={() => choose(org)}
                className={cn("w-full flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-left text-sm hover:bg-slate-100",
                  index === cursor ? "bg-blue-50 text-blue-700" : "text-slate-700")}>
                <StatusDot status={org.api_status} />
                <span className="min-w-0 flex-1">
                  <span className="block truncate font-medium">{org.name}</span>
                  <span className="block truncate text-xs text-slate-500">
                    {org.cloud_env_label}{org.default_domain && ' · ' + org.default_domain}
                    {org.api_status === 'error' && ' · 连接异常'}
                  </span>
                </span>
                {pinned.includes(org.id) && <Pin className="w-3.5 h-3.5 text-slate-500" />}
                {!global && org.id === activeOrgId && <Check className="w-4 h-4 text-blue-600" />}
              </button>
            ))}
          </div>
          <button type="button" onClick={() => { close(); navigate('/orgs') }}
            className="w-full border-t border-slate-100 mt-1 px-2.5 py-2 text-left text-sm text-blue-600 hover:bg-blue-50 rounded-lg">
            管理组织 →
          </button>
        </div>
      )}
    </div>
  )
}
