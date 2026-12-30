import { useCallback, useEffect, useRef, useState } from 'react'
import { api } from '../api/client'
import type { DashboardData, Overview, TenantSummary } from '../api/types'
import { useOrg } from '../context/OrgContext'
import { patchQueries, setQueryData } from './query'

export function storeSummary(summary: TenantSummary) {
  const item = summary.overview
  if (!item) return
  setQueryData('summary:' + item.id, summary)
  const replace = (rows: Overview[]) => {
    const i = rows.findIndex(row => row.id === item.id)
    if (i === -1 || (rows[i].checked_at || '') > (item.checked_at || '')) return rows
    const result = rows.slice()
    result[i] = { ...item, pending: rows[i].pending }
    return result
  }
  patchQueries<DashboardData>('dashboard:data', data => ({ ...data, overview: replace(data.overview) }))
  patchQueries<{ items: Overview[] }>('overview:', data => {
    const items = replace(data.items)
    return items === data.items ? data : { ...data, items }
  })
}

export function useVisibleSummaries(rows: Overview[], enabled: boolean) {
  const { mergeOrgStatus } = useOrg()
  const root = useRef<HTMLDivElement>(null)
  const [status, setStatus] = useState<Record<string, string>>({})
  const latest = useRef(rows)
  latest.current = rows
  const ids = rows.map(r => r.id).join(',')
  const accept = useCallback((res: TenantSummary) => {
    if (res.organization) mergeOrgStatus({ ...res.organization, default_domain: res.overview.default_domain })
    storeSummary(res)
  }, [mergeOrgStatus])
  useEffect(() => {
    if (!enabled || !root.current || !ids) return
    const visible = new Set<string>()
    const attempted = new Set<string>()
    const controller = new AbortController()
    let ready = false
    let running = 0
    setStatus({})
    const next = () => {
      if (!ready || document.hidden || controller.signal.aborted) return
      for (const { id, stale } of latest.current) {
        if (running >= 2) break
        if (!stale || attempted.has(id) || !visible.has(id)) continue
        attempted.add(id)
        running++
        setStatus(old => ({ ...old, [id]: '更新中' }))
        api.getOrgSummary(id, false, controller.signal, true).then(res => {
          if (controller.signal.aborted) return
          accept(res)
          setStatus(old => ({ ...old, [id]: '' }))
        }).catch(err => {
          if (!controller.signal.aborted) setStatus(old => ({ ...old, [id]: err.message || '更新失败' }))
        }).finally(() => {
          running--
          next()
        })
      }
    }
    const observer = new IntersectionObserver(entries => {
      for (const e of entries) {
        const id = (e.target as HTMLElement).dataset.overviewId!
        if (e.isIntersecting) visible.add(id)
        else visible.delete(id)
      }
      next()
    })
    root.current.querySelectorAll('[data-overview-id]').forEach(node => observer.observe(node))
    // Keep short visits, quick filters and paging local.
    const timer = window.setTimeout(() => { ready = true; next() }, 650)
    document.addEventListener('visibilitychange', next)
    return () => {
      document.removeEventListener('visibilitychange', next)
      observer.disconnect()
      clearTimeout(timer)
      controller.abort()
    }
  }, [enabled, ids, accept])
  return { root, status }
}
