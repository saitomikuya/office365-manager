import { useCallback, useEffect, useRef, useState } from 'react'
import { api, ApiError } from '../api/client'
import type { DashboardData, Overview, TenantSummary } from '../api/types'
import { useOrg } from '../context/OrgContext'
import { invalidate, patchQueries, setQueryData } from './query'

export function storeSummary(summary: TenantSummary) {
  const item = summary.overview
  if (!item) return
  setQueryData('summary:' + item.id, summary)
  updateOverview(item.id, old => (old.checked_at || '') > (item.checked_at || '') ? old : { ...item, pending: old.pending })
}

export function markSummaryFailure(id: string, error?: unknown) {
  invalidate('summary:' + id, true, true)
  const delay = error instanceof ApiError && error.retryAfter ? error.retryAfter : 60
  const retry = new Date(Date.now() + delay * 1000).toISOString()
  updateOverview(id, old => ({ ...old, stale: true, retry_at: retry, throttled: error instanceof ApiError && error.status === 429 }))
}

function updateOverview(id: string, update: (old: Overview) => Overview) {
  const replace = (rows: Overview[]) => {
    const i = rows.findIndex(row => row.id === id)
    if (i === -1) return rows
    const next = update(rows[i])
    if (rows[i] === next) return rows
    const result = rows.slice()
    result[i] = next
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
  const accept = useCallback((res: Awaited<ReturnType<typeof api.getCard>>) => {
    if (res.organization) mergeOrgStatus({ ...res.organization, default_domain: res.overview.default_domain })
    if ('licenses' in res) storeSummary(res as TenantSummary)
    else updateOverview(res.overview.id, old => (old.checked_at || '') > (res.overview.checked_at || '') ? old :
      { ...res.overview, indexed: false, pending: old.pending })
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
      for (const { id, stale, retry_at } of latest.current) {
        if (running >= 2) break
        if (retry_at && Date.parse(retry_at) > Date.now()) continue
        if (!stale || attempted.has(id) || !visible.has(id)) continue
        attempted.add(id)
        running++
        setStatus(old => ({ ...old, [id]: '更新中' }))
        api.getCard(id, controller.signal).then(res => {
          if (controller.signal.aborted) return
          accept(res)
          setStatus(old => ({ ...old, [id]: '' }))
        }).catch(err => {
          if (controller.signal.aborted) return
          markSummaryFailure(id, err)
          setStatus(old => ({ ...old, [id]: err.message || '请稍后重试' }))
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
