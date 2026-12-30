import { useEffect, useRef, useState } from 'react'
import { api } from '../api/client'
import type { PaginatedResponse, SkuInfo, UserRow } from '../api/types'
import { finishActiveCheck, type useOrgOptimistic } from './optimistic'
import { getQueryData, patchQueries } from './query'

type Page = PaginatedResponse<UserRow>

/** Validate only writes acknowledged by Graph. An absent row is never grounds for another write. */
export function useVerifyChanges(
  orgId: string, key: string, page: Page | undefined, changes: ReturnType<typeof useOrgOptimistic>,
  skus: SkuInfo[], unfiltered: boolean, enabled: string, locked: boolean,
) {
  const [warning, setWarning] = useState('')
  const attempted = useRef('')
  const names = useRef(skus)
  names.current = skus
  const { patchedUsers, createdUsers, deletedIds, version, isSyncing } = changes

  useEffect(() => {
    if (locked || !page || !isSyncing) return
    const ids = Array.from(new Set([...patchedUsers.keys(), ...createdUsers.keys(), ...deletedIds.keys()]))
    if (!ids.length) return
    const signature = orgId + ':' + version
    if (attempted.current === signature) return
    const controller = new AbortController()
    const check = async () => {
      if (document.hidden) return
      attempted.current = signature
      const verified = new Map<string, UserRow>()
      const checked: string[] = []
      const removed = new Set<string>()
      const changed = new Map<string, UserRow>()
      const old = new Map(page.items.map(it => [it.id, it]))
      const labels = new Map(names.current.map(s => [s.sku_id, s.product_name]))
      const inserted: UserRow[] = []
      let mismatch = false
      try {
        for (let start = 0; start < ids.length; start += 20) {
          const rows = await api.verifyUsers(orgId, ids.slice(start, start + 20), controller.signal)
          for (const item of rows) verified.set(item.id, item)
        }
        if (controller.signal.aborted || getQueryData(key) !== page) return
        for (const id of ids) {
          const current = verified.get(id)
          if (deletedIds.has(id)) {
            if (!current && old.has(id)) removed.add(id)
            if (current) mismatch = true
            checked.push(id)
            continue
          }
          const previous = old.get(id) || createdUsers.get(id)?.row
          if (!previous || !current) { mismatch = true; continue }
          const row: UserRow = {
            ...current, roles: previous.roles, roles_unknown: previous.roles_unknown, licenses_unknown: false,
            licenses: current.licenses.map(l => ({
              ...l, product_name: labels.get(l.sku_id) || previous.licenses.find(x => x.sku_id === l.sku_id)?.product_name || l.sku_id,
            })),
          }
          const patch = patchedUsers.get(id)
          if (patch) {
            const have = new Set(row.licenses.map(l => l.sku_id))
            if ((['account_enabled', 'display_name', 'given_name', 'surname', 'usage_location'] as const)
              .some(field => patch[field] !== undefined && patch[field] !== row[field]) ||
              patch.addLicenses?.some(l => !have.has(l.sku_id)) ||
              patch.removeLicenseIds?.some(sid => have.has(sid))) mismatch = true
          }
          if (old.has(id)) {
            if (enabled && String(row.account_enabled) !== enabled) removed.add(id)
            else changed.set(id, row)
          } else if (page.page === 1 && unfiltered) inserted.push(row)
          checked.push(id)
        }
        // Preserve the old cursor's expiry. The next visit will read authoritative ordering and totals.
        patchQueries<Page>(key, previous => {
          if (previous !== page) return previous
          const items = [...inserted, ...page.items.filter(row => !removed.has(row.id)).map(row => changed.get(row.id) || row)]
          const total = Math.max(0, page.total + inserted.length - removed.size)
          return { ...page, items, total, total_pages: Math.max(1, Math.ceil(total / page.page_size)) }
        })
        // Stop this window after one read, including when the index has not caught up.
        if (checked.length) {
          attempted.current = orgId + ':' + (version + 1)
          finishActiveCheck(orgId, version, checked)
        }
        setWarning(mismatch ? '部分账号与提交结果不一致，请稍后刷新核实。' : '')
      } catch (err) {
        if (!controller.signal.aborted) setWarning((err as Error).message || '尚未核实最新状态，请稍后刷新。')
      }
    }
    const timer = window.setTimeout(check, 8000)
    return () => {
      window.clearTimeout(timer)
      controller.abort()
    }
  }, [orgId, key, page, version, isSyncing, unfiltered, enabled, locked, patchedUsers, createdUsers, deletedIds])
  useEffect(() => setWarning(''), [key, locked])
  return warning
}
