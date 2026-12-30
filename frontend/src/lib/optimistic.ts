import { useEffect, useState, useSyncExternalStore } from 'react'
import type { DeletedUser, UserRow } from '../api/types'

const DEFAULT_TTL_MS = 45_000

export interface OptimisticPatch {
  account_enabled?: boolean
  display_name?: string
  given_name?: string
  surname?: string
  usage_location?: string
  addLicenses?: { sku_id: string; product_name: string }[]
  removeLicenseIds?: string[]
  expiresAt: number
}

interface OrgOverlayState {
  deletedIds: Map<string, number>
  patchedUsers: Map<string, OptimisticPatch>
  createdUsers: Map<string, { row: UserRow; expiresAt: number }>
  removedDeletedIds: Map<string, number>
  expectedMaxTotal?: number
  expectedMaxRecycle?: number
  syncUntil: number
  syncMessage: string
  version: number
}

const stores = new Map<string, OrgOverlayState>()
const listeners = new Map<string, Set<() => void>>()

function getOrCreate(orgId: string): OrgOverlayState {
  let state = stores.get(orgId)
  if (!state) {
    state = {
      deletedIds: new Map(),
      patchedUsers: new Map(),
      createdUsers: new Map(),
      removedDeletedIds: new Map(),
      syncUntil: 0,
      syncMessage: '',
      version: 0,
    }
    stores.set(orgId, state)
  }
  return state
}

function pruneExpired(state: OrgOverlayState, now: number): boolean {
  let changed = false
  for (const [id, exp] of state.deletedIds) {
    if (exp <= now) {
      state.deletedIds.delete(id)
      changed = true
    }
  }
  for (const [id, p] of state.patchedUsers) {
    if (p.expiresAt <= now) {
      state.patchedUsers.delete(id)
      changed = true
    }
  }
  for (const [id, c] of state.createdUsers) {
    if (c.expiresAt <= now) {
      state.createdUsers.delete(id)
      changed = true
    }
  }
  for (const [id, exp] of state.removedDeletedIds) {
    if (exp <= now) {
      state.removedDeletedIds.delete(id)
      changed = true
    }
  }
  if (state.syncUntil && state.syncUntil <= now) {
    state.syncUntil = 0
    state.syncMessage = ''
    state.expectedMaxTotal = undefined
    state.expectedMaxRecycle = undefined
    changed = true
  }
  return changed
}

function notify(orgId: string) {
  const state = stores.get(orgId)
  if (!state) return
  state.version += 1
  listeners.get(orgId)?.forEach((fn) => fn())
}

function setSyncWindow(state: OrgOverlayState, message: string, durationMs = DEFAULT_TTL_MS) {
  const until = Date.now() + durationMs
  if (until > state.syncUntil) state.syncUntil = until
  state.syncMessage = message
}

export function markOrgSyncing(
  orgId: string,
  message = '微软目录索引同步中（约 5–30 秒，页面将自动刷新）',
  durationMs = DEFAULT_TTL_MS,
) {
  if (!orgId) return
  const state = getOrCreate(orgId)
  setSyncWindow(state, message, durationMs)
  notify(orgId)
}

export function markUsersDeleted(
  orgId: string,
  ids: string[],
  currentTotal?: number,
  durationMs = DEFAULT_TTL_MS,
) {
  if (!orgId || !ids.length) return
  const state = getOrCreate(orgId)
  const exp = Date.now() + durationMs
  for (const id of ids) {
    state.deletedIds.set(id, exp)
    state.createdUsers.delete(id)
    state.patchedUsers.delete(id)
  }
  if (typeof currentTotal === 'number') {
    state.expectedMaxTotal = Math.max(0, currentTotal - ids.length)
  }
  setSyncWindow(state, '已移入回收站，正在核对目录索引…', durationMs)
  notify(orgId)
}

export function markUsersPatched(
  orgId: string,
  ids: string[],
  patch: Omit<OptimisticPatch, 'expiresAt'>,
  durationMs = DEFAULT_TTL_MS,
) {
  if (!orgId || !ids.length) return
  const state = getOrCreate(orgId)
  const exp = Date.now() + durationMs
  for (const id of ids) {
    const prev = state.patchedUsers.get(id)
    const addMap = new Map<string, { sku_id: string; product_name: string }>()
    for (const lic of prev?.addLicenses || []) addMap.set(lic.sku_id, lic)
    for (const lic of patch.addLicenses || []) addMap.set(lic.sku_id, lic)
    const remSet = new Set<string>([...(prev?.removeLicenseIds || []), ...(patch.removeLicenseIds || [])])
    for (const lic of patch.addLicenses || []) remSet.delete(lic.sku_id)
    for (const remId of patch.removeLicenseIds || []) addMap.delete(remId)
    state.patchedUsers.set(id, {
      account_enabled: patch.account_enabled ?? prev?.account_enabled,
      display_name: patch.display_name ?? prev?.display_name,
      given_name: patch.given_name ?? prev?.given_name,
      surname: patch.surname ?? prev?.surname,
      usage_location: patch.usage_location ?? prev?.usage_location,
      addLicenses: addMap.size ? Array.from(addMap.values()) : undefined,
      removeLicenseIds: remSet.size ? Array.from(remSet) : undefined,
      expiresAt: exp,
    })
  }
  setSyncWindow(state, '变更已提交，正在核对账号…', durationMs)
  notify(orgId)
}

export function markUserCreated(orgId: string, row: UserRow, durationMs = DEFAULT_TTL_MS) {
  if (!orgId || !row?.id) return
  const state = getOrCreate(orgId)
  state.deletedIds.delete(row.id)
  state.createdUsers.set(row.id, { row, expiresAt: Date.now() + durationMs })
  setSyncWindow(state, '新账号已创建，微软目录索引同步中…', durationMs)
  notify(orgId)
}

export function markRecycleRemoved(
  orgId: string,
  ids: string[],
  mode: 'restore' | 'purge',
  currentRecycleCount?: number,
  durationMs = DEFAULT_TTL_MS,
) {
  if (!orgId || !ids.length) return
  const state = getOrCreate(orgId)
  const exp = Date.now() + durationMs
  for (const id of ids) {
    state.removedDeletedIds.set(id, exp)
  }
  if (typeof currentRecycleCount === 'number') {
    state.expectedMaxRecycle = Math.max(0, currentRecycleCount - ids.length)
  }
  setSyncWindow(
    state,
    mode === 'restore'
      ? '账号已恢复，微软目录索引同步中（约 5–30 秒）'
      : '已永久清除，微软回收站索引同步中（约 5–30 秒）',
    durationMs,
  )
  notify(orgId)
}

export function finishActiveCheck(orgId: string, version: number, checked: string[]) {
  const state = stores.get(orgId)
  if (!state || state.version !== version) return
  for (const id of checked) {
    state.patchedUsers.delete(id)
    state.createdUsers.delete(id)
    state.deletedIds.delete(id)
  }
  if (!state.deletedIds.size && !state.patchedUsers.size && !state.createdUsers.size && !state.removedDeletedIds.size) {
    state.syncUntil = 0
    state.syncMessage = ''
    state.expectedMaxTotal = undefined
  }
  notify(orgId)
}

export function reconcileActiveUsers(
  orgId: string,
  serverItems: UserRow[],
  options: { fullPageWithoutFilters: boolean; hasNextPage: boolean; serverTotal?: number },
) {
  if (!orgId) return
  const state = stores.get(orgId)
  if (!state) return
  const now = Date.now()
  let changed = pruneExpired(state, now)

  const serverMap = new Map(serverItems.map((u) => [u.id, u]))

  // Early convergence when we have the full unfiltered list or Graph's count already dropped
  if (options.fullPageWithoutFilters && state.deletedIds.size > 0) {
    const anyStillPresent = [...state.deletedIds.keys()].some((id) => serverMap.has(id))
    const totalConverged =
      state.expectedMaxTotal !== undefined &&
      options.serverTotal !== undefined &&
      options.serverTotal <= state.expectedMaxTotal
    if (!options.hasNextPage) {
      for (const id of [...state.deletedIds.keys()]) {
        if (!serverMap.has(id)) {
          state.deletedIds.delete(id)
          changed = true
        }
      }
      if (!anyStillPresent) state.expectedMaxTotal = undefined
    } else if (totalConverged && !anyStillPresent) {
      state.deletedIds.clear()
      state.expectedMaxTotal = undefined
      changed = true
    }
  }

  for (const id of [...state.createdUsers.keys()]) {
    if (serverMap.has(id)) {
      state.createdUsers.delete(id)
      changed = true
    }
  }

  for (const [id, patch] of [...state.patchedUsers.entries()]) {
    const srv = serverMap.get(id)
    if (!srv) continue
    let matches = true
    if (patch.account_enabled !== undefined && srv.account_enabled !== patch.account_enabled) matches = false
    for (const field of ['display_name', 'given_name', 'surname', 'usage_location'] as const) {
      if (patch[field] !== undefined && srv[field] !== patch[field]) matches = false
    }
    if (patch.addLicenses?.length) {
      const ids = new Set(srv.licenses.map((l) => l.sku_id))
      if (!patch.addLicenses.every((l) => ids.has(l.sku_id))) matches = false
    }
    if (patch.removeLicenseIds?.length) {
      const ids = new Set(srv.licenses.map((l) => l.sku_id))
      if (patch.removeLicenseIds.some((rid) => ids.has(rid))) matches = false
    }
    if (matches) {
      state.patchedUsers.delete(id)
      changed = true
    }
  }

  const stillHasActivePending =
    state.deletedIds.size > 0 || state.createdUsers.size > 0 || state.patchedUsers.size > 0
  if (!stillHasActivePending && state.removedDeletedIds.size === 0 && options.fullPageWithoutFilters && !options.hasNextPage) {
    if (state.syncUntil) {
      state.syncUntil = 0
      state.syncMessage = ''
      changed = true
    }
  }

  if (changed) notify(orgId)
}

export function reconcileDeletedUsers(orgId: string, serverItems: DeletedUser[]) {
  if (!orgId) return
  const state = stores.get(orgId)
  if (!state) return
  const now = Date.now()
  let changed = pruneExpired(state, now)

  const serverIds = new Set(serverItems.map((u) => u.id))
  for (const id of [...state.removedDeletedIds.keys()]) {
    if (!serverIds.has(id)) {
      state.removedDeletedIds.delete(id)
      changed = true
    }
  }

  if (state.removedDeletedIds.size === 0) {
    state.expectedMaxRecycle = undefined
  }

  if (
    state.removedDeletedIds.size === 0 &&
    state.deletedIds.size === 0 &&
    state.createdUsers.size === 0 &&
    state.patchedUsers.size === 0 &&
    state.syncUntil
  ) {
    state.syncUntil = 0
    state.syncMessage = ''
    state.expectedMaxTotal = undefined
    state.expectedMaxRecycle = undefined
    changed = true
  }

  if (changed) notify(orgId)
}

export function applyPatchToUserRow(row: UserRow, patch: OptimisticPatch): UserRow {
  let licenses = row.licenses
  if (patch.addLicenses?.length || patch.removeLicenseIds?.length) {
    const remSet = new Set(patch.removeLicenseIds || [])
    licenses = row.licenses.filter((l) => !remSet.has(l.sku_id))
    const have = new Set(licenses.map((l) => l.sku_id))
    for (const add of patch.addLicenses || []) {
      if (!have.has(add.sku_id)) licenses = [...licenses, add]
    }
  }
  return {
    ...row,
    account_enabled: patch.account_enabled ?? row.account_enabled,
    display_name: patch.display_name ?? row.display_name,
    given_name: patch.given_name ?? row.given_name,
    surname: patch.surname ?? row.surname,
    usage_location: patch.usage_location ?? row.usage_location,
    licenses,
  }
}

export function useOrgOptimistic(orgId: string) {
  const [, setTick] = useState(0)
  const version = useSyncExternalStore(
    (cb) => {
      if (!orgId) return () => {}
      const subs = listeners.get(orgId) || new Set()
      listeners.set(orgId, subs)
      subs.add(cb)
      return () => {
        subs.delete(cb)
        if (!subs.size) listeners.delete(orgId)
      }
    },
    () => (orgId ? stores.get(orgId)?.version || 0 : 0),
  )

  const state = orgId ? stores.get(orgId) : undefined
  const now = Date.now()
  const isSyncing = Boolean(state && state.syncUntil > now)

  useEffect(() => {
    if (!orgId || !state || !state.syncUntil) return
    const remain = state.syncUntil - Date.now()
    if (remain <= 0) {
      if (pruneExpired(state, Date.now())) notify(orgId)
      return
    }
    const timer = window.setTimeout(() => {
      pruneExpired(state, Date.now())
      notify(orgId)
      setTick((t) => t + 1)
    }, remain + 50)
    return () => window.clearTimeout(timer)
  }, [orgId, state, version])

  return {
    version,
    deletedIds: state?.deletedIds ?? new Map<string, number>(),
    patchedUsers: state?.patchedUsers ?? new Map<string, OptimisticPatch>(),
    createdUsers: state?.createdUsers ?? new Map<string, { row: UserRow; expiresAt: number }>(),
    removedDeletedIds: state?.removedDeletedIds ?? new Map<string, number>(),
    isSyncing,
    syncMessage: isSyncing ? state?.syncMessage || '微软目录索引同步中…' : '',
  }
}
