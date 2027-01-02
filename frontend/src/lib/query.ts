import { useCallback, useEffect, useRef, useSyncExternalStore } from 'react'

type Fetcher<T> = (signal: AbortSignal, refresh: boolean) => Promise<T>
interface Entry<T = unknown> {
  data?: T
  ts: number
  pending?: Promise<T | undefined>
  controller?: AbortController
  error?: string
  invalid?: boolean
}
const cache = new Map<string, Entry>()
const listeners = new Map<string, Set<() => void>>()

function publish(key: string, entry?: Entry) {
  cache.delete(key)
  if (entry) cache.set(key, entry)
  listeners.get(key)?.forEach((fn) => fn())
  // Bound retained search results without evicting active screens or shared requests.
  if (cache.size > 160) {
    for (const [id, item] of cache) {
      if (!listeners.has(id) && !item.pending) cache.delete(id)
      if (cache.size <= 128) break
    }
  }
}

export function invalidate(prefix: string, discard = false, silent = false) {
  for (const [key, entry] of [...cache]) {
    if (!key.startsWith(prefix)) continue
    // Never strand an active screen with an abandoned in-flight request and no replacement.
    const refill = !silent || !!entry.pending
    entry.controller?.abort()
    publish(
      key,
      prefix
        ? { ts: 0, data: discard ? undefined : entry.data, ...(refill ? { invalid: true } : {}) }
        : undefined,
    )
  }
}

function fetchQuery<T>(key: string, fetcher: Fetcher<T>, staleTime: number, refresh = false): Promise<T | undefined> {
  const previous = cache.get(key) as Entry<T> | undefined
  if (previous?.pending) return previous.pending
  if (!refresh && previous?.data !== undefined && Date.now() - previous.ts < staleTime) {
    return Promise.resolve(previous.data)
  }
  const controller = new AbortController()
  const entry: Entry<T> = { ts: previous?.ts || 0, data: previous?.data, controller }
  entry.pending = Promise.resolve().then(async () => {
    if (controller.signal.aborted) return
    try {
      const data = await fetcher(controller.signal, refresh)
      // A newer mutation, invalidation or logout owns this key now.
      if (cache.get(key) !== entry) return
      publish(key, { ts: Date.now(), data })
      return data
    } catch (err) {
      if (cache.get(key) === entry) {
        publish(key, { ts: 0, data: entry.data, error: (err as Error)?.message || '读取失败，请重试' })
      }
    }
  })
  publish(key, entry)
  return entry.pending
}

export function prefetchQuery<T>(key: string, fetcher: Fetcher<T>, staleTime = 60_000) {
  return fetchQuery(key, fetcher, staleTime)
}

export function getQueryData<T>(key: string): T | undefined {
  return cache.get(key)?.data as T | undefined
}

export function setQueryData<T>(key: string, data: T) {
  publish(key, { data, ts: Date.now() })
}

/** Patch projections already on screen. Keep their own expiry and invalidation state. */
export function patchQueries<T>(prefix: string, update: (data: T) => T) {
  for (const [key, entry] of [...cache]) {
    if (!key.startsWith(prefix) || entry.pending || !entry.data) continue
    const next = update(entry.data as T)
    if (next !== entry.data) publish(key, { ...entry, data: next })
  }
}

export interface UseQueryOptions<T> {
  staleTime?: number
  keepPrevious?: boolean
  refetchInterval?: (data: T) => number
}

export function useQuery<T>(key: string | null, fetcher: Fetcher<T>, opts: UseQueryOptions<T> = {}) {
  const { staleTime = 30_000, keepPrevious = false, refetchInterval } = opts
  const fetcherRef = useRef(fetcher)
  fetcherRef.current = fetcher
  const previous = useRef<T>()
  const subscribe = useCallback((fn: () => void) => {
    if (!key) return () => {}
    const subs = listeners.get(key) || new Set()
    listeners.set(key, subs)
    subs.add(fn)
    return () => {
      subs.delete(fn)
      if (!subs.size) {
        listeners.delete(key)
        // Allow StrictMode and a sibling subscribing in the same commit to retain the shared read.
        queueMicrotask(() => {
          const old = cache.get(key)
          if (listeners.has(key) || !old?.pending) return
          old.controller?.abort()
          publish(key, old.data === undefined ? undefined : { data: old.data, ts: old.ts })
        })
      }
    }
  }, [key])
  const entry = useSyncExternalStore(subscribe, () => key ? cache.get(key) as Entry<T> | undefined : undefined)
  const refetch = useCallback((force = true) => {
    if (!key) return Promise.resolve(undefined)
    return fetchQuery(key, fetcherRef.current, staleTime, force)
  }, [key, staleTime])

  useEffect(() => {
    if (!key || !keepPrevious || entry?.data !== undefined) previous.current = entry?.data
  }, [key, keepPrevious, entry?.data])

  useEffect(() => {
    if (!key) return
    const onVisible = () => {
      if (!document.hidden) void refetch(false)
    }
    onVisible()
    document.addEventListener('visibilitychange', onVisible)
    window.addEventListener('online', onVisible)
    return () => {
      document.removeEventListener('visibilitychange', onVisible)
      window.removeEventListener('online', onVisible)
    }
  }, [key, refetch])

  const interval = !refetchInterval || entry?.pending ? 0
    : entry?.error ? 30_000 : entry?.data !== undefined ? refetchInterval(entry.data) : 0
  useEffect(() => {
    if (!key) return
    if (entry?.invalid) {
      if (!document.hidden) void refetch(false)
      return
    }
    if (!interval) return
    const timer = window.setTimeout(() => {
      if (!document.hidden) void refetch(true)
    }, interval)
    return () => window.clearTimeout(timer)
  }, [key, refetch, entry, interval])

  const mutate = useCallback((updater: T | ((prev: T | undefined) => T)) => {
    if (!key) return
    const next = typeof updater === 'function'
      ? (updater as (prev: T | undefined) => T)(getQueryData<T>(key))
      : updater
    setQueryData(key, next)
  }, [key])

  const error = entry?.error || ''
  const data = entry?.data ?? (key && keepPrevious && !error ? previous.current : undefined)
  const loading = Boolean(key && data === undefined && !error)
  return { data, error, loading, previousData: data !== undefined && entry?.data === undefined, fetching: loading || Boolean(entry?.pending), refetch, mutate }
}
