import { lazy, type ComponentType } from 'react'

const RETRY_KEY = 'office365.chunk_retry'

export function lazyWithRetry<T extends ComponentType<any>>(
  factory: () => Promise<{ default: T }>,
) {
  return lazy(async () => {
    try {
      const mod = await factory()
      try {
        sessionStorage.removeItem(RETRY_KEY)
      } catch {
        // ignore
      }
      return mod
    } catch (err) {
      let alreadyRetried = false
      try {
        alreadyRetried = sessionStorage.getItem(RETRY_KEY) === '1'
        if (!alreadyRetried) {
          sessionStorage.setItem(RETRY_KEY, '1')
          window.location.reload()
          return new Promise<{ default: T }>(() => {})
        }
      } catch {
        // ignore storage errors
      }
      throw err
    }
  })
}
