import { useState } from 'react'
import { api } from '../api/client'
import { useQuery } from './query'

/** Preserve existing single/bulk defaults until an administrator makes an explicit choice. */
export function usePasswordPolicy(active: boolean, bulk = false) {
  const { data, loading, error } = useQuery(active ? 'settings' : null, () => api.getSettings(), { staleTime: 300_000 })
  const [choice, setChoice] = useState<boolean>()
  const policy = data?.password_change_policy || 'preserve'
  const required = choice ?? (policy === 'preserve' ? !bulk : policy === 'always')
  return { required, setChoice, loading, error, overridden: choice !== undefined }
}
