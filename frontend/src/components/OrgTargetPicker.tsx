import { useMemo, useState } from 'react'
import { ArrowRight, Pin, Search } from 'lucide-react'
import type { Organization } from '../api/types'
import { useOrg } from '../context/OrgContext'
import { Button, EmptyState, Input, Modal } from '../ui'
import { OrgMark } from './OrgMark'
import { findOrganizations } from './OrgSwitcher'

/** Choose a destination for an action initiated outside an organization. */
export function OrgTargetPicker({ title, onChoose, onClose, initialSearch = '' }: {
  title: string
  onChoose: (org: Organization) => void
  onClose: () => void
  initialSearch?: string
}) {
  const { orgs, pinned, shortcuts } = useOrg()
  const [term, setTerm] = useState(initialSearch)
  const [limit, setLimit] = useState(30)
  const results = useMemo(() => {
    const recent = new Set(shortcuts.map(o => o.id))
    return findOrganizations([...shortcuts, ...orgs.filter(o => !recent.has(o.id))], term)
  }, [orgs, shortcuts, term])
  return (
    <Modal open title={title + ' · 选择组织'} size="sm" onClose={onClose}>
      <div className="relative">
        <Search size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />
        <Input autoFocus type="search" aria-label="搜索目标组织" placeholder="名称、域名、备注或 ID" className="pl-9"
          value={term} onChange={e => { setTerm(e.target.value); setLimit(30) }}
          onKeyDown={e => {
            if (e.key === 'Enter' && !e.nativeEvent.isComposing && e.keyCode !== 229) {
              e.preventDefault()
              if (results.length === 1) onChoose(results[0])
            }
          }} />
      </div>
      <div className="mt-3 space-y-1 max-h-[46dvh] overflow-y-auto scrollbar-thin" role="group" aria-label="目标组织">
        {results.slice(0, limit).map(org => (
          <button key={org.id} className="flex items-center text-left w-full px-2 py-2.5 gap-3 rounded-xl hover:bg-blue-50" onClick={() => onChoose(org)}>
            <OrgMark org={org} small />
            <span className="min-w-0 flex-1">
              <span className="block text-sm font-semibold break-words">{org.name}</span>
              <span className="block text-xs text-slate-500 break-all mt-0.5">{org.cloud_env_label} · {org.default_domain || org.tenant_id}</span>
            </span>
            {pinned.includes(org.id) && <Pin size={14} className="text-blue-600" />}
            <ArrowRight size={15} className="text-slate-400" />
          </button>
        ))}
        {!results.length && <EmptyState title="没有匹配的组织" actions={<Button size="sm" onClick={() => setTerm('')}>清空搜索</Button>} />}
        {results.length > limit && <Button variant="ghost" className="w-full" onClick={() => setLimit(limit + 30)}>显示更多</Button>}
      </div>
    </Modal>
  )
}
