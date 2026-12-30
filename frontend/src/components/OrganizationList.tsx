import React from 'react'
import { useNavigate } from 'react-router-dom'
import { ChevronLeft, ChevronRight, Edit3, ListPlus, MoreHorizontal, Pin, RefreshCw, ShieldCheck, Trash2 } from 'lucide-react'
import type { Organization, Overview } from '../api/types'
import { useOrg } from '../context/OrgContext'
import { useVisibleSummaries } from '../lib/inventory'
import { Badge, Button, IconButton, Menu, StatusDot, cn, type MenuItem } from '../ui'
import { formatDateTime, formatRelativeTime } from '../utils/format'
import { OrgMark } from './OrgMark'
import type { useOrgTools } from './OrganizationTools'
import '../styles/inventory.css'

export const reviewUrl = '/self-register?tab=records&status=review'

export function needsAttention(org: Organization, item?: Overview) {
  return org.api_status === 'error' || org.permission_status === 'partial' || org.permission_status === 'error' || !!(item?.retry_at || item?.alerts || item?.pending || item?.incomplete.length)
}

function Reading({ org, item, status }: { org: Organization; item?: Overview; status?: string }) {
  status ||= item?.retry_at ? '请稍后刷新概况' : ''
  const failed = status && status !== '更新中'
  const unknown = item?.incomplete.join('、')
  const permissions = org.permission_status === 'partial' ? '权限不完整' : org.permission_status === 'error' ? '权限待复核' : ''
  const alert = item?.first_alert
  const issue = org.api_status === 'error' || failed
  return <div className="inventory-reading min-w-0 text-xs leading-5">
    <div className="flex gap-x-2 items-center">
      <StatusDot status={issue ? 'error' : alert || unknown || permissions ? 'warning' : org.api_status} />
      <span className={cn('break-all font-medium', issue ? 'text-rose-700' : alert || unknown || permissions ? 'text-amber-800' : 'text-slate-700')}
        title={failed ? status : org.api_last_error || alert || unknown || undefined}>
        {failed ? '更新失败' : org.api_status === 'error' ? '连接异常' : permissions || (alert ?
          alert + ((item.alerts || 0) > 1 ? ' 等 ' + item.alerts + ' 项' : '') : unknown ? '部分未核实' :
          !item?.checked_at ? (org.api_status === 'ok' ? '连接正常' : '待检测') :
          item.stale ? '待更新' : item.renewal_days != null ? item.renewal_days + ' 天后续期' :
          item.products ? '许可正常' : '无付费许可')}
      </span>
    </div>
    <div title={failed ? status : item?.checked_at ? formatDateTime(item.checked_at) : undefined}
      className="text-slate-500 break-words">
      {permissions && org.permission_checked_at && <span className="block" title={formatDateTime(org.permission_checked_at)}>
        权限检测 · {formatRelativeTime(org.permission_checked_at)}{alert && ` · ${alert}`}
      </span>}
      {status === '更新中' ? '更新中…' : failed ? <>{status}{item?.checked_at && ' · 上次 ' + formatRelativeTime(item.checked_at)}</> : item?.checked_at ?
        (item.stale ? '上次 ' : '') + formatRelativeTime(item.checked_at) + (unknown ? ' · ' + unknown + '未核实' : '') :
        '尚无概况'}
    </div>
  </div>
}

function LastCount({ item, field, label }: {
  item?: Overview; field: 'total_users' | 'global_admin_count'; label: string
}) {
  const previous = item?.last_known?.[field]
  const value = item?.[field]
  if (previous && value == null) return <div title={formatDateTime(previous.at)} className="text-amber-800">
    上次 {previous.value.toLocaleString()} {label} · {formatRelativeTime(previous.at)}
  </div>
  const count = value?.toLocaleString() ?? '—'
  return <div>{value != null && item?.stale && <span className="text-slate-500">上次 </span>}{field === 'total_users' ? <strong className="font-semibold text-sm text-slate-800">{count}</strong> : count} {label}</div>
}

export function OrganizationList({ orgs, byId, tools, onDelete, onTask }: {
  orgs: Organization[]
  byId: Map<string, Overview>
  tools: ReturnType<typeof useOrgTools>
  onDelete?: (org: Organization) => void
  onTask?: (org: Organization) => void
}) {
  const { pinned, togglePin } = useOrg()
  const navigate = useNavigate()
  const rows = orgs.flatMap(o => byId.get(o.id) || [])
  const { root, status } = useVisibleSummaries(rows, !tools.scanning)
  return <div ref={root} className="inventory-list divide-y divide-slate-100" role="list" aria-label="组织列表">
    {orgs.map(org => {
      const item = byId.get(org.id)
      const fixed = pinned.includes(org.id)
      const domain = item?.default_domain || org.default_domain
      const more: MenuItem[] = [
        ...(onTask ? [{ label: '新建批量任务', icon: <ListPlus size={16} />, onClick: () => onTask(org) }] : []),
        { label: '权限检测', icon: <ShieldCheck size={16} />, disabled: !!tools.testing, onClick: () => void tools.check(org, true) },
        { label: '检测连接', icon: <RefreshCw size={16} />, disabled: !!tools.testing, onClick: () => void tools.check(org, false) },
        { label: '编辑组织', icon: <Edit3 size={16} />, onClick: () => tools.setEditing(org) },
      ]
      if (onDelete) more.push({ label: '移除组织', icon: <Trash2 size={16} />, divider: true, danger: true, onClick: () => onDelete(org) })
      return <div key={org.id} data-overview-id={org.id} role="listitem" className="inventory-row hover:bg-slate-50">
        <button type="button" className="inventory-name flex items-center gap-3 min-w-0 text-left" onClick={() => tools.setSummary(org)}
          title={[org.name, domain, org.notes].filter(Boolean).join(' · ')}>
          <OrgMark org={org} small />
          <span className="min-w-0">
            <span className="block text-sm text-slate-900 font-semibold truncate hover:text-blue-700">{org.name}</span>
            <span className="block text-xs text-slate-500 truncate mt-1">{org.cloud_env_label}{domain && (item?.last_known?.domain_at ? ' · 上次 ' : ' · ') + domain}</span>
          </span>
        </button>
        <div className="inventory-count flex flex-wrap items-center gap-x-3 gap-y-1 min-w-0">
          <div className="text-xs tabular-nums leading-5 text-slate-500">
            <LastCount item={item} field="total_users" label="用户" />
            <LastCount item={item} field="global_admin_count" label="全局管理员" />
          </div>
          {!!item?.pending && <button type="button" onClick={() => navigate(reviewUrl)}><Badge tone="warning">待核实 {item.pending}</Badge></button>}
        </div>
        <Reading org={org} status={status[org.id]} item={item} />
        <div className="inventory-actions flex flex-wrap items-center justify-end gap-1">
          <Button size="sm" variant="ghost" className="text-blue-700" onClick={() => tools.manage(org)}>用户</Button>
          <Button size="sm" variant="ghost" onClick={() => tools.setSummary(org)}>概况</Button>
          <IconButton aria-pressed={fixed} label={(fixed ? '取消固定 ' : '固定 ') + org.name} onClick={() => togglePin(org.id)}>
            <Pin size={15} className={fixed ? 'fill-current text-blue-600' : ''} />
          </IconButton>
          <Menu disabled={tools.testing === org.id} trigger={<IconButton label={org.name + ' 更多操作'}>
            {tools.testing === org.id ? <RefreshCw size={16} className="animate-spin" /> : <MoreHorizontal size={18} />}
          </IconButton>} items={more} />
        </div>
      </div>
    })}
  </div>
}

export function Pager({ total, page, size, change }: {
  total: number; page: number; size: number; change: (value: number) => void
}) {
  if (total <= size) return null
  const pages = Math.ceil(total / size)
  return <div className="flex items-center flex-wrap justify-between gap-2 text-sm text-slate-500 border-t border-slate-100 p-3">
    <span>{(page - 1) * size + 1}–{Math.min(page * size, total)} / {total}</span>
    <div className="flex items-center gap-2">
      <IconButton variant="secondary" label="上一页" disabled={page === 1} onClick={() => change(page - 1)}><ChevronLeft size={16} /></IconButton>
      {page} / {pages}
      <IconButton variant="secondary" label="下一页" disabled={page === pages} onClick={() => change(page + 1)}><ChevronRight size={16} /></IconButton>
    </div>
  </div>
}
