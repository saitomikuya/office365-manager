import { useNavigate } from 'react-router-dom'
import {
  ChevronLeft,
  ChevronRight,
  Edit3,
  ListPlus,
  MoreHorizontal,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from 'lucide-react'
import type { Organization, Overview } from '../api/types'
import { useVisibleSummaries } from '../lib/inventory'
import { Badge, Button, Card, IconButton, Menu, ProgressBar, StatusDot, cn, type MenuItem } from '../ui'
import { formatDateTime, formatRelativeTime } from '../utils/format'
import { OrgMark } from './OrgMark'
import type { useOrgTools } from './OrganizationTools'
import '../styles/inventory.css'

export const reviewUrl = '/self-register?tab=records&status=review'

export function needsAttention(org: Organization, item?: Overview) {
  return (
    org.api_status === 'error' ||
    org.permission_status === 'partial' ||
    org.permission_status === 'error' ||
    !!(item?.retry_at || item?.alerts || item?.pending || item?.incomplete.length || item?.renewal_days != null)
  )
}

function getLicenseMeta(item?: Overview) {
  const list = item?.licenses || []
  const used = typeof item?.seats_used === 'number' ? item.seats_used : list.reduce((n, l) => n + (l.used || 0), 0)
  const total = typeof item?.seats_total === 'number' ? item.seats_total : list.reduce((n, l) => n + (l.total || 0), 0)
  const available =
    typeof item?.seats_available === 'number'
      ? item.seats_available
      : list.reduce((n, l) => n + (l.available || 0), 0)
  const percent = total > 0 ? Math.min(100, Math.round((used / total) * 100)) : 0
  const shown = list.slice(0, 2)
  const remaining = Math.max(0, (item?.products || list.length) - shown.length)
  const fullLabel = shown.map(l => l.product_name).join('、')
  return { list, used, total, available, percent, label: fullLabel, remaining }
}

function LicenseSummary({ item, status, compact = false }: { item?: Overview; status?: string; compact?: boolean }) {
  const meta = getLicenseMeta(item)
  if (meta.list.length > 0 && meta.total > 0) {
    const tone = meta.percent >= 90 || item?.alerts ? 'warning' : 'primary'
    const tip = meta.list
      .map(
        (l) =>
          `${l.product_name}：已用 ${l.used.toLocaleString('zh-CN')} / 总计 ${l.total.toLocaleString('zh-CN')} · 剩 ${l.available.toLocaleString('zh-CN')}`,
      )
      .join('\n')
    return (
      <div
        className={cn(
          'min-w-0 space-y-1',
          compact && 'rounded-lg bg-slate-50/90 border border-slate-100 px-2.5 py-2',
        )}
        title={tip}
      >
        <div className="flex items-center justify-between gap-2 text-xs">
          <span className="min-w-0 flex items-center gap-1 font-medium text-slate-700">
            <span className="truncate">{meta.label}</span>
            {meta.remaining > 0 && <span className="shrink-0 text-slate-500">另 {meta.remaining} 项</span>}
          </span>
          <span className="text-slate-500 tabular-nums shrink-0">{meta.percent}%</span>
        </div>
        <ProgressBar value={meta.percent} tone={tone} />
        <div className="flex items-center justify-between gap-2 text-[11.5px] text-slate-500 tabular-nums">
          <span className="truncate">
            已用 {meta.used.toLocaleString('zh-CN')} / {meta.total.toLocaleString('zh-CN')}
          </span>
          <span className="shrink-0">剩 {meta.available.toLocaleString('zh-CN')}</span>
        </div>
      </div>
    )
  }

  const text =
    status === '更新中'
      ? '正在读取订阅…'
      : item?.checked_at
        ? item.products
          ? `${item.products} 项活跃订阅`
          : '暂无活跃正式订阅'
        : '尚无订阅概况'

  return (
    <div
      className={cn(
        'text-xs text-slate-500',
        compact && 'rounded-lg bg-slate-50/90 border border-slate-100 px-2.5 py-2.5 min-h-[54px] flex items-center',
      )}
    >
      {text}
    </div>
  )
}

function Reading({ org, item, status }: { org: Organization; item?: Overview; status?: string }) {
  status ||= item?.retry_at ? '请稍后刷新概况' : ''
  const failed = status && status !== '更新中'
  const unknown = item?.incomplete.join('、')
  const permissions =
    org.permission_status === 'partial'
      ? '权限不完整'
      : org.permission_status === 'error'
        ? '权限待复核'
        : org.permission_status === 'full'
          ? '授权完整'
          : ''
  const permIssue = org.permission_status === 'partial' || org.permission_status === 'error'
  const alert = item?.first_alert
  const issue = org.api_status === 'error' || failed
  const latencyText = org.api_status === 'ok' && org.api_latency_ms ? `${org.api_latency_ms} ms` : ''

  return (
    <div className="inventory-reading min-w-0 text-xs leading-5">
      <div className="flex items-center gap-1.5 min-w-0">
        <span className="shrink-0 flex items-center">
          <StatusDot status={issue ? 'error' : alert || unknown || permIssue ? 'warning' : org.api_status} />
        </span>
        <span
          className={cn(
            'truncate font-medium min-w-0',
            issue ? 'text-rose-700' : alert || unknown || permIssue ? 'text-amber-800' : 'text-slate-700',
          )}
          title={failed ? status : org.api_last_error || item?.api_last_error || alert || unknown || undefined}
        >
          {failed
            ? item?.throttled ? '限流等待' : '更新失败'
            : org.api_status === 'error'
              ? '连接异常'
              : permIssue
                ? permissions
                : alert
                  ? alert + ((item?.alerts || 0) > 1 ? ' 等 ' + item?.alerts + ' 项' : '')
                  : unknown
                    ? '部分未核实'
                    : !item?.checked_at
                      ? org.api_status === 'ok'
                        ? '连接正常'
                        : '待检测'
                      : item.stale
                        ? '待更新'
                        : item.renewal_days != null
                          ? `${item.renewal_days} 天后续期`
                          : permissions || (item.products ? '许可正常' : '连接正常')}
        </span>
      </div>
      <div
        title={failed ? status : item?.checked_at ? formatDateTime(item.checked_at) : undefined}
        className="text-slate-500 truncate tabular-nums mt-0.5"
      >
        {status === '更新中'
          ? '更新中…'
          : failed
            ? [status, item?.checked_at ? '上次 ' + formatRelativeTime(item.checked_at) : ''].filter(Boolean).join(' · ')
            : [
                permIssue && (org.permission_checked_at || item?.permission_checked_at) ? `权限检测 ${formatRelativeTime(org.permission_checked_at || item?.permission_checked_at)}` : '',
                item?.checked_at ? `${item.stale ? '上次 ' : ''}${formatRelativeTime(item.checked_at)}` : !latencyText ? '尚无概况' : '',
                latencyText,
                unknown ? `${unknown}未核实` : '',
                permIssue && alert ? alert : '',
              ]
                .filter(Boolean)
                .join(' · ')}
      </div>
    </div>
  )
}

function LastCount({
  item,
  field,
  label,
}: {
  item?: Overview
  field: 'total_users' | 'global_admin_count'
  label: string
}) {
  const previous = item?.last_known?.[field]
  const value = item?.[field]
  if (previous && value == null)
    return (
      <div title={formatDateTime(previous.at)} className="text-amber-800">
        上次 {previous.value.toLocaleString()} {label} · {formatRelativeTime(previous.at)}
      </div>
    )
  const count = value?.toLocaleString() ?? '未读'
  return (
    <div>
      {value != null && item?.stale && <span className="text-slate-500">上次 </span>}
      {field === 'total_users' ? (
        <strong className="font-semibold text-sm text-slate-900">{count}</strong>
      ) : (
        count
      )}{' '}
      {label}
      {field === 'global_admin_count' && item?.detail_checked_at && item.detail_checked_at !== item.checked_at &&
        <span className="block text-[11px]" title={formatDateTime(item.detail_checked_at)}>详情 {formatRelativeTime(item.detail_checked_at)}</span>}
    </div>
  )
}

function CardStatusBadge({ org, item, status }: { org: Organization; item?: Overview; status?: string }) {
  const failed = status && status !== '更新中'
  if (item?.throttled) return <Badge tone="warning" className="shrink-0">限流等待</Badge>
  if (org.api_status === 'error' || failed) {
    return <Badge tone="danger" className="shrink-0">{org.api_status === 'error' ? '连接异常' : '更新失败'}</Badge>
  }
  if (org.permission_status === 'partial' || org.permission_status === 'error') {
    return <Badge tone="warning" className="shrink-0">{org.permission_status === 'partial' ? '权限不完整' : '权限待复核'}</Badge>
  }
  if (item?.alerts) {
    return <Badge tone="warning" className="shrink-0">{item.alerts} 项预警</Badge>
  }
  if (item?.incomplete?.length) {
    return <Badge tone="warning" className="shrink-0">部分未核实</Badge>
  }
  if (item?.renewal_days != null) {
    return (
      <span className="inline-flex items-center text-[11.5px] text-slate-500 bg-slate-100 px-2 py-0.5 rounded-full whitespace-nowrap shrink-0">
        {item.renewal_days === 0 ? '今日续期' : `${item.renewal_days} 天后续期`}
      </span>
    )
  }
  if (org.permission_status === 'full') {
    return <Badge tone="success" className="shrink-0">授权完整</Badge>
  }
  if (org.api_status === 'ok') {
    return <Badge tone="success" className="shrink-0">连接正常</Badge>
  }
  return <Badge tone="neutral" className="shrink-0">待检测</Badge>
}

export function OrganizationCardGrid({
  orgs,
  byId,
  tools,
  onTask,
}: {
  orgs: Organization[]
  byId: Map<string, Overview>
  tools: ReturnType<typeof useOrgTools>
  onTask?: (org: Organization) => void
}) {
  const navigate = useNavigate()
  const rows = orgs.flatMap(o => byId.get(o.id) || []).filter(row => !row.indexed)
  const { root, status } = useVisibleSummaries(rows, !tools.scanning)

  return (
    <div ref={root} className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3 sm:gap-3.5 p-3 sm:p-4" role="list" aria-label="组织概况列表">
      {orgs.map((org) => {
        const item = byId.get(org.id)
        const error = org.api_last_error || item?.api_last_error
        const domain = item?.default_domain || org.default_domain
        const country = item?.country_code
        const rowStatus = status[org.id] || (item?.retry_at ? '请稍后刷新概况' : '')
        const userCount = item?.total_users
        const adminCount = item?.global_admin_count
        const prevUsers = item?.last_known?.total_users
        const more: MenuItem[] = [
          { label: '新建用户', icon: <Plus size={16} />, onClick: () => tools.createUser(org) },
          tools.pinItem(org),
          ...(onTask
            ? [{ label: '新建批量任务', icon: <ListPlus size={16} />, onClick: () => onTask(org) }]
            : []),
          {
            label: '检测连接与权限',
            icon: <ShieldCheck size={16} />,
            disabled: !!tools.testing,
            onClick: () => void tools.check(org, true),
          },
          { label: '编辑组织', icon: <Edit3 size={16} />, onClick: () => tools.setEditing(org) },
        ]
        return (
          <div key={org.id} data-overview-id={org.id} role="listitem" className="min-w-0 flex">
          <Card
            className="organization-card flex flex-col flex-1 gap-3 min-w-0 border-slate-200/90 p-3.5 sm:p-4"
          >
            <div className="flex items-start gap-2.5 min-w-0">
              <OrgMark org={org} />
              <div className="min-w-0 flex-1">
                <div className="flex items-center justify-between gap-2">
                  <button
                    type="button"
                    onClick={() => tools.setSummary(org)}
                    title={org.name}
                    className="font-semibold text-[15px] text-slate-900 hover:text-blue-700 min-w-0 text-left"
                  >
                    <span className="block truncate">{org.name}</span>
                  </button>
                  <CardStatusBadge org={org} item={item} status={rowStatus} />
                </div>
                <p
                  className="text-xs text-slate-500 truncate mt-0.5"
                  title={[org.cloud_env_label, country, domain].filter(Boolean).join(' · ')}
                >
                  {org.cloud_env_label}
                  {country ? ` · ${country}` : ''}
                  {domain ? ` · ${domain}` : ''}
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-1 text-xs text-slate-500 tabular-nums">
              <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1 min-w-0">
                <span className="inline-flex items-baseline gap-1">
                  <strong className="text-[22px] leading-none font-semibold text-slate-900">
                    {userCount != null ? userCount.toLocaleString('zh-CN') : prevUsers ? prevUsers.value.toLocaleString('zh-CN') : '—'}
                  </strong>
                  <span>{userCount == null && prevUsers ? '用户（上次）' : '用户'}</span>
                </span>
                <span className="inline-flex items-center gap-1">
                  <ShieldCheck size={13} className="text-slate-400" />
                  全局管理员 {adminCount != null ? adminCount.toLocaleString('zh-CN') : '—'}
                </span>
                {!!item?.pending && (
                  <button type="button" onClick={() => navigate(reviewUrl)}>
                    <Badge tone="warning">待核实 {item.pending}</Badge>
                  </button>
                )}
              </div>
              <span className="text-[11.5px] text-slate-400 shrink-0" title={item?.checked_at ? formatDateTime(item.checked_at) : undefined}>
                {rowStatus === '更新中'
                  ? '更新中…'
                  : item?.checked_at
                    ? `${item.stale ? '上次 ' : ''}${formatRelativeTime(item.checked_at)}${org.api_status === 'ok' && org.api_latency_ms ? ` · ${org.api_latency_ms}ms` : ''}`
                    : org.api_status === 'ok' && org.api_latency_ms
                      ? `${org.api_latency_ms}ms`
                      : '未刷新'}
              </span>
            </div>

            <LicenseSummary item={item} status={rowStatus} compact />
            {item?.detail_checked_at && item.detail_checked_at !== item.checked_at &&
              <p className="text-xs text-slate-500" title={formatDateTime(item.detail_checked_at)}>
                角色、地区和续订 · {formatRelativeTime(item.detail_checked_at)}核对
              </p>}

            {org.api_status === 'error' && error ? (
              <p className="text-xs text-rose-600 truncate" title={error}>
                {error}
              </p>
            ) : item?.first_alert ? (
              <p className="text-xs text-amber-700 truncate" title={item.first_alert}>
                {item.first_alert}
                {(item.alerts || 0) > 1 ? ` 等 ${item.alerts} 项` : ''}
              </p>
            ) : org.notes ? (
              <p className="text-xs text-slate-500 truncate" title={org.notes}>
                {org.notes}
              </p>
            ) : null}

            <div className="flex items-center gap-2 pt-2.5 mt-auto border-t border-slate-100">
              <Button size="xs" className="tinted-button flex-1 sm:h-8" onClick={() => tools.manage(org)}>
                用户管理
              </Button>
              <Button size="xs" variant="secondary" className="flex-1 sm:h-8" onClick={() => tools.setSummary(org)}>
                租户概况
              </Button>
              <Menu
                disabled={tools.testing === org.id}
                trigger={
                  <IconButton size="sm" label={`${org.name} 更多操作`}>
                    {tools.testing === org.id ? <RefreshCw size={15} className="animate-spin" /> : <MoreHorizontal size={16} />}
                  </IconButton>
                }
                items={more}
              />
            </div>
          </Card>
          </div>
        )
      })}
    </div>
  )
}

export function OrganizationList({
  orgs,
  byId,
  tools,
  onDelete,
  onTask,
}: {
  orgs: Organization[]
  byId: Map<string, Overview>
  tools: ReturnType<typeof useOrgTools>
  onDelete?: (org: Organization) => void
  onTask?: (org: Organization) => void
}) {
  const navigate = useNavigate()
  const rows = orgs.flatMap(o => byId.get(o.id) || []).filter(row => !row.indexed)
  const { root, status } = useVisibleSummaries(rows, !tools.scanning)
  return (
    <div ref={root} className="inventory-list divide-y divide-slate-100" role="list" aria-label="组织列表">
      <div className="inventory-head" aria-hidden="true">
        <span>组织</span>
        <span>规模</span>
        <span>订阅与席位</span>
        <span>状态</span>
        <span className="text-right">操作</span>
      </div>
      {orgs.map((org) => {
        const item = byId.get(org.id)
        const domain = item?.default_domain || org.default_domain
        const country = item?.country_code
        const more: MenuItem[] = [
          { label: '新建用户', icon: <Plus size={16} />, onClick: () => tools.createUser(org) },
          tools.pinItem(org),
          ...(onTask
            ? [{ label: '新建批量任务', icon: <ListPlus size={16} />, onClick: () => onTask(org) }]
            : []),
          {
            label: '检测连接与权限',
            icon: <ShieldCheck size={16} />,
            disabled: !!tools.testing,
            onClick: () => void tools.check(org, true),
          },
          { label: '编辑组织', icon: <Edit3 size={16} />, onClick: () => tools.setEditing(org) },
        ]
        if (onDelete) {
          more.push({
            label: '移除组织',
            icon: <Trash2 size={16} />,
            divider: true,
            danger: true,
            onClick: () => onDelete(org),
          })
        }
        return (
          <div key={org.id} data-overview-id={org.id} role="listitem" className="inventory-row hover:bg-slate-50">
            <button
              type="button"
              className="inventory-name flex items-center gap-3 min-w-0 text-left"
              onClick={() => tools.setSummary(org)}
              title={[org.name, domain, org.notes].filter(Boolean).join(' · ')}
            >
              <OrgMark org={org} small />
              <span className="min-w-0">
                <span className="block text-sm text-slate-900 font-semibold truncate hover:text-blue-700">
                  {org.name}
                </span>
                <span className="block text-xs text-slate-500 truncate mt-0.5">
                  {org.cloud_env_label}
                  {country ? ` · ${country}` : ''}
                  {domain && (item?.last_known?.domain_at ? ' · 上次 ' : ' · ') + domain}
                </span>
                {org.notes && (
                  <span className="block text-[11.5px] text-slate-400 truncate mt-0.5">{org.notes}</span>
                )}
              </span>
            </button>
            <div className="inventory-count flex flex-wrap items-center gap-x-3 gap-y-1 min-w-0">
              <div className="text-xs tabular-nums leading-5 text-slate-500">
                <LastCount item={item} field="total_users" label="用户" />
                <LastCount item={item} field="global_admin_count" label="全局管理员" />
              </div>
              {!!item?.pending && (
                <button type="button" onClick={() => navigate(reviewUrl)}>
                  <Badge tone="warning">待核实 {item.pending}</Badge>
                </button>
              )}
            </div>
            <div className="inventory-licenses min-w-0">
              <LicenseSummary item={item} status={status[org.id]} />
            </div>
            <Reading org={org} status={status[org.id]} item={item} />
            <div className="inventory-actions flex items-center justify-end gap-1 whitespace-nowrap">
              <Button size="sm" variant="ghost" className="text-blue-700" onClick={() => tools.manage(org)}>
                用户
              </Button>
              <Button size="sm" variant="ghost" onClick={() => tools.setSummary(org)}>
                概况
              </Button>
              <Menu
                disabled={tools.testing === org.id}
                trigger={
                  <IconButton label={org.name + ' 更多操作'}>
                    {tools.testing === org.id ? (
                      <RefreshCw size={16} className="animate-spin" />
                    ) : (
                      <MoreHorizontal size={18} />
                    )}
                  </IconButton>
                }
                items={more}
              />
            </div>
          </div>
        )
      })}
    </div>
  )
}

export function Pager({
  total,
  page,
  size,
  change,
}: {
  total: number
  page: number
  size: number
  change: (value: number) => void
}) {
  if (total <= size) return null
  const pages = Math.ceil(total / size)
  return (
    <div className="flex items-center flex-wrap justify-between gap-2 text-sm text-slate-500 border-t border-slate-100 p-3">
      <span>
        {(page - 1) * size + 1}–{Math.min(page * size, total)} / {total}
      </span>
      <div className="flex items-center gap-2">
        <IconButton variant="secondary" label="上一页" disabled={page === 1} onClick={() => change(page - 1)}>
          <ChevronLeft size={16} />
        </IconButton>
        {page} / {pages}
        <IconButton variant="secondary" label="下一页" disabled={page === pages} onClick={() => change(page + 1)}>
          <ChevronRight size={16} />
        </IconButton>
      </div>
    </div>
  )
}
