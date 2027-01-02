import React, { useEffect, useRef, useState } from 'react'
import { patchQueries } from '../lib/query'
import { useNavigate } from 'react-router-dom'
import {
  Activity,
  ArrowRight,
  Building2,
  CreditCard,
  ListChecks,
  ListPlus,
  Plus,
  Search,
  Upload,
  UserRoundCheck,
  Users,
} from 'lucide-react'
import { api } from '../api/client'
import type { BatchTaskType, Organization, Overview } from '../api/types'
import { needsAttention, OrganizationCardGrid, Pager, reviewUrl } from '../components/OrganizationList'
import { OrgTargetPicker } from '../components/OrgTargetPicker'
import { useOrgTools } from '../components/OrganizationTools'
import { findOrganizations } from '../components/OrgSwitcher'
import { useOrg } from '../context/OrgContext'
import { invalidate, useQuery } from '../lib/query'
import { Badge, Button, Card, EmptyState, Input, Menu, Notice, PageHeader, ProgressBar, TableSkeleton } from '../ui'
import { AUDIT_STATUS_LABELS, formatDateTime, formatRelativeTime } from '../utils/format'
import { TaskWizard } from './tasks/TaskWizard'

const SIZE = 9
type View = 'all' | 'issues' | 'licenses' | 'renewals' | 'connection' | 'unverified' | 'pinned'

function Metric({
  label,
  value,
  hint,
  icon,
  click,
}: {
  label: string
  value: number | null
  hint: string
  icon: React.ReactNode
  click: () => void
}) {
  return (
    <button type="button" className="panel metric min-w-0" onClick={click}>
      <div className="flex items-center justify-between gap-1">
        <span className="font-medium text-slate-600">{label}</span>
        {icon}
      </div>
      <div className="flex flex-wrap items-baseline gap-x-3 mt-2">
        <strong className="text-[28px] leading-tight font-semibold tracking-tight tabular-nums">
          {value?.toLocaleString() ?? '—'}
        </strong>
        <span className="text-xs text-slate-500">{hint}</span>
      </div>
    </button>
  )
}

function RuntimeStats({ m }: { m: Record<string, number> }) {
  const lookups = m.cache_hits + m.cache_misses
  return (
    <details className="text-xs text-slate-500">
      <summary className="cursor-pointer w-fit py-2">运行指标</summary>
      <dl className="flex flex-wrap gap-x-5 gap-y-2 py-2">
        {[
          ['目录读取', m.read],
          ['写入', m.write],
          ['限流', m.throttled],
          ['延后发送', m.deferred],
          ['超时', m.timeouts],
          ['结果不明', m.uncertain],
          ['排队中', m.queued],
          ['等待 P95', m.queue_p95_ms + ' ms'],
          ['请求 P95', m.request_p95_ms + ' ms'],
          ['缓存命中', lookups ? Math.round((m.cache_hits * 100) / lookups) + '%' : '—'],
        ].map(([label, value]) => (
          <div key={label} className="flex gap-1">
            <dt>{label}</dt>
            <dd className="text-slate-800 tabular-nums">{value || 0}</dd>
          </div>
        ))}
      </dl>
    </details>
  )
}

export function DashboardPage() {
  const navigate = useNavigate()
  const { orgs, pinned, loading, error: orgError } = useOrg()
  const { data, error, refetch } = useQuery('dashboard:data', (signal) => api.dashboard(signal), {
    staleTime: 15_000,
  })
  // Active tasks only refresh the progress area, not all organization cards.
  const activity = useQuery(data?.task_stats.running ? 'dashboard:activity' : null, api.activity,
    { staleTime: 0, refetchInterval: current => current.task_stats.running ? 12_000 : 0 })
  useEffect(() => {
    if (activity.data && !activity.fetching) {
      const update = activity.data
      patchQueries<Awaited<ReturnType<typeof api.dashboard>>>('dashboard:data', prev => ({ ...prev, ...update }))
    }
  }, [activity.data, activity.fetching])
  const tools = useOrgTools(data?.scans)
  const [wizard, setWizard] = useState<{ id: string; kind?: BatchTaskType } | null>(null)
  const [choosing, setChoosing] = useState<'user' | 'task' | BatchTaskType | null>(null)
  const [view, setView] = useState<View>('all')
  const [query, setQuery] = useState('')
  const [page, setPage] = useState(1)
  const top = useRef<HTMLDivElement>(null)
  const change = (v: View) => {
    setView(v)
    setPage(1)
  }
  const items = data?.overview || []
  const byId = new Map<string, Overview>(items.map(o => [o.id, o]))
  const verified = items.filter(o => !o.stale && o.total_users != null)
  const inventoried = items.filter(o => o.checked_at && !o.stale)
  const pending = items.reduce((n, row) => n + (row.pending || 0), 0)
  const groups: Record<View, Organization[]> = {
    all: orgs,
    issues: orgs.filter(o => needsAttention(o, byId.get(o.id))),
    licenses: orgs.filter(o => {
      const row = byId.get(o.id)
      return row && !row.stale && !!row.alerts
    }),
    renewals: orgs.filter(o => byId.get(o.id)?.renewal_days != null),
    connection: orgs.filter(o => o.api_status === 'error'),
    unverified: orgs.filter(o => {
      const row = byId.get(o.id)
      return !row || row.stale || row.total_users == null || row.incomplete.length > 0
    }),
    pinned: orgs.filter(o => pinned.includes(o.id)),
  }
  const selected = query.trim() ? findOrganizations(groups[view], query) : groups[view]
  const current = Math.min(page, Math.ceil(selected.length / SIZE) || 1)
  const visible = selected.slice((current - 1) * SIZE, current * SIZE)
  const ids = visible.map(o => o.id)
  const loadPage = !!data && visible.some(o => byId.get(o.id)?.indexed || !byId.has(o.id))
  const detail = useQuery(loadPage ? 'overview:' + ids.join(',') : null, signal => api.overview(ids, signal),
    { staleTime: 15_000 })
  for (const row of detail.data?.items || []) {
    if ((byId.get(row.id)?.checked_at || '') <= (row.checked_at || '') || byId.get(row.id)?.indexed) byId.set(row.id, row)
  }
  const labels: Record<View, string> = {
    all: '全部', issues: '需处理', licenses: '许可预警', renewals: '近期续订',
    connection: '连接异常', unverified: '待核实', pinned: '已固定',
  }
  const tabList = (Object.keys(labels) as View[]).filter(key => key === 'all' || key === view || groups[key].length)
  const finishChoice = (kind: NonNullable<typeof choosing>, org: Organization) => {
    setChoosing(null)
    if (kind === 'user') tools.createUser(org)
    else setWizard({ id: org.id, kind: kind === 'task' ? undefined : kind })
  }
  const begin = (kind: NonNullable<typeof choosing>) => {
    if (selected.length === 1) finishChoice(kind, selected[0])
    else setChoosing(kind)
  }
  const show = (key: View) => {
    setQuery('')
    change(key)
    top.current?.scrollIntoView({ block: 'nearest' })
  }
  const quick: [string, BatchTaskType][] = [
    ['创建用户', 'batch_create_rule'],
    ['重置密码', 'batch_reset_password'],
    ['分配许可', 'batch_license'],
  ]
  const logs: { event: NonNullable<typeof data>['recent_logs'][number]; count: number }[] = []
  for (const event of data?.recent_logs || []) {
    const last = logs[logs.length - 1]
    if (
      last &&
      ['action', 'org_name', 'target', 'actor', 'status'].every(
        (k) => last.event[k as keyof typeof event] === event[k as keyof typeof event],
      )
    )
      last.count++
    else logs.push({ event, count: 1 })
  }
  const missing = Math.max(0, orgs.length - verified.length)
  return (
    <div className="space-y-4 animate-fade-in">
      <PageHeader
        title="工作台"
        actions={
          orgs.length ? (
            <>
              <Menu
                size="sm"
                label="更多操作"
                items={[
                  { label: '新增组织', icon: <Building2 size={16} />, onClick: () => tools.setEditing('add') },
                  tools.importItem,
                  {
                    label: '新建批量任务',
                    icon: <ListPlus size={16} />,
                    onClick: () => begin('task'),
                  },
                  { header: '全部组织', divider: true },
                  ...tools.scanItems,
                ]}
              />
              <Button
                variant="primary"
                icon={<Plus size={16} />}
                title={selected.length === 1 ? '为 ' + selected[0].name + ' 新建用户' : '选择目标组织'}
                onClick={() => begin('user')}
              >
                新建用户
              </Button>
            </>
          ) : undefined
        }
      />
      {error && (
        <Notice tone="warning" action={<Button size="sm" onClick={() => void refetch()}>重试</Button>}>
          {error}
        </Notice>
      )}
      {data?.is_default_password && (
        <Notice
          tone="warning"
          action={<Button size="sm" onClick={() => navigate('/settings?tab=security')}>修改密码</Button>}
        >
          当前仍在使用初始管理员密码。
        </Notice>
      )}
      {tools.progress}
      {!!data?.task_stats.pending_review && (
        <Notice
          tone="warning"
          action={<Button size="sm" onClick={() => navigate('/tasks?status=review')}>核对任务</Button>}
        >
          批量任务有 {data.task_stats.pending_review} 项结果待核实
        </Notice>
      )}
      {(!data && !error) || (loading && !orgs.length) ? (
        <TableSkeleton rows={5} cols={3} />
      ) : !orgs.length && !orgError ? (
        <Card>
          <EmptyState
            icon={<Building2 size={20} />}
            title="接入第一个组织"
            actions={
              <>
                <Button variant="primary" icon={<Plus size={16} />} onClick={() => tools.setEditing('add')}>手动接入</Button>
                <Button icon={<Upload size={16} />} onClick={() => tools.setImportOpen(true)}>
                  导入配置
                </Button>
              </>
            }
          />
        </Card>
      ) : (
        data && (
          <>
            <div className="grid grid-cols-2 xl:grid-cols-4 gap-2.5 sm:gap-4">
              <Metric
                label="托管组织"
                value={orgs.length}
                hint={groups.connection.length ? '连接异常 ' + groups.connection.length : '已连接 ' + orgs.filter((o) => o.api_status === 'ok').length}
                icon={<Building2 className="metric-icon" />}
                click={() => groups.connection.length ? show('connection') : navigate('/orgs')}
              />
              <Metric
                label={missing ? '已核实用户' : '用户总数'}
                value={verified.length ? verified.reduce((sum, o) => sum + o.total_users!, 0) : null}
                hint={`已核实 ${verified.length} / ${orgs.length}`}
                icon={<Users className="metric-icon bg-blue-50 text-blue-700" />}
                click={() => show(missing ? 'unverified' : 'all')}
              />
              <Metric
                label="许可预警"
                value={inventoried.length ? groups.licenses.length : null}
                hint={'已核实 ' + inventoried.length + ' / ' + orgs.length}
                icon={<CreditCard className="metric-icon bg-amber-50 text-amber-700" />}
                click={() => show('licenses')}
              />
              <Metric
                label="注册待核实"
                value={pending}
                hint={pending ? '查看记录' : '自助注册'}
                icon={<UserRoundCheck className="metric-icon bg-emerald-50 text-emerald-700" />}
                click={() => navigate(pending ? reviewUrl : '/self-register')}
              />
            </div>
            <div ref={top} className="scroll-mt-20">
              <Card padding={false}>
                <div className="px-3 sm:px-4 pt-3 border-b border-slate-100">
                  <div className="flex items-center justify-between flex-wrap gap-2 mb-2">
                    <h2 className="font-semibold text-base shrink-0">组织概况</h2>
                    <div className="flex items-center gap-2 flex-1 justify-end min-w-0">
                      <div className="relative w-full max-w-[18rem]">
                        <Search size={15} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-400" />
                        <Input type="search" className="pl-8 sm:h-8 text-xs" placeholder="名称、域名或 ID"
                          aria-label="筛选组织或域名" value={query}
                          onChange={e => { setQuery(e.target.value); setPage(1) }} />
                      </div>
                      <Button size="sm" variant="ghost" className="hidden sm:inline-flex shrink-0" onClick={() => navigate('/orgs')}>
                        组织管理 <ArrowRight size={14} />
                      </Button>
                    </div>
                  </div>
                  <div role="group" aria-label="组织筛选" className="filter-strip">
                    {tabList.map(key => (
                      <button key={key} type="button" aria-pressed={view === key} onClick={() => change(key)}>
                        {labels[key]} <span>{groups[key].length}</span>
                      </button>
                    ))}
                  </div>
                </div>
                {detail.error && <Notice tone="warning" action={<Button size="sm" onClick={() => void detail.refetch()}>重试</Button>}>{detail.error}</Notice>}
                {selected.length ? (
                  <OrganizationCardGrid
                    orgs={visible}
                    byId={byId}
                    tools={tools}
                    onTask={(org) => setWizard({ id: org.id })}
                  />
                ) : query.trim() ? (
                  <EmptyState
                    title="没有匹配的组织"
                    actions={<Button size="sm" onClick={() => setQuery('')}>清除筛选</Button>}
                  />
                ) : (
                  <EmptyState
                    title={view === 'all' ? '没有组织' : '暂无“' + labels[view] + '”的组织'}
                    actions={<Button size="sm" onClick={() => change('all')}>查看全部组织</Button>}
                  />
                )}
                <Pager
                  total={selected.length}
                  page={current}
                  size={SIZE}
                  change={(next) => {
                    setPage(next)
                    top.current?.scrollIntoView({ block: 'start' })
                  }}
                />
              </Card>
            </div>
            <div className="grid lg:grid-cols-2 gap-4">
              <Card className="space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <h2 className="font-semibold">最近任务</h2>
                  <Button size="sm" variant="ghost" onClick={() => navigate('/tasks')}>
                    全部任务 <ArrowRight size={14} />
                  </Button>
                </div>
                {!data.recent_tasks.length ? (
                  <>
                    <p className="text-sm text-slate-500 break-all">暂无任务，可从常用操作开始。</p>
                    <div className="flex flex-wrap gap-2">
                      {quick.map(([label, kind]) => (
                        <Button size="sm" key={kind} onClick={() => begin(kind)}>
                          {label}
                        </Button>
                      ))}
                    </div>
                  </>
                ) : (
                  data.recent_tasks.slice(0, 4).map((t) => (
                    <button
                      key={t.id}
                      type="button"
                      onClick={() => navigate('/tasks/' + t.id)}
                      className="w-full hover:bg-slate-50 text-left space-y-2 rounded-lg p-1"
                    >
                      <div className="flex items-center gap-2 text-sm min-w-0">
                        <ListChecks size={16} className="text-slate-500 shrink-0" />
                        <span className="truncate flex-1">{t.name}</span>
                        <span className="text-xs text-slate-500 shrink-0 tabular-nums">
                          {t.processed_count} / {t.total_count}
                        </span>
                        <Badge
                          className="shrink-0"
                          tone={t.fail_count ? 'warning' : t.status === 'completed' ? 'success' : 'primary'}
                        >
                          {t.status_label}
                        </Badge>
                      </div>
                      <ProgressBar
                        value={t.progress_percent}
                        tone={t.fail_count ? 'warning' : t.status === 'completed' ? 'success' : 'primary'}
                      />
                    </button>
                  ))
                )}
              </Card>
              <Card>
                <div className="flex items-center justify-between gap-2 mb-2">
                  <h2 className="font-semibold">最近活动</h2>
                  <Button size="sm" variant="ghost" onClick={() => navigate('/settings?tab=audit')}>
                    审计日志 <ArrowRight size={14} />
                  </Button>
                </div>
                {!data.recent_logs.length && <p className="text-sm text-slate-500">暂无活动</p>}
                {logs.slice(0, 5).map(({ event: log, count }) => (
                  <div key={log.id} className="flex flex-col sm:flex-row sm:items-center gap-1 sm:gap-2 py-2.5 sm:py-2 text-xs">
                    <div className="flex items-center gap-2 min-w-0 flex-1">
                      <Activity size={15} className="text-slate-500 shrink-0" />
                      <span className="flex-1 truncate text-slate-800 text-sm">
                        {log.action}
                        {count > 1 && ' × ' + count}
                        {log.org_name && <span className="hidden sm:inline text-slate-500 text-xs ml-2">{log.org_name}</span>}
                      </span>
                      <Badge
                        className="shrink-0 sm:hidden"
                        tone={log.status === 'success' ? 'success' : log.status === 'warning' ? 'warning' : 'danger'}
                      >
                        {AUDIT_STATUS_LABELS[log.status] || log.status}
                      </Badge>
                    </div>
                    <div className="flex items-center justify-between gap-2 pl-[23px] sm:pl-0 shrink-0">
                      {log.org_name ? (
                        <span className="sm:hidden text-slate-500 text-xs truncate">{log.org_name}</span>
                      ) : (
                        <span className="sm:hidden" />
                      )}
                      <Badge
                        className="hidden sm:inline-flex shrink-0"
                        tone={log.status === 'success' ? 'success' : log.status === 'warning' ? 'warning' : 'danger'}
                      >
                        {AUDIT_STATUS_LABELS[log.status] || log.status}
                      </Badge>
                      <time title={formatDateTime(log.timestamp)} className="text-slate-500 tabular-nums whitespace-nowrap shrink-0">
                        {formatRelativeTime(log.timestamp)}
                      </time>
                    </div>
                  </div>
                ))}
              </Card>
            </div>
            <RuntimeStats m={data.metrics} />
          </>
        )
      )}
      {tools.dialogs}
      {choosing && <OrgTargetPicker title={choosing === 'user' ? '新建用户' : '新建批量任务'}
        initialSearch={query} onChoose={org => finishChoice(choosing, org)} onClose={() => setChoosing(null)} />}
      <TaskWizard
        open={!!wizard}
        orgs={orgs}
        initialOrgId={wizard?.id || ''}
        initialType={wizard?.kind}
        initialStep={wizard?.kind ? 2 : 1}
        onClose={() => setWizard(null)}
        onCreated={(task) => {
          setWizard(null)
          invalidate('tasks:')
          invalidate('dashboard:')
          navigate('/tasks/' + task.id)
        }}
      />
    </div>
  )
}
