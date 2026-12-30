import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  AlertTriangle,
  ArrowRight,
  Building2,
  ShieldCheck,
  CreditCard,
  FileClock,
  ChevronRight,
  Activity,
  KeyRound,
  ListChecks,
  LogIn,
  Plus,
  RefreshCw,
  Upload,
  Users,
  UsersRound,
} from 'lucide-react'
import { api } from '../api/client'
import type { DashboardData, Organization, TenantSummary } from '../api/types'
import { OrgMark } from '../components/OrgMark'
import { CloudArt } from '../components/CloudArt'
import { OrgFormModal, OrgImportModal, OrgPermissionModal, OrgSummaryModal } from '../components/OrgModals'
import { useToast } from '../components/Toast'
import { useOrg } from '../context/OrgContext'
import { useOrgOptimistic } from '../lib/optimistic'
import { invalidate, prefetchQuery, useQuery } from '../lib/query'
import { TaskWizard } from './tasks/TaskWizard'
import type { BatchTaskType, OrgPermissionCheckResult } from '../api/types'
import {
  Badge,
  Button,
  Card,
  CardGridSkeleton,
  EmptyState,
  InlineProgress,
  Notice,
  PageHeader,
  ProgressBar,
  StatusDot,
  TableSkeleton,
} from '../ui'
import {
  AUDIT_CATEGORY_LABELS,
  AUDIT_STATUS_LABELS,
  classifyLicenseAlerts,
  formatDateTime,
  isFreeOrViralSku,
} from '../utils/format'

const STATUS_TONE: Record<string, 'neutral' | 'primary' | 'warning' | 'success' | 'danger'> = {
  pending: 'neutral',
  running: 'primary',
  paused: 'warning',
  completed: 'success',
  cancelled: 'neutral',
  failed: 'danger',
}

function OrgSummaryCard({
  org,
  onSummary,
  onOpenSummary,
  onNewTask,
}: {
  org: Organization
  onSummary: (orgId: string, summary: TenantSummary | null) => void
  onOpenSummary: (org: Organization) => void
  onNewTask: (org: Organization) => void
}) {
  const navigate = useNavigate()
  const { setActiveOrgId, mergeOrgStatus } = useOrg()

  const { data: summary, loading, error, refetch, fetching } = useQuery<TenantSummary>(
    `summary:${org.id}`,
    (_, refresh) => api.getOrgSummary(org.id, refresh),
    { staleTime: 180_000 },
  )
  const optimistic = useOrgOptimistic(org.id)

  useEffect(() => {
    if (!optimistic.isSyncing) return
    const timer = window.setTimeout(() => {
      if (!document.hidden) void refetch(true)
    }, 8_000)
    return () => window.clearTimeout(timer)
  }, [optimistic.isSyncing, refetch])

  useEffect(() => {
    if (error || summary) onSummary(org.id, error ? null : summary!)
    if (summary?.organization) mergeOrgStatus(summary.organization)
  }, [org.id, summary, error, onSummary, mergeOrgStatus])

  const licStats = useMemo(() => {
    if (!summary?.licenses?.length) return null
    const core = summary.licenses.filter((l) => !isFreeOrViralSku(l))
    const free = summary.licenses.filter((l) => isFreeOrViralSku(l))
    if (core.length === 0) {
      return { kind: 'onlyFree' as const, freeCount: free.length }
    }
    const withSeats = core.filter((l) => (l.total || 0) > 0)
    if (withSeats.length > 0) {
      let used = 0
      let total = 0
      let available = 0
      for (const l of withSeats) {
        used += l.used || 0
        total += l.total || 0
        available += l.available || 0
      }
      return {
        kind: 'finite' as const,
        used,
        total,
        available,
        percent: total > 0 ? Math.round((used / total) * 100) : 0,
      }
    }
    return null
  }, [summary])

  const primaryDomain =
    summary?.verified_domains?.find((d) => d.is_default)?.id || summary?.verified_domains?.[0]?.id

  const openDetail = () => onOpenSummary(org)
  const hoverTimerRef = useRef<number | null>(null)
  const clearHover = () => {
    if (hoverTimerRef.current !== null) {
      window.clearTimeout(hoverTimerRef.current)
      hoverTimerRef.current = null
    }
  }
  useEffect(() => clearHover, [])
  const status = summary?.organization && (summary.organization.api_checked_at || '') > (org.api_checked_at || '')
    ? summary.organization : org
  return (
    <Card className="relative flex flex-col gap-2.5 min-w-0 overflow-hidden">
      <InlineProgress active={fetching} />
      <div className="flex items-center gap-2.5">
        <OrgMark org={org} />
        <div className="flex-1 min-w-0">
          <button type="button" className="block text-left font-semibold text-lg truncate max-w-full hover:text-blue-600" title={org.name} onClick={openDetail}>
            {org.name}
          </button>
          <p className="text-xs text-slate-500 truncate" title={primaryDomain}>{primaryDomain || (loading ? '正在读取域名…' : '未获取到域名')}</p>
        </div>
        {summary && (() => {
          const { seriousCount, renewalCount, soonestRenewalDays } = classifyLicenseAlerts(summary.licenses)
          if (seriousCount > 0) {
            return (
              <button type="button" className="shrink-0" title="查看许可预警" onClick={openDetail}>
                <Badge tone="warning"><AlertTriangle className="w-3.5 h-3.5" />{seriousCount} 预警</Badge>
              </button>
            )
          }
          if (renewalCount > 0) {
            return (
              <button
                type="button"
                className="shrink-0 text-[12px] text-slate-400 hover:text-slate-600 bg-slate-100/80 px-2 py-0.5 rounded-full transition-colors cursor-pointer"
                title="查看订阅续期信息"
                onClick={openDetail}
              >
                {soonestRenewalDays === 0 ? '今日续期' : soonestRenewalDays !== null ? `${soonestRenewalDays} 天后续期` : '近期续期'}
              </button>
            )
          }
          return null
        })()}
      </div>
      <div className="flex flex-wrap gap-x-3 gap-y-1 text-xs text-slate-500 items-center">
        <span className="inline-flex gap-1.5 items-center">
          <StatusDot status={status.api_status} />
          {status.api_status === 'ok' ? `正常${status.api_latency_ms ? ' · ' + status.api_latency_ms + ' ms' : ''}`
            : status.api_status === 'error' ? '连接异常' : '未检测'}
        </span>
        <span className="border-l border-slate-200 pl-3">{org.cloud_env_label}{summary?.country_code && ' · ' + summary.country_code}</span>
      </div>
      {loading && !summary ? (
        <div className="space-y-2.5 animate-pulse py-1 min-h-[74px]" aria-label="正在读取组织概况" aria-busy="true">
          <div className="h-7 w-3/4 bg-slate-100 rounded-lg" />
          <div className="h-9 w-full bg-slate-100 rounded-lg" />
        </div>
      ) : summary && !error ? (
        <div className="space-y-2">
          <div className="flex items-baseline gap-2 text-sm text-slate-500">
            <strong className="text-[22px] text-slate-900 tabular-nums leading-tight">{summary.total_users ?? '—'}</strong>
            <span>用户</span>
            {optimistic.isSyncing && <Badge tone="primary">同步中</Badge>}
            <span className="ml-auto inline-flex gap-1.5 items-center text-xs tabular-nums">
              <ShieldCheck className="w-4 h-4" />全局管理员 {summary.global_admin_count ?? '—'}
            </span>
          </div>
          {licStats ? (
            licStats.kind === 'onlyFree' ? (
              <div className="rounded-lg bg-slate-50/80 border border-slate-100 px-2.5 py-1.5 h-[42px] flex items-center text-xs text-slate-500">
                免费或试用订阅 ({licStats.freeCount})
              </div>
            ) : (
              <div
                className="rounded-lg bg-slate-50/80 border border-slate-100 px-2.5 py-1.5 h-[42px] flex flex-col justify-center gap-1"
                title={`已用 ${licStats.used.toLocaleString('zh-CN')} / 总计 ${licStats.total.toLocaleString('zh-CN')} · 可用 ${licStats.available.toLocaleString('zh-CN')}`}
              >
                <div className="flex items-center justify-between text-xs text-slate-500 tabular-nums gap-2">
                  <span className="shrink-0">许可使用率</span>
                  <span className="truncate">
                    {licStats.used.toLocaleString('zh-CN')} / {licStats.total.toLocaleString('zh-CN')} ({licStats.percent}%)
                  </span>
                </div>
                <ProgressBar
                  value={licStats.percent}
                  tone={licStats.percent >= 90 ? 'warning' : 'primary'}
                />
              </div>
            )
          ) : (
            <div className="rounded-lg bg-slate-50/80 border border-slate-100 px-2.5 py-1.5 h-[42px] flex items-center text-xs text-slate-400">
              暂无订阅许可
            </div>
          )}
        </div>
      ) : (
        <div className="flex items-center gap-3 text-xs text-amber-700 min-h-[74px]">
          概况读取失败
          <Button size="xs" loading={fetching} onClick={() => refetch()}>重试</Button>
        </div>
      )}

      <div className="org-actions flex items-center gap-2 pt-2.5 border-t border-slate-100 mt-auto">
        <Button
          size="xs"
          className="tinted-button flex-1"
          onMouseEnter={() => {
            clearHover()
            hoverTimerRef.current = window.setTimeout(() => {
              hoverTimerRef.current = null
              prefetchQuery(`meta:${org.id}`, () => api.getOrgMeta(org.id, false), 300_000)
              prefetchQuery(
                `users:${org.id}:::::1:50`,
                (sig) => api.listUsers(org.id, { page: 1, page_size: 50 }, sig),
                60_000,
              )
            }, 280)
          }}
          onMouseLeave={clearHover}
          onClick={() => {
            clearHover()
            setActiveOrgId(org.id)
            navigate('/users')
          }}
        >
          用户管理
        </Button>
        <Button
          size="xs"
          variant="secondary"
          className="flex-1"
          onClick={openDetail}
        >
          租户概况
        </Button>
        <Button
          size="xs"
          variant="secondary"
          title="为该组织新建批量任务"
          aria-label={`为 ${org.name} 新建批量任务`}
          className="px-2.5 shrink-0"
          onClick={() => onNewTask(org)}
        >
          <Plus className="w-3.5 h-3.5" />
        </Button>
      </div>
    </Card>
  )
}

function Metric({ label, value, detail, icon, onClick }: {
  label: string; value: React.ReactNode; detail: React.ReactNode; icon: React.ReactNode; onClick?: () => void
}) {
  const Tag = onClick ? 'button' : 'div'
  return (
    <Tag className="panel metric" onClick={onClick}>
      <div className="flex items-center justify-between gap-2">
        <span className="font-medium text-slate-600">{label}</span>
        {icon}
      </div>
      <div className="mt-1 flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5">
        <strong className="text-[24px] sm:text-[28px] font-semibold leading-tight tabular-nums">{value}</strong>
        <span className="text-xs text-slate-500">{detail}</span>
      </div>
    </Tag>
  )
}

export function DashboardPage() {
  const navigate = useNavigate()
  const { showToast } = useToast()
  const { orgs, activeOrg, setActiveOrgId, refreshOrgs } = useOrg()
  const [testingAll, setTestingAll] = useState(false)
  const [summaries, setSummaries] = useState<Partial<Record<string, TenantSummary | null>>>({})
  const [alertsOnly, setAlertsOnly] = useState(false)

  // In-place modals (closing returns right back to Dashboard)
  const [summaryOrg, setSummaryOrg] = useState<Organization | null>(null)
  const [checkingPermId, setCheckingPermId] = useState<string | null>(null)
  const [permModal, setPermModal] = useState<{ open: boolean; title: string; results: OrgPermissionCheckResult[] }>({
    open: false,
    title: '连接与权限检测结果',
    results: [],
  })
  const [orgFormOpen, setOrgFormOpen] = useState(false)
  const [orgImportOpen, setOrgImportOpen] = useState(false)
  const [taskWizard, setTaskWizard] = useState<{
    open: boolean
    orgId: string
    kind?: BatchTaskType
    step?: 1 | 2
  }>({ open: false, orgId: '' })

  const handleCheckOrgPermissions = async (org: Organization) => {
    setCheckingPermId(org.id)
    try {
      const res = await api.checkOrgPermissions(org.id)
      setPermModal({
        open: true,
        title: `${org.name} · 连接与权限检测`,
        results: [res],
      })
      const nextStatus = res.ok ? 'ok' : 'error'
      if (org.api_status !== nextStatus) {
        invalidate('dashboard:')
        invalidate(`summary:${org.id}`)
      } else {
        invalidate('dashboard:', false, true)
      }
      await refreshOrgs()
    } catch (err: any) {
      showToast(err.message || '权限检测失败', 'error')
    } finally {
      setCheckingPermId(null)
    }
  }

  const handleSummary = useCallback((orgId: string, summary: TenantSummary | null) => {
    setSummaries((prev) => (prev[orgId] === summary ? prev : { ...prev, [orgId]: summary }))
  }, [])

  const { data, error, loading, fetching, refetch } = useQuery<DashboardData>(
    'dashboard:data',
    (signal) => api.dashboard(signal),
    {
      staleTime: 15_000,
      refetchInterval: (d) => (d.task_stats.running ? 4_000 : 45_000),
    },
  )

  const handleTestAll = async () => {
    setTestingAll(true)
    try {
      const prevStatusById = new Map(orgs.map((o) => [o.id, o.api_status]))
      const res = await api.testAllOrgs()
      showToast(`检测完成：可用 ${res.ok}，异常 ${res.error}`, res.error > 0 ? 'warning' : 'success')
      for (const item of res.results || []) {
        if (prevStatusById.get(item.id) !== item.api_status) {
          invalidate(`summary:${item.id}`)
        }
      }
      await Promise.all([refetch(true), refreshOrgs()])
    } catch (err: any) {
      showToast(err.message || '检测失败', 'error')
    } finally {
      setTestingAll(false)
    }
  }

  const visibleOrgs = orgs.slice(0, 9)
  const results = visibleOrgs.map((o) => summaries[o.id])
  const loaded = results.filter((s): s is TenantSummary => !!s)
  const complete = loaded.length === data?.org_stats.total
  const counted = loaded.filter((s) => s.total_users !== null)
  const users = counted.reduce((n, s) => n + (s.total_users || 0), 0)
  const admins = loaded.reduce((n, s) => n + (s.global_admin_count || 0), 0)
  const classifiedSummaries = loaded.map((s) => classifyLicenseAlerts(s.licenses))
  const seriousAlerts = classifiedSummaries.reduce((n, c) => n + c.seriousCount, 0)
  const seriousAffected = classifiedSummaries.filter((c) => c.seriousCount > 0).length
  const renewalAlerts = classifiedSummaries.reduce((n, c) => n + c.renewalCount, 0)
  const renewalAffected = classifiedSummaries.filter((c) => c.renewalCount > 0).length
  const hasFilterTarget = seriousAffected > 0 || renewalAffected > 0
  const pending = results.includes(undefined) || !results.length
  const partial = pending ? '读取中' : '部分数据'
  const filtering = alertsOnly && hasFilterTarget
  const currentStatus = orgs.map(org => {
    const latest = summaries[org.id]?.organization
    return latest && (latest.api_checked_at || '') > (org.api_checked_at || '') ? latest : org
  })
  const problemOrgs = currentStatus.filter(o => o.api_status === 'error')
  const healthyCount = currentStatus.filter(o => o.api_status === 'ok').length

  const timeline = useMemo(() => {
    if (!data?.recent_logs) return []
    return data.recent_logs.reduce<Array<{ entry: DashboardData['recent_logs'][number]; count: number }>>(
      (rows, entry) => {
        const last = rows[rows.length - 1]
        if (
          last &&
          entry.category === 'auth' &&
          last.entry.action === entry.action &&
          last.entry.status === entry.status &&
          last.entry.actor === entry.actor
        ) {
          last.count++
        } else {
          rows.push({ entry, count: 1 })
        }
        return rows
      },
      [],
    )
  }, [data?.recent_logs])

  if (loading && !data) {
    return (
      <div className="space-y-5 animate-fade-in">
        <PageHeader title="工作台" />
        <CardGridSkeleton count={3} />
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <Card padding={false}>
            <TableSkeleton rows={4} cols={3} />
          </Card>
          <Card padding={false}>
            <TableSkeleton rows={4} cols={3} />
          </Card>
        </div>
      </div>
    )
  }

  if (!data) {
    return (
      <div className="space-y-4">
        <PageHeader title="工作台" />
        <Notice
          tone="danger"
          action={
            <Button size="sm" variant="secondary" onClick={() => refetch(true)}>
              重试
            </Button>
          }
        >
          暂时无法加载工作台：{error || '未知错误'}
        </Notice>
      </div>
    )
  }

  const hasOrgs = orgs.length > 0 || data.org_stats.total > 0
  return (
    <div className="space-y-6 animate-fade-in">
      <PageHeader
        title="工作台"
        actions={
          hasOrgs ? (
            <>
              <Button
                size="sm"
                variant="secondary"
                loading={testingAll}
                icon={<RefreshCw className="w-3.5 h-3.5" />}
                onClick={handleTestAll}
              >
                检测连接
              </Button>
              <Button
                size="sm"
                variant="primary"
                icon={<Plus className="w-3.5 h-3.5" />}
                onClick={() => setOrgFormOpen(true)}
              >
                新增组织
              </Button>
            </>
          ) : undefined
        }
      />

      {error && (
        <Notice
          tone="warning"
          action={
            <Button size="xs" variant="secondary" onClick={() => refetch(true)}>
              重试
            </Button>
          }
        >
          刷新失败，显示上次数据。
        </Notice>
      )}

      {!hasOrgs ? (
        <Card className="p-4 sm:p-5">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 items-center">
            <div className="space-y-3">
              <Badge tone="primary">Microsoft 365</Badge>
              <h2 className="text-xl font-semibold text-slate-900 tracking-tight">接入第一个组织</h2>
              <p className="text-xs sm:text-sm text-slate-500 leading-relaxed">
                连接租户后即可管理用户、许可与批量任务，支持国际版与世纪互联。
              </p>
              <div className="flex flex-wrap gap-2 pt-1">
                <Button size="sm" variant="primary" icon={<Plus className="w-3.5 h-3.5" />} onClick={() => setOrgFormOpen(true)}>
                  新增组织
                </Button>
                <Button size="sm" variant="secondary" icon={<Upload className="w-3.5 h-3.5" />} onClick={() => setOrgImportOpen(true)}>
                  导入配置
                </Button>
              </div>
            </div>
            <div className="max-w-[300px] mx-auto w-full">
              <CloudArt />
            </div>
          </div>
        </Card>
      ) : (
        <>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <Metric label="托管组织" value={data.org_stats.total}
              detail={problemOrgs.length ? <span className="text-rose-600">{problemOrgs.length} 个异常</span> : <span className="text-emerald-700">{healthyCount} 个正常</span>}
              icon={<Building2 className="metric-icon bg-blue-50 text-blue-600" />} onClick={() => navigate('/orgs')} />
            <Metric label={complete && counted.length === loaded.length ? '目录用户' : '已统计用户'}
              value={counted.length ? users.toLocaleString('zh-CN') : '—'}
              detail={complete && loaded.every(s => s.global_admin_count !== null && s.total_users !== null) ? `全局管理员 ${admins}` : `${partial} · ${counted.length}/${data.org_stats.total}`}
              icon={<UsersRound className="metric-icon metric-violet" />} />
            <Metric label="许可预警" value={loaded.length ? seriousAlerts : '—'}
              detail={
                seriousAffected ? (
                  <span className="text-amber-700">{filtering ? '显示全部' : `涉及 ${seriousAffected} 个组织`}</span>
                ) : renewalAlerts > 0 ? (
                  <span className="text-slate-500">{filtering ? '显示全部' : `另有 ${renewalAlerts} 项近期续期`}</span>
                ) : complete ? '无预警' : partial
              }
              icon={
                <AlertTriangle
                  className={
                    seriousAlerts > 0
                      ? 'metric-icon bg-amber-50 text-amber-600'
                      : 'metric-icon bg-slate-100 text-slate-500'
                  }
                />
              }
              onClick={hasFilterTarget ? () => setAlertsOnly(!filtering) : undefined} />
            <Metric label="运行中任务" value={data.task_stats.running}
              detail={`共 ${data.task_stats.total} 个任务`} icon={<Activity className="metric-icon bg-emerald-50 text-emerald-600" />}
              onClick={() => navigate('/tasks')} />
          </div>

          {problemOrgs.length > 0 && (
            <Notice
              tone="danger"
              action={
                <Button size="xs" variant="secondary" onClick={() => navigate('/orgs')}>
                  查看组织
                </Button>
              }
            >
              {problemOrgs.length} 个组织连接异常：{problemOrgs.slice(0, 5).map((o) => o.name).join('、')}
            </Notice>
          )}

          <section className="space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-lg font-semibold">{filtering ? '有预警的组织' : '组织概况'}</h2>
              <div className="flex gap-3">
                {hasFilterTarget && <button type="button" className="text-sm text-blue-600 hover:underline" aria-pressed={filtering} onClick={() => setAlertsOnly(!filtering)}>
                  {filtering ? '显示全部' : seriousAffected > 0 ? '只看预警' : '只看续期'}
                </button>}
                <button type="button" className="inline-flex gap-1 items-center text-sm text-slate-600 hover:text-blue-600" onClick={() => navigate('/orgs')}>
                  管理组织 <ChevronRight className="w-4 h-4" />
                </button>
              </div>
            </div>
            {orgs.length > 9 && <p className="text-xs text-slate-500">用户和预警仅统计前 9 个组织。其余组织可在组织管理中查看。</p>}
            <div className="org-grid">
              {visibleOrgs.map((org) => {
                const orgSummary = summaries[org.id]
                const orgAlerts = orgSummary ? classifyLicenseAlerts(orgSummary.licenses) : null
                const hiddenByFilter = filtering && orgAlerts
                  ? seriousAffected > 0
                    ? orgAlerts.seriousCount === 0
                    : orgAlerts.renewalCount === 0
                  : false
                return (
                  <div className={hiddenByFilter ? 'hidden' : 'contents'} key={org.id}>
                    <OrgSummaryCard
                      org={org}
                      onSummary={handleSummary}
                      onOpenSummary={(target) => setSummaryOrg(target)}
                      onNewTask={(target) => setTaskWizard({ open: true, orgId: target.id, step: 1 })}
                    />
                  </div>
                )
              })}
            </div>
          </section>
        </>
      )}

      {/* Bottom 2 columns */}
      <div className={hasOrgs ? 'grid grid-cols-1 lg:grid-cols-2 gap-3.5' : 'grid grid-cols-1 gap-2.5'}>
        {hasOrgs && (
          <Card padding={false} className="relative overflow-hidden">
            <InlineProgress active={fetching} />
            <div className="px-4 py-2.5 border-b border-slate-100 flex items-center justify-between">
              <h2 className="text-base font-semibold text-slate-800">最近任务</h2>
              <button
                type="button"
                onClick={() => navigate('/tasks')}
                className="inline-flex items-center gap-0.5 text-xs font-medium text-blue-600 hover:underline cursor-pointer"
              >
                全部任务 <ArrowRight className="w-3 h-3" />
              </button>
            </div>
            {data.recent_tasks.length === 0 ? (
              <div className="p-3.5 space-y-2.5">
                <p className="text-xs text-slate-500 truncate">暂无任务 · 为 {activeOrg?.name} 快速创建</p>
                <div className="grid grid-cols-3 gap-2.5">
                  {[
                    { label: '创建用户', icon: Users, type: 'batch_create_rule' },
                    { label: '重置密码', icon: KeyRound, type: 'batch_reset_password' },
                    { label: '分配许可', icon: CreditCard, type: 'batch_license' },
                  ].map(({ label, icon: Icon, type }) => (
                    <button
                      key={type}
                      type="button"
                      onClick={() =>
                        setTaskWizard({
                          open: true,
                          orgId: activeOrg?.id || orgs[0]?.id || '',
                          kind: type as BatchTaskType,
                          step: 2,
                        })
                      }
                      className="flex flex-col gap-1.5 items-center bg-slate-50 hover:bg-blue-50 text-sm rounded-lg py-2.5 hover:text-blue-700 transition-colors">
                      <Icon className="w-4 h-4 text-blue-600" />{label}
                    </button>
                  ))}
                </div>
              </div>
            ) : (
              <div className="divide-y divide-slate-100">
                {data.recent_tasks.map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => navigate(`/tasks/${t.id}`)}
                    className="w-full px-3.5 py-2 text-left hover:bg-slate-50 transition-colors space-y-1 cursor-pointer"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-sm font-medium text-slate-900 truncate">{t.name}</span>
                      <Badge tone={t.fail_count ? 'warning' : STATUS_TONE[t.status] || 'neutral'}>
                        {t.status_label}
                      </Badge>
                    </div>
                    <div className="flex items-center gap-2 text-[12.5px] text-slate-500">
                      <span className="truncate">{t.org_name} · {t.task_type_label}</span>
                      <span className="ml-auto tabular-nums shrink-0">
                        {t.processed_count}/{t.total_count}
                      </span>
                    </div>
                    <ProgressBar
                      value={t.progress_percent}
                      tone={t.fail_count ? 'warning' : t.status === 'completed' ? 'success' : 'primary'}
                    />
                  </button>
                ))}
              </div>
            )}
          </Card>
        )}

        <Card padding={false} className="overflow-hidden">
          <div className="px-4 py-2.5 border-b border-slate-100 flex items-center justify-between">
            <h2 className="text-base font-semibold text-slate-800">最近活动</h2>
            <button
              type="button"
              onClick={() => navigate('/settings?tab=audit')}
              className="inline-flex items-center gap-0.5 text-xs font-medium text-blue-600 hover:underline cursor-pointer"
            >
              查看全部 <ArrowRight className="w-3 h-3" />
            </button>
          </div>
          {timeline.length === 0 ? (
            <div className="py-5 text-center text-xs text-slate-400">暂无活动</div>
          ) : (
            <div className="divide-y divide-slate-100">
              {timeline.slice(0, 6).map(({ entry: e, count }) => {
                const Icon =
                  e.category === 'auth'
                    ? e.action.includes('密码')
                      ? KeyRound
                      : LogIn
                    : e.category === 'task'
                      ? ListChecks
                      : e.category === 'organization'
                        ? Building2
                        : e.category === 'user'
                          ? UsersRound
                          : FileClock
                const when = formatDateTime(e.timestamp)
                return (
                  <div
                    key={e.id}
                    className="px-4 py-2.5 flex items-center gap-2.5 text-xs"
                    title={[AUDIT_CATEGORY_LABELS[e.category], e.target, e.detail, when].filter(Boolean).join(' · ')}
                  >
                    <span className="w-7 h-7 rounded-lg bg-slate-100 text-slate-500 flex items-center justify-center shrink-0">
                      <Icon className="w-4 h-4" />
                    </span>
                    <div className="min-w-0 flex-1 flex items-center gap-1.5">
                      <span className="font-medium text-slate-800 truncate">
                        {e.action}
                        {count > 1 && <span className="text-slate-400 font-normal ml-1">×{count}</span>}
                      </span>
                      <span className="text-[12.5px] text-slate-400 truncate hidden sm:inline">
                        {[e.actor, e.org_name || e.target].filter(Boolean).join(' · ')}
                      </span>
                    </div>
                    <Badge tone={e.status === 'success' ? 'success' : e.status === 'warning' ? 'warning' : 'danger'}>
                      {AUDIT_STATUS_LABELS[e.status] || e.status}
                    </Badge>
                    <time className="text-[12.5px] text-slate-400 tabular-nums shrink-0 hidden sm:inline">
                      {when.slice(5, 16)}
                    </time>
                  </div>
                )
              })}
            </div>
          )}
        </Card>
      </div>

      <OrgSummaryModal
        open={Boolean(summaryOrg)}
        org={summaryOrg}
        initialData={summaryOrg ? summaries[summaryOrg.id] : null}
        checkingPermissions={Boolean(summaryOrg && checkingPermId === summaryOrg.id)}
        onClose={() => setSummaryOrg(null)}
        onCheckPermissions={(target) => void handleCheckOrgPermissions(target)}
        onRefreshed={(target, next) => handleSummary(target.id, next)}
        onManageUsers={(target) => {
          setActiveOrgId(target.id)
          setSummaryOrg(null)
          navigate('/users')
        }}
      />

      <OrgPermissionModal
        open={permModal.open}
        title={permModal.title}
        results={permModal.results}
        onClose={() => setPermModal((prev) => ({ ...prev, open: false }))}
      />

      <OrgFormModal
        open={orgFormOpen}
        editingOrg={null}
        orgs={orgs}
        onClose={() => setOrgFormOpen(false)}
        onSaved={(saved, { isCreate, testAfter }) => {
          void refetch(true)
          if (isCreate && testAfter) {
            void api
              .testOrg(saved.id)
              .then((updated) => {
                if (updated.api_status === 'ok') {
                  showToast(`${saved.name} 正常 (${updated.api_latency_ms}ms)`, 'success')
                } else {
                  showToast(`${saved.name} 异常：${updated.api_last_error}`, 'error')
                }
                invalidate(`summary:${saved.id}`)
                return Promise.all([refetch(true), refreshOrgs()])
              })
              .catch(() => {})
          }
        }}
      />

      <OrgImportModal
        open={orgImportOpen}
        onClose={() => setOrgImportOpen(false)}
        onImported={() => void refetch(true)}
      />

      <TaskWizard
        open={taskWizard.open}
        orgs={orgs}
        initialOrgId={taskWizard.orgId}
        initialType={taskWizard.kind}
        initialStep={taskWizard.step}
        onClose={() => setTaskWizard((prev) => ({ ...prev, open: false }))}
        onCreated={(created) => {
          setTaskWizard((prev) => ({ ...prev, open: false }))
          invalidate('tasks:')
          invalidate('dashboard:')
          navigate(`/tasks/${created.id}`)
        }}
      />
    </div>
  )
}
