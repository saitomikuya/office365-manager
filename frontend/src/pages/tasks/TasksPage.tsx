import React, { useEffect, useRef, useState } from 'react'
import { useLocation, useNavigate, useSearchParams } from 'react-router-dom'
import {
  ChevronLeft,
  ChevronRight,
  Download,
  ExternalLink,
  ListTodo,
  MoreHorizontal,
  Pause,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  Square,
  Trash2,
} from 'lucide-react'
import { api, downloadFile } from '../../api/client'
import type { BatchTask, BatchTaskType, PaginatedResponse } from '../../api/types'
import { OrgFormModal, OrgImportModal } from '../../components/OrgModals'
import { ReviewTask } from '../../components/ReviewDeletion'
import { useToast } from '../../components/Toast'
import { useOrg } from '../../context/OrgContext'
import { useDebouncedValue, useMedia } from '../../lib/hooks'
import { invalidate, useQuery } from '../../lib/query'
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  EmptyState,
  IconButton,
  InlineProgress,
  Input,
  Menu,
  Notice,
  PageHeader,
  ProgressBar,
  Select,
  TableSkeleton,
} from '../../ui'
import { formatDateTime } from '../../utils/format'
import { TASK_TYPES, TaskWizard } from './TaskWizard'

const STATUS_TONE: Record<string, 'neutral' | 'primary' | 'warning' | 'success' | 'danger'> = {
  pending: 'neutral',
  running: 'primary',
  paused: 'warning',
  completed: 'success',
  cancelled: 'neutral',
  failed: 'danger',
}

const VALID_TYPES = new Set<string>(TASK_TYPES.map((t) => t.value))

export function TasksPage() {
  const { orgs, activeOrgId, activeOrg, loading: loadingOrgs } = useOrg()
  const { showToast } = useToast()
  const navigate = useNavigate()
  const location = useLocation()
  const [searchParams] = useSearchParams()
  const handoffDone = useRef(false)

  const [page, setPage] = useState(1)
  const [searchInput, setSearchInput] = useState('')
  const search = useDebouncedValue(searchInput.trim(), 250)
  const [orgFilter, setOrgFilter] = useState('')
  const [statusFilter, setStatusFilter] = useState(searchParams.get('status') || '')
  const [typeFilter, setTypeFilter] = useState('')

  // Dialogs
  const [deletingTask, setDeletingTask] = useState<BatchTask | null>(null)
  const [cancelTarget, setCancelTarget] = useState<BatchTask | null>(null)
  const [reviewTarget, setReviewTarget] = useState<{ task: BatchTask; action: 'start' | 'resume' | 'retry' } | null>(
    null,
  )
  const [busyId, setBusyId] = useState<number | null>(null)

  // Wizard
  const [wizardOpen, setWizardOpen] = useState(false)
  const [wizardOrgId, setWizardOrgId] = useState('')
  const [wizardType, setWizardType] = useState<BatchTaskType | undefined>(undefined)
  const [wizardStep, setWizardStep] = useState<1 | 2>(1)
  const [wizardUpns, setWizardUpns] = useState<string | undefined>(undefined)
  const [orgFormOpen, setOrgFormOpen] = useState(false)
  const [orgImportOpen, setOrgImportOpen] = useState(false)

  const compact = useMedia('(max-width: 1119px)')
  const waiting = searchInput.trim() !== search
  useEffect(() => {
    setReviewTarget(null)
    setDeletingTask(null)
    setCancelTarget(null)
  }, [searchInput, orgFilter, statusFilter, typeFilter, page])

  const queryKey = `tasks:${page}:${orgFilter}:${statusFilter}:${typeFilter}:${search}`
  const { data, error, loading, fetching, refetch } = useQuery<PaginatedResponse<BatchTask>>(
    waiting ? null : queryKey,
    (signal) =>
      api.listTasks({ page, org_id: orgFilter, status: statusFilter, task_type: typeFilter, search }, signal),
    {
      staleTime: 10_000,
      keepPrevious: false,
      refetchInterval: (d) => (d.items.some((t) => t.status === 'running') ? 3_000 : 30_000),
    },
  )

  const tasks = data?.items || []
  const hasFilters = Boolean(searchInput.trim() || orgFilter || statusFilter || typeFilter)

  useEffect(() => {
    if (data && page > Math.max(1, data.total_pages)) setPage(Math.max(1, data.total_pages))
  }, [data, page])

  // Handle URL ?new=1 / ?new=<type>&org=<id> and location.state handoff
  useEffect(() => {
    if (!orgs.length || handoffDone.current) return
    const newParam = searchParams.get('new')
    const orgParam = searchParams.get('org') || activeOrgId || orgs[0]?.id || ''
    if (newParam) {
      handoffDone.current = true
      navigate(location.pathname, { replace: true })
      if (!orgs.some(o => o.id === orgParam)) {
        showToast('找不到指定组织，请重新选择。', 'warning')
        return
      }
      setWizardOrgId(orgParam)
      if (VALID_TYPES.has(newParam)) {
        setWizardType(newParam as BatchTaskType)
        setWizardStep(2)
      } else {
        setWizardType(undefined)
        setWizardStep(1)
      }
      setWizardUpns(undefined)
      setWizardOpen(true)
      return
    }
    const state = location.state as { orgId?: string; upns?: string[]; kind?: BatchTaskType } | null
    if (state?.upns && state.kind && state.orgId && orgs.some((o) => o.id === state.orgId)) {
      handoffDone.current = true
      navigate(location.pathname, { replace: true, state: null })
      setWizardOrgId(state.orgId)
      setWizardType(state.kind)
      setWizardStep(2)
      setWizardUpns(state.upns.join('\n'))
      setWizardOpen(true)
    }
  }, [location.state, location.pathname, searchParams, orgs, activeOrgId, navigate])

  const openNewWizard = () => {
    setWizardOrgId(activeOrgId || orgs[0]?.id || '')
    setWizardType(undefined)
    setWizardStep(1)
    setWizardUpns(undefined)
    setWizardOpen(true)
  }

  const runAction = async (taskId: number, action: 'start' | 'pause' | 'resume' | 'cancel' | 'retry') => {
    setBusyId(taskId)
    try {
      if (action === 'start') await api.startTask(taskId)
      else if (action === 'pause') await api.pauseTask(taskId)
      else if (action === 'resume') await api.resumeTask(taskId)
      else if (action === 'retry') await api.retryFailedTask(taskId)
      else await api.cancelTask(taskId)
      showToast('已提交', 'success')
      setCancelTarget(null)
      setReviewTarget(null)
      invalidate('dashboard:')
      invalidate('tasks:')
      invalidate('task:')
    } catch (err: any) {
      showToast(err.message || '操作失败', 'error')
    } finally {
      setBusyId(null)
    }
  }

  const handleDeleteTask = async () => {
    if (!deletingTask) return
    setBusyId(deletingTask.id)
    try {
      await api.deleteTask(deletingTask.id)
      showToast('已删除任务', 'success')
      setDeletingTask(null)
      invalidate('dashboard:')
      invalidate('tasks:')
      invalidate('task:')
    } catch (err: any) {
      showToast(err.message || '删除失败', 'error')
    } finally {
      setBusyId(null)
    }
  }

  const clearFilters = () => {
    setSearchInput('')
    setOrgFilter('')
    setStatusFilter('')
    setTypeFilter('')
    setPage(1)
  }

  const showFilters = tasks.length > 0 || hasFilters

  return (
    <div className="space-y-5 animate-fade-in">
      <PageHeader
        title="批量任务"
        meta={data?.total ? `共 ${data.total} 个任务` : undefined}
        actions={
          orgs.length > 0 && showFilters ? (
            <Button size="sm" variant="primary" icon={<Plus className="w-3.5 h-3.5" />} onClick={openNewWizard}>
              新建任务
            </Button>
          ) : undefined
        }
      />

      <Card padding={false} className="relative overflow-hidden">
        <InlineProgress active={fetching} />
        {showFilters && (
          <div className="p-3 sm:p-4 border-b border-slate-200/80 bg-surface flex flex-wrap items-center gap-2">
            <div className="relative w-full sm:flex-1 sm:min-w-[160px] sm:max-w-xs">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <Input
                aria-label="搜索任务或组织" data-search-input="true"
                value={searchInput}
                onChange={(e) => { setPage(1); setSearchInput(e.target.value) }}
                placeholder="搜索任务名或组织…"
                className="pl-8 text-xs"
              />
            </div>
            <div className="grid grid-cols-2 sm:flex sm:items-center gap-2 w-full sm:w-auto">
              {orgs.length > 1 && (
                <Select aria-label="按组织筛选" value={orgFilter} onChange={(e) => { setPage(1); setOrgFilter(e.target.value) }} className="col-span-2 sm:col-span-1 w-full sm:w-auto text-xs">
                  <option value="">全部组织</option>
                  {orgs.map((o) => (
                    <option key={o.id} value={o.id} data-search={[o.default_domain, o.notes, o.tenant_id, o.client_id].join(' ')}>
                      {o.name}
                    </option>
                  ))}
                </Select>
              )}
              <Select aria-label="按状态筛选" value={statusFilter} onChange={(e) => { setPage(1); setStatusFilter(e.target.value) }} className="w-full sm:w-auto text-xs">
                <option value="">全部状态</option>
                <option value="pending">未启动</option>
                <option value="running">运行中</option>
                <option value="paused">暂停中</option>
                <option value="completed">已完成</option>
                <option value="cancelled">已终止</option>
                <option value="failed">失败</option>
                <option value="review">待核实</option>
              </Select>
              <Select aria-label="按类型筛选" value={typeFilter} onChange={(e) => { setPage(1); setTypeFilter(e.target.value) }} className="w-full sm:w-auto text-xs">
                <option value="">全部类型</option>
                {TASK_TYPES.map((t) => (
                  <option key={t.value} value={t.value}>
                    {t.label}
                  </option>
                ))}
              </Select>
            </div>
            <div className="flex items-center justify-end gap-2 w-full sm:w-auto sm:ml-auto">
              {hasFilters && (
                <Button size="xs" variant="ghost" onClick={clearFilters}>
                  清除
                </Button>
              )}
              <IconButton label="刷新" disabled={fetching} size="sm" variant="secondary" onClick={() => refetch(true)}>
                <RefreshCw className={`w-3.5 h-3.5 ${fetching ? 'animate-spin' : ''}`} />
              </IconButton>
            </div>
          </div>
        )}

        {error ? (
          <div className="p-3.5">
            <Notice
              tone="danger"
              action={
                <Button size="xs" variant="secondary" onClick={() => refetch(true)}>
                  重试
                </Button>
              }
            >
              {error}
            </Notice>
          </div>
        ) : (waiting || loading || loadingOrgs) && tasks.length === 0 ? (
          <TableSkeleton rows={5} cols={6} />
        ) : tasks.length === 0 ? (
          orgs.length === 0 ? (
            <EmptyState
              icon={<ListTodo className="w-5 h-5" />}
              title="先接入一个组织"
              description="连接 Microsoft 365 后即可批量创建用户、改密或分配许可。"
              actions={
                <>
                  <Button size="sm" variant="primary" onClick={() => setOrgFormOpen(true)}>
                    新增组织
                  </Button>
                  <Button size="sm" variant="secondary" onClick={() => setOrgImportOpen(true)}>
                    导入配置
                  </Button>
                </>
              }
            />
          ) : hasFilters ? (
            <EmptyState
              icon={<ListTodo className="w-5 h-5" />}
              title="没有匹配的任务"
              actions={
                <Button size="xs" variant="secondary" onClick={clearFilters}>
                  清除筛选
                </Button>
              }
            />
          ) : (
            <div className="p-3.5 sm:p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="font-semibold text-base">选择批量操作</h2>
                <span className="text-xs text-slate-500 truncate">目标组织 · {activeOrg?.name}</span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-3">
                {TASK_TYPES.map((t) => {
                  const Icon = t.icon
                  const isDanger = t.group === 'delete'
                  return (
                    <button
                      key={t.value}
                      type="button"
                      onClick={() => {
                        setWizardOrgId(activeOrgId || orgs[0]?.id || '')
                        setWizardType(t.value)
                        setWizardStep(2)
                        setWizardUpns(undefined)
                        setWizardOpen(true)
                      }}
                      className={`p-3.5 sm:p-4 rounded-xl border text-left transition-colors flex items-center gap-3 cursor-pointer ${
                        isDanger
                          ? 'border-rose-200/80 bg-rose-50/30 hover:bg-rose-50 hover:border-rose-300'
                          : 'border-slate-200 hover:border-blue-300 hover:bg-blue-50/35'
                      }`}
                    >
                      <span
                        className={`w-10 h-10 rounded-lg flex items-center justify-center shrink-0 ${
                          isDanger ? 'bg-rose-100 text-rose-600' : 'bg-blue-50 text-blue-600'
                        }`}
                      >
                        <Icon className="w-5 h-5" />
                      </span>
                      <div className="min-w-0">
                        <div className={`text-sm font-semibold ${isDanger ? 'text-rose-800' : 'text-slate-900'}`}>
                          {t.label}
                        </div>
                        <div className="text-xs text-slate-500 mt-0.5">{t.desc}</div>
                      </div>
                    </button>
                  )
                })}
              </div>
            </div>
          )
        ) : (
          <>
            {compact ? <div className="divide-y divide-slate-100">
              {tasks.map((t) => {
                const isBusy = busyId === t.id
                const primaryAction =
                  t.status === 'pending'
                    ? { label: '启动', icon: <Play className="w-3 h-3" />, key: 'start' as const }
                    : t.status === 'running'
                      ? { label: '暂停', icon: <Pause className="w-3 h-3" />, key: 'pause' as const }
                      : t.status === 'paused'
                        ? { label: '继续', icon: <Play className="w-3 h-3" />, key: 'resume' as const }
                        : ['completed', 'failed', 'cancelled'].includes(t.status) && t.fail_count > t.pending_review
                          ? { label: '重试', icon: <RotateCcw className="w-3 h-3" />, key: 'retry' as const }
                          : null
                return (
                  <div
                    key={t.id}
                    onClick={() => navigate(`/tasks/${t.id}`)}
                    className="px-3 py-2.5 space-y-1.5 cursor-pointer active:bg-slate-50"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="text-sm font-semibold text-slate-900 truncate">
                        <span className="text-slate-400 font-mono text-[12.5px] mr-1">#{t.id}</span>
                        {t.name}
                      </div>
                      <Badge tone={t.fail_count ? 'warning' : STATUS_TONE[t.status] || 'neutral'}>
                        {t.status_label}
                      </Badge>
                    </div>
                    <div className="flex items-center justify-between gap-2 text-[12.5px] text-slate-500">
                      <span className="truncate">{t.org_name} · {t.task_type_label}</span>
                      <span className="tabular-nums shrink-0">{t.processed_count}/{t.total_count}</span>
                    </div>
                    <div className="flex items-center gap-2" onClick={(e) => e.stopPropagation()}>
                      <ProgressBar
                        value={t.progress_percent}
                        tone={t.fail_count ? 'warning' : t.status === 'completed' ? 'success' : 'primary'}
                        className="flex-1"
                      />
                      {primaryAction && (
                        <Button
                          size="xs"
                          variant="secondary"
                          loading={isBusy}
                          icon={primaryAction.icon}
                          onClick={() => {
                            if (primaryAction.key !== 'pause') {
                              setReviewTarget({ task: t, action: primaryAction.key })
                            } else {
                              void runAction(t.id, primaryAction.key)
                            }
                          }}
                        >
                          {primaryAction.label}
                        </Button>
                      )}
                    </div>
                  </div>
                )
              })}
            </div> : <div className="tbl-wrap" key={queryKey}>
              <table className="tbl">
                <thead>
                  <tr>
                    <th>任务</th>
                    <th>组织</th>
                    <th className="min-w-[150px]">进度</th>
                    <th>状态</th>
                    <th>创建时间</th>
                    <th className="w-[1%] whitespace-nowrap text-right">操作</th>
                  </tr>
                </thead>
                <tbody>
                  {tasks.map((t) => {
                    const isBusy = busyId === t.id
                    const primaryAction =
                      t.status === 'pending'
                        ? { label: '启动', icon: <Play className="w-3 h-3" />, key: 'start' as const }
                        : t.status === 'running'
                          ? { label: '暂停', icon: <Pause className="w-3 h-3" />, key: 'pause' as const }
                          : t.status === 'paused'
                            ? { label: '继续', icon: <Play className="w-3 h-3" />, key: 'resume' as const }
                            : ['completed', 'failed', 'cancelled'].includes(t.status) && t.fail_count > t.pending_review
                              ? { label: '重试失败项', icon: <RotateCcw className="w-3 h-3" />, key: 'retry' as const }
                              : null

                    return (
                      <tr
                        key={t.id}
                        className="row-clickable"
                        onClick={() => navigate(`/tasks/${t.id}`)}
                      >
                        <td>
                          <div className="font-semibold text-slate-900">
                            <span className="text-slate-400 font-mono text-xs mr-1.5">#{t.id}</span>
                            {t.name}
                          </div>
                          <div className="text-[12.5px] text-slate-500">{t.task_type_label}</div>
                        </td>
                        <td className="text-slate-700 whitespace-nowrap">
                          {t.org_name}
                        </td>
                        <td>
                          <div className="w-full max-w-[180px] space-y-1">
                            <div className="flex items-center justify-between text-[12.5px] tabular-nums">
                              <span className="text-slate-700">
                                {t.processed_count}/{t.total_count}
                              </span>
                              <span>
                                <span className="text-emerald-600">{t.success_count}</span>
                                {t.fail_count > 0 && <span className="text-rose-600 ml-1">/{t.fail_count}败</span>}
                              </span>
                            </div>
                            <ProgressBar
                              value={t.progress_percent}
                              tone={t.fail_count ? 'warning' : t.status === 'completed' ? 'success' : 'primary'}
                            />
                          </div>
                        </td>
                        <td className="whitespace-nowrap">
                          <Badge tone={t.fail_count ? 'warning' : STATUS_TONE[t.status] || 'neutral'}>
                            {t.status_label}
                          </Badge>
                        </td>
                        <td className="text-xs text-slate-500 whitespace-nowrap tabular-nums">
                          {formatDateTime(t.created_at)}
                        </td>
                        <td className="w-[1%] text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                          <div className="inline-flex items-center justify-end gap-1">
                            {primaryAction && (
                              <Button
                                size="xs"
                                variant="secondary"
                                loading={isBusy}
                                icon={primaryAction.icon}
                                onClick={() => {
                                  if (primaryAction.key !== 'pause') {
                                    setReviewTarget({ task: t, action: primaryAction.key })
                                  } else {
                                    void runAction(t.id, primaryAction.key)
                                  }
                                }}
                              >
                                {primaryAction.label}
                              </Button>
                            )}
                            <Menu
                              trigger={
                                <IconButton label="更多操作" size="sm">
                                  <MoreHorizontal className="w-4 h-4" />
                                </IconButton>
                              }
                              items={[
                                {
                                  label: '查看详情',
                                  icon: <ExternalLink className="w-4 h-4" />,
                                  onClick: () => navigate(`/tasks/${t.id}`),
                                },
                                ...(t.processed_count > 0
                                  ? [
                                      {
                                        label: '导出 CSV',
                                        icon: <Download className="w-4 h-4" />,
                                        onClick: () =>
                                          downloadFile(`/api/tasks/${t.id}/export?fmt=csv`, `task_${t.id}.csv`).catch(
                                            (e) => showToast(e.message, 'error'),
                                          ),
                                      },
                                    ]
                                  : []),
                                ...(['running', 'paused'].includes(t.status)
                                  ? [
                                      {
                                        label: '终止任务',
                                        icon: <Square className="w-4 h-4" />,
                                        danger: true,
                                        divider: true,
                                        onClick: () => setCancelTarget(t),
                                      },
                                    ]
                                  : []),
                                ...(t.status !== 'running'
                                  ? [
                                      {
                                        label: '删除任务',
                                        icon: <Trash2 className="w-4 h-4" />,
                                        danger: true,
                                        divider: true,
                                        onClick: () => setDeletingTask(t),
                                      },
                                    ]
                                  : []),
                              ]}
                            />
                          </div>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>}
          </>
        )}

        {data && data.total_pages > 1 && (
          <div className="px-3 py-2 border-t border-slate-100 flex items-center justify-between text-xs text-slate-500">
            <span className="tabular-nums">
              {page}/{data.total_pages} 页 · 共 {data.total} 条
            </span>
            <div className="flex items-center gap-1.5">
              <IconButton
                label="上一页"
                size="sm"
                variant="secondary"
                disabled={page <= 1}
                onClick={() => setPage((p) => p - 1)}
              >
                <ChevronLeft className="w-3.5 h-3.5" />
              </IconButton>
              <IconButton
                label="下一页"
                size="sm"
                variant="secondary"
                disabled={page >= data.total_pages}
                onClick={() => setPage((p) => p + 1)}
              >
                <ChevronRight className="w-3.5 h-3.5" />
              </IconButton>
            </div>
          </div>
        )}
      </Card>

      <OrgFormModal
        open={orgFormOpen}
        editingOrg={null}
        orgs={orgs}
        onClose={() => setOrgFormOpen(false)}
      />
      <OrgImportModal
        open={orgImportOpen}
        onClose={() => setOrgImportOpen(false)}
      />

      <TaskWizard
        open={wizardOpen}
        orgs={orgs}
        initialOrgId={wizardOrgId}
        initialType={wizardType}
        initialStep={wizardStep}
        initialUpns={wizardUpns}
        onClose={() => setWizardOpen(false)}
        onCreated={(created) => {
          setWizardOpen(false)
          invalidate('tasks:')
          invalidate('dashboard:')
          navigate(`/tasks/${created.id}`)
        }}
      />

      {reviewTarget && (
        <ReviewTask
          task={reviewTarget.task}
          action={reviewTarget.action}
          onCancel={() => setReviewTarget(null)}
          onConfirm={() => runAction(reviewTarget.task.id, reviewTarget.action)}
        />
      )}

      <ConfirmDialog
        open={Boolean(cancelTarget)}
        title="终止任务"
        message={
          <>
            确定终止 <strong>{cancelTarget?.name}</strong> 吗？未处理的项目将不再执行。
          </>
        }
        confirmText="确认终止"
        danger
        loading={cancelTarget ? busyId === cancelTarget.id : false}
        onConfirm={() => cancelTarget && runAction(cancelTarget.id, 'cancel')}
        onCancel={() => setCancelTarget(null)}
      />

      <ConfirmDialog
        open={Boolean(deletingTask)}
        title="删除任务"
        message={
          <>
            确定删除 <strong>{deletingTask?.name}</strong> 及其日志和导出文件吗？
          </>
        }
        confirmText="确认删除"
        danger
        loading={deletingTask ? busyId === deletingTask.id : false}
        onConfirm={handleDeleteTask}
        onCancel={() => setDeletingTask(null)}
      />
    </div>
  )
}
